//! A mutex that a thread which sleeps for it gets in its turn.
//!
//! A `Mutex` goes to whoever asks first once it is free, and that is most
//! often the thread that has just let it go: one that takes it again at once
//! can keep a sleeping thread waiting for seconds. Here the threads that
//! sleep stand in a queue, and once others have taken the lock past the first
//! in it for long enough ([`Passes::are_enough`]), all who come stand in the
//! queue too.
//!
//! A thread tries a few times before it sleeps, pausing twice as long after
//! each try so as not to fight the holder for the lock's cache line: a
//! multithreaded guest (Go's compiler, for one) takes an address space's
//! lock millions of times, each for one memory access, and sleeping and
//! waking for each cost more than the emulation.
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, TryLockError};

/// How long others may take the lock past the first sleeper. Waking a thread
/// takes longer than most holds of the lock, so letting it go to a sleeper
/// each time, or every few times, would cost more than the work done under it.
#[cfg(not(target_arch = "wasm32"))]
const PATIENCE: std::time::Duration = std::time::Duration::from_micros(500);
/// How many times they may, however short they hold it. WebAssembly's
/// standard library has no clock, so there only this counts.
const PASSES: u32 = if cfg!(target_arch = "wasm32") {
    64
} else {
    512
};
/// How many times a thread tries before it sleeps. On macOS 1023 pauses in
/// all, a few microseconds; elsewhere about the 100 that `Mutex` itself
/// would spin there.
const TRIES: u32 = if cfg!(target_vendor = "apple") { 10 } else { 7 };

/// Holds the lock, and with it the count of who passed.
pub(crate) type TurnGuard<'a> = MutexGuard<'a, Passes>;

#[derive(Debug, Default)]
pub(crate) struct TurnMutex {
    mutex: Mutex<Passes>,
    /// Whether a thread stands in the queue, [`SLEEPS`], and whether it is
    /// its turn, [`IS_DUE`]; 0 while the queue is empty. It only changes from
    /// 0 and to 0 with the queue locked, and otherwise with the mutex held.
    first: AtomicU32,
    queue: Mutex<Queue>,
    /// The next thread is first in the queue.
    moved: Condvar,
}
const SLEEPS: u32 = 1;
const IS_DUE: u32 = 2;

/// How often the lock was taken past the first in the queue.
#[derive(Debug, Default)]
pub(crate) struct Passes {
    count: u32,
    /// When it was the first time.
    #[cfg(not(target_arch = "wasm32"))]
    since: Option<std::time::Instant>,
}

impl Passes {
    /// Counts one more: whether the first in the queue has waited enough.
    fn are_enough(&mut self) -> bool {
        self.count += 1;
        #[cfg(not(target_arch = "wasm32"))]
        if self
            .since
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            >= PATIENCE
        {
            return true;
        }
        self.count >= PASSES
    }
}

/// The threads that sleep, by the number each took as it came.
#[derive(Debug, Default)]
struct Queue {
    first: u64,
    next: u64,
}

impl TurnMutex {
    /// The lock, which its holder must not ask for again.
    #[inline]
    pub(crate) fn lock(&self) -> TurnGuard<'_> {
        if self.first.load(Ordering::Relaxed) == 0
            && let Ok(guard) = self.mutex.try_lock()
        {
            return guard;
        }
        self.lock_contended()
    }
    #[cold]
    fn lock_contended(&self) -> TurnGuard<'_> {
        for round in 0..TRIES {
            if self.first.load(Ordering::Relaxed) == IS_DUE {
                break;
            }
            let mut guard = match self.mutex.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    for _ in 0..1u32 << round {
                        std::hint::spin_loop();
                    }
                    continue;
                }
            };
            if self.first.load(Ordering::Relaxed) == SLEEPS && guard.are_enough() {
                self.first.store(IS_DUE, Ordering::Relaxed);
            }
            return guard;
        }
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let number = queue.next;
        queue.next += 1;
        if queue.first == number {
            self.first.store(SLEEPS, Ordering::Relaxed);
        }
        while queue.first != number {
            queue = self
                .moved
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(queue);
        let mut guard = self.mutex.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Passes::default();
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.first += 1;
        let more = queue.first != queue.next;
        self.first
            .store(if more { SLEEPS } else { 0 }, Ordering::Relaxed);
        drop(queue);
        if more {
            self.moved.notify_all();
        }
        guard
    }
    #[cfg(test)]
    fn sleepers(&self) -> u64 {
        let queue = self.queue.lock().unwrap();
        queue.next - queue.first
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// Takes `lock` again and again until `done`, as a thread that keeps
    /// calling `madvise` does: how many times it got it.
    fn taken_until(lock: &TurnMutex, hold: impl Fn(), done: impl Fn() -> bool) -> u32 {
        let mut taken = 0;
        while !done() && taken < 100_000 {
            let guard = lock.lock();
            if done() {
                break;
            }
            taken += 1;
            hold();
            drop(guard);
        }
        taken
    }

    /// Long enough that a thread that tries a few times sleeps.
    fn briefly() {
        for _ in 0..1_000 {
            std::hint::spin_loop();
        }
    }

    /// The most a thread that sleeps for the lock was passed in `rounds`,
    /// by one that takes it again and again for `hold`.
    fn most_passes(rounds: u32, hold: impl Fn()) -> u32 {
        let round = |_| {
            let (lock, got) = (TurnMutex::default(), AtomicBool::new(false));
            std::thread::scope(|scope| {
                let held = lock.lock();
                scope.spawn(|| {
                    let guard = lock.lock();
                    got.store(true, Ordering::SeqCst);
                    drop(guard);
                });
                while lock.sleepers() == 0 {
                    std::thread::yield_now();
                }
                drop(held);
                taken_until(&lock, &hold, || got.load(Ordering::SeqCst))
            })
        };
        (0..rounds).map(round).max().unwrap()
    }

    #[test]
    fn a_sleeper_is_passed_only_so_often() {
        let most = most_passes(20, briefly);
        assert!(most <= PASSES, "passed {most} times");
    }

    /// The first pass starts the time, and the second finds it over.
    #[test]
    fn a_sleeper_is_passed_twice_by_one_that_holds_it_long() {
        let most = most_passes(10, || std::thread::sleep(2 * PATIENCE));
        assert!(most <= 2, "passed {most} times");
    }

    #[test]
    fn sleepers_take_turns_in_the_order_they_came() {
        const THREADS: u32 = 4;
        let (lock, order) = (TurnMutex::default(), Mutex::new(Vec::new()));
        std::thread::scope(|scope| {
            let held = lock.lock();
            for n in 0..THREADS {
                let (lock, order) = (&lock, &order);
                scope.spawn(move || {
                    let guard = lock.lock();
                    order.lock().unwrap().push(n);
                    drop(guard);
                });
                while lock.sleepers() <= u64::from(n) {
                    std::thread::yield_now();
                }
            }
            drop(held);
            let all = || order.lock().unwrap().len() == THREADS as usize;
            let taken = taken_until(&lock, briefly, all);
            assert!(taken <= THREADS * PASSES, "passed {taken} times");
        });
        assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3]);
    }

    /// Every thread gets the lock as often as it asks, alone in it.
    #[test]
    fn threads_exclude_each_other() {
        let (lock, inside) = (TurnMutex::default(), AtomicBool::new(false));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..5_000 {
                        let guard = lock.lock();
                        assert!(!inside.swap(true, Ordering::SeqCst));
                        inside.store(false, Ordering::SeqCst);
                        drop(guard);
                    }
                });
            }
        });
        assert_eq!(lock.sleepers(), 0);
    }
}
