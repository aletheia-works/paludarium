//! Native worker and ticket lifetime boundary. No guest pointer reaches the OS.
use crate::{ClockId, Host, WaitOutcome};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Mutex, PoisonError};

pub trait ThreadHandle: Send {
    /// Reclaims the worker. Panic is reported as a host error.
    fn join(self: Box<Self>) -> Result<(), Errno>;
}

/// A number that moves as something changes, and the threads that sleep until
/// it does.
///
/// The one rule that loses no wake-up: a sleeper is counted before it looks
/// at the number, and a change moves the number before it looks at the count,
/// each sequentially consistent, so that of a sleeper and a change at once at
/// least one sees the other: the sleeper does not sleep, or it is woken.
/// [`Self::sleep`] and [`Self::notify`] are the only two sides.
#[derive(Default)]
pub struct WaitToken {
    state: AtomicU32,
    /// The threads in [`Self::sleep`].
    sleepers: AtomicU32,
    /// Held from a sleeper's look until it sleeps, so that a wake-up that saw
    /// it counted does not come between the two.
    #[cfg(not(target_arch = "wasm32"))]
    gate: Mutex<()>,
    #[cfg(not(target_arch = "wasm32"))]
    changed: std::sync::Condvar,
}
/// A thread counted among [`WaitToken::sleepers`] while this lives.
struct Sleeper<'a>(&'a AtomicU32);
impl<'a> Sleeper<'a> {
    fn new(sleepers: &'a AtomicU32) -> Self {
        sleepers.fetch_add(1, Ordering::SeqCst);
        Self(sleepers)
    }
}
impl Drop for Sleeper<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[cfg(debug_assertions)]
thread_local! {
    /// Runs on this thread between the two halves of [`WaitToken::sleep`] or
    /// [`WaitToken::notify`], once ([`crate::testing::between`]).
    pub(crate) static BETWEEN: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}
fn between() {
    #[cfg(debug_assertions)]
    if let Ok(Some(run)) = BETWEEN.try_with(std::cell::Cell::take) {
        run();
    }
}
impl WaitToken {
    #[must_use]
    pub fn value(&self) -> u32 {
        self.state.load(Ordering::SeqCst)
    }
    /// How many threads sleep on it, or are about to.
    #[must_use]
    pub fn sleepers(&self) -> u32 {
        self.sleepers.load(Ordering::SeqCst)
    }
    pub fn notify(&self) {
        self.state.fetch_add(1, Ordering::SeqCst);
        between();
        if self.sleepers() != 0 {
            self.wake();
        }
    }
    fn wake(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            self.changed.notify_all();
        }
        #[cfg(target_arch = "wasm32")]
        // SAFETY: this host-owned AtomicU32 remains aligned and live for the
        // whole call. It is a retained ticket, never a guest address.
        unsafe {
            core::arch::wasm32::memory_atomic_notify(self.state.as_ptr().cast(), u32::MAX);
        }
    }
    /// Sleeps in real time, at most `nanos`, while the number is `expected`.
    pub(crate) fn sleep(&self, expected: u32, nanos: u64) {
        let _sleeper = Sleeper::new(&self.sleepers);
        between();
        // The wait itself compares the number, at once with going to sleep.
        #[cfg(target_arch = "wasm32")]
        // SAFETY: the borrowed token pins its host-owned aligned AtomicU32.
        // No Rust lock is held during the bounded wait. Only atomics access
        // the word.
        unsafe {
            core::arch::wasm32::memory_atomic_wait32(
                self.state.as_ptr().cast(),
                expected as i32,
                nanos as i64,
            );
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            if self.value() == expected {
                let _ = self
                    .changed
                    .wait_timeout(gate, std::time::Duration::from_nanos(nanos))
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct NativeThread(std::thread::JoinHandle<()>);
#[cfg(not(target_arch = "wasm32"))]
impl ThreadHandle for NativeThread {
    fn join(self: Box<Self>) -> Result<(), Errno> {
        self.0.join().map_err(|_| Errno::EIO)
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn(task: Box<dyn FnOnce() + Send>) -> Result<Box<dyn ThreadHandle>, Errno> {
    std::thread::Builder::new()
        .spawn(task)
        .map(|h| Box::new(NativeThread(h)) as Box<dyn ThreadHandle>)
        .map_err(|_| Errno::EAGAIN)
}
#[cfg(target_arch = "wasm32")]
pub fn spawn(_task: Box<dyn FnOnce() + Send>) -> Result<Box<dyn ThreadHandle>, Errno> {
    Err(Errno::ENOSYS)
}

pub fn wait<H: Host + ?Sized>(
    host: &H,
    token: &WaitToken,
    expected: u32,
    deadline: Option<(ClockId, u64)>,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    let mut waiting = crate::blocked::Waiting::new();
    let mut slept = false;
    loop {
        if token.value() != expected {
            return Ok(WaitOutcome::Complete);
        }
        if cancel.load(Ordering::SeqCst) {
            return Ok(WaitOutcome::Interrupted);
        }
        let remaining = match deadline {
            Some((clock, end)) => {
                let now = host.clock(clock)?;
                if now >= end {
                    return Ok(WaitOutcome::Complete);
                }
                end - now
            }
            None => 10_000_000,
        };
        // Bounded polling also observes signal/kill cancellation without a ticket wake.
        waiting.sleep();
        crate::switches::sleep(&mut slept);
        token.sleep(expected, remaining.min(10_000_000));
    }
}
