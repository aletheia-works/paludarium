//! Compare/register and wake share a queue lock; MMU is always acquired second.
use paludarium_host::WaitToken;
use paludarium_mmu::{AddressSpace, AtomicOp, AtomicWidth};
use paludarium_types::{Errno, GuestAddr};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};
/// What a futex word is told apart by, as Linux's `futex_key`: a word in
/// shared memory by that memory and its offset in it, so that every process
/// mapping it finds the same queue; any other by the address space and the
/// address, with private and shared operations apart.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Space {
        space: u64,
        addr: u64,
        private: bool,
    },
    Memory {
        memory: u64,
        offset: u64,
    },
}
fn key(mem: &AddressSpace, addr: u64, private: bool) -> Key {
    if !private && let Some((memory, offset)) = mem.shared_offset(GuestAddr(addr)) {
        return Key::Memory { memory, offset };
    }
    Key::Space {
        space: mem.id(),
        addr,
        private,
    }
}
/// The queues every process waits in: the keys of words in shared memory
/// are the same in every process, and the others name their address space.
static MACHINE: LazyLock<Futexes> = LazyLock::new(Futexes::default);
pub(crate) struct Waiter {
    /// What wakes the thread; every word of one `futex_waitv` shares it.
    pub token: Arc<WaitToken>,
    pub state: AtomicU32,
    mask: u32,
    /// The queue it waits in, which a requeue changes; read and written
    /// only under the queues' lock.
    key: Mutex<Key>,
    /// What a waiter for a priority-inheritance futex has: none for the
    /// other waits.
    pi: Option<PiWait>,
}
impl Waiter {
    fn key(&self) -> Key {
        *self.key.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether a priority-inheritance lock was handed to it as its owner
    /// ended ([`Futexes::release_pi`]).
    pub fn orphaned(&self) -> bool {
        self.pi
            .as_ref()
            .is_some_and(|pi| pi.orphaned.load(Ordering::SeqCst))
    }
    /// Its place among the waiters of a word ([`PiCaller::rank`]): a
    /// waiter of the other waits has the lowest.
    fn rank(&self) -> u32 {
        self.pi.as_ref().map_or(0, |pi| pi.rank)
    }
}
/// A task waiting for a priority-inheritance futex (`FUTEX_LOCK_PI`): the
/// lock's owner, which every waiter of the word shares as long as one
/// waits (Linux's `futex_pi_state`); the task, by its ID in the emulator;
/// and its rank.
struct PiWait {
    lock: Arc<PiLock>,
    task: u32,
    rank: u32,
    /// The lock was handed to it as its owner ended
    /// ([`Futexes::release_pi`]), so the word has yet to be made its own
    /// ([`Futexes::claim_pi`]).
    orphaned: std::sync::atomic::AtomicBool,
}
/// The owner the kernel knows a priority-inheritance futex to have while
/// tasks wait for it, by its ID in the emulator; changed only under the
/// queues' lock.
struct PiLock {
    owner: AtomicU32,
}
/// The task that locks or unlocks a priority-inheritance futex, as its
/// futex words name tasks.
pub(crate) struct PiCaller<'a> {
    /// The task by its ID in the emulator, and the number its PID
    /// namespace gives it.
    pub task: u32,
    pub number: u32,
    /// Its place in the queue of a word it waits on: a waiter of a higher
    /// rank comes before, and one of the same rank after those already
    /// there. Linux orders waiters by priority: every deadline task ranks
    /// the same, above every real-time one, which ranks by its real-time
    /// priority, and the others all rank the same, below.
    pub rank: u32,
    /// The number the caller's PID namespace gives a task (0 for one
    /// outside it).
    pub number_of: &'a dyn Fn(u32) -> u32,
    /// The live task the caller's PID namespace numbers `number`, and
    /// whether it runs in the caller's address space: `None` when there is
    /// no such task, or it has ended.
    pub task_of: &'a dyn Fn(u32) -> Option<(u32, bool)>,
}
/// One futex word to wait on: where, whether its key is the process's own
/// (`FUTEX_PRIVATE_FLAG`), whether it is followed by a NUMA node word
/// (`FUTEX2_NUMA`), the value it must hold, and the bits a wake must share.
#[derive(Clone, Copy)]
pub(crate) struct Word {
    pub addr: u64,
    pub private: bool,
    pub numa: bool,
    pub value: u32,
    pub mask: u32,
}
/// Linux's `TASK_SIZE_MAX`, where `access_ok` stops.
const TASK_SIZE_MAX: u64 = (1 << 47) - 4096;
/// `FUTEX_NO_NODE`, a node word that asks for the thread's own node.
const NO_NODE: u32 = u32::MAX;
/// The key of the futex word at `addr`, after Linux's `get_futex_key`
/// checks in its order: the word is aligned to its size, doubled by a node
/// word (`EINVAL`), and lies below `TASK_SIZE_MAX` (`EFAULT`); a node word
/// names node 0, the only one here, or none, which becomes node 0 (`EINVAL`,
/// and `EFAULT` when it cannot be read or written); and a shared word's page
/// is faulted in through `get_user_pages_fast`, which waits for a
/// `userfaultfd`, to be written (`FOLL_WRITE`) or, where that fails and
/// unless `write` (`FUTEX_WRITE`), to be read, with `EFAULT` where neither
/// can be, or where one that is only read is not a file's or shared
/// memory's. A private word's page is not looked at.
fn checked_key(
    mem: &AddressSpace,
    addr: u64,
    private: bool,
    numa: bool,
    write: bool,
) -> Result<Key, Errno> {
    let size = if numa { 8 } else { 4 };
    if !addr.is_multiple_of(size) {
        return Err(Errno::EINVAL);
    }
    if addr.checked_add(size).is_none_or(|end| end > TASK_SIZE_MAX) {
        return Err(Errno::EFAULT);
    }
    if numa {
        let at = GuestAddr(addr + 4);
        let mut node = [0; 4];
        mem.read(at, &mut node).map_err(|_| Errno::EFAULT)?;
        match u32::from_le_bytes(node) {
            0 => {}
            NO_NODE => mem
                .write(at, &0u32.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?,
            _ => return Err(Errno::EINVAL),
        }
    }
    if !private {
        let (view, page) = (mem.view(), addr & !4095);
        let brought = |write| view.fault_in_pages(page, 1, write) == Some(1);
        if !brought(true) {
            if write || !brought(false) {
                return Err(Errno::EFAULT);
            }
            // "A RO anonymous page will never change", nor does the zero
            // page; a private file mapping's is the file's own.
            let file = |entry: &u64| entry & paludarium_mmu::pagemap::FILE != 0;
            if !view.pagemap(page, 1).is_some_and(|e| e.iter().all(file)) {
                return Err(Errno::EFAULT);
            }
            if let Some((memory, offset)) = mem.cache_offset(GuestAddr(addr)) {
                return Ok(Key::Memory { memory, offset });
            }
        }
    }
    Ok(key(mem, addr, private))
}
/// Wakes waiters of `key` in the order they came, those whose bits meet
/// `mask`, until `count` are woken: one at least, as Linux counts a wake
/// before it compares. A waiter for a priority-inheritance lock met
/// before then is `EINVAL`, and those woken before it stay woken.
fn wake_queue(
    queues: &mut BTreeMap<Key, Vec<Arc<Waiter>>>,
    key: Key,
    count: i32,
    mask: u32,
) -> Result<u64, Errno> {
    let mut woke = 0i32;
    let mut done = false;
    let mut mixed = false;
    if let Some(queue) = queues.get_mut(&key) {
        queue.retain(|waiter| {
            if done {
                return true;
            }
            if waiter.pi.is_some() {
                (mixed, done) = (true, true);
                return true;
            }
            if waiter.mask & mask != 0 {
                waiter.state.store(1, Ordering::SeqCst);
                waiter.token.notify();
                woke += 1;
                done = woke >= count;
                false
            } else {
                true
            }
        });
        if queue.is_empty() {
            queues.remove(&key);
        }
    }
    if mixed {
        return Err(Errno::EINVAL);
    }
    Ok(woke as u64)
}
/// `FUTEX_OP_OPARG_SHIFT`, the bit of an encoded operation that makes its
/// argument a shift of 1.
const OPARG_SHIFT: u32 = 8 << 28;
/// A locked instruction on the word at `addr`, as Linux's
/// `arch_futex_atomic_op_inuser` and `futex_cmpxchg_value_locked` with
/// `fault_in_user_writeable`: that faults the page in through
/// `fixup_user_fault` with the space's lock kept, so a `userfaultfd` is not
/// waited for.
fn atomic(
    mem: &AddressSpace,
    addr: u64,
    operation: AtomicOp,
) -> Result<paludarium_mmu::AtomicResult, paludarium_mmu::Fault> {
    paludarium_mmu::faults::through_gup_locked(|| {
        mem.atomic(GuestAddr(addr), AtomicWidth::W32, operation)
    })
}
/// The word at `addr` as the holder of the queues reads it
/// (`futex_get_value_locked`): `None` when it faults, for its caller to let
/// the queues go, read it ([`get_user`]) and start again.
fn value_locked(mem: &AddressSpace, addr: u64) -> Option<u32> {
    let mut bytes = [0; 4];
    paludarium_mmu::faults::unresolved(|| mem.read(GuestAddr(addr), &mut bytes)).ok()?;
    Some(u32::from_le_bytes(bytes))
}
/// Linux's `get_user` of the word at `addr`, which may wait.
fn get_user(mem: &AddressSpace, addr: u64) -> Result<(), Errno> {
    mem.read(GuestAddr(addr), &mut [0; 4])
        .map_err(|_| Errno::EFAULT)
}
/// The operation `FUTEX_WAKE_OP` encodes, done on the word at `addr` as
/// Linux's `futex_atomic_op_inuser` and x86's `arch_futex_atomic_op_inuser`
/// do: bits 28 to 30 the operation (set, add, or, and-not, xor; any other
/// `ENOSYS`, before the word is touched), bits 24 to 27 the comparison (equal, not equal, less, less or
/// equal, greater, greater or equal), and
/// two signed 12-bit arguments; with [`OPARG_SHIFT`] the operation's argument
/// becomes `1 << (oparg & 31)`. The word is changed atomically (`EFAULT` when
/// it cannot be written), and only then is its old value compared, as a
/// signed `int`: `ENOSYS` for an unknown comparison, the word changed all
/// the same.
fn futex_op(mem: &AddressSpace, addr: u64, encoded: u32) -> Result<bool, Errno> {
    let signed = |bits: u32| ((bits << 20) as i32) >> 20;
    let mut oparg = signed(encoded >> 12 & 0xfff);
    let cmparg = signed(encoded & 0xfff);
    if encoded & OPARG_SHIFT != 0 {
        oparg = 1 << (oparg & 31);
    }
    let value = u128::from(oparg as u32);
    let operation = match encoded >> 28 & 7 {
        0 => AtomicOp::Exchange(value),
        1 => AtomicOp::Add(value),
        2 => AtomicOp::Or(value),
        3 => AtomicOp::And(u128::from(!(oparg as u32))),
        4 => AtomicOp::Xor(value),
        _ => return Err(Errno::ENOSYS),
    };
    // Its fault is `fault_in_user_writeable`'s, which waits for nothing.
    let old = atomic(mem, addr, operation).map_err(|_| Errno::EFAULT)?.old as u32 as i32;
    match encoded >> 24 & 15 {
        0 => Ok(old == cmparg),
        1 => Ok(old != cmparg),
        2 => Ok(old < cmparg),
        3 => Ok(old <= cmparg),
        4 => Ok(old > cmparg),
        5 => Ok(old >= cmparg),
        _ => Err(Errno::ENOSYS),
    }
}
#[derive(Default, Clone)]
pub(crate) struct Futexes {
    queues: Arc<Mutex<BTreeMap<Key, Vec<Arc<Waiter>>>>>,
}
impl Futexes {
    /// The queues shared by every process ([`MACHINE`]).
    pub fn machine() -> Self {
        MACHINE.clone()
    }
    pub fn register(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        value: u32,
        mask: u32,
    ) -> Result<Arc<Waiter>, Errno> {
        if mask == 0 {
            return Err(Errno::EINVAL);
        }
        let word = Word {
            addr,
            private,
            numa: false,
            value,
            mask,
        };
        let mut waiters = self.register_all(mem, &[word])?;
        Ok(waiters.remove(0))
    }
    /// Queues a waiter on each of `words`, which then share one token, as
    /// Linux's `futex_wait_multiple_setup` does: every key is checked first
    /// ([`checked_key`]), then each word is compared in turn, `EFAULT` when
    /// it cannot be read and `EAGAIN` when it differs, which takes the
    /// waiters queued before it away again. They go in under one hold of the
    /// queues, so no wake comes between them.
    pub fn register_all(
        &self,
        mem: &AddressSpace,
        words: &[Word],
    ) -> Result<Vec<Arc<Waiter>>, Errno> {
        let (keys, mut queues) = 'retry: loop {
            let keys = words
                .iter()
                .map(|w| checked_key(mem, w.addr, w.private, w.numa, false))
                .collect::<Result<Vec<_>, _>>()?;
            let queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
            for word in words {
                let Some(value) = value_locked(mem, word.addr) else {
                    drop(queues);
                    get_user(mem, word.addr)?;
                    continue 'retry;
                };
                if value != word.value {
                    return Err(Errno::EAGAIN);
                }
            }
            break (keys, queues);
        };
        let token = Arc::new(WaitToken::default());
        let waiters = words
            .iter()
            .zip(keys)
            .map(|(word, key)| {
                let waiter = Arc::new(Waiter {
                    token: Arc::clone(&token),
                    state: AtomicU32::new(0),
                    mask: word.mask,
                    key: Mutex::new(key),
                    pi: None,
                });
                queues.entry(key).or_default().push(waiter.clone());
                waiter
            })
            .collect();
        Ok(waiters)
    }
    pub fn finish(&self, waiter: &Arc<Waiter>, result: u32) -> u32 {
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        if waiter.state.load(Ordering::SeqCst) == 0 {
            waiter.state.store(result, Ordering::SeqCst);
            let key = waiter.key();
            if let Some(queue) = queues.get_mut(&key) {
                queue.retain(|w| !Arc::ptr_eq(w, waiter));
                if queue.is_empty() {
                    queues.remove(&key);
                }
            }
        }
        waiter.state.load(Ordering::SeqCst)
    }
    /// Wakes up to `count` waiters of the word at `addr` whose bits meet
    /// `mask`, as Linux's `futex_wake`: `EINVAL` for no bits, then
    /// [`checked_key`]'s checks. One is woken even for a count that is not
    /// positive (Linux counts a wake before it compares), but a `strict`
    /// one (futex2's `FLAGS_STRICT`) of 0 wakes none.
    #[allow(clippy::too_many_arguments)]
    pub fn wake_word(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        numa: bool,
        count: i32,
        mask: u32,
        strict: bool,
    ) -> Result<u64, Errno> {
        self.wake_after(mem, (addr, private, numa), count, mask, strict, || Ok(()))
    }
    /// [`Self::wake_word`], with `unlock` done once the word's key is
    /// checked and before anything wakes: its error is returned and nothing
    /// wakes.
    fn wake_after(
        &self,
        mem: &AddressSpace,
        (addr, private, numa): (u64, bool, bool),
        count: i32,
        mask: u32,
        strict: bool,
        unlock: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<u64, Errno> {
        if mask == 0 {
            return Err(Errno::EINVAL);
        }
        let key = checked_key(mem, addr, private, numa, false)?;
        unlock()?;
        if strict && count == 0 {
            return Ok(0);
        }
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        wake_queue(&mut queues, key, count, mask)
    }
    /// Linux's `futex_wake_op`: the key of `first`, then of `second`, whose
    /// shared page must be writable (`FUTEX_WRITE`, `EFAULT`); then, under
    /// the queues, `op` done on `second` ([`futex_op`]), whose error is
    /// returned before anything wakes; then up to `wake` waiters of `first`
    /// woken, and up to `wake2` of `second` when the comparison held. Each
    /// count wakes one even when it is not positive, and waiters are taken
    /// whatever their bits, as Linux matches only the key. A waiter for a
    /// priority-inheritance lock met in either is `EINVAL` ([`wake_queue`]).
    #[allow(clippy::too_many_arguments)]
    pub fn wake_op(
        &self,
        mem: &AddressSpace,
        first: u64,
        second: u64,
        private: bool,
        wake: i32,
        wake2: i32,
        op: u32,
    ) -> Result<u64, Errno> {
        let first_key = checked_key(mem, first, private, false, false)?;
        let second_key = checked_key(mem, second, private, false, true)?;
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        let held = futex_op(mem, second, op)?;
        let mut woke = wake_queue(&mut queues, first_key, wake, u32::MAX)?;
        if held {
            woke += wake_queue(&mut queues, second_key, wake2, u32::MAX)?;
        }
        Ok(woke)
    }
    /// Wakes up to `wake` waiters of the word `from` and moves up to
    /// `requeue` more to the queue of the word `to`, giving how many it took,
    /// as Linux's `futex_requeue` without PI: `EINVAL` for a negative count,
    /// then each word's [`checked_key`], then, with `compare`, `from`'s value
    /// (`EFAULT`, and `EAGAIN` when it differs). Waiters are taken in the
    /// order they came, whatever their bits, and a moved one keeps its own
    /// and comes after those already waiting at `to`, as `requeue_futex`
    /// puts it at the end of the list. Onto its own word a waiter stays where
    /// it is, as Linux leaves one within its bucket, and is counted once.
    /// A waiter for a priority-inheritance lock met before the counts are
    /// reached is `EINVAL`, and what was done before it stays done.
    pub fn requeue(
        &self,
        mem: &AddressSpace,
        from: (u64, bool, bool),
        to: (u64, bool, bool),
        wake: i32,
        requeue: i32,
        compare: Option<u32>,
    ) -> Result<u64, Errno> {
        if wake < 0 || requeue < 0 {
            return Err(Errno::EINVAL);
        }
        let (first, second, mut queues) = loop {
            let first = checked_key(mem, from.0, from.1, from.2, false)?;
            let second = checked_key(mem, to.0, to.1, to.2, false)?;
            let queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(value) = compare else {
                break (first, second, queues);
            };
            match value_locked(mem, from.0) {
                Some(found) if found != value => return Err(Errno::EAGAIN),
                Some(_) => break (first, second, queues),
                None => {
                    drop(queues);
                    get_user(mem, from.0)?;
                }
            }
        };
        let Some(queue) = queues.remove(&first) else {
            return Ok(0);
        };
        let (wake, requeue) = (i64::from(wake), i64::from(requeue));
        let mut taken = 0i64;
        let (mut kept, mut moved) = (Vec::new(), Vec::new());
        let mut mixed = false;
        for waiter in queue {
            if mixed || taken - wake >= requeue {
                kept.push(waiter);
                continue;
            }
            if waiter.pi.is_some() {
                mixed = true;
                kept.push(waiter);
                continue;
            }
            taken += 1;
            if taken <= wake {
                waiter.state.store(1, Ordering::SeqCst);
                waiter.token.notify();
            } else if first == second {
                // `requeue_futex` leaves a waiter in place in its own bucket.
                kept.push(waiter);
            } else {
                *waiter.key.lock().unwrap_or_else(PoisonError::into_inner) = second;
                moved.push(waiter);
            }
        }
        if !kept.is_empty() {
            queues.insert(first, kept);
        }
        if !moved.is_empty() {
            queues.entry(second).or_default().extend(moved);
        }
        if mixed {
            return Err(Errno::EINVAL);
        }
        Ok(taken as u64)
    }
    /// [`Self::wake_word`] of a word without a node word, as the old
    /// `futex` calls wake one.
    pub fn wake(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        count: i32,
        mask: u32,
    ) -> Result<u64, Errno> {
        self.wake_word(mem, addr, private, false, count, mask, false)
    }
    /// [`Self::wake`] with `FUTEX_ROBUST_UNLOCK`, as Linux master's
    /// `futex_robust_unlock` (since 7010c39d8f): once the word's key is
    /// checked, the word is set to 0, unlocking it, and then the robust
    /// list's pending operation at `pending` is cleared, 4 bytes of it for
    /// `FUTEX_ROBUST_LIST32` (`list32`), else 8. Either write failing is
    /// `EFAULT`, and nothing wakes; `cleared_failed` is told when the
    /// second does, for its caller to let go of a robust list whose head
    /// holds it.
    #[allow(clippy::too_many_arguments)]
    pub fn wake_unlocking(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        count: i32,
        mask: u32,
        (pending, list32): (u64, bool),
        cleared_failed: impl FnOnce(),
    ) -> Result<u64, Errno> {
        self.wake_after(mem, (addr, private, false), count, mask, false, || {
            mem.write(GuestAddr(addr), &0u32.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
            let width = if list32 { 4 } else { 8 };
            if mem.write(GuestAddr(pending), &[0; 8][..width]).is_err() {
                cleared_failed();
                return Err(Errno::EFAULT);
            }
            Ok(())
        })
    }
}

/// What a lock of a priority-inheritance futex came to: it was taken, or
/// the caller is to wait in the queue as the waiter.
pub(crate) enum PiLocked {
    Taken,
    Wait(Arc<Waiter>),
}

/// How many owners blocked in turn on another priority-inheritance lock a
/// lock's waiter follows before it gives up with `EDEADLK`: Linux's
/// `max_lock_depth`, at its default.
const MAX_LOCK_DEPTH: usize = 1024;

/// Whether task `caller` waiting for `lock`, which another owns, would wait
/// for itself, as Linux refuses it with `EDEADLK`: when following the owner
/// to the lock it waits for, then that lock's owner, and so on, comes back
/// to `lock` or to a lock `caller` owns. Following more than
/// [`MAX_LOCK_DEPTH`] owners that wait counts as a cycle too.
fn closes_cycle(queues: &BTreeMap<Key, Vec<Arc<Waiter>>>, lock: &Arc<PiLock>, caller: u32) -> bool {
    let mut owner = lock.owner.load(Ordering::SeqCst);
    // The lock each task waits for, if it waits for one.
    let awaited: BTreeMap<u32, &Arc<PiLock>> = queues
        .values()
        .flatten()
        .filter(|waiter| waiter.state.load(Ordering::SeqCst) == 0)
        .filter_map(|waiter| waiter.pi.as_ref().map(|pi| (pi.task, &pi.lock)))
        .collect();
    let mut followed = 0;
    while let Some(&next) = awaited.get(&owner) {
        followed += 1;
        if followed > MAX_LOCK_DEPTH {
            return true;
        }
        owner = next.owner.load(Ordering::SeqCst);
        if Arc::ptr_eq(next, lock) || owner == caller {
            return true;
        }
    }
    false
}

/// How a compare-exchange of a futex word went.
enum Exchange {
    Done,
    /// The word held something else, which is given.
    Changed(u32),
    /// The word could not be written.
    Fault,
}

/// Sets the word at `addr` from `expected` to `replacement` at once.
fn exchange(mem: &AddressSpace, addr: u64, expected: u32, replacement: u32) -> Exchange {
    let operation = AtomicOp::CompareExchange {
        expected: u128::from(expected),
        replacement: u128::from(replacement),
    };
    match atomic(mem, addr, operation) {
        Err(_) => Exchange::Fault,
        Ok(result) if result.exchanged => Exchange::Done,
        Ok(result) => Exchange::Changed(result.old as u32),
    }
}

/// Brings in the page of the word at `addr` to be written, which Linux's
/// `fault_in_user_writeable` does before a futex operation that faulted
/// on the word starts again: `EFAULT` when it cannot be.
fn writable(mem: &AddressSpace, addr: u64) -> Result<(), Errno> {
    if mem.view().fault_in_pages(addr & !4095, 1, true) == Some(1) {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

impl Futexes {
    /// Locks the priority-inheritance futex at `addr` for `caller`
    /// (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2` and, with `trylock`,
    /// `FUTEX_TRYLOCK_PI`), which a word holding the owner's thread ID
    /// marks as held, with `FUTEX_WAITERS` when others wait in the kernel.
    ///
    /// The word's key, its page writable ([`checked_key`]); then, under
    /// the queues, the word (a fault brings the page in to be written and
    /// starts again, `EFAULT` when it cannot be):
    /// - the caller's own ID in it is `EDEADLK`;
    /// - with tasks already waiting the lock has the owner they wait for:
    ///   a word whose ID is not that owner's (but for one marked
    ///   `FUTEX_OWNER_DIED` without an ID), or the first waiter one of
    ///   another wait, is `EINVAL`, and the caller waits too;
    /// - else a word without an ID is free: the caller's ID goes in, and
    ///   `FUTEX_OWNER_DIED` stays, while `FUTEX_WAITERS` goes;
    /// - else `FUTEX_WAITERS` is set, whatever comes next, and the task the
    ///   ID names becomes the owner: `ESRCH` when no live task has that ID
    ///   and the word is still the same, and `EPERM` when it runs in
    ///   another address space and the word is the caller's own
    ///   (`FUTEX_PRIVATE_FLAG`), as Linux master refuses since 59b3732f95.
    ///   The caller waits.
    ///
    /// A word that changes between the steps makes it start again. A
    /// caller to wait comes in the queue after those of its rank or above
    /// ([`PiCaller::rank`]); with `trylock` it does not wait: `EAGAIN`
    /// (`EWOULDBLOCK`), with the word as the above left it. Else a caller
    /// that would wait for itself, through owners that wait in turn, or
    /// past [`MAX_LOCK_DEPTH`] of them, is `EDEADLK`, with the word as the
    /// above left it ([`closes_cycle`]).
    pub fn lock_pi(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        caller: &PiCaller<'_>,
        trylock: bool,
    ) -> Result<PiLocked, Errno> {
        loop {
            let key = checked_key(mem, addr, private, false, true)?;
            let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(value) = value_locked(mem, addr) else {
                drop(queues);
                writable(mem, addr)?;
                continue;
            };
            let id = value & FUTEX_TID_MASK;
            if id == caller.number {
                return Err(EDEADLK);
            }
            let first = queues.get(&key).and_then(|queue| queue.first());
            let lock = if let Some(first) = first {
                let Some(pi) = &first.pi else {
                    return Err(Errno::EINVAL);
                };
                // A word marked `FUTEX_OWNER_DIED` without an ID is one
                // whose new owner has yet to put its ID in.
                let dead = value & FUTEX_OWNER_DIED != 0 && id == 0;
                if !dead && id != (caller.number_of)(pi.lock.owner.load(Ordering::SeqCst)) {
                    return Err(Errno::EINVAL);
                }
                Arc::clone(&pi.lock)
            } else {
                let free = id == 0;
                let marked = if free {
                    value & FUTEX_OWNER_DIED | caller.number
                } else {
                    value | FUTEX_WAITERS
                };
                match exchange(mem, addr, value, marked) {
                    Exchange::Done => {}
                    Exchange::Changed(_) => continue,
                    Exchange::Fault => {
                        drop(queues);
                        writable(mem, addr)?;
                        continue;
                    }
                }
                if free {
                    return Ok(PiLocked::Taken);
                }
                let Some((owner, shared_space)) = (caller.task_of)(id) else {
                    // The owner may have marked the word as it ended.
                    match value_locked(mem, addr) {
                        Some(now) if now == marked => return Err(ESRCH),
                        Some(_) => continue,
                        None => {
                            drop(queues);
                            writable(mem, addr)?;
                            continue;
                        }
                    }
                };
                if private && !shared_space {
                    return Err(Errno::EPERM);
                }
                Arc::new(PiLock {
                    owner: AtomicU32::new(owner),
                })
            };
            // Only a word marked `FUTEX_OWNER_DIED` without an ID lets the
            // lock's owner come here. Linux finds it owns the lock once its
            // wait is refused: a lock returns at once, the word as it was,
            // and a trylock puts the owner's ID back in the word.
            let own = lock.owner.load(Ordering::SeqCst) == caller.task;
            if trylock {
                if own {
                    let back = caller.number | FUTEX_WAITERS | value & FUTEX_OWNER_DIED;
                    match exchange(mem, addr, value, back) {
                        Exchange::Done => {}
                        Exchange::Changed(_) => continue,
                        Exchange::Fault => {
                            drop(queues);
                            writable(mem, addr)?;
                            continue;
                        }
                    }
                }
                return Err(Errno::EAGAIN);
            }
            if own {
                return Ok(PiLocked::Taken);
            }
            if closes_cycle(&queues, &lock, caller.task) {
                return Err(EDEADLK);
            }
            let waiter = Arc::new(Waiter {
                token: Arc::new(WaitToken::default()),
                state: AtomicU32::new(0),
                mask: u32::MAX,
                key: Mutex::new(key),
                pi: Some(PiWait {
                    lock,
                    task: caller.task,
                    rank: caller.rank,
                    orphaned: std::sync::atomic::AtomicBool::new(false),
                }),
            });
            let queue = queues.entry(key).or_default();
            let at = queue
                .iter()
                .position(|other| other.rank() < caller.rank)
                .unwrap_or(queue.len());
            queue.insert(at, Arc::clone(&waiter));
            return Ok(PiLocked::Wait(waiter));
        }
    }

    /// Unlocks the priority-inheritance futex at `addr`, which `caller`
    /// holds (`FUTEX_UNLOCK_PI`): the word is read (`EFAULT`), and an ID in
    /// it not the caller's is `EPERM`; then the word's key, its page
    /// writable ([`checked_key`]). With tasks waiting for the lock, the
    /// first, which a caller not their owner or one of another wait makes
    /// `EINVAL`, is given it: the word becomes its ID with
    /// `FUTEX_WAITERS`, which stays even when none is left to wait, and it
    /// wakes as the owner. With none, the word becomes 0, and `EAGAIN` is
    /// returned when it had changed from what was read. A fault on the
    /// word brings its page in to be written and starts again (`EFAULT`
    /// when it cannot be), as does a change before a handover that leaves
    /// the ID that was all the word held; another change is `EINVAL`.
    pub fn unlock_pi(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        caller: &PiCaller<'_>,
    ) -> Result<u64, Errno> {
        loop {
            let mut word = [0; 4];
            mem.read(GuestAddr(addr), &mut word)
                .map_err(|_| Errno::EFAULT)?;
            let value = u32::from_le_bytes(word);
            if value & FUTEX_TID_MASK != caller.number {
                return Err(Errno::EPERM);
            }
            let key = checked_key(mem, addr, private, false, true)?;
            let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(queue) = queues.get_mut(&key) else {
                return match exchange(mem, addr, value, 0) {
                    Exchange::Done => Ok(0),
                    Exchange::Changed(_) => Err(Errno::EAGAIN),
                    Exchange::Fault => {
                        drop(queues);
                        writable(mem, addr)?;
                        continue;
                    }
                };
            };
            let Some(pi) = &queue[0].pi else {
                return Err(Errno::EINVAL);
            };
            if pi.lock.owner.load(Ordering::SeqCst) != caller.task {
                return Err(Errno::EINVAL);
            }
            let heir = pi.task;
            match exchange(mem, addr, value, FUTEX_WAITERS | (caller.number_of)(heir)) {
                Exchange::Done => {}
                Exchange::Changed(now) if now & FUTEX_TID_MASK == value => continue,
                Exchange::Changed(_) => return Err(Errno::EINVAL),
                Exchange::Fault => {
                    drop(queues);
                    writable(mem, addr)?;
                    continue;
                }
            }
            pi.lock.owner.store(heir, Ordering::SeqCst);
            let waiter = queue.remove(0);
            if queue.is_empty() {
                queues.remove(&key);
            }
            waiter.state.store(1, Ordering::SeqCst);
            waiter.token.notify();
            return Ok(0);
        }
    }

    /// Lets go of the priority-inheritance locks task `task` owns, as it
    /// ends or runs a new program (Linux's `exit_pi_state_list`): each goes
    /// to its first waiter, which wakes as the owner and makes the word its
    /// own ([`Self::claim_pi`]). Until then it stays first in the queue, so
    /// that others still wait behind it or are refused, as they are behind
    /// a lock whose owner has gone. A lock none waits for is the word's
    /// alone, and stays as it is.
    pub fn release_pi(&self, task: u32) {
        let queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        for queue in queues.values() {
            let Some(pi) = queue.first().and_then(|first| first.pi.as_ref()) else {
                continue;
            };
            if pi.lock.owner.load(Ordering::SeqCst) != task {
                continue;
            }
            let Some(heir) = queue
                .iter()
                .find(|waiter| waiter.state.load(Ordering::SeqCst) == 0)
            else {
                continue;
            };
            if let Some(pi) = &heir.pi {
                pi.lock.owner.store(pi.task, Ordering::SeqCst);
                pi.orphaned.store(true, Ordering::SeqCst);
            }
            heir.state.store(1, Ordering::SeqCst);
            heir.token.notify();
        }
    }

    /// Makes the word at `addr` that of the caller its PID namespace
    /// numbers `number`, to which an owner that
    /// ended left the lock ([`Self::release_pi`]), as Linux's
    /// `fixup_pi_state_owner` does: the caller's ID, `FUTEX_WAITERS` and
    /// `FUTEX_OWNER_DIED`, whatever else the word held. A word that cannot
    /// be written is `EFAULT`, and the caller owns the lock all the same.
    /// Either way `waiter`, the caller's, leaves the queue then.
    pub fn claim_pi(
        &self,
        mem: &AddressSpace,
        addr: u64,
        number: u32,
        waiter: &Arc<Waiter>,
    ) -> Result<(), Errno> {
        let claimed = number | FUTEX_WAITERS | FUTEX_OWNER_DIED;
        loop {
            let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
            let mut result = None;
            if let Some(mut value) = value_locked(mem, addr) {
                loop {
                    match exchange(mem, addr, value, claimed) {
                        Exchange::Done => break result = Some(Ok(())),
                        Exchange::Changed(now) => value = now,
                        Exchange::Fault => break,
                    }
                }
            }
            if result.is_none() {
                drop(queues);
                match writable(mem, addr) {
                    Ok(()) => continue,
                    Err(error) => {
                        queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
                        result = Some(Err(error));
                    }
                }
            }
            let key = waiter.key();
            if let Some(queue) = queues.get_mut(&key) {
                queue.retain(|w| !Arc::ptr_eq(w, waiter));
                if queue.is_empty() {
                    queues.remove(&key);
                }
            }
            return result.unwrap_or(Ok(()));
        }
    }
}

/// `struct robust_list_head`'s size, the only length `set_robust_list` takes.
pub(crate) const ROBUST_LIST_HEAD: u64 = 24;
/// How many entries Linux follows, so that a list made into a ring ends.
const ROBUST_LIST_LIMIT: u32 = 2048;
const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
const ESRCH: Errno = Errno(3);
const EDEADLK: Errno = Errno(35);

/// An entry of a robust list and whether its low bit marks a PI futex.
fn robust_entry(mem: &AddressSpace, at: u64) -> Option<(u64, bool)> {
    let value = mem.read_u64(GuestAddr(at)).ok()?;
    Some((value & !1, value & 1 != 0))
}

/// Marks the robust futex at `addr` as Linux's `handle_futex_death` does when
/// its owner `tid` ends: `None` when the word cannot be used, which ends the
/// walk. The wake is shared, as Linux's, so a private waiter is not woken.
fn futex_death(
    futexes: &Futexes,
    mem: &AddressSpace,
    addr: u64,
    tid: u32,
    pi: bool,
    pending: bool,
) -> Option<()> {
    if addr & 3 != 0 {
        return None;
    }
    loop {
        let mut word = [0; 4];
        mem.read(GuestAddr(addr), &mut word).ok()?;
        let value = u32::from_le_bytes(word);
        let owner = value & FUTEX_TID_MASK;
        if owner != tid {
            // A thread that ends inside a lock or unlock of a futex that is
            // not PI may have been the one waiter woken: it passes the wake
            // on unless the word, held by another, still says others wait.
            // Without an owner, or without `FUTEX_WAITERS`, no unlock to
            // come would wake them.
            if pending && !pi && (owner == 0 || value & FUTEX_WAITERS == 0) {
                let _ = futexes.wake(mem, addr, false, 1, u32::MAX);
            }
            return Some(());
        }
        let result = atomic(
            mem,
            addr,
            AtomicOp::CompareExchange {
                expected: u128::from(value),
                replacement: u128::from(value & FUTEX_WAITERS | FUTEX_OWNER_DIED),
            },
        )
        .ok()?;
        if result.exchanged {
            if !pi && value & FUTEX_WAITERS != 0 {
                let _ = futexes.wake(mem, addr, false, 1, u32::MAX);
            }
            return Some(());
        }
    }
}

/// Walks the robust list at `head` of the ending thread its PID namespace
/// numbers `tid`, as its futexes name it, as Linux's `exit_robust_list`:
/// anything unreadable ends the walk where it is.
pub(crate) fn exit_robust_list(futexes: &Futexes, mem: &AddressSpace, tid: u32, head: u64) {
    let Some((mut entry, mut pi)) = robust_entry(mem, head) else {
        return;
    };
    let Ok(offset) = mem.read_u64(GuestAddr(head.wrapping_add(8))) else {
        return;
    };
    let Some((pending, pending_pi)) = robust_entry(mem, head.wrapping_add(16)) else {
        return;
    };
    let mut limit = ROBUST_LIST_LIMIT;
    while entry != head {
        let next = robust_entry(mem, entry);
        if entry != pending
            && futex_death(futexes, mem, entry.wrapping_add(offset), tid, pi, false).is_none()
        {
            return;
        }
        let Some((following, following_pi)) = next else {
            return;
        };
        entry = following;
        pi = following_pi;
        limit -= 1;
        if limit == 0 {
            break;
        }
    }
    if pending != 0 {
        let _ = futex_death(
            futexes,
            mem,
            pending.wrapping_add(offset),
            tid,
            pending_pi,
            true,
        );
    }
}
