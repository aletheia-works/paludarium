//! Compare/register and wake share a queue lock; MMU is always acquired second.
use paludarium_host::WaitToken;
use paludarium_mmu::{AddressSpace, AtomicOp, AtomicWidth};
use paludarium_types::{Errno, GuestAddr};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock, Mutex, OnceLock, PoisonError,
        atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering},
    },
};
/// What a futex word is told apart by, as Linux's `futex_key`: a word in
/// shared memory by that memory and its offset in it, and one in a page
/// that is still a file's own (a shared mapping of it, a private one not
/// written, or a segment of a program) by the file's device and inode and
/// the offset, so that every process mapping it finds the same queue; any
/// other by the address space and the address, with private and shared
/// operations apart.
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
    File {
        file: (u64, u64),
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
    pi: OnceLock<PiWait>,
    /// What a `FUTEX_WAIT_REQUEUE_PI` waiter is to wait for once
    /// `FUTEX_CMP_REQUEUE_PI` moves it: none for the other waits.
    requeue: Option<RequeueTo>,
    /// Its place in the queue, kept from when it was queued: a waiter goes
    /// behind those of the same or a lower number, as Linux's
    /// `__futex_queue` sorts a bucket's list by the waiting task's
    /// `normal_prio`, real-time and deadline ones apart and every other
    /// at `MAX_RT_PRIO` ([`queue_prio`]).
    prio: i32,
}
/// The priority-inheritance futex a `FUTEX_WAIT_REQUEUE_PI` waiter names,
/// by its key, and the task that waits, with its priority as
/// [`PiCaller::prio`] numbers it.
pub(crate) struct RequeueTo {
    key: Key,
    task: u32,
    prio: i32,
    deadline: u64,
}
impl Waiter {
    fn key(&self) -> Key {
        *self.key.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether it waits for a priority-inheritance lock, or to be moved
    /// to one: a wake or a requeue that meets it is `EINVAL`.
    fn special(&self) -> bool {
        self.pi.get().is_some() || self.requeue.is_some()
    }
    /// Whether `FUTEX_CMP_REQUEUE_PI` moved it to wait for a
    /// priority-inheritance lock.
    pub fn requeued(&self) -> bool {
        self.pi.get().is_some()
    }
    /// Whether a priority-inheritance lock was handed to it as its owner
    /// ended ([`Futexes::release_pi`]).
    pub fn orphaned(&self) -> bool {
        self.pi
            .get()
            .is_some_and(|pi| pi.orphaned.load(Ordering::SeqCst))
    }
}
/// A task waiting for a priority-inheritance futex (`FUTEX_LOCK_PI`): the
/// lock's owner, which every waiter of the word shares as long as one
/// waits (Linux's `futex_pi_state`); the task, by its ID in the emulator;
/// its own priority; and its place among the lock's waiters.
struct PiWait {
    lock: Arc<PiLock>,
    task: u32,
    /// The task's priority without what its own waiters lend it, as Linux
    /// numbers priorities ([`PiCaller::prio`]).
    normal: AtomicI32,
    /// Its place: the priority it waits with ([`waiter_prio`]) and when it
    /// took the place, from [`ARRIVALS`]. The lock goes to the waiter of
    /// the lowest priority number first and, of the same one, to the one
    /// there first; a change of the priority moves the waiter behind those
    /// already there with the new one, as Linux's waiter tree does.
    placed: AtomicI32,
    arrival: AtomicU64,
    /// The task's absolute deadline when it took its place
    /// ([`PiCaller::deadline`]), which orders waiters that both wait as
    /// deadline tasks ([`PiWait::place`]).
    deadline: AtomicU64,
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
impl PiWait {
    /// Its place among a lock's waiters when it waits with `prio`
    /// ([`waiter_prio`]): the lowest priority number first, and of deadline
    /// waiters the earliest deadline, then the one there first.
    fn place(&self, prio: i32) -> (i32, u64, u64) {
        let deadline = if prio < MAX_DL_PRIO {
            self.deadline.load(Ordering::SeqCst)
        } else {
            0
        };
        (prio, deadline, self.arrival.load(Ordering::SeqCst))
    }
}
/// The task that locks or unlocks a priority-inheritance futex, as its
/// futex words name tasks.
pub(crate) struct PiCaller<'a> {
    /// The task by its ID in the emulator, and the number its PID
    /// namespace gives it.
    pub task: u32,
    pub number: u32,
    /// Its priority as Linux numbers them (`normal_prio`), without what
    /// waiters for its own locks lend it: -1 for a deadline task, 99 less
    /// the real-time priority for a real-time one, and 120 plus the nice
    /// value for the others ([`crate::scheduling::normal_prio`]).
    pub prio: i32,
    /// Its absolute deadline in nanoseconds of the monotonic clock, which
    /// orders deadline waiters, the earlier first: 0 for a task that is not
    /// a deadline task ([`crate::scheduling::Sched::absolute_deadline`]).
    pub deadline: u64,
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
        let writable = brought(true);
        if !writable && (write || !brought(false)) {
            return Err(Errno::EFAULT);
        }
        // Whether the page is not anonymous: a file's own, shared memory's
        // or the zero page, read once it is in (a write to a private
        // mapping copies it).
        let file = |entry: &u64| entry & paludarium_mmu::pagemap::FILE != 0;
        let own = view.pagemap(page, 1).is_some_and(|e| e.iter().all(file));
        // A read-only anonymous page, or the zero page, cannot be written
        // by anyone, so no wake could ever come: Linux refuses it. A
        // private file mapping's page is still the file's own.
        if !writable && !own {
            return Err(Errno::EFAULT);
        }
        if own && let Some((file, offset)) = mem.file_key(GuestAddr(addr)) {
            return Ok(Key::File { file, offset });
        }
        if !writable && let Some((memory, offset)) = mem.cache_offset(GuestAddr(addr)) {
            return Ok(Key::Memory { memory, offset });
        }
    }
    Ok(key(mem, addr, private))
}
/// Wakes waiters of `key` in their queue's order ([`enqueue`]), those
/// whose bits meet `mask`, until `count` are woken: one at least, as Linux
/// counts a wake before it compares. A waiter for a priority-inheritance lock met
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
            if waiter.special() {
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
#[derive(Clone)]
pub(crate) struct Futexes {
    queues: Arc<Mutex<BTreeMap<Key, Vec<Arc<Waiter>>>>>,
    /// What waiters lent each owner of priority-inheritance locks when
    /// last looked at, taken under the queues' lock ([`Raises`]).
    raises: Arc<Mutex<Raises>>,
    /// `kernel.max_lock_depth`: how many owners that wait in turn a
    /// priority-inheritance lock's waiter follows before it gives up with
    /// `EDEADLK` ([`closes_cycle`]), any `int`, 1024 at first.
    pub(crate) max_lock_depth: Arc<AtomicI32>,
}
impl Default for Futexes {
    fn default() -> Self {
        Self {
            queues: Arc::default(),
            raises: Arc::default(),
            max_lock_depth: Arc::new(AtomicI32::new(MAX_LOCK_DEPTH)),
        }
    }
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
        prio: i32,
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
        let mut waiters = self.register_all(mem, &[word], prio)?;
        Ok(waiters.remove(0))
    }
    /// Queues a waiter on each of `words`, which then share one token, as
    /// Linux's `futex_wait_multiple_setup` does: every key is checked first
    /// ([`checked_key`]), then each word is compared in turn, `EFAULT` when
    /// it cannot be read and `EAGAIN` when it differs, which takes the
    /// waiters queued before it away again. They go in under one hold of the
    /// queues, so no wake comes between them, each in the place a task of
    /// priority `prio` ([`PiCaller::prio`]) takes ([`enqueue`]).
    pub fn register_all(
        &self,
        mem: &AddressSpace,
        words: &[Word],
        prio: i32,
    ) -> Result<Vec<Arc<Waiter>>, Errno> {
        self.register_words(mem, words, prio, None)
    }
    /// Queues a `FUTEX_WAIT_REQUEUE_PI` waiter, task `task` of priority
    /// `prio` ([`PiCaller::prio`]), on the word at `addr` while it holds
    /// `value`, for `FUTEX_CMP_REQUEUE_PI` to move to the
    /// priority-inheritance futex at `to`: first the key of `to`, its page
    /// writable ([`checked_key`]), then [`Self::register`]'s checks. A wake
    /// or a requeue that meets it is `EINVAL`, as Linux's are.
    pub fn register_requeue_pi(
        &self,
        mem: &AddressSpace,
        addr: u64,
        private: bool,
        value: u32,
        to: u64,
        (task, prio, deadline): (u32, i32, u64),
    ) -> Result<Arc<Waiter>, Errno> {
        let key = checked_key(mem, to, private, false, true)?;
        let word = Word {
            addr,
            private,
            numa: false,
            value,
            mask: u32::MAX,
        };
        let requeue = RequeueTo {
            key,
            task,
            prio,
            deadline,
        };
        let mut waiters = self.register_words(mem, &[word], prio, Some(requeue))?;
        Ok(waiters.remove(0))
    }
    fn register_words(
        &self,
        mem: &AddressSpace,
        words: &[Word],
        prio: i32,
        mut requeue: Option<RequeueTo>,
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
                    pi: OnceLock::new(),
                    requeue: requeue.take(),
                    prio: queue_prio(prio),
                });
                enqueue(queues.entry(key).or_default(), waiter.clone());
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
            if waiter.pi.get().is_some() {
                self.reorder(&mut queues);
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
    /// (`EFAULT`, and `EAGAIN` when it differs). Waiters are taken in their
    /// queue's order, whatever their bits, and a moved one keeps its bits
    /// and its priority, behind the waiters at `to` of the same or a higher
    /// one, as `requeue_futex` adds it to the other bucket's sorted list
    /// ([`enqueue`]). Onto its own word a waiter stays where it is, as Linux
    /// leaves one within its bucket, and is counted once.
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
            if waiter.special() {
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
            let queue = queues.entry(second).or_default();
            for waiter in moved {
                enqueue(queue, waiter);
            }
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

/// Counts the places waiters take among a lock's waiters ([`PiWait::arrival`]).
static ARRIVALS: AtomicU64 = AtomicU64::new(0);
/// Linux's `MAX_DL_PRIO`: a priority number below it is a deadline one (-1).
const MAX_DL_PRIO: i32 = 0;
/// Linux's `MAX_RT_PRIO` and `DEFAULT_PRIO`: a priority number below the
/// first is a real-time or deadline one.
const MAX_RT_PRIO: i32 = 100;
const DEFAULT_PRIO: i32 = 120;

/// The place a task with priority `prio` ([`PiCaller::prio`]) takes in a
/// futex queue: its own number when real-time or deadline, else
/// `MAX_RT_PRIO` for every task, which then wait in the order they came.
fn queue_prio(prio: i32) -> i32 {
    prio.min(MAX_RT_PRIO)
}
/// Puts `waiter` in `queue` behind every waiter whose place
/// ([`Waiter::prio`]) is not after its own, so that wakes take the waiter
/// of the highest priority first and, of one priority, the first to come.
fn enqueue(queue: &mut Vec<Arc<Waiter>>, waiter: Arc<Waiter>) {
    let at = queue.partition_point(|queued| queued.prio <= waiter.prio);
    queue.insert(at, waiter);
}
/// The priority a task with priority `prio` waits for a lock with, as
/// Linux's `__waiter_prio`: its own when real-time or deadline, else the
/// same for every other task, so that those wait in the order they came.
fn waiter_prio(prio: i32) -> i32 {
    if prio < MAX_RT_PRIO {
        prio
    } else {
        DEFAULT_PRIO
    }
}

/// What owners of priority-inheritance locks were lent when last looked
/// at, for what `setpriority` takes back.
#[derive(Default)]
struct Raises {
    /// Each owner's first waiter and the priority it lent.
    lent: BTreeMap<u32, (u32, i32)>,
    /// Owners whose raise a nice change took back: Linux's
    /// `set_user_nice` sets a task not real-time to its own priority, and
    /// it is raised again only when what it is lent changes.
    taken_back: std::collections::BTreeSet<u32>,
    /// When each lock's first waiter became first for the lock's owner, by
    /// owner, task and the waiter's [`PiWait::arrival`], from [`ARRIVALS`].
    /// Of first waiters of an owner's locks that wait with the same
    /// priority, the one first longest lends: a waiter that became first
    /// as the one before it went comes after the firsts already there.
    firsts: BTreeMap<(u32, u32, u64), u64>,
}

/// The priorities of the tasks that wait for priority-inheritance locks,
/// and what each owner of one is lent: worked out from the queues as they
/// are, as Linux's chain walk keeps `prio` of every task in a chain.
struct Priorities<'a> {
    /// Each waiting task's wait.
    waiting: BTreeMap<u32, &'a PiWait>,
    /// The waits for the locks each task owns.
    owned: BTreeMap<u32, Vec<&'a PiWait>>,
    taken_back: &'a std::collections::BTreeSet<u32>,
    firsts: &'a BTreeMap<(u32, u32, u64), u64>,
    /// What [`Self::effective`] found: `None` while it is being worked out.
    found: std::cell::RefCell<BTreeMap<u32, Option<Lender>>>,
}
/// The waiting task that lends an owner its priority, and that priority:
/// `None` when nothing does.
type Lender = Option<(u32, i32)>;
impl<'a> Priorities<'a> {
    fn of(queues: &'a BTreeMap<Key, Vec<Arc<Waiter>>>, raises: &'a Raises) -> Self {
        let mut waiting = BTreeMap::new();
        let mut owned: BTreeMap<u32, Vec<&PiWait>> = BTreeMap::new();
        for waiter in queues.values().flatten() {
            let Some(pi) = waiter.pi.get() else { continue };
            if waiter.state.load(Ordering::SeqCst) != 0 {
                continue;
            }
            waiting.insert(pi.task, pi);
            owned
                .entry(pi.lock.owner.load(Ordering::SeqCst))
                .or_default()
                .push(pi);
        }
        Self {
            waiting,
            owned,
            taken_back: &raises.taken_back,
            firsts: &raises.firsts,
            found: std::cell::RefCell::default(),
        }
    }
    /// The first waiter of each of task `task`'s locks, with its priority
    /// ([`Self::own`]): the one of the lowest priority number, and of the
    /// same one the one there first.
    fn firsts(&self, task: u32) -> Vec<(i32, &'a PiWait)> {
        let mut firsts: BTreeMap<*const PiLock, (i32, &PiWait)> = BTreeMap::new();
        for &wait in self.owned.get(&task).into_iter().flatten() {
            let prio = self.own(wait.task);
            let place = |(prio, wait): (i32, &PiWait)| wait.place(waiter_prio(prio));
            firsts
                .entry(Arc::as_ptr(&wait.lock))
                .and_modify(|first| {
                    if place((prio, wait)) < place(*first) {
                        *first = (prio, wait);
                    }
                })
                .or_insert((prio, wait));
        }
        firsts.into_values().collect()
    }
    /// When `wait`, first of a lock of task `owner`, became so: `None`
    /// when it did only now.
    fn first_since(&self, owner: u32, wait: &PiWait) -> Option<u64> {
        let arrival = wait.arrival.load(Ordering::SeqCst);
        self.firsts.get(&(owner, wait.task, arrival)).copied()
    }
    /// The waiter that lends task `task` its priority, and the priority,
    /// which is the waiter's own with what it is lent in turn: of the first
    /// waiters of `task`'s locks, the one of the lowest priority number,
    /// and of the same one the one first longest.
    fn lent(&self, task: u32) -> Option<(u32, i32)> {
        if let Some(&found) = self.found.borrow().get(&task) {
            // None: a cycle, which a wait refused with EDEADLK leaves none of.
            return found.flatten();
        }
        self.found.borrow_mut().insert(task, None);
        let lent = self
            .firsts(task)
            .into_iter()
            .min_by_key(|&(prio, wait)| {
                let since = self.first_since(task, wait).unwrap_or(u64::MAX);
                let (prio, deadline, arrival) = wait.place(waiter_prio(prio));
                (prio, deadline, since, arrival)
            })
            .map(|(prio, wait)| (wait.task, prio));
        self.found.borrow_mut().insert(task, Some(lent));
        lent
    }
    /// The priority of waiting task `task`: its own, or what it is lent
    /// when that is lower, unless a nice change took that back.
    fn own(&self, task: u32) -> i32 {
        let normal = self
            .waiting
            .get(&task)
            .map_or(DEFAULT_PRIO, |wait| wait.normal.load(Ordering::SeqCst));
        match self.effective(task) {
            Some(lent) => normal.min(lent),
            None => normal,
        }
    }
    /// What task `task` is lent, unless a nice change took it back.
    fn effective(&self, task: u32) -> Option<i32> {
        if self.taken_back.contains(&task) {
            return None;
        }
        self.lent(task).map(|(_, prio)| prio)
    }
}

impl Futexes {
    fn raises(&self) -> std::sync::MutexGuard<'_, Raises> {
        self.raises.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Gives every waiter for a priority-inheritance lock the place its
    /// priority now gives it, as Linux's chain walk requeues a waiter whose
    /// task's priority changed: one whose priority changed goes behind
    /// those already there with the new one. A nice change's taking back
    /// ends for an owner whose first waiter or what it lends changed.
    fn reorder(&self, queues: &mut BTreeMap<Key, Vec<Arc<Waiter>>>) {
        let mut raises = self.raises();
        // A move changes only a waiter's arrival, which orders those of one
        // `waiter_prio`; whichever of them is first lends a priority of
        // that same `waiter_prio`, so a second pass moves none. The bound
        // only keeps a mistake from looping.
        for _ in 0..8 {
            let priorities = Priorities::of(queues, &raises);
            let mut moved = false;
            for wait in priorities.waiting.values() {
                let prio = waiter_prio(priorities.own(wait.task));
                if wait.placed.swap(prio, Ordering::SeqCst) != prio {
                    wait.arrival
                        .store(ARRIVALS.fetch_add(1, Ordering::Relaxed), Ordering::SeqCst);
                    moved = true;
                }
            }
            if !moved {
                let lent: BTreeMap<u32, (u32, i32)> = priorities
                    .owned
                    .keys()
                    .filter_map(|&owner| Some((owner, priorities.lent(owner)?)))
                    .collect();
                // A first waiter keeps when it became first; one that just
                // did is given the time now, in the order the waiters came.
                let mut firsts = BTreeMap::new();
                let mut new = Vec::new();
                for &owner in priorities.owned.keys() {
                    for (_, wait) in priorities.firsts(owner) {
                        let arrival = wait.arrival.load(Ordering::SeqCst);
                        match priorities.first_since(owner, wait) {
                            Some(since) => {
                                firsts.insert((owner, wait.task, arrival), since);
                            }
                            None => new.push((arrival, owner, wait.task)),
                        }
                    }
                }
                new.sort_unstable();
                for (arrival, owner, task) in new {
                    let now = ARRIVALS.fetch_add(1, Ordering::Relaxed);
                    firsts.insert((owner, task, arrival), now);
                }
                raises.firsts = firsts;
                let taken_back = std::mem::take(&mut raises.taken_back);
                raises.taken_back = taken_back
                    .into_iter()
                    .filter(|owner| lent.get(owner) == raises.lent.get(owner))
                    .collect();
                raises.lent = lent;
                break;
            }
        }
        drop(raises);
        for queue in queues.values_mut() {
            let places: Vec<usize> = (0..queue.len())
                .filter(|&at| {
                    queue[at].pi.get().is_some() && queue[at].state.load(Ordering::SeqCst) == 0
                })
                .collect();
            let mut waits: Vec<Arc<Waiter>> =
                places.iter().map(|&at| Arc::clone(&queue[at])).collect();
            waits.sort_by_key(|waiter| {
                waiter
                    .pi
                    .get()
                    .map(|pi| pi.place(pi.placed.load(Ordering::SeqCst)))
            });
            for (at, waiter) in places.into_iter().zip(waits) {
                queue[at] = waiter;
            }
        }
    }
    /// The priority waiters for task `task`'s priority-inheritance locks
    /// lend it, which Linux shows as its priority when lower than its own
    /// (`rt_mutex_setprio`): none when none waits, or a nice change took
    /// it back.
    pub fn lent(&self, task: u32) -> Option<i32> {
        let queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        let raises = self.raises();
        Priorities::of(&queues, &raises).effective(task)
    }
    /// Tells the waits that task `task` now has priority `prio`
    /// ([`PiCaller::prio`]) and, when it changed, deadline `deadline`
    /// ([`PiCaller::deadline`]; `None` keeps the one it waits with), and
    /// moves its wait, if it waits, and those it lends to, as Linux's
    /// `rt_mutex_adjust_pi`: a new deadline alone moves it behind the
    /// waiters with the same one. With `nice`, the change is a nice change
    /// of a task not real-time (`set_user_nice`), which takes back what it
    /// is lent unless that is a real-time priority.
    pub fn retune(&self, task: u32, prio: i32, deadline: Option<u64>, nice: bool) {
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        for waiter in queues.values().flatten() {
            if let Some(pi) = waiter.pi.get()
                && pi.task == task
                && waiter.state.load(Ordering::SeqCst) == 0
            {
                pi.normal.store(prio, Ordering::SeqCst);
                if let Some(deadline) = deadline
                    && pi.deadline.swap(deadline, Ordering::SeqCst) != deadline
                {
                    pi.arrival
                        .store(ARRIVALS.fetch_add(1, Ordering::Relaxed), Ordering::SeqCst);
                }
            }
        }
        if nice {
            let mut raises = self.raises();
            let lent = Priorities::of(&queues, &raises).effective(task);
            if lent.is_some_and(|lent| lent >= MAX_RT_PRIO) {
                raises.taken_back.insert(task);
            }
        }
        self.reorder(&mut queues);
    }
}

/// `kernel.max_lock_depth` at first, as in Linux.
const MAX_LOCK_DEPTH: i32 = 1024;

/// Whether task `caller` waiting for `lock`, which another owns, would wait
/// for itself, as Linux refuses it with `EDEADLK`: when following the owner
/// to the lock it waits for, then that lock's owner, and so on, comes back
/// to `lock` or to a lock `caller` owns. Following more than `most` owners
/// that wait counts as a cycle too (`max_lock_depth`).
fn closes_cycle(
    queues: &BTreeMap<Key, Vec<Arc<Waiter>>>,
    lock: &Arc<PiLock>,
    caller: u32,
    most: i32,
) -> bool {
    let mut owner = lock.owner.load(Ordering::SeqCst);
    // The lock each task waits for, if it waits for one.
    let awaited: BTreeMap<u32, &Arc<PiLock>> = queues
        .values()
        .flatten()
        .filter(|waiter| waiter.state.load(Ordering::SeqCst) == 0)
        .filter_map(|waiter| waiter.pi.get().map(|pi| (pi.task, &pi.lock)))
        .collect();
    let mut followed: i64 = 0;
    while let Some(&next) = awaited.get(&owner) {
        followed += 1;
        if followed > i64::from(most) {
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

/// What [`attach_pi`] found.
enum Attach {
    /// The word was free and is now the caller's.
    Taken,
    /// The lock the caller is to wait for, and the word as it was read.
    Lock(Arc<PiLock>, u32),
    /// The word changed under it: start again.
    Again,
    /// The word's page is to be brought in to be written first.
    Fault,
}

/// The part of [`Futexes::lock_pi`] that, under the queues, reads the word
/// at `addr` (key `key`) and either takes it, free, for `caller`, or finds
/// the lock that `caller` is to wait for, with the errors that
/// [`Futexes::lock_pi`] tells of. With `waiters`, a word it takes gets
/// `FUTEX_WAITERS` too, as `FUTEX_CMP_REQUEUE_PI` leaves it when it is to
/// move more waiters behind the one it gives the lock to.
fn attach_pi(
    queues: &BTreeMap<Key, Vec<Arc<Waiter>>>,
    mem: &AddressSpace,
    addr: u64,
    key: Key,
    private: bool,
    caller: &PiCaller<'_>,
    waiters: bool,
) -> Result<Attach, Errno> {
    let Some(value) = value_locked(mem, addr) else {
        return Ok(Attach::Fault);
    };
    let id = value & FUTEX_TID_MASK;
    if id == caller.number {
        return Err(EDEADLK);
    }
    if let Some(first) = queues.get(&key).and_then(|queue| queue.first()) {
        let Some(pi) = first.pi.get() else {
            return Err(Errno::EINVAL);
        };
        // A word marked `FUTEX_OWNER_DIED` without an ID is one whose new
        // owner has yet to put its ID in.
        let dead = value & FUTEX_OWNER_DIED != 0 && id == 0;
        if !dead && id != (caller.number_of)(pi.lock.owner.load(Ordering::SeqCst)) {
            return Err(Errno::EINVAL);
        }
        return Ok(Attach::Lock(Arc::clone(&pi.lock), value));
    }
    let free = id == 0;
    let marked = if free {
        value & FUTEX_OWNER_DIED | caller.number | if waiters { FUTEX_WAITERS } else { 0 }
    } else {
        value | FUTEX_WAITERS
    };
    match exchange(mem, addr, value, marked) {
        Exchange::Done => {}
        Exchange::Changed(_) => return Ok(Attach::Again),
        Exchange::Fault => return Ok(Attach::Fault),
    }
    if free {
        return Ok(Attach::Taken);
    }
    let Some((owner, shared_space)) = (caller.task_of)(id) else {
        // The owner may have marked the word as it ended.
        return match value_locked(mem, addr) {
            Some(now) if now == marked => Err(ESRCH),
            Some(_) => Ok(Attach::Again),
            None => Ok(Attach::Fault),
        };
    };
    if private && !shared_space {
        return Err(Errno::EPERM);
    }
    Ok(Attach::Lock(
        Arc::new(PiLock {
            owner: AtomicU32::new(owner),
        }),
        value,
    ))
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
    /// caller to wait takes its place in the queue by its priority
    /// ([`PiWait::placed`]); with `trylock` it does not wait: `EAGAIN`
    /// (`EWOULDBLOCK`), with the word as the above left it. Else a caller
    /// that would wait for itself, through owners that wait in turn, or
    /// past [`Self::max_lock_depth`] of them, is `EDEADLK`, with the word
    /// as the above left it ([`closes_cycle`]).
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
            let (lock, value) = match attach_pi(&queues, mem, addr, key, private, caller, false)? {
                Attach::Taken => return Ok(PiLocked::Taken),
                Attach::Lock(lock, value) => (lock, value),
                Attach::Again => continue,
                Attach::Fault => {
                    drop(queues);
                    writable(mem, addr)?;
                    continue;
                }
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
            let most = self.max_lock_depth.load(Ordering::SeqCst);
            if closes_cycle(&queues, &lock, caller.task, most) {
                return Err(EDEADLK);
            }
            let raised = Priorities::of(&queues, &self.raises()).effective(caller.task);
            let prio = raised.map_or(caller.prio, |raised| raised.min(caller.prio));
            let waiter = Arc::new(Waiter {
                token: Arc::new(WaitToken::default()),
                state: AtomicU32::new(0),
                mask: u32::MAX,
                key: Mutex::new(key),
                pi: OnceLock::from(PiWait {
                    lock,
                    task: caller.task,
                    normal: AtomicI32::new(caller.prio),
                    placed: AtomicI32::new(waiter_prio(prio)),
                    arrival: AtomicU64::new(ARRIVALS.fetch_add(1, Ordering::Relaxed)),
                    deadline: AtomicU64::new(caller.deadline),
                    orphaned: std::sync::atomic::AtomicBool::new(false),
                }),
                requeue: None,
                prio: queue_prio(caller.prio),
            });
            enqueue(queues.entry(key).or_default(), Arc::clone(&waiter));
            self.reorder(&mut queues);
            return Ok(PiLocked::Wait(waiter));
        }
    }

    /// Moves waiters of the word at `from` to wait for the
    /// priority-inheritance futex at `to` (`FUTEX_CMP_REQUEUE_PI`), for
    /// `caller`, as Linux's `futex_requeue` with `requeue_pi`: `EINVAL` for
    /// a count below 0, the same address twice or `wake` not 1; then the
    /// keys, that of `to` with its page writable ([`checked_key`]), and
    /// `EINVAL` when they are the same; then `EAGAIN` when the word at
    /// `from` is not `compare`. With no waiter, 0. Else the first waiter,
    /// which must be a `FUTEX_WAIT_REQUEUE_PI` one for `to` (`EINVAL`),
    /// tries to lock `to` as [`Self::lock_pi`] would for its task, with
    /// those errors: a free word becomes its, with `FUTEX_WAITERS` when
    /// `requeue` is not 0, and it wakes owning the lock. Then, in their
    /// order, waiters move until all but one of those counted are moved
    /// ones, `requeue` of them: each must be such a waiter for `to`
    /// (`EINVAL`), and one that would wait for itself is `EDEADLK`; the
    /// first error stops the moves and is returned, with the waiters
    /// already moved left where they are. A moved waiter waits for the lock
    /// as a `FUTEX_LOCK_PI` waiter. Else the count of waiters woken and
    /// moved.
    #[allow(clippy::too_many_arguments)]
    pub fn requeue_pi(
        &self,
        mem: &AddressSpace,
        (from, to): (u64, u64),
        private: bool,
        wake: i32,
        requeue: i32,
        compare: u32,
        caller: &PiCaller<'_>,
    ) -> Result<u64, Errno> {
        if wake < 0 || requeue < 0 || from == to || wake != 1 {
            return Err(Errno::EINVAL);
        }
        loop {
            let first = checked_key(mem, from, private, false, false)?;
            let second = checked_key(mem, to, private, false, true)?;
            if first == second {
                return Err(Errno::EINVAL);
            }
            let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
            match value_locked(mem, from) {
                Some(found) if found != compare => return Err(Errno::EAGAIN),
                Some(_) => {}
                None => {
                    drop(queues);
                    get_user(mem, from)?;
                    continue;
                }
            }
            if value_locked(mem, to).is_none() {
                drop(queues);
                writable(mem, to)?;
                continue;
            }
            let Some(top) = queues.get(&first).and_then(|queue| queue.first()).cloned() else {
                return Ok(0);
            };
            let target = match &top.requeue {
                Some(target) if top.pi.get().is_none() && target.key == second => target,
                _ => return Err(Errno::EINVAL),
            };
            let mover = PiCaller {
                task: target.task,
                number: (caller.number_of)(target.task),
                prio: target.prio,
                deadline: target.deadline,
                number_of: caller.number_of,
                task_of: caller.task_of,
            };
            let mut count = 0i64;
            let lock = match attach_pi(&queues, mem, to, second, private, &mover, requeue != 0)? {
                Attach::Taken => {
                    if let Some(queue) = queues.get_mut(&first) {
                        queue.retain(|waiter| !Arc::ptr_eq(waiter, &top));
                    }
                    top.state.store(1, Ordering::SeqCst);
                    top.token.notify();
                    count = 1;
                    Arc::new(PiLock {
                        owner: AtomicU32::new(target.task),
                    })
                }
                Attach::Lock(lock, _) => lock,
                Attach::Again => continue,
                Attach::Fault => {
                    drop(queues);
                    writable(mem, to)?;
                    continue;
                }
            };
            let most = self.max_lock_depth.load(Ordering::SeqCst);
            let waiting = queues.remove(&first).unwrap_or_default();
            let mut kept = Vec::new();
            let mut error = None;
            for waiter in waiting {
                if error.is_some() || count > i64::from(requeue) {
                    kept.push(waiter);
                    continue;
                }
                let task = match &waiter.requeue {
                    Some(target) if waiter.pi.get().is_none() && target.key == second => {
                        (target.task, target.prio, target.deadline)
                    }
                    _ => {
                        error = Some(Errno::EINVAL);
                        kept.push(waiter);
                        continue;
                    }
                };
                if lock.owner.load(Ordering::SeqCst) == task.0
                    || closes_cycle(&queues, &lock, task.0, most)
                {
                    error = Some(EDEADLK);
                    kept.push(waiter);
                    continue;
                }
                let raised = Priorities::of(&queues, &self.raises()).effective(task.0);
                let prio = raised.map_or(task.1, |raised| raised.min(task.1));
                let _ = waiter.pi.set(PiWait {
                    lock: Arc::clone(&lock),
                    task: task.0,
                    normal: AtomicI32::new(task.1),
                    placed: AtomicI32::new(waiter_prio(prio)),
                    arrival: AtomicU64::new(ARRIVALS.fetch_add(1, Ordering::Relaxed)),
                    deadline: AtomicU64::new(task.2),
                    orphaned: std::sync::atomic::AtomicBool::new(false),
                });
                *waiter.key.lock().unwrap_or_else(PoisonError::into_inner) = second;
                enqueue(queues.entry(second).or_default(), waiter);
                count += 1;
            }
            if !kept.is_empty() {
                queues.insert(first, kept);
            }
            self.reorder(&mut queues);
            return match error {
                Some(error) => Err(error),
                None => Ok(count as u64),
            };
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
            let Some(pi) = queue[0].pi.get() else {
                return Err(Errno::EINVAL);
            };
            if pi.lock.owner.load(Ordering::SeqCst) != caller.task {
                return Err(Errno::EINVAL);
            }
            let heir = pi.task;
            let pi = Arc::clone(&pi.lock);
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
            pi.owner.store(heir, Ordering::SeqCst);
            let waiter = queue.remove(0);
            if queue.is_empty() {
                queues.remove(&key);
            }
            waiter.state.store(1, Ordering::SeqCst);
            waiter.token.notify();
            self.reorder(&mut queues);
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
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        for queue in queues.values() {
            let Some(pi) = queue.first().and_then(|first| first.pi.get()) else {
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
            if let Some(pi) = heir.pi.get() {
                pi.lock.owner.store(pi.task, Ordering::SeqCst);
                pi.orphaned.store(true, Ordering::SeqCst);
            }
            heir.state.store(1, Ordering::SeqCst);
            heir.token.notify();
        }
        self.reorder(&mut queues);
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
            self.reorder(&mut queues);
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
#[cfg(test)]
mod file_key_tests {
    #![allow(clippy::unwrap_used)]
    use super::{Key, checked_key};
    use paludarium_mmu::{AddressSpace, MappingKind, PageSource, Prot};
    use paludarium_types::{Errno, GuestAddr};
    use std::sync::Arc;
    const PAGE: u64 = 4096;
    /// A program file, as the loader's segments and the page cache give
    /// one: its futexes are its own.
    struct Program;
    impl PageSource for Program {
        fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
            buf.fill(0);
            Ok(buf.len())
        }
        fn size(&self) -> Option<u64> {
            Some(4 * PAGE)
        }
        fn identity(&self) -> (u64, u64) {
            (5, 9)
        }
        fn futex_file(&self) -> bool {
            true
        }
    }
    fn mapped(at: u64, offset: u64, prot: Prot) -> AddressSpace {
        let mut space = AddressSpace::new();
        space
            .map(Some(GuestAddr(at)), PAGE, prot, MappingKind::File)
            .unwrap();
        space
            .back_with_file(GuestAddr(at), PAGE, Arc::new(Program), offset)
            .unwrap();
        space
    }
    /// A read-only private page of a file is the file's in any space at
    /// any address; once written, a page is its space's own, as Linux keys
    /// an anonymous page by the `mm`. A private operation is always the
    /// space's.
    #[test]
    fn a_files_page_is_the_files_until_it_is_written() {
        let file = Key::File {
            file: (5, 9),
            offset: PAGE + 8,
        };
        let one = mapped(0x40000, PAGE, Prot::READ);
        let other = mapped(0x80000, PAGE, Prot::READ);
        assert!(checked_key(&one, 0x40008, false, false, false) == Ok(file));
        assert!(checked_key(&other, 0x80008, false, false, false) == Ok(file));
        assert!(checked_key(&one, 0x40008, false, false, true) == Err(Errno::EFAULT));
        assert!(matches!(
            checked_key(&one, 0x40008, true, false, false),
            Ok(Key::Space { private: true, .. })
        ));
        let fork = one.fork().unwrap();
        assert!(checked_key(&fork, 0x40008, false, false, false) == Ok(file));
        // Writable, the shared wait's write fault copies it.
        let mut written = mapped(0x40000, PAGE, Prot::READ_WRITE);
        assert!(matches!(
            checked_key(&written, 0x40008, false, false, false),
            Ok(Key::Space { private: false, .. })
        ));
        // Read-only again, a copy is an anonymous page: no shared futex.
        written
            .protect(GuestAddr(0x40000), PAGE, Prot::READ)
            .unwrap();
        assert!(checked_key(&written, 0x40008, false, false, false) == Err(Errno::EFAULT));
    }
}
