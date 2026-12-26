//! A thread's io_uring context and its io-wq, as Linux 7.0's
//! `io_uring/tctx.c` and `io_uring/register.c` keep them, and
//! `IORING_REGISTER_CLOCK`.
//!
//! No io-wq worker runs here: every request runs as the thread takes it or
//! as task work. What a program can see of one is kept: the most bound and
//! unbound workers it may run, which `IORING_REGISTER_IOWQ_MAX_WORKERS`
//! reads and sets, and whether there is one to give a CPU mask
//! (`IORING_REGISTER_IOWQ_AFF`). A thread's io-wq comes with its context,
//! which making a ring, submitting to one or registering a ring descriptor
//! gives it (`__io_uring_add_tctx_node`), and goes with it at `execve`.
//! Linux master keeps these as 7.0 does; its `IORING_UNREGISTER_IOWQ_AFF`
//! gives the io-wq every possible CPU, not those its cpuset allows, which
//! nothing a program reads shows.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use paludarium_types::{Errno, GuestAddr};

use super::{Ring, u32_at};
use crate::syscalls::Context;

pub(super) const REGISTER_IOWQ_AFF: u64 = 17;
pub(super) const UNREGISTER_IOWQ_AFF: u64 = 18;
pub(super) const REGISTER_IOWQ_MAX_WORKERS: u64 = 19;
pub(super) const REGISTER_CLOCK: u64 = 29;

const CLOCK_MONOTONIC: u32 = 1;
const CLOCK_BOOTTIME: u32 = 7;

/// A thread's io_uring context (`struct io_uring_task`).
#[derive(Debug)]
pub(crate) struct TaskContext {
    /// The most bound and unbound workers its io-wq may run
    /// (`acct->max_workers`), as C's `int`.
    workers: [i32; 2],
    /// The rings it has used (`tctx->xa`), by [`Ring::id`]: a ring's
    /// `IORING_REGISTER_IOWQ_MAX_WORKERS` sets the limits of each of their
    /// threads.
    rings: Vec<u64>,
    /// What those of them have that were still open ([`Ring::open`]) as it
    /// last used a new one.
    open: Vec<Arc<Users>>,
    /// The perf events its io-wq's first worker has ([`worker_events`]), if
    /// it was made. The rings in `open` hold them, so that they go with the
    /// last one, however long the thread lives on.
    worker: Weak<Vec<(u64, u64)>>,
}
impl TaskContext {
    /// The thread uses `ring` for the first time. Its worker goes on if
    /// another ring it has used is open.
    fn uses(&mut self, ring: &Open) {
        self.open.retain(|ring| ring.lock().open != 0);
        match self.worker.upgrade().filter(|_| !self.open.is_empty()) {
            Some(events) => ring.0.hold(&events),
            None => self.worker = Weak::new(),
        }
        self.open.push(Arc::clone(&ring.0));
    }
    /// Its io-wq makes its first worker, which has `events`.
    fn makes_worker(&mut self, events: &crate::perf::WorkerEvents) {
        self.worker = Arc::downgrade(events);
        for ring in &self.open {
            ring.hold(events);
        }
    }
}
/// The worker goes with its thread, or at its `execve`.
impl Drop for TaskContext {
    fn drop(&mut self) {
        for ring in &self.open {
            let mut ring = ring.lock();
            ring.held
                .retain(|events| !std::ptr::eq(Arc::as_ptr(events), self.worker.as_ptr()));
        }
    }
}

/// One that keeps a ring open: the ring itself, or a mapping of it. It is
/// open while there is one, and by nothing else: a thread's context has the
/// [`Users`] alone.
#[derive(Debug, Default)]
pub(super) struct Open(Arc<Users>);
impl Clone for Open {
    fn clone(&self) -> Self {
        self.0.lock().open += 1;
        Self(Arc::clone(&self.0))
    }
}
impl Drop for Open {
    fn drop(&mut self) {
        let mut users = self.0.lock();
        users.open -= 1;
        if users.open == 0 {
            users.held = Vec::new();
        }
    }
}
/// How many keep a ring open, and what the workers of the threads that use
/// it have, until none does.
#[derive(Debug)]
struct Users(Mutex<Used>);
#[derive(Debug)]
struct Used {
    open: usize,
    held: Vec<crate::perf::WorkerEvents>,
}
/// Of a new ring, which is open.
impl Default for Users {
    fn default() -> Self {
        Self(Mutex::new(Used {
            open: 1,
            held: Vec::new(),
        }))
    }
}
impl Users {
    fn lock(&self) -> MutexGuard<'_, Used> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn hold(&self, events: &crate::perf::WorkerEvents) {
        let mut users = self.lock();
        if users.open != 0 {
            users.held.push(Arc::clone(events));
        }
    }
}

/// What a ring keeps for its threads' io-wqs.
#[derive(Default)]
pub(super) struct RingWorkers {
    /// The limits `IORING_REGISTER_IOWQ_MAX_WORKERS` set
    /// (`ctx->iowq_limits`), once it was called (`iowq_limits_set`); a
    /// thread's io-wq made after takes them.
    limits: Option<[u32; 2]>,
    /// The threads that have used it (`ctx->tctx_list`).
    tasks: Vec<Weak<crate::SignalInbox>>,
}

/// The process's `RLIMIT_NPROC` soft limit (`task_rlimit`).
fn nproc(c: &Context<'_>) -> u64 {
    c.processes
        .soft_limit(c.process.pid, crate::nproc::RLIMIT_NPROC)
}

/// `io_wq_max_workers`: each nonzero limit, no more than `nproc`, becomes
/// the io-wq's; it gives the old ones, none below 0.
fn set_max(workers: &mut [i32; 2], new: [u32; 2], nproc: u64) -> [i32; 2] {
    let mut old = [0; 2];
    for i in 0..2 {
        // C's `int` takes the low 32 bits of a larger limit.
        let limit = if u64::from(new[i]) > nproc {
            nproc as i32
        } else {
            new[i] as i32
        };
        old[i] = workers[i].max(0);
        if limit != 0 {
            workers[i] = limit;
        }
    }
    old
}

/// Gives the running thread an io_uring context for `ring`
/// (`__io_uring_add_tctx_node`). A new one comes with an io-wq of at most
/// the ring's submission entries, or four for each CPU, bound workers and
/// `RLIMIT_NPROC` unbound ones (`io_init_wq_offload`), then the ring's
/// limits, if it has them. The ring then counts the thread among its own.
pub(super) fn add_task(c: &Context<'_>, ring: &Ring) {
    let limits = ring.workers().limits;
    let nproc = nproc(c);
    let new = {
        let mut task = c.inbox.task_work();
        let context = task.context.get_or_insert_with(|| {
            let cpus = u32::try_from(crate::cpus::online_count(c.host)).unwrap_or(u32::MAX);
            let bound = ring.queues().sq_entries.min(cpus.saturating_mul(4));
            let mut workers = [bound as i32, nproc as i32];
            if let Some(limits) = limits {
                set_max(&mut workers, limits, nproc);
            }
            TaskContext {
                workers,
                rings: Vec::new(),
                open: Vec::new(),
                worker: Weak::new(),
            }
        });
        let new = !context.rings.contains(&ring.id);
        if new {
            context.rings.push(ring.id);
            context.uses(&ring.open);
        }
        new
    };
    if new {
        let mut workers = ring.workers();
        workers.tasks.retain(|t| t.strong_count() != 0);
        workers.tasks.push(Arc::downgrade(c.inbox));
    }
}

/// The running thread hands a request to its io-wq, whose first worker is
/// made with the first: the perf events that worker, a thread the running one
/// made, inherited of it then ([`crate::perf::inherited_by_worker`]).
pub(crate) fn worker_events(c: &Context<'_>) -> crate::perf::WorkerEvents {
    let known = || c.inbox.task_work().context.as_ref()?.worker.upgrade();
    if let Some(events) = known() {
        return events;
    }
    // Only the thread itself makes one, so none came in between.
    let events = crate::perf::inherited_by_worker(&c.processes.perf_events, c.group, c.tid);
    if let Some(context) = c.inbox.task_work().context.as_mut() {
        context.makes_worker(&events);
    }
    events
}

/// `IORING_REGISTER_IOWQ_MAX_WORKERS` (`io_register_iowq_max_workers`):
/// the two limits at `arg` (`EFAULT`), neither above `INT_MAX` (`EINVAL`).
/// Each nonzero one becomes the ring's. The thread's io-wq takes them, no
/// more than `RLIMIT_NPROC`, and its old ones go back to `arg`; a thread
/// without one writes zeros (`EFAULT` after what fits, with the limits
/// set). Then each thread that has used the ring takes the ring's limits.
pub(super) fn register_max_workers(c: &Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut raw = [0u8; 8];
    c.mem
        .read(GuestAddr(arg), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    let new = [u32_at(&raw, 0), u32_at(&raw, 4)];
    if new.iter().any(|&n| n > i32::MAX as u32) {
        return Err(Errno::EINVAL);
    }
    let limits = {
        let mut workers = ring.workers();
        let limits = workers.limits.get_or_insert([0; 2]);
        for i in 0..2 {
            if new[i] != 0 {
                limits[i] = new[i];
            }
        }
        *limits
    };
    let nproc = nproc(c);
    let old = match c.inbox.task_work().context.as_mut() {
        Some(context) => set_max(&mut context.workers, new, nproc),
        None => [0; 2],
    };
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&old[0].to_le_bytes());
    out[4..].copy_from_slice(&old[1].to_le_bytes());
    if c.copy_out(arg, &out) < out.len() {
        return Err(Errno::EFAULT);
    }
    let tasks: Vec<Arc<crate::SignalInbox>> = ring
        .workers()
        .tasks
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for inbox in tasks {
        let mut task = inbox.task_work();
        if let Some(context) = task.context.as_mut()
            && context.rings.contains(&ring.id)
        {
            set_max(&mut context.workers, limits, nproc);
        }
    }
    Ok(0)
}

/// `IORING_REGISTER_IOWQ_AFF` (`io_register_iowq_aff`): a CPU mask of
/// `len` bytes at `arg`, no more than a CPU mask's size (`EFAULT`), for the
/// thread's io-wq (`EINVAL` without one). It must name only CPUs the
/// thread's cpuset allows, which here is every CPU, as there is only the
/// root cpuset, and that allows every CPU that may be brought up, offline
/// or not; bits past the last CPU are not looked at. With no worker to run, nothing keeps it.
pub(super) fn register_affinity(c: &Context<'_>, arg: u64, len: u32) -> Result<u64, Errno> {
    let size = crate::cpus::mask_size(c.host);
    let mut mask = vec![0u8; (len as usize).min(size)];
    c.mem
        .read(GuestAddr(arg), &mut mask)
        .map_err(|_| Errno::EFAULT)?;
    unregister_affinity(c)
}

/// `IORING_UNREGISTER_IOWQ_AFF`: the thread's io-wq (`EINVAL` without one)
/// may run on every CPU again.
pub(super) fn unregister_affinity(c: &Context<'_>) -> Result<u64, Errno> {
    if c.inbox.task_work().context.is_none() {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}

/// `IORING_REGISTER_CLOCK` (`io_register_clock`): a `struct
/// io_uring_clock_register` at `arg` (`EFAULT`) with no reserved field
/// (`EINVAL`), whose clock, `CLOCK_MONOTONIC` or `CLOCK_BOOTTIME`
/// (`EINVAL`), the ring's waits then measure their time on.
pub(super) fn register_clock(c: &Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut reg = [0u8; 16];
    c.mem
        .read(GuestAddr(arg), &mut reg)
        .map_err(|_| Errno::EFAULT)?;
    if reg[4..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let boottime = match u32_at(&reg, 0) {
        CLOCK_MONOTONIC => false,
        CLOCK_BOOTTIME => true,
        _ => return Err(Errno::EINVAL),
    };
    ring.boottime
        .store(boottime, std::sync::atomic::Ordering::Relaxed);
    Ok(0)
}

impl Ring {
    fn workers(&self) -> std::sync::MutexGuard<'_, RingWorkers> {
        self.workers.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> TaskContext {
        TaskContext {
            workers: [1; 2],
            rings: Vec::new(),
            open: Vec::new(),
            worker: Weak::new(),
        }
    }

    /// Another thread that looks at a ring as its last user lets it go does
    /// not keep it open: the worker of this one is gone with it.
    #[test]
    fn a_look_at_a_ring_does_not_keep_it_open() {
        let (mut thread, mut other) = (context(), context());
        let [first, second] = [(); 2].map(|()| Open::default());
        thread.uses(&first);
        other.uses(&first);
        thread.makes_worker(&Arc::new(vec![(1, 2)]));
        // As `other` ends, or makes a worker.
        let look = Arc::clone(&other.open[0]);
        drop(first);
        thread.uses(&second);
        assert!(
            second.0.lock().held.is_empty(),
            "the second ring has a new worker"
        );
        drop(look);
    }

    /// What a worker has goes with the last ring of its thread, or with the
    /// thread, and with nothing before.
    #[test]
    fn a_workers_events_go_with_its_threads_last_ring() {
        let (mut thread, mut other) = (context(), context());
        let [first, second] = [(); 2].map(|()| Open::default());
        thread.uses(&first);
        other.uses(&first);
        for context in [&mut thread, &mut other] {
            context.makes_worker(&Arc::new(vec![(1, 2)]));
            assert!(context.worker.strong_count() == 1);
        }
        thread.uses(&second);
        drop(first);
        assert!(thread.worker.strong_count() == 1, "the second ring is open");
        assert!(other.worker.strong_count() == 0, "it had the first alone");
        drop(second);
        assert!(thread.worker.strong_count() == 0);

        let ring = Open::default();
        thread.uses(&ring);
        assert!(
            ring.0.lock().held.is_empty(),
            "the new ring has no worker yet"
        );
        thread.makes_worker(&Arc::default());
        assert_eq!(ring.0.lock().held.len(), 1);
        drop(thread);
        assert!(
            ring.0.lock().held.is_empty(),
            "the thread is gone, the ring is not"
        );
    }
}
