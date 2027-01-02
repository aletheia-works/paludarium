//! Kernel-owned event counters and readiness tickets. No host epoll is used.
use crate::socket_memory::{self, HeldBytes, SocketMemory};
use crate::syscalls::{Context, Outcome};
use paludarium_host::{FileHandle, FileStat, WaitToken};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// `eventfd(count)`: `eventfd2` without flags, as Linux's
/// `do_eventfd(count, 0)`.
pub(crate) fn sys_eventfd(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    dispatch(c, [a[0], 0, 0, 0, 0, 0])
}

pub(crate) fn dispatch(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = (|| {
        let flags = u32::try_from(a[1]).map_err(|_| Errno::EINVAL)?;
        let event = Arc::new(EventCounter::new(
            a[0] as u32,
            flags,
            Arc::clone(&c.files.readiness),
        )?);
        c.files
            .install(event, flags & CLOEXEC != 0, c.group.nofile())
            .map(u64::from)
    })();
    Outcome::Return(result.unwrap_or_else(Errno::to_syscall_return))
}

/// Whether the thread has to leave a wait: its group is ending, a signal is
/// pending, the emulator cancels it, or io_uring task work waits to run
/// (`signal_pending`, which `TIF_NOTIFY_SIGNAL` makes true). [`wait`]'s
/// other interruptions are only wake-ups, which a wait that cannot restart
/// sleeps on through.
pub(crate) fn signalled(c: &Context<'_>) -> bool {
    task_sigpending(c) || c.inbox.notified()
}

/// Whether the process ends before it runs again, as a page or what the call
/// sent did not fit the memory limit: its `SIGKILL` is as good as pending.
pub(crate) fn out_of_memory(c: &Context<'_>) -> bool {
    socket_memory::is_over() || c.mem.is_out_of_memory()
}

/// Why a wait ended other than for a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// By a signal, or by io_uring task work, which ends a wait as one does.
    /// Both stay, so a call that looks at its file once more ends its next
    /// wait by them, if it has one.
    Signal,
    /// By a tracer, which interrupts a thread once, with or without a signal:
    /// the call is not to wait again.
    Interrupted,
    /// By anything else: as the process ends, or the thread for another's
    /// `execve`, or by an error. The call is not to look at its files again
    /// then, nor to write what they would give: a thread that would serve
    /// that fault may be gone, and the signal that ended the process as it
    /// was sent is not to be left blocked for a file.
    Other(Errno),
}
impl From<Errno> for Ended {
    fn from(error: Errno) -> Self {
        Self::Other(error)
    }
}
impl From<Ended> for Errno {
    fn from(ended: Ended) -> Self {
        match ended {
            Ended::Signal | Ended::Interrupted => Errno(4),
            Ended::Other(error) => error,
        }
    }
}
/// What ended a wait whose drains gave `receipt`, which alone tells of an
/// interruption by then. The thread's own wake flag tells nothing: a signal
/// sets it too. A signal whose default is to dump core counts as one that the
/// process lives on from, as it is only decided once it is taken.
fn ended(c: &Context<'_>, receipt: &crate::inbox::WakeReceipt) -> Ended {
    let cancelled = !c.inbox.owns_wake(c.cancellation) && c.cancellation.load(Ordering::SeqCst);
    let ends = cancelled || out_of_memory(c) || c.group.retired(c.tid) || crate::fanotify::fatal(c);
    if ends {
        Ended::Other(Errno(4))
    } else if receipt.control {
        Ended::Interrupted
    } else if crate::signals::next_pending(c.process, true).is_some()
        || c.inbox.notified()
        || c.inbox.tif().trap()
    {
        Ended::Signal
    } else {
        Ended::Other(Errno(4))
    }
}

/// [`signalled`] without the task work (`task_sigpending`), which io_uring's
/// own wait runs instead of ending (`io_cqring_wait_schedule`).
pub(crate) fn task_sigpending(c: &Context<'_>) -> bool {
    c.group.status().is_some()
        || out_of_memory(c)
        || crate::signals::next_pending(c.process, true).is_some()
        || c.inbox.tif().trap()
        || (!c.inbox.owns_wake(c.cancellation) && c.cancellation.load(Ordering::SeqCst))
}

/// Sample the ticket before readiness inspection to prevent lost writes.
pub(crate) fn wait(c: &mut Context<'_>, ticket: u32, deadline: Option<u64>) -> Result<(), Errno> {
    Ok(wait_for(c, ticket, deadline, true)?)
}

/// [`wait`], which io_uring task work waiting to run ends with `EINTR` only
/// if `task_work_ends` (an io_uring wait runs it instead).
pub(crate) fn wait_for(
    c: &mut Context<'_>,
    ticket: u32,
    deadline: Option<u64>,
    task_work_ends: bool,
) -> Result<(), Ended> {
    let ends = |c: &Context<'_>, receipt: &crate::inbox::WakeReceipt| {
        if task_work_ends {
            signalled(c) || receipt.interrupted
        } else {
            task_sigpending(c) || receipt.control
        }
    };
    // A process signal sent after this count can set the wake the drain
    // below clears, even one the drain after it takes in before the wait:
    // a later count tells it from an interruption once the wait ends.
    let notices = c.group.process_notices();
    let receipt = c.inbox.drain(c.process);
    c.group.drain_process(c.process);
    let now = c.host.clock(paludarium_host::ClockId::Monotonic)?;
    c.group.expire_timer(c.process, now);
    if ends(c, &receipt) {
        return Err(ended(c, &receipt));
    }
    // Owner receipts distinguish metadata from actual interruption, including
    // notifications that precede entry. Bounded waits also observe group exit.
    let end = deadline
        .unwrap_or(u64::MAX)
        .min(now.saturating_add(10_000_000))
        .min(crate::signals::next_deadline(c.process).unwrap_or(u64::MAX))
        .min(crate::io_uring::next_deadline(c).unwrap_or(u64::MAX));
    let generation = c.group.timer_generation();
    let outcome = match crate::waits::on(
        c.host,
        &c.files.readiness.token,
        ticket,
        Some((paludarium_host::ClockId::Monotonic, end)),
        c.cancellation,
    ) {
        Err(e) if e == Errno::ENOSYS => crate::waits::until(
            c.host,
            paludarium_host::ClockId::Monotonic,
            end,
            c.cancellation,
        )?,
        result => result?,
    };
    let receipt = c.inbox.drain(c.process);
    // A signal sent to the process wakes every thread; one that ends no
    // wait (an ignored one, or one another thread takes) is no interruption.
    let sent = c.group.drain_process(c.process) | (c.group.process_notices() != notices);
    c.group.expire_timer(
        c.process,
        c.host.clock(paludarium_host::ClockId::Monotonic)?,
    );
    crate::signalfd::observe(c.process, c.inbox, c.group);
    // A poll an aio context holds completes once its file is ready, which
    // what this wait is for may be waiting for in turn (its eventfd).
    crate::aio::progress(c);
    // So does a request an io_uring ring holds until its file is ready.
    crate::io_uring::progress(c);
    if ends(c, &receipt)
        || (outcome == paludarium_host::WaitOutcome::Interrupted
            && !receipt.timer_changed
            && !receipt.signals
            && !sent
            && c.group.timer_generation() == generation
            && (task_work_ends || !c.inbox.notified()))
    {
        Err(ended(c, &receipt))
    } else {
        Ok(())
    }
}

pub(crate) const IN: u32 = 1;
/// `POLLPRI`: a stream's out-of-band byte waits.
pub(crate) const PRI: u32 = 2;
pub(crate) const OUT: u32 = 4;
/// `POLLIN | POLLRDNORM`, which a pipe or a socket with input gives
/// (`pipe_poll`, `tcp_poll`, `unix_poll`, `datagram_poll`).
pub(crate) const INPUT: u32 = IN | 0x40;
/// `POLLOUT | POLLWRNORM`, which a pipe or a TCP socket with room gives.
pub(crate) const ROOM: u32 = OUT | 0x100;
/// [`ROOM`] and `POLLWRBAND`, which an `AF_UNIX` socket or one that
/// `datagram_poll` polls gives with room.
pub(crate) const ROOM_BAND: u32 = ROOM | 0x200;
pub(crate) const NONBLOCK: u32 = 0x800;
pub(crate) const CLOEXEC: u32 = 0x80000;

/// What a poll gives of a file without one of its own, as a regular file or
/// a directory (`DEFAULT_POLLMASK`): `POLLIN`, `POLLOUT`, `POLLRDNORM` and
/// `POLLWRNORM`.
pub(crate) const DEFAULT_POLLMASK: u32 = 0x145;

/// `EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLPRI`, what a poll gives of a
/// file of `/proc` that tells of a change: a host or domain name's, or a
/// list of mounts.
pub(crate) const CHANGED_POLLMASK: u32 = 0x4b;

/// One poll of `file`, as Linux's `vfs_poll`: its readiness, and what a poll
/// of it changes. An epoll polls the files it watches
/// ([`crate::epoll::EpollInstance::poll`]), and a file of `/proc/sys` whose
/// name changed, or a list of mounts that did, tells of it once
/// ([`crate::sysctl::polled`], [`crate::seq::polled`]). Looking alone,
/// [`FileHandle::readiness`] changes nothing.
pub(crate) fn poll_file(file: &dyn FileHandle) -> Result<(u32, u64, u64), Errno> {
    if let Some(epoll) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::epoll::EpollInstance>())
    {
        return Ok(epoll.poll());
    }
    let ready = file.readiness()?;
    crate::sysctl::polled(file, ready.1);
    crate::seq::polled(file, ready.1);
    Ok(ready)
}

#[derive(Default)]
pub(crate) struct ReadinessHub {
    pub token: WaitToken,
    pub graph: Mutex<()>,
    /// What is due with no system call.
    pub deadlines: Arc<crate::deadlines::Deadlines>,
    /// The memory limit the sockets' bytes count against, if there is one.
    pub memory: std::sync::OnceLock<Arc<SocketMemory>>,
    /// How often something changed that any file may depend on, such as a
    /// setting of `/proc/sys`: each epoll then looks at all its files once.
    pub shared: AtomicU64,
    /// What a socket's buffers are at first and may be, the files of
    /// `/proc/sys/net/core`.
    pub buffers: crate::net_core::BufferLimits,
}
impl ReadinessHub {
    /// Something that any file may depend on changed, which wakes nobody:
    /// the next look of each epoll finds it ([`Self::shared`]).
    pub fn all_changed(&self) {
        self.shared.fetch_add(1, Ordering::SeqCst);
    }
    /// Counts `bytes` a socket queues against the memory limit, until the
    /// guard goes; `None` where they do not fit.
    pub fn hold(&self, bytes: usize) -> Option<HeldBytes> {
        match self.memory.get() {
            Some(memory) => memory.hold(bytes),
            None => Some(HeldBytes::default()),
        }
    }
    /// [`Self::hold`], past the limit if need be.
    pub fn hold_past(&self, bytes: usize) -> HeldBytes {
        match self.memory.get() {
            Some(memory) => memory.hold_past(bytes),
            None => HeldBytes::default(),
        }
    }
    /// [`Self::hold`] for what the running process sends: it ends where that
    /// does not fit ([`socket_memory::over`]).
    pub fn hold_sent(&self, bytes: usize) -> Result<HeldBytes, Errno> {
        self.hold(bytes).ok_or_else(socket_memory::over)
    }
    /// What a connection's stream counts what it holds in, if there is a
    /// memory limit.
    pub fn stream_memory(&self) -> Option<Arc<dyn paludarium_host::net::Memory>> {
        let memory = Arc::clone(self.memory.get()?);
        Some(memory)
    }
    /// Counts what `stream`, to which nothing has come yet, holds against
    /// the memory limit, if there is one.
    pub fn limit(&self, stream: &paludarium_host::net::Stream) {
        if let Some(memory) = self.stream_memory() {
            stream.set_memory(memory);
        }
    }
    pub fn changed(&self) {
        self.token.notify();
    }
}
pub(crate) use paludarium_host::wake_stamp;
struct Counter {
    value: u64,
    input_epoch: u64,
    output_epoch: u64,
}
pub(crate) struct EventCounter {
    state: Mutex<Counter>,
    semaphore: bool,
    flags: AtomicU32,
    hub: Arc<ReadinessHub>,
    /// Who hears of its first wake-ups ([`FileHandle::watch_wakes`]).
    watchers: paludarium_host::WakeWatchers,
    /// Its number in `/proc/self/fdinfo` (`eventfd-id`): the lowest one no
    /// other eventfd has, as Linux's `ida_alloc` gives it.
    id: u32,
}
/// The numbers eventfds have.
static EVENTFD_IDS: Mutex<std::collections::BTreeSet<u32>> =
    Mutex::new(std::collections::BTreeSet::new());
impl Drop for EventCounter {
    fn drop(&mut self) {
        EVENTFD_IDS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}
impl EventCounter {
    pub fn new(value: u32, flags: u32, hub: Arc<ReadinessHub>) -> Result<Self, Errno> {
        if flags & !(1 | NONBLOCK | CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            state: Mutex::new(Counter {
                value: u64::from(value),
                input_epoch: u64::from(value != 0),
                output_epoch: 1,
            }),
            semaphore: flags & 1 != 0,
            flags: AtomicU32::new(2 | flags & NONBLOCK),
            hub,
            watchers: Default::default(),
            id: {
                let mut ids = EVENTFD_IDS.lock().unwrap_or_else(PoisonError::into_inner);
                let id = (0..).find(|id| !ids.contains(id)).unwrap_or(0);
                ids.insert(id);
                id
            },
        })
    }
    /// What `/proc/self/fdinfo` adds for the counter, as Linux's
    /// `eventfd_show_fdinfo`.
    pub(crate) fn fdinfo(&self) -> Vec<u8> {
        let value = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .value;
        format!(
            "eventfd-count: {value:16x}\neventfd-id: {}\neventfd-semaphore: {}\n",
            self.id,
            u8::from(self.semaphore)
        )
        .into_bytes()
    }
}
impl EventCounter {
    /// `eventfd_signal`: one more, unless the counter is at the most it can
    /// count (`ULLONG_MAX`), as an aio completion counts itself.
    pub(crate) fn signal(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.value = s.value.saturating_add(1);
        s.input_epoch = s.input_epoch.wrapping_add(1);
        drop(s);
        self.watchers.woke(paludarium_host::wake_key::INPUT);
        self.hub.changed();
    }
}
impl FileHandle for EventCounter {
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Ok((
            (u32::from(s.value != 0) * IN) | (u32::from(s.value < u64::MAX - 1) * OUT),
            s.input_epoch,
            s.output_epoch,
        ))
    }
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        self.watchers.add(waiter);
        true
    }
    /// Each change is a wake-up, made under its lock.
    fn tells_every_change(&self) -> bool {
        true
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.value == 0 {
            return Err(Errno::EAGAIN);
        }
        let value = if self.semaphore {
            s.value -= 1;
            1
        } else {
            let v = s.value;
            s.value = 0;
            v
        };
        s.output_epoch = s.output_epoch.wrapping_add(1);
        self.watchers.woke(paludarium_host::wake_key::OUTPUT);
        buf[..8].copy_from_slice(&value.to_le_bytes());
        self.hub.changed();
        Ok(8)
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        let value = u64::from_le_bytes(buf[..8].try_into().map_err(|_| Errno::EINVAL)?);
        if value == u64::MAX {
            return Err(Errno::EINVAL);
        }
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let next = s
            .value
            .checked_add(value)
            .filter(|v| *v != u64::MAX)
            .ok_or(Errno::EAGAIN)?;
        // Linux eventfd wakes its poll callbacks for a successful write even
        // when the counter was already readable; ET consumes each callback.
        s.input_epoch = s.input_epoch.wrapping_add(1);
        self.watchers.woke(paludarium_host::wake_key::INPUT);
        s.value = next;
        self.hub.changed();
        Ok(8)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::SeqCst)
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        crate::files::keep_setfl(&self.flags, flags);
        Ok(())
    }
}

#[cfg(test)]
mod events_tests {
    use super::*;
    fn counter(value: u32, flags: u32) -> EventCounter {
        EventCounter::new(value, flags, Arc::default()).unwrap()
    }
    fn take(c: &EventCounter) -> Result<u64, Errno> {
        let mut b = [0; 8];
        c.read(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    /// An interrupt its tracer asked of a thread counts as a signal pending
    /// for its wait, and a wait that only it ended is one a signal ended:
    /// the call looks at its file once more, as after any signal.
    #[test]
    fn a_wait_a_kept_interrupt_ended_is_ended_as_by_a_signal() {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        let mut kernel = crate::Kernel::new(host);
        let mut thread = crate::Thread::new(1, Default::default());
        let mem = paludarium_mmu::AddressSpace::new();
        kernel.group.register(1, Arc::clone(&kernel.inbox));
        let c = Context {
            number: u64::MAX,
            tid: 1,
            host: &*kernel.host,
            shared_host: &kernel.host,
            files: &mut kernel.files,
            process: &mut thread.state,
            cpu: &mut thread.cpu,
            mem: &mem,
            cancellation: &kernel.cancellation,
            inbox: &kernel.inbox,
            group: &kernel.group,
            processes: &kernel.processes,
        };
        let receipt = crate::inbox::WakeReceipt::default();
        assert_eq!(ended(&c, &receipt), Ended::Other(Errno(4)));
        assert!(!task_sigpending(&c));
        kernel.inbox.tif().set_trap(true);
        assert!(task_sigpending(&c));
        assert_eq!(ended(&c, &receipt), Ended::Signal);
    }
    #[test]
    fn events_event_initial() {
        assert_eq!(take(&counter(7, 0)), Ok(7));
    }
    #[test]
    fn event_accumulate() {
        let c = counter(0, 0);
        c.write(&2u64.to_le_bytes()).unwrap();
        c.write(&3u64.to_le_bytes()).unwrap();
        assert_eq!(take(&c), Ok(5));
    }
    #[test]
    fn events_event_semaphore() {
        let c = counter(2, 1);
        assert_eq!(take(&c), Ok(1));
        assert_eq!(take(&c), Ok(1));
        assert_eq!(take(&c), Err(Errno::EAGAIN));
    }
    #[test]
    fn event_zero() {
        let c = counter(0, 0);
        c.write(&0u64.to_le_bytes()).unwrap();
        assert_eq!(take(&c), Err(Errno::EAGAIN));
    }
    #[test]
    fn event_maximum() {
        let c = counter(0, 0);
        assert_eq!(c.write(&u64::MAX.to_le_bytes()), Err(Errno::EINVAL));
        c.write(&(u64::MAX - 1).to_le_bytes()).unwrap();
        assert_eq!(c.write(&1u64.to_le_bytes()), Err(Errno::EAGAIN));
        assert_eq!(take(&c), Ok(u64::MAX - 1));
    }
    #[test]
    fn event_short_abi() {
        let c = counter(1, 0);
        assert_eq!(c.read(&mut [0; 7]), Err(Errno::EINVAL));
        assert_eq!(c.write(&[0; 7]), Err(Errno::EINVAL));
    }
    #[test]
    fn event_edges() {
        let c = counter(0, 0);
        let before = c.readiness().unwrap();
        c.write(&1u64.to_le_bytes()).unwrap();
        let ready = c.readiness().unwrap();
        c.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(c.readiness().unwrap().1, ready.1 + 1);
        take(&c).unwrap();
        c.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(c.readiness().unwrap().1, before.1 + 3);
    }
    #[test]
    fn event_flags() {
        let c = counter(0, NONBLOCK | CLOEXEC);
        assert_eq!(c.flags(), 2 | NONBLOCK);
        c.set_flags(0).unwrap();
        assert_eq!(c.flags(), 2);
        assert!(EventCounter::new(0, 4, Arc::default()).is_err());
    }
}
