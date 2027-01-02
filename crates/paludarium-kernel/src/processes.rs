//! Emulated process registry; no lock spans Host waits or guest execution.
use crate::credentials::TaskIds;
use crate::fasync::{FileOwner, OwnerKind, Reason};
use crate::inotify::reported_open;
use crate::namespaces::Namespace;
use crate::scheduling;
use crate::targets::Sent;
use crate::{Kernel, Next, SignalInbox, Thread, ThreadGroup, ThreadState, signals};
use paludarium_cpu::{CpuState, reg};
use paludarium_host::blocked::Look;
use paludarium_host::{ClockId, FileHandle, WaitToken};
use paludarium_loader::{LoadError, StartInfo};
use paludarium_mmu::AddressSpace;
use paludarium_types::{Errno, ExitStatus, GuestAddr};
use paludarium_vfs::Route;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
};

/// The process task `tid` is of, a zombie's too, while the task is there.
fn process_of(entries: &BTreeMap<u32, Entry>, tid: u32) -> Option<u32> {
    if entries.contains_key(&tid) {
        return Some(tid);
    }
    entries
        .iter()
        .find(|(_, entry)| entry.status.is_none() && entry.group.has_member(tid))
        .map(|(&pid, _)| pid)
}

/// The wait status of a task that ended with `status` (Linux's
/// `exit_code`): the code of an exit, or the signal, with 0x80 if it
/// `dumped` core; while a process has not ended, the one its leader's own
/// `exit` left, 0 until then.
fn wait_code(status: Option<ExitStatus>, dumped: bool, group: &ThreadGroup) -> i32 {
    match status {
        Some(ExitStatus::Exited(code)) => (code & 255) << 8,
        Some(ExitStatus::Signaled(signal)) if dumped => signal & 127 | 0x80,
        Some(ExitStatus::Signaled(signal)) => signal & 127,
        _ => group.leader_exit(),
    }
}

/// How dumpable a process is, as Linux's `SUID_DUMP_*`: who may read its
/// `/proc` files, trace it and see its events, and whether a fatal signal
/// dumps its core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Dumpable {
    /// `SUID_DUMP_DISABLE`: not dumpable.
    Disable = 0,
    /// `SUID_DUMP_USER`: dumpable, as a process is at first.
    #[default]
    User = 1,
    /// `SUID_DUMP_ROOT`: dumpable only by root and to a safe place, which
    /// `fs.suid_dumpable` 2 makes a process whose credentials changed; to
    /// everything else not dumpable.
    Root = 2,
}

impl Dumpable {
    /// What a change of credentials, or an exec not of the same IDs, leaves
    /// a process when `fs.suid_dumpable` is `value` (`set_dumpable`).
    fn after_change(value: i32) -> Self {
        match value {
            1 => Self::User,
            2 => Self::Root,
            _ => Self::Disable,
        }
    }
    /// Whether it is dumpable as its user (`SUID_DUMP_USER`), which every
    /// check but the core dump's asks (`get_dumpable(mm) != SUID_DUMP_USER`).
    pub(crate) fn user(self) -> bool {
        self == Self::User
    }
}

/// A [`Dumpable`] that the processes sharing their memory have in common:
/// each of them reads what any of them set. It is read and set in the
/// process table's lock, where a process comes to point at one.
#[derive(Clone, Debug)]
struct Shared(Arc<std::sync::atomic::AtomicU8>);

impl Shared {
    fn new(value: Dumpable) -> Self {
        Self(Arc::new(std::sync::atomic::AtomicU8::new(value as u8)))
    }
    fn get(&self) -> Dumpable {
        match self.0.load(Ordering::SeqCst) {
            1 => Dumpable::User,
            2 => Dumpable::Root,
            _ => Dumpable::Disable,
        }
    }
    fn set(&self, to: Dumpable) {
        self.0.store(to as u8, Ordering::SeqCst);
    }
}

/// Whom a process let attach to it with Yama's `PR_SET_PTRACER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ptracer {
    /// `PR_SET_PTRACER_ANY`: any process.
    Any,
    /// The process of this task, and its descendants, while the task is
    /// there: its ID's handing out, which goes with the task
    /// (`yama_task_free`).
    Task(TaskRef),
}

/// The next place in a thread's list of children, which only grows, so a
/// child that comes to a thread later is listed after those before it.
static ARRIVALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn arrival() -> u64 {
    ARRIVALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

struct Entry {
    parent: u32,
    /// The parent's thread that made it (`real_parent`).
    maker: u32,
    /// When it came to that thread's list of children (Linux's `sibling`
    /// place in `children`): at its fork, and again when it moves to
    /// another thread or process, at the end of that one's list.
    arrived: u64,
    group: Arc<ThreadGroup>,
    status: Option<ExitStatus>,
    /// Process group ID; inherited on fork and kept across exec.
    pgid: u32,
    /// Session ID, inherited the same way. The first process's session is
    /// outside the emulator, so its ID reads as 0, as a PID namespace reports
    /// an ID it cannot see; a session leader is the process whose PID it is.
    sid: u32,
    /// Whether the process has run `execve` since its fork (Linux clears
    /// PF_FORKNOEXEC then); its parent can no longer change its group.
    executed: bool,
    /// How many times it has run `execve` (Linux's `self_exec_id`), which a
    /// message queue's registration must still match to signal it.
    execs: u64,
    /// Resource limits (soft, hard), inherited on fork and kept across exec.
    /// They are recorded and reported; RLIMIT_FSIZE and RLIMIT_NOFILE are
    /// enforced through the copy of their soft limits in the thread group,
    /// RLIMIT_CPU through its pair there ([`Entry::limits`]), and
    /// RLIMIT_CORE when a core is dumped.
    limits: [(u64, u64); RLIMITS],
    /// PR_SET_PDEATHSIG of each of its threads that set one (a task's
    /// `pdeath_signal`), by thread ID: sent to the process when the parent's
    /// thread that made it exits ([`Processes::thread_exited`]); a new
    /// thread or process has none.
    death_signals: BTreeMap<u32, i32>,
    /// The IDs of the last of its threads to exit, which its children's
    /// parent-death signals come from.
    last_thread: Option<(u32, TaskIds)>,
    /// How dumpable the process is (PR_SET_DUMPABLE, PR_GET_DUMPABLE): one
    /// value for all the processes that share their memory, which point at
    /// the same one from when each is added ([`Processes::insert`]) until it
    /// runs a program ([`Processes::executed_as`]) or is gone. One that has
    /// ended has it still, with whatever those that go on set.
    dumpable: Shared,
    /// The user namespace its program runs in, where a reader of an
    /// undumpable process needs `CAP_SYS_PTRACE` (Linux's
    /// `exec_state->user_ns`): set at exec, kept across fork.
    exec_user: crate::users::UserNs,
    /// A stop by this signal, and a continue, not yet reported to a wait.
    stop_report: Option<i32>,
    continue_report: bool,
    /// CPU time of the children this process has waited for, and theirs.
    children_cpu: u64,
    /// The signal its exit sends the parent (clone's CSIGNAL bits); only a
    /// SIGCHLD child can be reaped automatically.
    exit_signal: i32,
    /// `clone3`'s `CLONE_AUTOREAP` made it: whoever its parent is, it is
    /// reaped as it exits, and sends no signal (`signal->autoreap`).
    autoreap: bool,
    /// How many programs its parent had run when it made this child: once
    /// the parent has run another, the child's exit sends SIGCHLD whatever
    /// `exit_signal` is.
    parent_execs: u64,
    /// PR_SET_CHILD_SUBREAPER: orphaned descendants come to this process
    /// rather than to the first one. Not inherited on fork, kept on exec.
    subreaper: bool,
    /// Yama's PR_SET_PTRACER: who else may attach to it. Not inherited on
    /// fork, kept on exec.
    ptracer: Option<Ptracer>,
    /// Whether its fatal signal wrote a whole core (CLD_DUMPED).
    dumped: bool,
    /// `oom_score_adj` and `oom_score_adj_min` (Linux's `signal_struct`'s):
    /// inherited on fork and kept across exec.
    oom: (i16, i16),
    /// A `vfork` child's flag that its exec or exit sets, until when it is
    /// in the vfork (Linux's `vfork_done`).
    vfork: Option<Arc<AtomicBool>>,
    /// Its controlling terminal (Linux's `signal->tty`), when that is a
    /// pseudo-terminal of the emulator: inherited on fork, kept across
    /// exec, and lost by `setsid`.
    terminal: Option<Arc<crate::pty::Terminal>>,
    /// Its autogroup (Linux's `signal->autogroup`): shared with the
    /// processes it forks, kept across exec, and new after `setsid`.
    autogroup: Arc<Autogroup>,
    /// The task the process counts as until it is reaped, as its leader does
    /// in Linux's pids controller even as a zombie.
    task: TaskCharge,
    /// The PID namespace it is in (Linux's `task_active_pid_ns`), which
    /// numbers it, and the IDs it is shown, from its own up to the first.
    space: Arc<Namespace>,
    /// The init of a nested PID namespace whose exit waits for the rest of
    /// the namespace to be gone, as Linux's `zap_pid_ns_processes` waits,
    /// before its parent is told.
    held: bool,
}
impl Entry {
    /// The resource limits as they are now: the `RLIMIT_CPU` soft limit is
    /// the thread group's, which sending SIGXCPU raises.
    fn limits(&self) -> [(u64, u64); RLIMITS] {
        let mut limits = self.limits;
        limits[RLIMIT_CPU].0 = self.group.cpu_soft_limit();
        limits
    }
}

/// A process's autogroup, as Linux's `struct autogroup`: numbered from 1 in
/// the order the machine made them ([`Autogroups`]), of nice 0 until its
/// `/proc/<pid>/autogroup` is written. A process's first one is its own, as a program a service
/// manager's `setsid` started has.
pub(crate) struct Autogroup {
    pub(crate) id: u64,
    nice: std::sync::atomic::AtomicI32,
}
impl Autogroup {
    pub(crate) fn nice(&self) -> i32 {
        self.nice.load(Ordering::SeqCst)
    }
    pub(crate) fn set_nice(&self, nice: i32) {
        self.nice.store(nice, Ordering::SeqCst);
    }
}

/// The machine's autogroups: how many it has made, which numbers the next,
/// and when a write to a `/proc/<pid>/autogroup` last changed a nice value
/// (Linux's `next` in `proc_sched_autogroup_set_nice`, less a tenth of a
/// second), on the host's monotonic clock.
#[derive(Default)]
pub(crate) struct Autogroups {
    made: AtomicU64,
    pub(crate) last_change: Mutex<Option<u64>>,
}
impl Autogroups {
    /// A new autogroup, numbered after the last one made.
    fn make(&self) -> Arc<Autogroup> {
        Arc::new(Autogroup {
            id: self.made.fetch_add(1, Ordering::Relaxed) + 1,
            nice: std::sync::atomic::AtomicI32::new(0),
        })
    }
}

/// Whether the process is a `vfork` child that has neither exec'd nor
/// exited, so still runs in its parent's memory (Linux's `in_vfork`).
fn in_vfork(entry: &Entry) -> bool {
    entry
        .vfork
        .as_ref()
        .is_some_and(|release| !release.load(Ordering::SeqCst))
}
/// What tells apart the address space the group's threads run in, while one
/// does ([`paludarium_mmu::MemoryView::identity`]).
fn memory_identity(group: &ThreadGroup) -> Option<usize> {
    group.threads().iter().find_map(|&(tid, _)| {
        group
            .public(tid)?
            .memory
            .as_ref()
            .map(paludarium_mmu::MemoryView::identity)
    })
}

/// The tasks of a session and their limit, as a cgroup's `pids.current` and
/// `pids.max`: every thread counts, and a process until it is reaped.
struct TaskCount {
    live: AtomicU64,
    max: AtomicU64,
}

/// One task counted against the session's limit, released when dropped.
pub(crate) struct TaskCharge {
    all: Arc<TaskCount>,
    /// Its part in what its user has; the task's own state refers to it
    /// ([`Processes::counted`]).
    user: Arc<crate::nproc::Charge>,
}

impl TaskCharge {
    /// For the state of the thread that is this task.
    pub(crate) fn counted(&self) -> crate::nproc::Counted {
        crate::nproc::Counted::new(&self.user)
    }
}

impl Drop for TaskCharge {
    fn drop(&mut self) {
        self.all.live.fetch_sub(1, Ordering::SeqCst);
    }
}

const SIGHUP: i32 = 1;
pub(crate) const SIGCONT: i32 = 18;
/// RLIMIT_CPU ... RLIMIT_RTTIME.
pub(crate) const RLIMITS: usize = 16;
const INFINITY: u64 = u64::MAX;
/// The NPROC and SIGPENDING limits, soft and hard, which Linux sizes from
/// the machine's memory.
const TASK_LIMIT: (u64, u64) = {
    let most = crate::namespace_counts::half_the_threads(crate::syscalls::SYSINFO_RAM);
    (most, most)
};
/// The limits a fresh Linux process gets from the kernel.
const DEFAULT_LIMITS: [(u64, u64); RLIMITS] = [
    (INFINITY, INFINITY), // CPU
    (INFINITY, INFINITY), // FSIZE
    (INFINITY, INFINITY), // DATA
    (8 << 20, INFINITY),  // STACK
    (0, INFINITY),        // CORE
    (INFINITY, INFINITY), // RSS
    TASK_LIMIT,           // NPROC
    (1024, 4096),         // NOFILE
    (8 << 20, 8 << 20),   // MEMLOCK
    (INFINITY, INFINITY), // AS
    (INFINITY, INFINITY), // LOCKS
    TASK_LIMIT,           // SIGPENDING
    (819_200, 819_200),   // MSGQUEUE
    (0, 0),               // NICE
    (0, 0),               // RTPRIO
    (INFINITY, INFINITY), // RTTIME
];
const RLIMIT_CPU: usize = 0;
pub(crate) const RLIMIT_NICE: usize = 13;
const RLIMIT_RTPRIO: usize = 14;
/// Linux's TASK_UNMAPPED_BASE on x86-64: a third of TASK_SIZE, page-aligned.
const TASK_UNMAPPED_BASE: u64 = (((1 << 47) - 4096) / 3 + 4095) & !4095;
/// A thread `getpriority` or `setpriority` found.
struct PriorityThread {
    group: Arc<ThreadGroup>,
    tid: u32,
    nice: i32,
    ids: TaskIds,
    /// The RLIMIT_NICE and RLIMIT_RTPRIO soft limits of its process.
    nice_limit: u64,
    rtprio_limit: u64,
}
/// One handing out of a task ID, as Linux's `struct pid` is one: what a
/// file owner, a pidfd or a registration keeps of the task it names, so
/// that it no longer names anything once the ID is free, even after the
/// ID is handed out again. Serial 0 is no handing out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct TaskRef {
    pub(crate) id: u32,
    serial: u64,
}
#[cfg(test)]
impl TaskRef {
    /// Whether nothing had the ID when it was asked for.
    pub(crate) fn is_free(self) -> bool {
        self.serial == 0
    }
    /// ID `id` as its `serial`th handing out.
    pub(crate) const fn test(id: u32, serial: u64) -> Self {
        Self { id, serial }
    }
    /// Its serial, which a pidfs handle holds as the inode.
    pub(crate) const fn serial(self) -> u64 {
        self.serial
    }
}
/// A task, group or session with its number in each nested PID namespace it
/// is in, which still shows once it is gone, as the `struct pid` Linux keeps
/// of it does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeptTask {
    pub(crate) task: TaskRef,
    numbers: crate::namespaces::KeptPid,
}
impl KeptTask {
    /// Its number in PID namespace `space` (`pid_nr_ns`): 0 for one outside
    /// it, and for none.
    pub(crate) fn number(&self, space: &Namespace) -> u32 {
        space.number_kept(self.task.id, &self.numbers)
    }
    /// `task` with no number but its ID.
    #[cfg(test)]
    pub(crate) fn test(task: TaskRef) -> Self {
        Self {
            task,
            ..Self::default()
        }
    }
}
/// The serial of each task ID in use, counted up from 1 as each is handed
/// out. An ID stays in use while a task has it as its own, or a process
/// as its group's or session's, as Linux's `free_pid` waits for each, and
/// once free it may be handed out again.
#[derive(Default)]
pub(crate) struct Serials {
    last: u64,
    by_id: BTreeMap<u32, u64>,
    /// The nested PID namespace each ID in use was handed out in, whose
    /// numbers, and those of the namespaces it is in, go with it.
    spaces: BTreeMap<u32, Arc<Namespace>>,
    /// The last ID handed out in turn, as the first PID namespace's cursor
    /// (`set_tid` does not move it).
    last_id: u32,
    /// The tasks made, the first process and every thread included, however
    /// their IDs were chosen, which `/proc/stat` shows as `processes`.
    made: u32,
    /// What pidfs keeps of each ID in use that a pidfd, a socket's
    /// credentials or a fanotify event has named, by its serial: Linux's
    /// `pid->attr` stays from then until the `struct pid` is freed, and
    /// `open_by_handle_at` opens only a task that has it.
    attrs: std::collections::HashMap<u64, Arc<PidAttr>>,
}
impl Serials {
    fn bind(&mut self, id: u32) {
        self.last += 1;
        self.by_id.insert(id, self.last);
    }
    /// The ID in use whose handing out has serial `serial`.
    fn id_of(&self, serial: u64) -> Option<u32> {
        self.by_id
            .iter()
            .find(|&(_, &of)| of == serial)
            .map(|(&id, _)| id)
    }
}
/// The machine, for what names a task where it is not at hand
/// ([`crate::fanotify`]'s events).
#[derive(Clone, Default)]
pub(crate) struct MachineRef(std::sync::Weak<Processes>);
impl MachineRef {
    /// As [`Processes::task_ref`], or serial 0 once the machine is gone.
    pub(crate) fn task_ref(&self, id: u32) -> TaskRef {
        self.0
            .upgrade()
            .map_or(TaskRef { id, serial: 0 }, |processes| {
                processes.task_ref(id)
            })
    }
    /// As [`Processes::kept_pid`], or none once the machine is gone.
    pub(crate) fn kept_pid(&self, id: u32) -> crate::namespaces::KeptPid {
        self.0
            .upgrade()
            .map_or_else(Default::default, |processes| processes.kept_pid(id))
    }
    /// As [`Processes::pid_attr`], or none once the machine is gone.
    pub(crate) fn pid_attr(&self, task: TaskRef) -> Option<Arc<PidAttr>> {
        Some(self.0.upgrade()?.pid_attr(task))
    }
    /// Whether this is `processes`.
    pub(crate) fn of(&self, processes: &Processes) -> bool {
        std::ptr::eq(self.0.as_ptr(), processes)
    }
}
/// A process as [`Processes::view`] gives it.
pub(crate) struct ProcessView {
    pub parent: u32,
    pub group_id: u32,
    pub session: u32,
    pub children_cpu: u64,
    /// The RLIMIT_RSS and RLIMIT_SIGPENDING soft limits.
    pub rss_limit: u64,
    pub queue_limit: u64,
    /// The resource limits, soft and hard, which `/proc/<pid>/limits` shows.
    pub limits: [(u64, u64); RLIMITS],
    pub dumpable: Dumpable,
    /// The user namespace its program runs in ([`Entry::exec_user`]).
    pub exec_user: crate::users::UserNs,
    /// It has ended and waits to be reaped.
    pub zombie: bool,
    /// The wait status of a process that has ended (`exit_code` in Linux's
    /// `stat`): its code in the second byte, or its signal with 0x80 for a
    /// core dumped; while it runs, that of its leader's own `exit` if the
    /// leader has ended before the other threads, 0 otherwise.
    pub exit_code: i32,
    /// The signal of a group stop its parent's wait has not yet reported
    /// (Linux's `group_exit_code` while `SIGNAL_STOP_STOPPED`).
    pub stop_report: Option<i32>,
    pub exit_signal: i32,
    pub group: Arc<ThreadGroup>,
    /// The controlling terminal.
    pub terminal: Option<Arc<crate::pty::Terminal>>,
    /// The PID namespace it is numbered in, its own.
    pub space: Arc<Namespace>,
}
pub struct Processes {
    /// The first PID namespace, whose numbers are the IDs and whose
    /// `pid_max` they are below.
    first: Arc<Namespace>,
    /// The process table. Locked after a group's core dump
    /// ([`ThreadGroup::core`]), never before it.
    entries: Mutex<BTreeMap<u32, Entry>>,
    /// The serials of the IDs in use ([`TaskRef`]); locked after `entries`,
    /// and before a PID namespace's numbers, which [`Self::free`] lets go
    /// of with it.
    serials: Arc<Mutex<Serials>>,
    /// What pidfs keeps of each task a pidfd names ([`PidAttr`]), by the
    /// serial of its ID, while its ID is in use ([`Serials`] holds it) or
    /// a pidfd or a socket's credentials still have it.
    pid_attrs: Mutex<std::collections::HashMap<u64, std::sync::Weak<PidAttr>>>,
    /// The memory limit the attributes of those count against.
    pub(crate) xattrs_limit: crate::kept_xattrs::Limit,
    tasks: Arc<TaskCount>,
    /// The first process's first thread, whose state is made elsewhere.
    first_task: crate::nproc::Counted,
    /// The embedder's ceiling on RLIMIT_NOFILE, which no hard limit passes
    /// whatever `fs.nr_open` is ([`Self::set_open_file_limit`]).
    open_file_ceiling: AtomicU64,
    /// Notified whenever a process exits, stops or continues, lets its vfork
    /// parent go, or is sent a signal by a process (`kill`, a queued signal),
    /// so that a wait for a child wakes at once for these; another signal (a
    /// timer's, a thread's own) reaches it through the 10 ms poll.
    changed: WaitToken,
    /// The owners of the open files that are neither pipes nor sockets.
    file_owners: Mutex<crate::fasync::Owners>,
    /// The machine's byte-range locks (`fcntl`'s `F_SETLK` and OFD locks).
    locks: crate::record_locks::Locks,
    /// The owners of the open files of the processes' `/proc` directories.
    proc_owners: crate::proc::Owners,
    /// The machine's FIFOs, which every process opening one joins.
    fifos: Arc<crate::fifo::Fifos>,
    /// The machine's virtual CPUs, which threads with `rseq` run on.
    pub(crate) cpus: Arc<crate::rseq::Cpus>,
    /// The bytes the users' POSIX message queues charge.
    pub(crate) mqueue_charges: Arc<crate::mqueue::Charges>,
    /// The queues `/dev/mqueue` shows: the first IPC namespace's.
    pub(crate) mqueue_mount: crate::mqueue::Queues,
    /// The cookies `kcmp` hides objects behind, drawn once.
    kcmp_cookies: std::sync::OnceLock<[[u64; 2]; crate::kcmp::TYPES]>,
    /// The events the machine's aio contexts take, and their limit.
    pub(crate) aio: Arc<crate::aio::Limits>,
    /// The io_uring requests that wait for their files.
    pub(crate) io_uring: crate::io_uring::Polls,
    /// The machine's `kernel.perf_event_mlock_kb`, `kernel.perf_event_paranoid`
    /// and `kernel.unprivileged_bpf_disabled`.
    pub(crate) sysctls: Arc<crate::sysctl::Machine>,
    /// The machine's auxiliary clocks.
    pub(crate) aux_clocks: Arc<crate::aux_clocks::AuxClocks>,
    /// The `memfd_secret` pages each user has (Linux's `locked_vm` of its
    /// `user_struct`).
    pub(crate) secret_pages: Arc<crate::memfd::SecretPages>,
    /// The pages that shared anonymous memory and System V shared memory
    /// charge against overcommit while they live, and those the files of
    /// tmpfs and memfds hold ([`crate::shmem_account`]), which
    /// `Committed_AS` counts.
    pub(crate) shmem_charges: paludarium_mmu::ShmemCharges,
    /// The pages that execs under way hold for their strings
    /// ([`ExecCharge`]). Held over a count of the charged pages, and as an
    /// exec's new address space takes its pages over, so that each page
    /// counts once.
    exec_pages: Mutex<u64>,
    /// The machine's clock of wake-ups, which its calls stamp by.
    pub(crate) wake_clock: Option<Arc<paludarium_host::WakeClock>>,
    /// The machine's keys and keyrings.
    pub(crate) keys: crate::keys::Keys,
    /// The traced tasks ([`crate::ptrace`]).
    pub(crate) traces: crate::ptrace::Traces,
    /// The machine's BPF maps by ID.
    pub(crate) bpf_maps: Arc<crate::bpf_ids::Ids<crate::bpf::Map>>,
    /// The machine's BPF programs by ID.
    pub(crate) bpf_progs: Arc<crate::bpf_ids::Ids<crate::bpf_prog::Program>>,
    /// The machine's BTFs by ID.
    pub(crate) bpf_btfs: Arc<crate::bpf_ids::Ids<crate::bpf_btf::Btf>>,
    /// The machine's perf events by the thread that opened them, and those
    /// that wait for an `execve`.
    pub(crate) perf_events: crate::perf::Events,
    /// What the processes that have been reaped used, which `/proc/stat`
    /// goes on counting, as Linux's per-CPU counts keep a task's time.
    reaped_times: Mutex<crate::proc::CpuTimes>,
    /// The same of what they counted on each CPU ([`crate::CpuCounts`]).
    reaped_counts: Mutex<Vec<crate::Counts>>,
    /// The machine's autogroups.
    pub(crate) autogroups: Autogroups,
}
impl Processes {
    pub(crate) fn new(group: Arc<ThreadGroup>) -> Self {
        let space = group.namespaces(1).pid.clone();
        let tasks = Arc::new(TaskCount {
            live: AtomicU64::new(1),
            max: AtomicU64::new(u64::MAX),
        });
        let task = TaskCharge {
            all: Arc::clone(&tasks),
            user: Arc::new(
                Arc::<crate::nproc::Counts>::default()
                    .first(crate::credentials::Credentials::default().place()),
            ),
        };
        let first_task = task.counted();
        let autogroups = Autogroups::default();
        let first_autogroup = autogroups.make();
        Self {
            first: Arc::clone(&space),
            autogroups,
            open_file_ceiling: AtomicU64::new(u64::MAX),
            serials: Arc::new(Mutex::new({
                let mut serials = Serials {
                    last_id: 1,
                    made: 1,
                    ..Serials::default()
                };
                serials.bind(1);
                serials
            })),
            pid_attrs: Mutex::default(),
            xattrs_limit: crate::kept_xattrs::Limit::new(),
            changed: WaitToken::default(),
            file_owners: Mutex::default(),
            locks: crate::record_locks::Locks::default(),
            proc_owners: crate::proc::Owners::default(),
            fifos: Arc::default(),
            cpus: Arc::default(),
            mqueue_charges: Arc::default(),
            secret_pages: Arc::default(),
            shmem_charges: paludarium_mmu::ShmemCharges::default(),
            exec_pages: Mutex::new(0),
            wake_clock: None,
            keys: crate::keys::Keys::default(),
            mqueue_mount: group.namespaces(1).ipc.space.mq.clone(),
            kcmp_cookies: std::sync::OnceLock::new(),
            aio: Arc::default(),
            io_uring: crate::io_uring::Polls::default(),
            sysctls: Arc::default(),
            aux_clocks: Arc::default(),
            traces: crate::ptrace::Traces::default(),
            bpf_maps: Arc::default(),
            bpf_progs: Arc::default(),
            bpf_btfs: Arc::default(),
            perf_events: crate::perf::Events::default(),
            reaped_times: Mutex::default(),
            reaped_counts: Mutex::default(),
            entries: Mutex::new(BTreeMap::from([(
                1,
                Entry {
                    maker: 0,
                    parent: 0,
                    arrived: arrival(),
                    group,
                    status: None,
                    // Like its session, the first process's group is outside
                    // the emulator, and Linux shows an ID outside a PID
                    // namespace as 0. So the process is no group's leader and
                    // may start a session.
                    pgid: 0,
                    sid: 0,
                    executed: false,
                    execs: 0,
                    limits: DEFAULT_LIMITS,
                    death_signals: BTreeMap::new(),
                    last_thread: None,
                    dumpable: Shared::new(Dumpable::User),
                    exec_user: crate::users::UserNs::default(),
                    stop_report: None,
                    continue_report: false,
                    children_cpu: 0,
                    exit_signal: signals::SIGCHLD,
                    autoreap: false,
                    parent_execs: 0,
                    subreaper: false,
                    ptracer: None,
                    dumped: false,
                    oom: (0, 0),
                    vfork: None,
                    terminal: None,
                    autogroup: first_autogroup,
                    task,
                    space,
                    held: false,
                },
            )])),
            tasks,
            first_task,
        }
    }
    /// Limits the session to `max` tasks: a clone or fork beyond it fails
    /// with EAGAIN, as past a cgroup's `pids.max`.
    pub(crate) fn set_task_limit(&self, max: u64) {
        self.tasks.max.store(max, Ordering::SeqCst);
    }
    /// Counts one more task, which a thread of state `maker` makes to run
    /// with credentials `new`, or fails with EAGAIN: past the maker's
    /// `RLIMIT_NPROC`, unless it is exempt, and at the session's limit or
    /// `kernel.threads-max`, which hold for root too.
    pub(crate) fn charge_task(
        &self,
        maker: &crate::ThreadState,
        new: &crate::credentials::Credentials,
    ) -> Result<TaskCharge, Errno> {
        let limit = if maker.credentials.exempt_from_nproc() {
            None
        } else {
            Some(self.soft_limit(maker.pid, crate::nproc::RLIMIT_NPROC))
        };
        let maker = self.counted(maker).ok_or(Errno::EAGAIN)?;
        let user = Arc::new(maker.make(new.place(), limit)?);
        let max = self
            .tasks
            .max
            .load(Ordering::SeqCst)
            .min(self.sysctls.threads_max());
        self.tasks
            .live
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                (live < max).then_some(live + 1)
            })
            .map_err(|_| Errno::EAGAIN)?;
        Ok(TaskCharge {
            all: Arc::clone(&self.tasks),
            user,
        })
    }
    /// The first task, for the state no clone made.
    pub(crate) fn first_task(&self) -> crate::nproc::Counted {
        self.first_task.clone()
    }
    /// What the thread of `state` counts as in its user's tasks, which every
    /// running thread has.
    pub(crate) fn counted(&self, state: &crate::ThreadState) -> Option<Arc<crate::nproc::Charge>> {
        let charge = state.counted.or(&self.first_task).get();
        debug_assert!(charge.is_some(), "a running thread counts as a task");
        charge
    }
    /// Makes `task` the one process `pid` counts as, in place of its old
    /// leader's.
    fn count_leader(&self, pid: u32, task: TaskCharge) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let old = entries
            .get_mut(&pid)
            .map(|entry| std::mem::replace(&mut entry.task, task));
        drop(entries);
        drop(old);
    }
    /// What the users of a user namespace that a thread of process `pid`
    /// with `creds` makes may have together: as much as the process itself,
    /// but for the machine's root, whose namespaces' tasks are unlimited.
    fn namespace_most(
        &self,
        pid: u32,
        creds: &crate::credentials::Credentials,
    ) -> crate::users::Most {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let limits = entries.get(&pid).map(|entry| entry.limits());
        let soft = |resource: usize| limits.as_ref().map_or(u64::MAX, |all| all[resource].0);
        let root = creds.uid == 0 && creds.user.0.is_first_user();
        crate::users::Most {
            msgqueue: soft(12),
            tasks: if root {
                u64::MAX
            } else {
                soft(crate::nproc::RLIMIT_NPROC)
            },
            signals: soft(crate::sigpending::RLIMIT_SIGPENDING),
        }
    }
    /// Caps RLIMIT_NOFILE at `max`, as a container started with that limit
    /// and fs.nr_open: raising the hard limit beyond it fails with EPERM,
    /// whatever root then writes to `/proc/sys/fs/nr_open`. Set before the
    /// guest starts, when the first process is the only one; the processes
    /// it creates inherit its limits.
    pub(crate) fn set_open_file_limit(&self, max: u64) {
        self.open_file_ceiling.store(max, Ordering::SeqCst);
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        debug_assert_eq!(entries.len(), 1, "set before the guest starts");
        for entry in entries.values_mut() {
            let (soft, hard) = entry.limits[7];
            entry.limits[7] = (soft.min(max), hard.min(max));
            entry.group.set_soft_limit(7, soft.min(max));
        }
    }
    /// The live tasks, threads included, and the last ID handed out in
    /// turn, for `/proc/loadavg`.
    pub(crate) fn task_counts(&self) -> (usize, u32) {
        let live = self.tasks.live.load(Ordering::SeqCst);
        (
            usize::try_from(live).unwrap_or(usize::MAX),
            self.serials().last_id,
        )
    }
    /// Every live address space, once however many threads or processes
    /// run in it, and how many threads still have one, for `/proc/meminfo`'s
    /// counts of the machine's memory: a zombie's, as Linux has freed its
    /// kernel stack by then, is not one of them.
    pub(crate) fn memories(&self) -> (Vec<paludarium_mmu::MemoryView>, usize) {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        let mut threads = 0;
        // A zombie's threads have left its group, and it is skipped too as
        // the other readers skip one whose published memory outlives it.
        for entry in entries.values().filter(|entry| entry.status.is_none()) {
            for &(tid, _) in entry.group.threads().iter() {
                let Some(view) = entry.group.public(tid).and_then(|public| public.memory) else {
                    continue;
                };
                threads += 1;
                if seen.insert(view.identity()) {
                    out.push(view);
                }
            }
        }
        (out, threads)
    }
    /// What overcommit lets the address space `mem` charge now, by
    /// `vm.overcommit_memory`, as Linux's `__vm_enough_memory` decides: 1
    /// anything; 0 no one request of more pages than the machine's memory
    /// (it has no swap); 2 only pages that keep what is charged
    /// ([`Self::committed_pages`], `Committed_AS`) below the commit
    /// limit, less `admin_reserve_kbytes` without `CAP_SYS_ADMIN` (`admin`)
    /// and the smaller of a 32nd of the space's pages and
    /// `user_reserve_kbytes`.
    pub(crate) fn overcommit(
        &self,
        mem: &paludarium_mmu::AddressSpace,
        admin: bool,
    ) -> paludarium_mmu::Overcommit {
        self.overcommit_of(mem.size_pages().1, admin)
    }
    /// [`Self::overcommit`] for an address space of `total` pages
    /// (`total_vm`).
    pub(crate) fn overcommit_of(&self, total: u64, admin: bool) -> paludarium_mmu::Overcommit {
        self.overcommit_counted(total, admin, || self.committed_pages())
    }
    /// [`Self::overcommit_of`] with `committed` pages charged
    /// (`Committed_AS`), asked only by a strict overcommit.
    pub(crate) fn overcommit_counted(
        &self,
        total: u64,
        admin: bool,
        committed: impl FnOnce() -> u64,
    ) -> paludarium_mmu::Overcommit {
        use paludarium_mmu::Overcommit;
        let ram = crate::syscalls::SYSINFO_RAM / 4096;
        match self.sysctls.overcommit_memory() {
            1 => Overcommit::Always,
            2 => {
                let committed = i64::try_from(committed()).unwrap_or(i64::MAX);
                // `long allowed = vm_commit_limit()`, which a huge ratio
                // wraps.
                let mut allowed = self.sysctls.commit_limit(ram) as i64;
                // `vm.user_reserve_kbytes` and `vm.admin_reserve_kbytes` in
                // pages: the admin one an `unsigned long` that a huge value
                // wraps, the user one a `long`, which a shifted `unsigned
                // long` always fits.
                let (user_reserve, admin_reserve) = self.sysctls.reserves();
                if !admin {
                    allowed = allowed.wrapping_sub(admin_reserve as i64);
                }
                let total = i64::try_from(total).unwrap_or(i64::MAX);
                let user_reserve = i64::try_from(user_reserve).unwrap_or(i64::MAX);
                allowed = allowed.wrapping_sub((total / 32).min(user_reserve));
                Overcommit::Never {
                    room: allowed.saturating_sub(committed),
                }
            }
            _ => Overcommit::Guess { pages: ram },
        }
    }
    /// Whether a process other than `pid` uses the address space
    /// `identity` names ([`paludarium_mmu::MemoryView::identity`]), as a
    /// `vfork` parent does: then an exec of `pid` does not free it
    /// (`mmput` of an `mm` with other users).
    pub(crate) fn memory_shared(&self, pid: u32, identity: usize) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .filter(|&(&other, entry)| other != pid && entry.status.is_none())
            .any(|(_, entry)| {
                entry.group.threads().iter().any(|&(tid, _)| {
                    entry
                        .group
                        .public(tid)
                        .and_then(|public| public.memory)
                        .is_some_and(|view| view.identity() == identity)
                })
            })
    }
    /// The pages charged against overcommit (`Committed_AS`) now, which a
    /// strict overcommit ([`Self::overcommit`]) counts.
    pub(crate) fn committed_pages(&self) -> u64 {
        self.charged_memories().2
    }
    /// [`Self::memories`], and the pages charged against overcommit
    /// (`Committed_AS`) with them: those of their private writable memory
    /// ([`crate::proc::committed_pages`]), those of shared memory and of
    /// tmpfs and memfd files ([`Self::shmem_charges`]), and those execs hold
    /// for their strings ([`ExecCharge`]).
    pub(crate) fn charged_memories(&self) -> (Vec<paludarium_mmu::MemoryView>, usize, u64) {
        let execs = self.exec_pages();
        let (memories, threads) = self.memories();
        let committed = self.committed_but_execs(&memories).saturating_add(*execs);
        (memories, threads, committed)
    }
    fn committed_but_execs(&self, memories: &[paludarium_mmu::MemoryView]) -> u64 {
        crate::proc::committed_pages(memories).saturating_add(self.shmem_charges.pages())
    }
    fn exec_pages(&self) -> std::sync::MutexGuard<'_, u64> {
        self.exec_pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// The tasks made, for `/proc/stat`'s `processes`.
    pub(crate) fn forks(&self) -> u32 {
        self.serials().made
    }
    /// What every process has used, those reaped included, for
    /// `/proc/stat`.
    pub(crate) fn cpu_times(&self) -> crate::proc::CpuTimes {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut times = self
            .reaped_times
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for entry in entries.values() {
            entry.group.add_cpu_times(&mut times);
        }
        times
    }
    /// What every process's threads counted on `cpu`, those reaped included,
    /// as [`crate::CpuCounts`] orders it.
    pub(crate) fn counts_on(&self, cpu: u32) -> crate::Counts {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut counts = self
            .reaped_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(cpu as usize)
            .copied()
            .unwrap_or_default();
        for used in entries.values().flat_map(|entry| entry.group.usages()) {
            for (sum, count) in counts.iter_mut().zip(used.counts_on(cpu)) {
                *sum = sum.saturating_add(count);
            }
        }
        counts
    }
    /// The accounts of every process's threads but those reaped.
    pub(crate) fn usages(&self) -> Vec<Arc<crate::Usage>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .values()
            .flat_map(|entry| entry.group.usages())
            .collect()
    }
    /// The live threads that are running, as `/proc/<pid>/stat` shows them
    /// (`R`): neither asleep in a wait, other than `reader`, which is
    /// running as it reads, nor stopped, by a signal or for a tracer. As
    /// Linux's `nr_running`, at least the reader.
    pub(crate) fn running_tasks(&self, reader: u32) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .values()
            .filter(|entry| entry.status.is_none() && !entry.group.is_stopped())
            .flat_map(|entry| entry.group.threads())
            .filter(|&(tid, blocked)| (!blocked || tid == reader) && !self.traces.in_stop(tid))
            .count()
            .max(1)
    }
    /// Hands out the next ID in turn, as to a task of the first PID
    /// namespace.
    #[cfg(test)]
    pub(crate) fn allocate(&self) -> Result<u32, Errno> {
        self.allocate_in(&self.first, &[], &Default::default())
    }
    /// The ID of a new task in PID namespace `space`, numbered there and in
    /// each namespace it is in. `set_tid` (`clone3`'s) gives the numbers to
    /// take, from `space` out, the first namespace's being the ID itself; the
    /// others are the next in turn ([`crate::namespaces::next_number`]).
    ///
    /// A program sees the refusals in Linux master's order (39c8806e2d88,
    /// b64a9f67e082). First `EINVAL` for more numbers than namespaces. Then
    /// each number, from `space` out, by itself ([`Self::may_take`]), and
    /// only then whether it can be had there: `EEXIST`, `EINVAL` or
    /// `EAGAIN` ([`Namespace::seats`]). Last `ENOMEM`, when the init of any
    /// of the namespaces has exited.
    ///
    /// All the numbers are picked with the IDs and the namespaces locked, and
    /// given at once, so a task that is refused was never in any of them.
    pub(crate) fn allocate_in(
        &self,
        space: &Arc<Namespace>,
        set_tid: &[u32],
        credentials: &crate::credentials::Credentials,
    ) -> Result<u32, Errno> {
        let levels = space.levels();
        if set_tid.len() > levels.len() {
            return Err(Errno::EINVAL);
        }
        for (&number, level) in set_tid.iter().zip(levels.iter().rev()) {
            Self::may_take(number, level, credentials)?;
        }
        let (nested, id) = set_tid.split_at(set_tid.len().min(levels.len() - 1));
        let mut serials = self.serials();
        let seats = space.seats(nested)?;
        let used = |id| serials.by_id.contains_key(&id);
        let id = match id.first() {
            Some(&id) if used(id) => return Err(Errno::EEXIST),
            Some(&id) => id,
            None => {
                let next =
                    crate::namespaces::next_number(serials.last_id, self.first.pid_max(), used);
                serials.last_id = next.ok_or(Errno::EAGAIN)?;
                serials.last_id
            }
        };
        if !seats.open() {
            return Err(Errno::ENOMEM);
        }
        seats.fill(id);
        serials.bind(id);
        // Nothing refuses the task any more: its maker has only to start it.
        serials.made = serials.made.wrapping_add(1);
        if !space.is_first() {
            serials.spaces.insert(id, Arc::clone(space));
        }
        Ok(id)
    }
    /// Whether a caller of `credentials` may choose `number` for a task of PID
    /// namespace `level`: `EINVAL` unless it is from 1 to below its
    /// `pid_max`, and `EPERM` without CAP_SYS_ADMIN or CAP_CHECKPOINT_RESTORE
    /// in the user namespace owning it.
    fn may_take(
        number: u32,
        level: &Namespace,
        credentials: &crate::credentials::Credentials,
    ) -> Result<(), Errno> {
        use crate::credentials::{CAP_CHECKPOINT_RESTORE, CAP_SYS_ADMIN};
        if !(1..level.pid_max()).contains(&number) {
            return Err(Errno::EINVAL);
        }
        [CAP_SYS_ADMIN, CAP_CHECKPOINT_RESTORE]
            .into_iter()
            .any(|capability| credentials.capable_in(capability, level.owner()))
            .then_some(())
            .ok_or(Errno::EPERM)
    }
    /// Process `pid` is reaped as it exits (`CLONE_AUTOREAP`).
    pub(crate) fn set_autoreap(&self, pid: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            entry.autoreap = true;
        }
    }
    /// Whether process `pid` is reaped as it exits (`CLONE_AUTOREAP`).
    pub(crate) fn autoreaps(&self, pid: u32) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).is_some_and(|entry| entry.autoreap)
    }
    /// Adds process `pid`, which thread `maker` of process `parent` made.
    /// Its exit sends `exit_signal`; without one (`CLONE_PARENT`) it is a
    /// child of `parent`'s own parent and sends what `parent`'s exit would.
    pub(crate) fn insert(
        &self,
        pid: u32,
        (parent, maker): (u32, u32),
        group: Arc<ThreadGroup>,
        (exit_signal, vfork, shares_memory): (Option<i32>, Option<Arc<AtomicBool>>, bool),
        task: TaskCharge,
        space: Arc<Namespace>,
    ) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let (pgid, sid, limits, (dumpable, exec_user), oom, (terminal, autogroup)) =
            entries.get(&parent).map_or_else(
                || {
                    (
                        pid,
                        0,
                        DEFAULT_LIMITS,
                        (Shared::new(Dumpable::User), Default::default()),
                        (0, 0),
                        (None, self.autogroups.make()),
                    )
                },
                |p| {
                    (
                        p.pgid,
                        p.sid,
                        p.limits(),
                        (
                            // In the table's lock: the child is never seen
                            // with another value than its maker's.
                            if shares_memory {
                                p.dumpable.clone()
                            } else {
                                Shared::new(p.dumpable.get())
                            },
                            p.exec_user.clone(),
                        ),
                        p.oom,
                        (p.terminal.clone(), Arc::clone(&p.autogroup)),
                    )
                },
            );
        let caller = entries.get(&parent);
        let (parent, maker, exit_signal, parent_execs) = match (exit_signal, caller) {
            (None, Some(p)) => (p.parent, p.maker, p.exit_signal, p.parent_execs),
            (named, p) => (
                parent,
                maker,
                named.unwrap_or(signals::SIGCHLD),
                p.map_or(0, |p| p.execs),
            ),
        };
        // An ID [`Self::allocate_in`] did not hand out (the tests') is in
        // use from here.
        let mut serials = self.serials();
        if !serials.by_id.contains_key(&pid) {
            serials.bind(pid);
            if !space.is_first() {
                serials.spaces.insert(pid, Arc::clone(&space));
            }
        }
        drop(serials);
        entries.insert(
            pid,
            Entry {
                parent,
                maker,
                arrived: arrival(),
                group,
                status: None,
                pgid,
                sid,
                executed: false,
                execs: 0,
                limits,
                death_signals: BTreeMap::new(),
                last_thread: None,
                dumpable,
                exec_user,
                stop_report: None,
                continue_report: false,
                children_cpu: 0,
                exit_signal,
                autoreap: false,
                parent_execs,
                subreaper: false,
                ptracer: None,
                dumped: false,
                oom,
                vfork,
                terminal,
                autogroup,
                task,
                space,
                held: false,
            },
        );
    }
    /// `prctl` options kept per process.
    fn prctl(&self, pid: u32, tid: u32, option: u64, a: [u64; 6]) -> Result<Option<i32>, Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get_mut(&pid).ok_or(Errno(3))?;
        match option {
            // PR_SET_PDEATHSIG, PR_GET_PDEATHSIG (written out by the caller),
            // the calling thread's.
            1 => {
                let number = i32::try_from(a[1]).map_err(|_| Errno::EINVAL)?;
                if !(0..=64).contains(&number) {
                    return Err(Errno::EINVAL);
                }
                if number == 0 {
                    entry.death_signals.remove(&tid);
                } else {
                    entry.death_signals.insert(tid, number);
                }
                Ok(None)
            }
            2 => Ok(Some(entry.death_signals.get(&tid).copied().unwrap_or(0))),
            // PR_GET_DUMPABLE, PR_SET_DUMPABLE: of the process and each that
            // shares its memory.
            // PR_GET_DUMPABLE gives 2 too, which PR_SET_DUMPABLE does not
            // take (`EINVAL`).
            3 => Ok(Some(entry.dumpable.get() as i32)),
            4 if a[1] <= 1 => {
                entry.dumpable.set(if a[1] == 1 {
                    Dumpable::User
                } else {
                    Dumpable::Disable
                });
                Ok(None)
            }
            // PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER (written out by
            // the caller)
            36 => {
                entry.subreaper = a[1] != 0;
                Ok(None)
            }
            37 => Ok(Some(i32::from(entry.subreaper))),
            _ => Err(Errno::EINVAL),
        }
    }
    /// The processes thread `tid` of process `pid` made that are not yet
    /// reaped (Linux's `children` list of the thread), by PID: those whose
    /// maker it is and, if it is the first live thread of its process,
    /// those whose maker has ended, as `forget_original_parent` gives them
    /// to the first live thread (`find_alive_thread`). They are in the order
    /// they came to it, as Linux's list is.
    pub(crate) fn children_of_thread(&self, pid: u32, tid: u32) -> Vec<u32> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(&pid) else {
            return Vec::new();
        };
        let live: Vec<u32> = entry.group.threads().iter().map(|&(t, _)| t).collect();
        let first = live.first() == Some(&tid);
        let mut children: Vec<(u64, u32)> = entries
            .iter()
            .filter(|(_, child)| {
                child.parent == pid && (child.maker == tid || first && !live.contains(&child.maker))
            })
            .map(|(&child, entry)| (entry.arrived, child))
            .collect();
        children.sort_unstable();
        children.into_iter().map(|(_, child)| child).collect()
    }
    /// The autogroup of process `pid`, until it is reaped.
    pub(crate) fn autogroup(&self, pid: u32) -> Option<Arc<Autogroup>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).map(|entry| Arc::clone(&entry.autogroup))
    }
    /// The `oom_score_adj` of process `pid`, and whether it is a `vfork`
    /// child that has neither exec'd nor exited (Linux's `in_vfork`).
    pub(crate) fn oom(&self, pid: u32) -> Option<(i16, bool)> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid)?;
        Some((entry.oom.0, in_vfork(entry)))
    }
    /// Sets the `oom_score_adj` of process `pid` to `value`, as Linux's
    /// `__set_oom_adj`: below its `oom_score_adj_min` (`legacy`, the
    /// `oom_adj` file: below the value it has) only with `CAP_SYS_RESOURCE`
    /// (`EACCES`), which also makes the value the least (not `legacy`); and
    /// unless it is a `vfork` child, every other process that shares its
    /// address space but `vfork` children gets the same.
    pub(crate) fn set_oom(
        &self,
        pid: u32,
        value: i16,
        legacy: bool,
        resource: bool,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get_mut(&pid).ok_or(Errno(3))?; // ESRCH
        let floor = if legacy { entry.oom.0 } else { entry.oom.1 };
        if value < floor && !resource {
            return Err(Errno::EACCES);
        }
        let set = |oom: &mut (i16, i16)| {
            oom.0 = value;
            if !legacy && resource {
                oom.1 = value;
            }
        };
        set(&mut entry.oom);
        let memory = (!in_vfork(entry))
            .then(|| memory_identity(&entry.group))
            .flatten();
        if let Some(memory) = memory {
            for (&other, entry) in entries.iter_mut() {
                if other != pid
                    && entry.status.is_none()
                    && !in_vfork(entry)
                    && memory_identity(&entry.group) == Some(memory)
                {
                    set(&mut entry.oom);
                }
            }
        }
        Ok(())
    }
    /// The controlling terminal of process `pid`.
    pub(crate) fn terminal(&self, pid: u32) -> Option<Arc<crate::pty::Terminal>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).and_then(|entry| entry.terminal.clone())
    }
    /// The process group and session of process `pid`.
    pub(crate) fn group_and_session(&self, pid: u32) -> Result<(u32, u32), Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(&pid)
            .map(|entry| (entry.pgid, entry.sid))
            .ok_or(Errno(3))
    }
    /// Sends `number` to every process of group `pgid`: from the kernel,
    /// or with `sender` (its PID and real user ID) as `kill` sends it.
    pub(crate) fn signal_group(&self, pgid: u32, number: i32, sender: Option<(u32, u32)>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let signal = match sender {
            Some((pid, uid)) => Self::from_process(number, pid, uid),
            None => Self::from_kernel(number),
        };
        Self::signal_members(&mut entries, pgid, signal);
        self.changed.notify();
    }
    fn signal_members(
        entries: &mut BTreeMap<u32, Entry>,
        pgid: u32,
        signal: signals::PendingSignal,
    ) {
        let members: Vec<u32> = entries
            .iter()
            .filter(|(_, entry)| entry.pgid == pgid)
            .map(|(&pid, _)| pid)
            .collect();
        for member in members {
            let _ = Self::deliver(entries, member, None, signal.clone());
        }
    }
    /// Whether group `pgid` is orphaned (Linux's `will_become_orphaned_pgrp`
    /// with no task left out): no live member has a parent in another
    /// group of its session.
    pub(crate) fn group_orphaned(&self, pgid: u32) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        !entries
            .values()
            .filter(|entry| entry.pgid == pgid && entry.status.is_none())
            .any(|entry| Self::links_group(&entries, entry))
    }
    /// The session of process group `id`, or of process `id` when no group
    /// has that ID (Linux's `session_of_pgrp`); `None` when neither exists.
    pub(crate) fn session_of_group(&self, id: u32) -> Option<u32> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .values()
            .find(|entry| entry.pgid == id)
            .or_else(|| entries.get(&id))
            .map(|entry| entry.sid)
    }
    /// `TIOCSCTTY` from `pid`, as Linux's `tiocsctty`: a session leader
    /// without a controlling terminal takes `terminal`, with its group in
    /// the foreground, unless another session has it, which only
    /// CAP_SYS_ADMIN with `steal` takes away. A descriptor not open for
    /// reading needs CAP_SYS_ADMIN too.
    pub(crate) fn set_terminal(
        &self,
        pid: u32,
        terminal: &Arc<crate::pty::Terminal>,
        steal: bool,
        readable: bool,
        admin: bool,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid).ok_or(Errno(3))?;
        let (sid, pgid) = (entry.sid, entry.pgid);
        let leader = sid == pid;
        let session = self.task_ref(sid);
        if leader && terminal.session_task() == Some(session) {
            return Ok(());
        }
        if !leader || entry.terminal.is_some() {
            return Err(Errno::EPERM);
        }
        if let Some(other) = terminal.session_task() {
            if !(steal && admin) {
                return Err(Errno::EPERM);
            }
            if self.refers(other) {
                Self::clear_session(&mut entries, other.id);
            }
        }
        if !readable && !admin {
            return Err(Errno::EPERM);
        }
        if let Some(entry) = entries.get_mut(&pid) {
            entry.terminal = Some(Arc::clone(terminal));
        }
        terminal.control(self.kept_task(sid), self.kept_task(pgid));
        Ok(())
    }
    /// An open of `terminal` without `O_NOCTTY` by `pid`, as Linux's
    /// `tty_open_proc_set_tty`: a session leader without a controlling
    /// terminal gets it, if no session has it.
    pub(crate) fn open_terminal(&self, pid: u32, terminal: &Arc<crate::pty::Terminal>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid)
            && entry.sid == pid
            && entry.terminal.is_none()
            && terminal.session().is_none()
        {
            entry.terminal = Some(Arc::clone(terminal));
            terminal.control(self.kept_task(entry.sid), self.kept_task(entry.pgid));
        }
    }
    /// `TIOCNOTTY` from `pid`, whose controlling terminal `terminal` is: a
    /// session leader's session loses it, its foreground group told with
    /// SIGHUP and SIGCONT (Linux's `disassociate_ctty(0)`); any other
    /// process only lets it go.
    pub(crate) fn leave_terminal(
        &self,
        pid: u32,
        terminal: &Arc<crate::pty::Terminal>,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get_mut(&pid).ok_or(Errno(3))?;
        if entry.sid != pid {
            entry.terminal = None;
            return Ok(());
        }
        self.disassociate(&mut entries, pid, terminal, true);
        self.changed.notify();
        Ok(())
    }
    /// Linux's `disassociate_ctty` for session leader `pid`: the terminal's
    /// foreground group gets SIGHUP from the kernel, and with `cont`, as
    /// for `TIOCNOTTY`, SIGCONT too, from `pid`; then no process of the
    /// session has it, and it controls no session.
    fn disassociate(
        &self,
        entries: &mut BTreeMap<u32, Entry>,
        pid: u32,
        terminal: &Arc<crate::pty::Terminal>,
        cont: bool,
    ) {
        if let Some(pgrp) = terminal.foreground_task().filter(|&pgrp| self.refers(pgrp)) {
            let pgrp = pgrp.id;
            let uid = entries
                .get(&pid)
                .map_or(0, |entry| entry.group.task_ids(pid, pid).uid);
            let sent = |number| {
                if cont {
                    Self::from_process(number, pid, uid)
                } else {
                    Self::from_kernel(number)
                }
            };
            Self::signal_members(entries, pgrp, sent(SIGHUP));
            if cont {
                Self::signal_members(entries, pgrp, sent(SIGCONT));
            }
        }
        Self::clear_session(entries, pid);
        terminal.release();
    }
    /// `session_clear_tty`: no process of session `sid` has a controlling
    /// terminal.
    fn clear_session(entries: &mut BTreeMap<u32, Entry>, sid: u32) {
        for entry in entries.values_mut().filter(|entry| entry.sid == sid) {
            entry.terminal = None;
        }
    }
    /// A hang-up of `terminal`, whose master closed, as Linux's
    /// `tty_signal_session_leader`: the processes of the session it
    /// controls lose it, and the session's leader gets SIGHUP and SIGCONT.
    pub(crate) fn hang_up_terminal(&self, terminal: &Arc<crate::pty::Terminal>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sid) = terminal
            .session_task()
            .filter(|&sid| self.refers(sid))
            .map(|sid| sid.id)
        {
            for entry in entries.values_mut().filter(|entry| entry.sid == sid) {
                if entry
                    .terminal
                    .as_ref()
                    .is_some_and(|own| Arc::ptr_eq(own, terminal))
                {
                    entry.terminal = None;
                }
            }
            for number in [SIGHUP, SIGCONT] {
                let _ = Self::deliver(&mut entries, sid, None, Self::from_kernel(number));
            }
        }
        terminal.release();
        self.changed.notify();
    }
    fn pgid(&self, pid: u32) -> Result<u32, Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).map(|e| e.pgid).ok_or(Errno(3))
    }
    fn sid(&self, pid: u32) -> Result<u32, Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).map(|e| e.sid).ok_or(Errno(3))
    }
    /// `setsid` from `caller`, as Linux's ksys_setsid: a process group
    /// leader (or any process whose PID names a group) gets EPERM; otherwise
    /// the caller leads a new session and a new group, both its PID.
    fn set_sid(&self, caller: u32) -> Result<u32, Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.values().any(|e| e.pgid == caller) {
            return Err(Errno::EPERM);
        }
        let entry = entries.get_mut(&caller).ok_or(Errno(3))?;
        let old = [entry.sid, entry.pgid];
        (entry.sid, entry.pgid) = (caller, caller);
        entry.terminal = None;
        entry.autogroup = self.autogroups.make();
        self.free_unused(&entries, &old);
        Ok(caller)
    }
    /// `setpgid` from `caller`, in Linux's order: the target is the caller or
    /// one of its children in the caller's session that has not run `execve`
    /// (EACCES), and not a session leader; a new group either is the target's
    /// own or exists in that session, where an unreaped zombie still counts.
    fn set_pgid(&self, caller: u32, pid: u32, pgid: u32) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let session = entries.get(&caller).ok_or(Errno(3))?.sid;
        let target = entries.get(&pid).ok_or(Errno(3))?;
        if pid != caller && target.parent != caller {
            return Err(Errno(3)); // ESRCH
        }
        if pid != caller {
            if target.sid != session {
                return Err(Errno::EPERM);
            }
            if target.executed {
                return Err(Errno::EACCES);
            }
        }
        if target.sid == pid {
            return Err(Errno::EPERM);
        }
        if pgid != pid && !entries.values().any(|e| e.pgid == pgid && e.sid == session) {
            return Err(Errno::EPERM);
        }
        if let Some(entry) = entries.get_mut(&pid) {
            let old = std::mem::replace(&mut entry.pgid, pgid);
            self.free_unused(&entries, &[old]);
        }
        Ok(())
    }
    /// The threads `getpriority` and `setpriority` act on, with their nice
    /// values, as Linux finds them: for `PRIO_PROCESS` the thread `who` (0 is
    /// `tid`, the caller), for `PRIO_PGRP` every thread of the group's
    /// processes (0 is the caller's group), and for `PRIO_USER` every thread
    /// of real user ID `who` (0 is `uid`, the caller's). An unreaped process
    /// still counts, by its leader.
    fn priority_threads(
        &self,
        which: i32,
        who: i32,
        caller: u32,
        tid: u32,
        uid: u32,
    ) -> Result<Vec<PriorityThread>, Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let thread = |pid: u32, entry: &Entry, tid: u32, nice: i32| PriorityThread {
            group: Arc::clone(&entry.group),
            tid,
            nice,
            ids: entry.group.task_ids(pid, tid),
            nice_limit: entry.limits[RLIMIT_NICE].0,
            rtprio_limit: entry.limits[RLIMIT_RTPRIO].0,
        };
        let all = |(&pid, entry): (&u32, &Entry)| {
            entry
                .group
                .nices()
                .into_iter()
                .map(|(tid, nice)| thread(pid, entry, tid, nice))
                .collect::<Vec<_>>()
        };
        Ok(match which {
            0 => {
                let tid = if who == 0 { tid } else { who as u32 };
                entries
                    .iter()
                    .filter(|_| who >= 0)
                    .find_map(|(&pid, e)| e.group.nice(tid).map(|nice| thread(pid, e, tid, nice)))
                    .into_iter()
                    .collect()
            }
            1 => {
                let pgid = match who {
                    0 => entries.get(&caller).ok_or(Errno(3))?.pgid,
                    who => who as u32,
                };
                entries
                    .iter()
                    .filter(|(_, e)| who >= 0 && e.pgid == pgid)
                    .flat_map(all)
                    .collect()
            }
            2 => {
                let uid = if who == 0 { uid } else { who as u32 };
                entries
                    .iter()
                    .flat_map(all)
                    .filter(|thread| thread.ids.uid == uid)
                    .collect()
            }
            _ => return Err(Errno::EINVAL),
        })
    }
    /// An effective or filesystem ID of thread `tid` changed, or it gained
    /// a capability ([`crate::credentials::Credentials::resets_dumpable`]):
    /// its process, and each that shares its memory, becomes as dumpable as
    /// `fs.suid_dumpable` says (0, undumpable, by default), and the thread
    /// forgets its parent-death signal, as Linux's `commit_creds` does.
    pub(crate) fn credentials_changed(&self, pid: u32, tid: u32) {
        let after = Dumpable::after_change(self.sysctls.suid_dumpable());
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            entry.dumpable.set(after);
            entry.death_signals.remove(&tid);
        }
    }
    /// Thread `tid` of process `pid`, of IDs `ids`, exits: its parent-death
    /// signal goes, and as Linux's `forget_original_parent` the children it
    /// made are made `alive`'s (`find_alive_thread`), each of whose threads
    /// that set a parent-death signal sends it to its process. With no
    /// thread alive, the process's exit does that ([`Self::finish`]), as
    /// this thread.
    pub(crate) fn thread_exited(
        &self,
        (pid, tid): (u32, u32),
        status: ExitStatus,
        ids: TaskIds,
        alive: Option<u32>,
    ) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get_mut(&pid) else {
            return;
        };
        entry.death_signals.remove(&tid);
        // A thread other than the leader is reaped as it exits, with the
        // status it ends with (the group's in a group exit).
        if tid != pid {
            self.keep_exit(tid, wait_code(Some(status), false, &entry.group));
        }
        // A thread other than the leader has its ID only as its own, which a
        // tracer that has not waited for its exit keeps (Linux's
        // `release_task` waits for that wait).
        if tid != pid && !self.traces.holds_thread_exit(tid) {
            self.free(&[tid]);
        }
        let Some(alive) = alive else {
            entry.last_thread = Some((tid, ids));
            return;
        };
        Self::send_death_signals(&entries, pid, &ids, |child| child.maker == tid);
        // They go to the end of `alive`'s list in their order.
        let mut moved: Vec<(u64, u32)> = entries
            .iter()
            .filter(|(_, child)| child.parent == pid && child.maker == tid)
            .map(|(&child, entry)| (entry.arrived, child))
            .collect();
        moved.sort_unstable();
        for (_, child) in moved {
            if let Some(child) = entries.get_mut(&child) {
                child.maker = alive;
                child.arrived = arrival();
            }
        }
    }
    /// As thread `tid` runs a new program as process `pid`'s leader, it
    /// keeps its own parent-death signal and the children it made, as the
    /// task does in Linux, under its new number. The process's exit sends
    /// SIGCHLD from now on, whatever clone asked for.
    ///
    /// It is the thread of `inbox` in `group`, where it takes the number too
    /// ([`ThreadGroup::end_exec`]). A trace of it goes along and the old
    /// leader's goes, all in one step, so that a wait and an attach see
    /// either all of it or none; its old number is free after that.
    pub(crate) fn exec_renumber(
        &self,
        group: &ThreadGroup,
        (tid, pid): (u32, u32),
        inbox: &Arc<SignalInbox>,
    ) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            let own = entry.death_signals.remove(&tid);
            entry.death_signals = own.map(|number| (pid, number)).into_iter().collect();
            entry.exit_signal = signals::SIGCHLD;
        }
        for child in entries.values_mut() {
            if child.parent == pid && child.maker == tid {
                child.maker = pid;
            }
        }
        let (gone, ended) = self
            .traces
            .exec(tid, pid, || group.end_exec(tid, pid, Arc::clone(inbox)));
        drop(entries);
        // The leader's trace and what the threads showed go with no lock held.
        drop(ended);
        if gone.is_some() {
            drop(gone);
            self.changed.notify();
        }
        // The thread's own ID goes with the leader it replaces, as
        // `exchange_tids` gives it the leader's `struct pid`.
        if tid != pid {
            self.free(&[tid]);
        }
    }
    /// The parent-death signals of process `pid`'s live children that `of`
    /// picks, as an exiting thread of IDs `ids` sends them in Linux's
    /// `forget_original_parent`: each of a child's threads that set one
    /// sends it to its process (`group_send_sig_info` with
    /// `SEND_SIG_NOINFO`), as the exiting thread with `kill`'s checks.
    fn send_death_signals(
        entries: &BTreeMap<u32, Entry>,
        pid: u32,
        ids: &TaskIds,
        of: impl Fn(&Entry) -> bool,
    ) {
        let parent_session = entries.get(&pid).map(|p| p.sid);
        for (&child_pid, child) in entries {
            if child.parent != pid || child.status.is_some() || !of(child) {
                continue;
            }
            for (&tid, &number) in &child.death_signals {
                let target = child.group.task_ids(child_pid, tid);
                if (ids.may_signal(&target)
                    || (number == SIGCONT && Some(child.sid) == parent_session))
                    && !crate::landlock::scoped(
                        &ids.landlock,
                        &target.landlock,
                        crate::landlock::SCOPE_SIGNAL,
                    )
                {
                    // From outside the child's PID namespace it is forced;
                    // the init of one drops what it has no handler for.
                    // It is sent to the thread that asked for it, for its
                    // process, also if that one took the leader's number since
                    // for a new program ([`Self::exec_renumber`]).
                    let from = child.space.number(pid);
                    let sent = Sent::Thread(tid);
                    if !child.group.drops_as_init(number, from == 0, sent) {
                        let signal = signals::PendingSignal {
                            sender: Some(from),
                            sender_uid: Some(ids.uid),
                            ..signals::PendingSignal::user(number, 0)
                        };
                        let _ = child.group.send_process_signal_to(signal, sent);
                    }
                }
            }
        }
    }
    /// After exec, the process is dumpable, or with `dumpable` false as
    /// dumpable as `fs.suid_dumpable` says, its program runs in user
    /// namespace `exec_user`, it may forget its parent-death signal, and a
    /// secure exec lowers its RLIMIT_STACK soft limit to 8 MiB (`_STK_LIM`),
    /// as Linux's `begin_new_exec` does.
    pub(crate) fn executed_as(
        &self,
        pid: u32,
        (dumpable, exec_user): (bool, crate::users::UserNs),
        forget_death_signal: bool,
        secure: bool,
    ) {
        let dumpable = if dumpable {
            Dumpable::User
        } else {
            Dumpable::after_change(self.sysctls.suid_dumpable())
        };
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            // The program has a value of its own: those that shared the
            // memory it left keep theirs.
            entry.dumpable = Shared::new(dumpable);
            entry.exec_user = exec_user;
            if forget_death_signal {
                entry.death_signals.clear();
            }
            if secure {
                entry.limits[3].0 = entry.limits[3].0.min(8 << 20);
            }
        }
    }
    pub(crate) fn mark_executed(&self, pid: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            entry.executed = true;
            entry.execs += 1;
        }
    }
    /// `prlimit64` from `sender`: returns the old limit of the process of
    /// thread `named`, after setting `new` if given. As Linux's
    /// `check_prlimit_permission`, a thread may always use its own, by its own
    /// ID (`own`), and raising a hard limit needs CAP_SYS_RESOURCE.
    fn limit(
        &self,
        sender: TaskIds,
        own: bool,
        named: u32,
        resource: usize,
        new: Option<(u64, u64)>,
    ) -> Result<(u64, u64), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        // A thread's ID names its process, as `kill` finds it.
        let pid = entries
            .iter()
            .find(|&(&key, entry)| {
                key == named || (entry.status.is_none() && entry.group.has_member(named))
            })
            .map(|(&key, _)| key)
            .ok_or(Errno(3))?;
        let entry = entries.get_mut(&pid).ok_or(Errno(3))?;
        if !own && !sender.may_prlimit(&entry.group.task_ids(pid, named)) {
            return Err(Errno::EPERM);
        }
        let old = *entry.limits().get(resource).ok_or(Errno::EINVAL)?;
        if let Some((soft, hard)) = new {
            if soft > hard {
                return Err(Errno::EINVAL);
            }
            if resource == 7
                && (hard > u64::from(self.sysctls.nr_open())
                    || hard > self.open_file_ceiling.load(Ordering::SeqCst))
            {
                return Err(Errno::EPERM);
            }
            if hard > old.1 && !sender.capable(crate::credentials::CAP_SYS_RESOURCE) {
                return Err(Errno::EPERM);
            }
            entry.limits[resource] = (soft, hard);
            entry.group.set_soft_limit(resource, soft);
            if resource == RLIMIT_CPU {
                entry.group.set_cpu_limit(soft, hard);
            }
        }
        Ok(old)
    }
    /// How many times process `pid` has run `execve`, while it runs; none
    /// once it has ended or is gone.
    pub(crate) fn execs(&self, pid: u32) -> Option<u64> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(&pid)
            .filter(|entry| entry.status.is_none())
            .map(|entry| entry.execs)
    }
    /// A POSIX message queue's `SIGEV_SIGNAL` notification to process
    /// `pid`, as Linux's `__do_notify` sends it past the checks of `kill`:
    /// `number` with `si_code` `SI_MESGQ`, the sending process `sender` as
    /// the receiver's PID namespace numbers it, the sender's user ID `uid`
    /// (as the registration's user namespace shows it) and the
    /// registration's `value`, unless `pid` has run `execve` since it
    /// registered, after `execs` of them.
    pub(crate) fn notify_message_queue(
        &self,
        pid: u32,
        execs: u64,
        number: i32,
        sender: u32,
        uid: u32,
        value: u64,
    ) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(&pid) else {
            return;
        };
        if entry.status.is_some() || entry.execs != execs {
            return;
        }
        let mut info = [0u8; 48];
        info[0..4].copy_from_slice(&number.to_le_bytes());
        info[8..12].copy_from_slice(&crate::mqueue::SI_MESGQ.to_le_bytes());
        info[16..20].copy_from_slice(&entry.space.number(sender).to_le_bytes());
        info[20..24].copy_from_slice(&uid.to_le_bytes());
        info[24..32].copy_from_slice(&value.to_le_bytes());
        let signal = signals::PendingSignal {
            queued: Some(info),
            ..signals::PendingSignal::user(number, crate::mqueue::SI_MESGQ)
        };
        let _ = self.send(&mut entries, pid, None, signal);
    }
    /// The CPU time of the children `pid` has waited for.
    pub(crate) fn children_cpu(&self, pid: u32) -> u64 {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).map_or(0, |entry| entry.children_cpu)
    }
    /// The live process that thread `tid` is in.
    pub(crate) fn thread_leader(&self, tid: u32) -> Option<u32> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|(_, entry)| entry.status.is_none() && entry.group.has_member(tid))
            .map(|(&pid, _)| pid)
    }
    /// Sets process `pid`'s Yama ptracer (`PR_SET_PTRACER`), or clears it;
    /// `EINVAL` for a task that is not there (`find_get_task_by_vpid`).
    fn set_ptracer(&self, pid: u32, ptracer: Option<Ptracer>) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(Ptracer::Task(tid)) = ptracer
            && process_of(&entries, tid.id).is_none()
        {
            return Err(Errno::EINVAL);
        }
        if let Some(entry) = entries.get_mut(&pid) {
            entry.ptracer = ptracer;
        }
        Ok(())
    }
    /// Whether Yama's `ptrace_scope` 1 lets process `caller` attach to
    /// process `target`, as Linux's `yama_ptrace_access_check` decides
    /// before the capability it also takes: `target` is a descendant of
    /// `caller` (`task_is_descendant`, up the parents), or it let any
    /// process in, or a task whose process is `caller` or one of its
    /// ancestors (`ptracer_exception_found`). A task that has gone takes
    /// its exception with it (`yama_task_free`).
    pub(crate) fn yama_allows(&self, caller: u32, target: u32) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let descends = |ancestor: u32, mut walker: u32| {
            // Each step goes to an older process, so this ends; the bound
            // only guards against a cycle.
            for _ in 0..=entries.len() {
                if walker == ancestor {
                    return true;
                }
                match entries.get(&walker) {
                    Some(entry) if entry.parent != 0 => walker = entry.parent,
                    _ => return false,
                }
            }
            false
        };
        if descends(caller, target) {
            return true;
        }
        match entries.get(&target).and_then(|entry| entry.ptracer) {
            Some(Ptracer::Any) => true,
            Some(Ptracer::Task(tid)) => {
                self.refers(tid)
                    && process_of(&entries, tid.id).is_some_and(|tracer| descends(tracer, caller))
            }
            None => false,
        }
    }
    /// How many processes there are, zombies too.
    pub(crate) fn count(&self) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.len()
    }
    /// The processes there are, zombies too, in order, as `/proc` lists them.
    pub(crate) fn pids(&self) -> Vec<u32> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.keys().copied().collect()
    }
    /// Process `pid`'s CPU time, its threads' together, a zombie's too;
    /// `None` once it is reaped.
    pub(crate) fn process_cpu(&self, pid: u32) -> Option<u64> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(&pid).map(|entry| entry.group.process_cpu())
    }
    /// What `/proc/<pid>` shows of a process other than the reader, or
    /// `None` when there is no such process.
    pub(crate) fn view(&self, pid: u32) -> Option<ProcessView> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid)?;
        Some(ProcessView {
            parent: entry.parent,
            group_id: entry.pgid,
            session: entry.sid,
            children_cpu: entry.children_cpu,
            rss_limit: entry.limits[5].0,
            queue_limit: entry.limits[crate::sigpending::RLIMIT_SIGPENDING].0,
            limits: entry.limits(),
            dumpable: entry.dumpable.get(),
            exec_user: entry.exec_user.clone(),
            zombie: entry.status.is_some(),
            exit_code: wait_code(entry.status, entry.dumped, &entry.group),
            stop_report: entry.stop_report,
            exit_signal: entry.exit_signal,
            group: Arc::clone(&entry.group),
            terminal: entry.terminal.clone(),
            space: Arc::clone(&entry.space),
        })
    }
    /// The threads of process `pid`, and whether it has ended and waits to be
    /// reaped: what [`Self::view`] gives of it, without the rest.
    pub(crate) fn threads_and_ended(&self, pid: u32) -> Option<(Arc<ThreadGroup>, bool)> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid)?;
        Some((Arc::clone(&entry.group), entry.status.is_some()))
    }
    /// How many descriptors thread `tid` of process `pid` has open: 0 for a
    /// zombie or a leader that ended before the other threads, none for a
    /// process that is not there.
    pub(crate) fn descriptors_of(&self, pid: u32, tid: u32) -> Option<u64> {
        let group = {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = entries.get(&pid)?;
            if entry.status.is_some() {
                return Some(0);
            }
            Arc::clone(&entry.group)
        };
        Some(group.open_descriptors(tid))
    }
    /// The group of process `pid`; none for a zombie.
    pub(crate) fn living_group(&self, pid: u32) -> Option<Arc<ThreadGroup>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid)?;
        entry.status.is_none().then(|| Arc::clone(&entry.group))
    }
    /// The parent of process `pid`, 0 for none.
    pub(crate) fn parent_of(&self, pid: u32) -> u32 {
        self.parent(pid)
    }
    /// The thread process `pid` is a child of (Linux's `real_parent`) and its
    /// process, 0 for none.
    pub(crate) fn maker_of(&self, pid: u32) -> (u32, u32) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&pid)
            .map_or((0, 0), |entry| (entry.maker, entry.parent))
    }
    fn parent(&self, pid: u32) -> u32 {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&pid)
            .map_or(0, |entry| entry.parent)
    }
    /// The token a wait for a child sleeps on ([`Self::changed`]'s field).
    pub(crate) fn changed(&self) -> &WaitToken {
        &self.changed
    }
    pub(crate) fn remove(&self, pid: u32) {
        self.release(
            &mut self.entries.lock().unwrap_or_else(PoisonError::into_inner),
            pid,
        );
    }
    pub(crate) fn proc_owners(&self) -> &crate::proc::Owners {
        &self.proc_owners
    }
    pub(crate) fn locks(&self) -> &crate::record_locks::Locks {
        &self.locks
    }
    pub(crate) fn fifos(&self) -> Arc<crate::fifo::Fifos> {
        Arc::clone(&self.fifos)
    }
    /// The soft limit of `resource` of process `pid`, or infinity for a
    /// process that is gone.
    pub(crate) fn soft_limit(&self, pid: u32, resource: usize) -> u64 {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&pid)
            .and_then(|entry| entry.limits().get(resource).copied())
            .map_or(u64::MAX, |(soft, _)| soft)
    }
    pub(crate) fn finish(&self, pid: u32, status: ExitStatus) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            if entry.group.active_threads() != 0 {
                return;
            }
            entry.status = Some(entry.group.status().unwrap_or(status));
        } else {
            return;
        }
        // A session leader's exit, as Linux's disassociate_ctty(1): the
        // foreground group of its pseudo-terminal gets SIGHUP, and the
        // session loses the terminal.
        if let Some(terminal) = entries
            .get(&pid)
            .filter(|entry| entry.sid == pid)
            .and_then(|entry| entry.terminal.clone())
        {
            self.disassociate(&mut entries, pid, &terminal, false);
        }
        // The init of a PID namespace (the first process is the emulator's):
        // when it exits, every other process the namespace numbers gets
        // SIGKILL from the kernel, and no process may join a nested one any
        // more, as in Linux's zap_pid_ns_processes.
        let space = entries.get(&pid).map(|entry| entry.space.clone());
        let zapped = space.filter(|space| space.init() == Some(pid));
        // After `reboot`, the init ends with its signal, as Linux's
        // zap_pid_ns_processes sets `group_exit_code`.
        if let Some(signal) = zapped.as_ref().and_then(|space| space.reboot())
            && let Some(entry) = entries.get_mut(&pid)
        {
            entry.status = Some(ExitStatus::Signaled(signal));
        }
        if let Some(space) = &zapped {
            if !space.is_first() {
                space.close();
            }
            let live: Vec<u32> = entries
                .iter()
                .filter(|&(&other, entry)| {
                    other != pid && entry.status.is_none() && entry.space.is_within(space)
                })
                .map(|(&other, _)| other)
                .collect();
            for other in live {
                let _ = Self::deliver(&mut entries, other, None, Self::from_kernel(9));
            }
        }
        // The children's threads that asked for it learn that the last of
        // this process's threads exited, from that thread.
        let last = entries.get(&pid).map(|p| {
            p.last_thread
                .clone()
                .map_or_else(|| p.group.task_ids(pid, pid), |(_, ids)| ids)
        });
        Self::send_death_signals(&entries, pid, &last.unwrap_or_default(), |_| true);
        // As Linux's forget_original_parent: the children go to the nearest
        // live ancestor that is a child subreaper, else to the first
        // process, with SIGCHLD as their exit signal, and one that has
        // already exited is reported to its new parent. Then, as
        // kill_orphaned_pgrp, a child's group this exit orphans is told.
        let reaper = Self::new_reaper(&entries, pid);
        // They go to the end of the reaper's list in their order.
        let mut orphans: Vec<(u64, u32)> = entries
            .iter()
            .filter(|(_, entry)| entry.parent == pid)
            .map(|(&orphan, entry)| (entry.arrived, orphan))
            .collect();
        orphans.sort_unstable();
        for (_, orphan) in orphans {
            let mut reaped = false;
            if let Some(reaper) = reaper {
                if let Some(entry) = entries.get_mut(&orphan) {
                    entry.parent = reaper;
                    entry.maker = reaper;
                    entry.arrived = arrival();
                    entry.exit_signal = signals::SIGCHLD;
                }
                // One still traced is its tracer's to wait for first.
                reaped = entries
                    .get(&orphan)
                    .is_some_and(|entry| entry.status.is_some())
                    && self.traces.tracer_of(orphan).is_none()
                    && Self::notify_parent(&mut entries, orphan, false);
            }
            // The exiting init of a nested PID namespace reaps a child that
            // has already exited itself, as zap_pid_ns_processes does.
            reaped |= zapped.as_ref().is_some_and(|space| !space.is_first())
                && entries
                    .get(&orphan)
                    .is_some_and(|entry| entry.status.is_some());
            // As reparent_leader, also for a zombie reaped just now.
            Self::hang_up_orphaned(&mut entries, orphan, pid);
            if reaped {
                self.release(&mut entries, orphan);
            }
        }
        Self::hang_up_orphaned(&mut entries, pid, pid);
        if let Some(space) = zapped.filter(|space| !space.is_first())
            && Self::populated(&entries, &space, pid)
        {
            if let Some(entry) = entries.get_mut(&pid) {
                entry.held = true;
            }
        } else if let Some(tracer) = entries
            .get(&pid)
            .and_then(|entry| self.traces.tracer_of(pid).filter(|&t| t != entry.parent))
        {
            // Its tracer hears of the exit first; its parent once the
            // tracer has waited for it or let it go (`EXIT_TRACE`).
            self.traced_exit(&entries, pid, tracer);
        } else if Self::notify_parent(&mut entries, pid, self.traces.tracer_of(pid).is_some()) {
            self.release(&mut entries, pid);
        }
        self.changed.notify();
    }
    /// The processes, by PID, with their thread groups, process groups
    /// and parents, and the CPU time of the children they reaped, for a
    /// tracer's wait.
    pub(crate) fn traced_groups(&self) -> BTreeMap<u32, (Arc<ThreadGroup>, u32, u32, u64)> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(&pid, entry)| {
                let traced = (
                    entry.group.clone(),
                    entry.pgid,
                    entry.parent,
                    entry.children_cpu,
                );
                (pid, traced)
            })
            .collect()
    }
    /// The process `pid`, traced by process `tracer` that is not its
    /// parent, has exited: its tracer is told (`do_notify_parent` with
    /// SIGCHLD) and is the one to wait for it first.
    fn traced_exit(&self, entries: &BTreeMap<u32, Entry>, pid: u32, tracer: u32) {
        let Some(entry) = entries.get(&pid) else {
            return;
        };
        let status = entry.status.unwrap_or(ExitStatus::Exited(0));
        self.traces.exited(pid, status, entry.dumped);
        if let Some(tracing) = entries.get(&tracer) {
            let (code, status) = match status {
                ExitStatus::Signaled(signal) if entry.dumped => (signals::CLD_DUMPED, signal),
                ExitStatus::Signaled(signal) => (signals::CLD_KILLED, signal),
                ExitStatus::Exited(code) => (signals::CLD_EXITED, code & 255),
                _ => (signals::CLD_EXITED, 0),
            };
            tracing.group.notify_child(
                code,
                signals::ChildSignal {
                    pid: tracing.space.number(pid),
                    uid: entry.group.task_ids(pid, pid).uid,
                    status,
                    cpu: entry.group.process_times(),
                },
                self.traces.tracer_task(pid).unwrap_or(tracer),
            );
        }
    }
    /// Process `pid`, whose exit its tracer held, is no longer traced:
    /// its parent learns of the exit now, and reaps it at once if it
    /// would have.
    pub(crate) fn exit_untraced(&self, pid: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries
            .get(&pid)
            .is_some_and(|entry| entry.status.is_some())
            && Self::notify_parent(&mut entries, pid, false)
        {
            self.release(&mut entries, pid);
        }
        drop(entries);
        self.changed.notify();
    }
    /// Process `pid`, traced by its parent, is no longer traced: if it has
    /// exited and would have been reaped at once but for that (`CLONE_AUTOREAP`,
    /// or a parent that ignores `SIGCHLD` or set `SA_NOCLDWAIT`), it is
    /// reaped now, as Linux's `__ptrace_detach` does.
    pub(crate) fn parent_untraced(&self, pid: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let reap = entries.get(&pid).is_some_and(|entry| {
            entry.status.is_some()
                && !entry.held
                && (entry.autoreap
                    || entries.get(&entry.parent).is_some_and(|parent| {
                        let (ignored, no_wait) = parent.group.child_exit_disposition();
                        ignored || no_wait
                    }))
        });
        if reap {
            self.release(&mut entries, pid);
        }
        drop(entries);
        self.changed.notify();
    }
    /// `SIGKILL` to the process of the tracee of trace `id`, for `PTRACE_KILL`
    /// from `sender` (with its real user ID), or from the kernel for
    /// `PTRACE_O_EXITKILL`: false if the trace has ended.
    pub(crate) fn kill_traced(
        &self,
        id: crate::ptrace::TraceId,
        sender: Option<(u32, u32)>,
    ) -> bool {
        let signal = match sender {
            Some((sender, uid)) => Self::from_process(9, sender, uid),
            None => Self::from_kernel(9),
        };
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pid) = self.traces.process_of(id) else {
            return false;
        };
        let _ = self.send(&mut entries, pid, None, signal);
        true
    }
    /// `SIGSTOP` from the kernel to the thread of `inbox` in `group`, just
    /// attached to, if it is there still, whichever number it has, and never
    /// to one that took its number ([`Self::exec_renumber`]).
    pub(crate) fn stop_attached(&self, group: &ThreadGroup, inbox: &Arc<SignalInbox>) {
        let _entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tid) = group.number_of(inbox) {
            let signal = signals::PendingSignal::thread(19, signals::SI_KERNEL);
            let _ = group.send_thread_signal(tid, signal);
        }
    }
    /// `SIGKILL` from the kernel to process `pid`, as Linux's
    /// `pidfs_file_release` sends it when a `CLONE_PIDFD_AUTOKILL` pidfd
    /// closes.
    pub(crate) fn kill_from_kernel(&self, pid: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = self.send(&mut entries, pid, None, Self::from_kernel(9));
    }
    /// `number` from the kernel (`SI_KERNEL`) to thread `tid` of process
    /// `pid`, as Linux's `send_sig` with `SEND_SIG_PRIV` sends it.
    pub(crate) fn signal_from_kernel(&self, pid: u32, tid: u32, number: i32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = self.send(&mut entries, pid, Some(tid), Self::from_kernel(number));
    }
    /// Whether a process other than `init` is in PID namespace `space` or
    /// one nested in it.
    fn populated(entries: &BTreeMap<u32, Entry>, space: &Namespace, init: u32) -> bool {
        entries
            .iter()
            .any(|(&other, entry)| other != init && entry.space.is_within(space))
    }
    /// Removes process `pid`, which is reaped, and forgets its numbers, as
    /// Linux's `release_task`. The init of a nested PID namespace that
    /// waited for it to be gone now tells its parent.
    fn release(&self, entries: &mut BTreeMap<u32, Entry>, pid: u32) {
        let Some(entry) = entries.remove(&pid) else {
            return;
        };
        entry.group.release_signals();
        entry.group.add_cpu_times(
            &mut self
                .reaped_times
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        {
            let mut counts = self
                .reaped_counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for used in entry.group.usages() {
                used.add_counts(&mut counts);
            }
        }
        self.keep_exit(pid, wait_code(entry.status, entry.dumped, &entry.group));
        // Its tasks are no longer traced (`__ptrace_unlink`), and the IDs of
        // its exited threads that their tracers held go too.
        let mut ids = self.traces.forget_process(pid);
        ids.extend([pid, entry.pgid, entry.sid]);
        self.free_unused(entries, &ids);
        let held: Vec<u32> = entries
            .iter()
            .filter(|&(&init, other)| {
                other.held
                    && entry.space.is_within(&other.space)
                    && !Self::populated(entries, &other.space, init)
            })
            .map(|(&init, _)| init)
            .collect();
        for init in held {
            if let Some(other) = entries.get_mut(&init) {
                other.held = false;
            }
            let traced = entries
                .get(&init)
                .is_some_and(|entry| self.traces.tracer_of(init) == Some(entry.parent));
            if Self::notify_parent(entries, init, traced) {
                self.release(entries, init);
            }
        }
    }
    /// As Linux's kill_orphaned_pgrp, after `exiting` has exited: if `pid`
    /// (`exiting` itself or one of its children) was in a group that `exiting`
    /// or its parent linked to its session, the exit orphans that group, and
    /// a member of it is stopped, every member gets SIGHUP and then SIGCONT
    /// from the kernel, so a stopped job does not stay stopped for good.
    fn hang_up_orphaned(entries: &mut BTreeMap<u32, Entry>, pid: u32, exiting: u32) {
        let Some(entry) = entries.get(&pid) else {
            return;
        };
        let (pgid, sid) = (entry.pgid, entry.sid);
        let link = if pid == exiting {
            entry.parent
        } else {
            exiting
        };
        let linked = entries
            .get(&link)
            .is_none_or(|parent| parent.pgid != pgid && parent.sid == sid);
        let ignored = (pid == exiting).then_some(pid);
        let members = || entries.iter().filter(move |(_, e)| e.pgid == pgid);
        let orphaned = members()
            .filter(|&(&member, e)| Some(member) != ignored && e.status.is_none())
            .all(|(_, e)| !Self::links_group(entries, e));
        let stopped = members().any(|(_, e)| e.status.is_none() && e.group.is_stopped());
        if !(linked && orphaned && stopped) {
            return;
        }
        // A zombie member would ignore them, as on Linux.
        let group: Vec<u32> = members()
            .filter(|(_, e)| e.status.is_none())
            .map(|(&member, _)| member)
            .collect();
        for number in [1, 18] {
            for &member in &group {
                let _ = Self::deliver(entries, member, None, Self::from_kernel(number));
            }
        }
    }
    /// Whether the parent of `entry` keeps its group from being orphaned
    /// (will_become_orphaned_pgrp): a live process in another group of the
    /// same session. The first process's parent is outside the emulator and
    /// counts as one, as the shell that started it would; an exited parent,
    /// which only the first process can be, does not.
    fn links_group(entries: &BTreeMap<u32, Entry>, entry: &Entry) -> bool {
        entries.get(&entry.parent).is_none_or(|parent| {
            parent.status.is_none() && parent.pgid != entry.pgid && parent.sid == entry.sid
        })
    }
    /// Who adopts the children of `pid`: the nearest ancestor that set
    /// PR_SET_CHILD_SUBREAPER and has not exited, else the first process,
    /// which acts as the init of a PID namespace. None when that is `pid`
    /// itself or has exited.
    fn new_reaper(entries: &BTreeMap<u32, Entry>, pid: u32) -> Option<u32> {
        let space = &entries.get(&pid)?.space;
        let mut ancestor = entries.get(&pid)?.parent;
        // As find_new_reaper, only within the PID namespace.
        while let Some(entry) = entries.get(&ancestor)
            && Arc::ptr_eq(&entry.space, space)
        {
            if entry.subreaper && entry.status.is_none() {
                return Some(ancestor);
            }
            ancestor = entry.parent;
        }
        // The init of a nested namespace takes them even once it has
        // exited, and reaps them, as zap_pid_ns_processes does.
        let init = space.init().filter(|&init| init != pid)?;
        entries
            .get(&init)
            .filter(|entry| !space.is_first() || entry.status.is_none())
            .map(|_| init)
    }
    /// Tells the parent of `pid`, which has exited, as Linux's
    /// do_notify_parent: by the signal its `clone` named (none for 0), but by
    /// SIGCHLD if the parent has run another program since. A child that
    /// sends SIGCHLD to a parent that ignores it or set SA_NOCLDWAIT is to be
    /// reaped at once (true), and with SIGCHLD ignored the parent gets no
    /// signal. A child made with `CLONE_AUTOREAP` is also reaped at once and
    /// sends no signal. One `traced` is neither: its tracer waits for it.
    /// SIGCONT as the exit signal continues a stopped parent, whose own
    /// parent sees that.
    /// A child reaped this way does not add its CPU time to the parent's
    /// children's, as in Linux, where only a wait adds it.
    fn notify_parent(entries: &mut BTreeMap<u32, Entry>, pid: u32, traced: bool) -> bool {
        let Some(entry) = entries.get(&pid) else {
            return false;
        };
        let Some(status) = entry.status else {
            return false;
        };
        let Some(parent) = entries.get(&entry.parent) else {
            // CLONE_PARENT made it from the first process, or from a process
            // made that way: its parent is outside, and no one here can wait
            // for it.
            let first = entry.space.is_first() && entry.space.init() == Some(pid);
            return entry.parent == 0 && !first;
        };
        // The exited init of a nested PID namespace reaps its children.
        if parent.status.is_some()
            && !parent.space.is_first()
            && parent.space.init() == Some(entry.parent)
        {
            return true;
        }
        let (ignored, no_wait) = parent.group.child_exit_disposition();
        let number = if entry.parent_execs == parent.execs {
            entry.exit_signal
        } else {
            signals::SIGCHLD
        };
        let reap = !traced && number == signals::SIGCHLD && (ignored || no_wait);
        // CLONE_AUTOREAP: reaped at once, with no signal, whatever the
        // parent does with SIGCHLD; the parent's waits still wake.
        let autoreap = !traced && entry.autoreap;
        let (reap, ignored) = (reap || autoreap, ignored || autoreap);
        let (code, status) = match status {
            ExitStatus::Signaled(signal) if entry.dumped => (signals::CLD_DUMPED, signal),
            ExitStatus::Signaled(signal) => (signals::CLD_KILLED, signal),
            ExitStatus::Exited(code) => (signals::CLD_EXITED, code & 255),
            _ => (signals::CLD_EXITED, 0),
        };
        if !(reap && ignored) {
            let continues =
                number == SIGCONT && parent.status.is_none() && parent.group.is_stopped();
            let cpu = entry.group.process_times();
            parent.group.notify_exit(
                number,
                code,
                signals::ChildSignal {
                    pid: parent.space.number(pid),
                    uid: entry.group.task_ids(pid, pid).uid,
                    status,
                    cpu,
                },
                entry.maker,
            );
            if continues {
                let parent = entry.parent;
                Self::report_continue(entries, parent);
            }
        }
        reap
    }
    pub fn active_threads(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|entry| entry.group.active_threads())
            .sum()
    }
    pub fn stop_all(&self, status: ExitStatus) {
        for entry in self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            entry.group.stop(status);
        }
    }
    /// The first child of `parent` that `wanted` selects and that has an
    /// event `wait` asks for, as Linux's `do_wait` looks: an exit (removing
    /// the child), else an unreported stop, else an unreported continue.
    /// It looks through the children of the waiting thread `tid` first, in
    /// the order they came to it, then those of each other thread after it
    /// (`while_each_thread`), or with `only_thread` (`__WNOTHREAD`) those of
    /// `tid` alone; a child whose maker has ended is the first live
    /// thread's, as in [`Self::children_of_thread`]. With `keep` (WNOWAIT) nothing is consumed.
    /// `wait.signals` narrows the children to those whose exit sends such a
    /// signal, but for one the waiter traces.
    /// `ECHILD` when no child can be waited for: as in `do_wait`, an exited
    /// child counts only with WEXITED or WCONTINUED. The child is given as
    /// the waiter's PID namespace `space` numbers it.
    pub(crate) fn reap(
        &self,
        (parent, tid, only_thread): (u32, u32, bool),
        space: &Namespace,
        wanted: Wanted,
        wait: WaitFor,
    ) -> Result<Option<(u32, ChildEvent, crate::syscalls::ResourceUsage, u32)>, Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        // Each thread's place in the walk, from the waiting thread on.
        let live: Vec<u32> = entries.get(&parent).map_or_else(Vec::new, |p| {
            p.group.threads().iter().map(|&(t, _)| t).collect()
        });
        let start = live.iter().position(|&t| t == tid).unwrap_or(0);
        let place = |maker: u32| {
            let owner = live.iter().position(|&t| t == maker).unwrap_or(0);
            (owner + live.len() - start) % live.len().max(1)
        };
        let matching = |pid: u32, entry: &Entry| {
            entry.parent == parent
                && (!only_thread || place(entry.maker) == 0)
                && match wanted {
                    Wanted::Any => true,
                    Wanted::Pid(wanted) => pid == wanted,
                    Wanted::Pgid(pgid) => entry.pgid == pgid,
                }
                // One the waiter traces is taken whatever its exit sends.
                && (wait.signals.take(entry.exit_signal)
                    || self.traces.tracer_of(pid) == Some(parent))
        };
        if !entries.iter().any(|(&pid, entry)| {
            matching(pid, entry) && (entry.status.is_none() || wait.exits || wait.continues)
        }) {
            return Err(Errno(10));
        }
        let mut order: Vec<(usize, u64, u32)> = entries
            .iter()
            .filter(|&(&pid, entry)| matching(pid, entry))
            .map(|(&pid, entry)| (place(entry.maker), entry.arrived, pid))
            .collect();
        order.sort_unstable();
        let ready = order.into_iter().find_map(|(_, _, pid)| {
            let entry = entries.get(&pid)?;
            // A held init has not finished exiting yet, nor has a process
            // whose exit waits for its tracer (`EXIT_TRACE`).
            if entry.held || entry.status.is_some() && self.traces.holds_exit(pid, parent) {
                return None;
            }
            // The parent that traces its child sees its ptrace stops, not
            // its group stops ([`Self::reap_traced`]).
            let traced = self.traces.tracer_of(pid) == Some(parent);
            let event = match entry.status {
                Some(ExitStatus::Signaled(signal)) if entry.dumped => {
                    wait.exits.then_some(ChildEvent::Dumped(signal))
                }
                Some(status) => wait.exits.then_some(ChildEvent::Exited(status)),
                None => match entry.stop_report {
                    Some(signal) if wait.stops && !traced => Some(ChildEvent::Stopped(signal)),
                    _ => (wait.continues && entry.continue_report).then_some(ChildEvent::Continued),
                },
            }?;
            // What `getrusage(RUSAGE_BOTH)` gives of the child: its CPU time
            // and its children's, the largest peak among them, and their
            // minor faults and voluntary context switches.
            let usage = crate::syscalls::ResourceUsage {
                cpu: entry.group.waited_times(entry.children_cpu),
                peak: entry.group.waited_peak(),
                faults: entry.group.waited_faults(),
                switches: entry.group.waited_switches(),
            };
            Some((pid, event, usage, entry.group.task_ids(pid, pid).uid))
        });
        let number = ready.map(|(pid, ..)| space.number(pid));
        if let Some((pid, event, usage, _)) = ready
            && !wait.keep
        {
            match event {
                // A reaped child's CPU time, faults and switches join its
                // parent's children's, and its peak (its own or its
                // children's) is kept as theirs if it is the largest. So do
                // its read and write counts join its parent's process's.
                ChildEvent::Exited(_) | ChildEvent::Dumped(_) => {
                    let io = entries.get(&pid).map(|child| child.group.io(None));
                    self.release(&mut entries, pid);
                    if let Some(parent) = entries.get_mut(&parent) {
                        parent.children_cpu = parent.children_cpu.saturating_add(usage.cpu.total);
                        parent.group.reaped_system(usage.cpu.system);
                        parent.group.reaped_peak(usage.peak);
                        parent.group.reaped_faults(usage.faults);
                        parent.group.reaped_switches(usage.switches);
                        if let Some(io) = io {
                            parent.group.others_io(io);
                        }
                    }
                }
                ChildEvent::Stopped(_) => {
                    if let Some(entry) = entries.get_mut(&pid) {
                        entry.stop_report = None;
                    }
                }
                ChildEvent::Continued => {
                    if let Some(entry) = entries.get_mut(&pid) {
                        entry.continue_report = false;
                    }
                }
                ChildEvent::Trapped(_) => {}
            }
        }
        Ok(ready
            .zip(number)
            .map(|((_, event, usage, uid), number)| (number, event, usage, uid)))
    }
    /// Runs `f` with the table locked, as [`Self::job_stop`] holds it.
    pub(crate) fn locked<T>(&self, f: impl FnOnce() -> T) -> T {
        let _entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        f()
    }
    /// Stops `group` (process `pid`) on `signal`, sent at discard generation
    /// `born`. A new group stop is recorded for the parent's wait, and the
    /// parent gets SIGCHLD unless it ignores it or asked for SA_NOCLDSTOP.
    /// Under the table's lock, so a SIGCONT another process or a thread of
    /// this one sends comes wholly before or after it. A stop signal that a
    /// SIGCONT took away after it was sent starts no stop, though a thread had
    /// taken it, and false is returned.
    pub(crate) fn job_stop(&self, pid: u32, group: &ThreadGroup, signal: i32, born: u64) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if group.discarded_since(signal, born) {
            return false;
        }
        if !group.job_stop() {
            return true;
        }
        group.set_stop_signal(signal);
        let Some(entry) = entries.get_mut(&pid) else {
            return true;
        };
        entry.stop_report = Some(signal);
        entry.continue_report = false;
        self.changed.notify();
        let (parent, maker) = (entry.parent, entry.maker);
        // A parent that traces the process hears of its stops as a tracer
        // only (`ptrace_stop` tells the real parent only when reparented).
        if self.traces.tracer_of(pid) == Some(parent) {
            return true;
        }
        let child = signals::ChildSignal {
            pid,
            uid: group.task_ids(pid, pid).uid,
            status: signal,
            cpu: group.process_times(),
        };
        if let Some(parent) = entries.get(&parent)
            && parent.group.wants_stop_notices()
        {
            let pid = parent.space.number(pid);
            parent.group.notify_child(
                signals::CLD_STOPPED,
                signals::ChildSignal { pid, ..child },
                maker,
            );
        }
        true
    }
    /// Whether a live process other than `pid` runs in `space` (`CLONE_VM`
    /// without `CLONE_THREAD`), as Linux's `current_is_single_threaded`
    /// looks for one.
    pub(crate) fn shares_memory(&self, pid: u32, space: &AddressSpace) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.iter().any(|(&other, entry)| {
            other != pid && entry.status.is_none() && entry.group.uses_memory(space)
        })
    }
    /// `SIGKILL` from the kernel to every live process other than `pid` that
    /// runs in `space` ([`Self::shares_memory`]).
    pub(crate) fn kill_sharers(&self, pid: u32, space: &AddressSpace) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let sharers: Vec<u32> = entries
            .iter()
            .filter(|&(&other, entry)| {
                other != pid && entry.status.is_none() && entry.group.uses_memory(space)
            })
            .map(|(&other, _)| other)
            .collect();
        for &other in &sharers {
            let _ = Self::deliver(&mut entries, other, None, Self::from_kernel(9));
        }
        drop(entries);
        if !sharers.is_empty() {
            self.changed.notify();
        }
    }
    /// The bandwidth every live deadline thread takes, but `except`'s, a
    /// thread of a group.
    pub(crate) fn deadline_bandwidth(&self, except: Option<(&Arc<ThreadGroup>, u32)>) -> u64 {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .values()
            .filter(|entry| entry.status.is_none())
            .map(|entry| {
                let except = except.filter(|(group, _)| Arc::ptr_eq(&entry.group, group));
                entry.group.deadline_bandwidth(except.map(|(_, tid)| tid))
            })
            .sum()
    }
    /// [`Self::deadline_bandwidth`] with what the tasks that left still take
    /// now. The caller holds [`crate::sysctl::Machine::rt_share`].
    pub(crate) fn deadline_taken(
        &self,
        host: &dyn paludarium_host::Host,
        except: Option<(&Arc<ThreadGroup>, u32)>,
    ) -> i64 {
        let now = host.clock(ClockId::Monotonic).unwrap_or(0);
        self.deadline_bandwidth(except) as i64 + self.sysctls.dl_left().taken(now)
    }
    /// Counts only the deadline tasks there are, as a read or a write of
    /// the two files does ([`scheduling::Left::recount`]).
    pub(crate) fn recount_deadline(&self, host: &dyn paludarium_host::Host) {
        let now = host.clock(ClockId::Monotonic).unwrap_or(0);
        self.sysctls.dl_left().recount(now);
    }
    /// The thread group of the live thread named by its ID, in any process,
    /// as `find_task_by_vpid` finds it.
    pub(crate) fn group_of(&self, named: u32) -> Option<Arc<ThreadGroup>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|&(&key, entry)| {
                entry.status.is_none() && (key == named || entry.group.has_member(named))
            })
            .map(|(_, entry)| Arc::clone(&entry.group))
    }
    /// What another thread named by its ID looks like to the thread acting
    /// on it, as `kill` finds it.
    pub(crate) fn task_ids(&self, named: u32) -> Option<TaskIds> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let (&pid, entry) = entries.iter().find(|&(&key, entry)| {
            key == named || (entry.status.is_none() && entry.group.has_member(named))
        })?;
        Some(entry.group.task_ids(pid, named))
    }
    /// The RLIMIT_CORE soft limit of `pid` when a fatal signal may dump its
    /// core: the process is dumpable and the limit is at least one page.
    /// One that `fs.suid_dumpable` 2 left dumpable as root dumps only to an
    /// absolute path or a pipe, which the `core_pattern` here (`core`)
    /// never is, so it writes none either (`coredump_force_suid_safe`).
    pub(crate) fn core_limit(&self, pid: u32) -> Option<u64> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid)?;
        let limit = entry.limits[4].0;
        (entry.dumpable.get().user() && limit >= crate::coredump::MIN_LIMIT).then_some(limit)
    }
    /// Who `pid` is, for its core, whose leader has the IDs `leader`.
    pub(crate) fn core_identity(
        &self,
        pid: u32,
        leader: crate::credentials::TaskIds,
        cpu: crate::CpuTime,
        start_stack: u64,
        auxv: Vec<u8>,
    ) -> Option<crate::coredump::Identity> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&pid)?;
        Some(crate::coredump::Identity {
            pid,
            ppid: entry.parent,
            pgrp: entry.pgid,
            sid: entry.sid,
            // As its own user namespace shows them (`fill_psinfo`).
            uid: leader.user.shown(crate::users::Ids::User, leader.uid),
            gid: leader.user.shown(crate::users::Ids::Group, leader.gid),
            cpu,
            children_cpu: entry.group.children_times(entry.children_cpu),
            start_stack,
            auxv,
            space: entry.space.clone(),
        })
    }
    pub(crate) fn set_dumped(&self, pid: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&pid) {
            entry.dumped = true;
        }
    }
    /// Task `tid`'s numbers in each PID namespace from `from` down to its
    /// own (Linux's `pid->numbers`), 0 alone for a task outside `from`,
    /// while it is there, a zombie's too; none once it is reaped
    /// (`pid_has_task`).
    fn pid_numbers(&self, tid: u32, from: &Namespace) -> Option<Vec<u32>> {
        let own = {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let pid = process_of(&entries, tid)?;
            Arc::clone(&entries.get(&pid)?.space)
        };
        if !own.is_within(from) {
            return Some(vec![0]);
        }
        let levels = own.levels().into_iter();
        Some(
            levels
                .skip_while(|level| !std::ptr::eq(*level, from))
                .map(|level| level.number(tid))
                .collect(),
        )
    }
    fn serials(&self) -> std::sync::MutexGuard<'_, Serials> {
        self.serials.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The last number PID namespace `space` handed out in turn, which
    /// `kernel.ns_last_pid` shows (`idr_get_cursor` less 1): the last ID for
    /// the first namespace.
    pub(crate) fn last_pid(&self, space: &Namespace) -> u32 {
        space
            .last_number()
            .unwrap_or_else(|| self.serials().last_id)
    }
    /// Sets the last number PID namespace `space` handed out in turn, so
    /// that the next one handed out in turn is the first free one after it
    /// (`kernel.ns_last_pid`'s `idr_set_cursor`).
    pub(crate) fn set_last_pid(&self, space: &Namespace, number: u32) {
        if space.is_first() {
            self.serials().last_id = number;
        } else {
            space.set_last_number(number);
        }
    }
    /// The handing out of task ID `id` that is in use, to keep for the task,
    /// group or session it names; serial 0, which [`Self::refers`] never
    /// takes, when the ID is free.
    pub(crate) fn task_ref(&self, id: u32) -> TaskRef {
        let serial = self.serials().by_id.get(&id).copied().unwrap_or(0);
        TaskRef { id, serial }
    }
    /// [`Self::task_ref`] with its numbers, to show what it names once that
    /// is gone.
    pub(crate) fn kept_task(&self, id: u32) -> KeptTask {
        let serials = self.serials();
        KeptTask {
            task: TaskRef {
                id,
                serial: serials.by_id.get(&id).copied().unwrap_or(0),
            },
            numbers: serials
                .spaces
                .get(&id)
                .map_or_else(Default::default, |space| space.keep(id)),
        }
    }
    /// The machine, to name tasks with where it is not at hand.
    pub(crate) fn machine_ref(self: &Arc<Self>) -> MachineRef {
        MachineRef(Arc::downgrade(self))
    }
    /// Task `id`'s number in the PID namespace of its process and in each
    /// one that is in (Linux's `struct pid` numbers), which stay after it is
    /// reaped; none for an ID no live task has.
    pub(crate) fn kept_pid(&self, id: u32) -> crate::namespaces::KeptPid {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        process_of(&entries, id)
            .and_then(|pid| entries.get(&pid))
            .map_or_else(Default::default, |entry| entry.space.keep(id))
    }
    /// Hands out ID `id` to a thread a test makes by itself.
    #[cfg(test)]
    pub(crate) fn hand_out(&self, id: u32) {
        self.serials().bind(id);
    }
    /// The task whose ID is in use from the handing out of serial `serial`
    /// ([`PidFd::inode`]).
    pub(crate) fn task_of_serial(&self, serial: u64) -> Option<TaskRef> {
        let id = self.serials().id_of(serial)?;
        Some(TaskRef { id, serial })
    }
    /// Whether `task`'s ID is still in use from that handing out.
    pub(crate) fn refers(&self, task: TaskRef) -> bool {
        self.refers_to_all([task, task])
    }
    /// Whether both of `tasks` do ([`Self::refers`]), a thread and its process
    /// or one task twice.
    pub(crate) fn refers_to_all(&self, tasks: [TaskRef; 2]) -> bool {
        let serials = self.serials();
        let there =
            |task: TaskRef| task.serial != 0 && serials.by_id.get(&task.id) == Some(&task.serial);
        there(tasks[0]) && (tasks[0] == tasks[1] || there(tasks[1]))
    }
    /// Whether `process` and `thread`, which is it or one of its threads, are
    /// tasks still, a zombie too: of a reaped one, whose ID a group or a
    /// session may have still ([`Self::refers`]), a file in `/proc` finds
    /// none (`get_pid_task`).
    pub(crate) fn has_tasks(&self, [process, thread]: [TaskRef; 2]) -> bool {
        if !self.refers_to_all([process, thread]) {
            return false;
        }
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let there = |id| process_of(&entries, id).is_some() || self.traces.holds_thread_exit(id);
        there(process.id)
            && (process == thread
                || entries
                    .get(&process.id)
                    .is_some_and(|entry| entry.group.has_member(thread.id))
                || there(thread.id))
    }
    /// What pidfs keeps of `task` for its pidfds (Linux's `pid->attr`),
    /// shared by them all: made with the first and kept while the ID is in
    /// use, in the PID namespace of the process `task` is or is in, if it
    /// is there. A stale pidfd of a task
    /// already reaped shares the one its pidfds had, with the exit it kept;
    /// with none, or for serial 0, it gets one of its own, with no namespace
    /// and no exit, as the ID may name another task now.
    pub(crate) fn pid_attr(&self, task: TaskRef) -> Arc<PidAttr> {
        if task.serial == 0 {
            return PidAttr::new(None);
        }
        let space = {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            process_of(&entries, task.id)
                .and_then(|pid| entries.get(&pid))
                .map(|entry| Arc::clone(&entry.space))
        };
        self.attr_in(task, space)
    }
    /// [`Self::pid_attr`] of `task`, which PID namespace `space` numbers and
    /// which is there, as Linux's `pidfs_register_pid`: for a caller that
    /// holds a lock, as it does not look at the processes.
    pub(crate) fn register(&self, task: TaskRef, space: Arc<Namespace>) -> Arc<PidAttr> {
        self.attr_in(task, Some(space))
    }
    fn attr_in(&self, task: TaskRef, space: Option<Arc<Namespace>>) -> Arc<PidAttr> {
        let mut attrs = self
            .pid_attrs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(attr) = attrs.get(&task.serial).and_then(std::sync::Weak::upgrade) {
            return attr;
        }
        let attr = {
            let mut serials = self.serials();
            // Asked after the namespace was read: the ID still being
            // `task`'s now means it was then too, as a serial is never
            // handed out again.
            if task.serial == 0 || serials.by_id.get(&task.id) != Some(&task.serial) {
                return PidAttr::new(None);
            }
            let attr = PidAttr::new(space);
            serials.attrs.insert(task.serial, Arc::clone(&attr));
            attr
        };
        attrs.retain(|_, attr| attr.strong_count() > 0);
        attrs.insert(task.serial, Arc::downgrade(&attr));
        attr
    }
    /// Whether `task`'s ID is in use from that handing out and has what
    /// pidfs keeps of it ([`Self::pid_attr`]), as Linux's
    /// `pidfs_ino_get_pid` asks of `pid->attr`.
    fn registered(&self, task: TaskRef) -> bool {
        self.serials().attrs.contains_key(&task.serial)
    }
    /// Keeps the wait status `code` of task `id`, which is reaped, for the
    /// pidfds of it and the credentials of AF_UNIX sockets there are, as
    /// Linux's `pidfs_exit` does in `release_task`; with none, nothing
    /// keeps it.
    fn keep_exit(&self, id: u32, code: i32) {
        let Some(serial) = self.serials().by_id.get(&id).copied() else {
            return;
        };
        let attrs = self
            .pid_attrs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(attr) = attrs.get(&serial).and_then(std::sync::Weak::upgrade) {
            let _ = attr.exit.set(code);
        }
    }
    /// Frees those of `ids` that nothing has as its own ID, its group's or
    /// its session's any longer, nor a tracer as an exit it has not waited
    /// for.
    fn free_unused(&self, entries: &BTreeMap<u32, Entry>, ids: &[u32]) {
        let unused: Vec<u32> = ids
            .iter()
            .copied()
            .filter(|&id| {
                id != 0
                    && !entries.contains_key(&id)
                    && !entries.values().any(|entry| {
                        entry.pgid == id || entry.sid == id || entry.group.has_member(id)
                    })
                    && !self.traces.holds_thread_exit(id)
            })
            .collect();
        self.free(&unused);
    }
    /// Frees `ids`, which nothing uses any longer (Linux's `free_pid`): each
    /// may be handed out again, and its numbers in the nested PID
    /// namespaces it was in go.
    fn free(&self, ids: &[u32]) {
        // Its numbers go before the serials are let go of, so that no
        // `allocate` or `set_tid` hands the ID out again while they are
        // still there.
        let mut serials = self.serials();
        let (mut kept, mut gone) = (Vec::new(), Vec::new());
        for &id in ids {
            if let Some(serial) = serials.by_id.remove(&id) {
                gone.push(TaskRef { id, serial });
                kept.extend(serials.attrs.remove(&serial));
            }
            if let Some(space) = serials.spaces.remove(&id) {
                space.leave(id);
            }
        }
        // What pidfs kept goes after the lock, as its namespace may end.
        drop(serials);
        drop(kept);
        self.proc_owners.forget(&gone);
    }
    /// Frees the ID of thread `tid`, which a tracer held as an exit it had
    /// not waited for, once it lets it go, unless it is a process's.
    pub(crate) fn free_traced(&self, tid: u32) {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.free_unused(&entries, &[tid]);
    }
    /// Frees the ID of thread `tid`, which the host could not start.
    pub(crate) fn free_abandoned(&self, tid: u32) {
        self.free(&[tid]);
    }
    /// Gives back task ID `id`, handed out for a task that its maker then
    /// failed to make, as Linux's `free_pid` on a failing `copy_process`:
    /// it was not made, and its number may be handed out again, though the
    /// cursor that picks the next one stays past it.
    pub(crate) fn abandon(&self, id: u32) {
        {
            let mut serials = self.serials();
            serials.made = serials.made.wrapping_sub(1);
        }
        self.free(&[id]);
    }
    /// The process of task `tid`: a process (a zombie too) or a live thread
    /// of one; `None` once it is gone.
    pub(crate) fn process_of_task(&self, tid: u32) -> Option<u32> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        process_of(&entries, tid)
    }
    /// Whether thread `tid`, of any process, runs in `space`: `None` when
    /// no thread has that ID or it has begun to exit
    /// ([`ThreadGroup::lives`]), a zombie's included, as a
    /// priority-inheritance futex looks for its owner (Linux's
    /// `attach_to_pi_owner`).
    pub(crate) fn live_thread_in(&self, tid: u32, space: &AddressSpace) -> Option<bool> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .values()
            .find(|entry| entry.status.is_none() && entry.group.lives(tid))
            .map(|entry| entry.group.uses_memory(space))
    }
    /// Whether task `tid` has exited, as a pidfd sees it: a process as
    /// a zombie, until it is reaped, a thread that does not lead its process
    /// never, as it is gone (`None`) once it exits, which Linux's `release_task` does
    /// at once for an untraced one.
    fn task_exited(&self, tid: u32) -> Option<bool> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        match entries.get(&tid) {
            Some(entry) => Some(entry.status.is_some()),
            None => process_of(&entries, tid).map(|_| false),
        }
    }
    /// Whether `process_mrelease` finds the memory of process `pid` on its
    /// way to be freed, as Linux's `task_will_free_mem` does: it is dying
    /// ([`ThreadGroup::will_free_memory`]), and so is every other live
    /// process that runs in its memory. `None` once it has exited, as a
    /// zombie keeps no memory for Linux's `find_lock_task_mm` to find, or
    /// is reaped (or never was). The groups are asked once the entries are
    /// unlocked: they lock their core dump, which a thread that ends holds
    /// as it looks up its parent here.
    fn will_free_memory(&self, pid: u32) -> Option<bool> {
        let (group, others) = {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let live = |entry: &&Entry| entry.status.is_none();
            let group = Arc::clone(&entries.get(&pid).filter(live)?.group);
            let others: Vec<_> = entries
                .iter()
                .filter(|&(&other, _)| other != pid)
                .map(|(_, entry)| entry)
                .filter(live)
                .map(|entry| Arc::clone(&entry.group))
                .collect();
            (group, others)
        };
        if !group.will_free_memory() {
            return Some(false);
        }
        let spaces = group.memory_identities();
        Some(others.iter().all(|other| {
            !other
                .memory_identities()
                .iter()
                .any(|space| spaces.contains(space))
                || other.will_free_memory()
        }))
    }
    /// What `pidfd_open` finds at `pid`: a process (`Ok`), a thread of one
    /// (`ENOENT`) or nothing (`ESRCH`).
    fn pidfd_target(&self, pid: u32) -> Result<(), Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.contains_key(&pid) {
            Ok(())
        } else if entries.values().any(|entry| entry.group.has_member(pid)) {
            Err(Errno::ENOENT)
        } else {
            Err(Errno(3))
        }
    }
    /// `kill(target, number)` from `caller`, in PID namespace `space`, as
    /// Linux's kill_something_info: a positive target is that process (or
    /// the process of that thread), 0 the caller's process group, -1 every
    /// process the namespace numbers but its init and the caller, and any
    /// other negative target the group `-target`, the IDs as the namespace
    /// numbers them. Zombies count until they are reaped. With no process
    /// to send to it is `ESRCH`, even for an invalid signal; otherwise a
    /// group succeeds if any member took the signal, and -1 reports the
    /// last error.
    fn kill(
        &self,
        caller: u32,
        space: &Namespace,
        sender: TaskIds,
        target: i32,
        number: i32,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        // The processes, with the thread each is named by, whose credentials
        // decide: Linux signals a thread group through the task it finds.
        let pids: Vec<(u32, u32)> = match target {
            // A thread's ID names its process, as Linux finds the task and
            // signals its thread group.
            pid if pid > 0 => {
                let pid = Kernel::named(space, pid.cast_unsigned());
                entries
                    .iter()
                    .find(|&(&key, entry)| {
                        key == pid || (entry.status.is_none() && entry.group.has_member(pid))
                    })
                    .map(|(&key, _)| (key, pid))
                    .into_iter()
                    .collect()
            }
            -1 => entries
                .iter()
                .filter(|&(&pid, entry)| {
                    pid != caller && entry.space.is_within(space) && space.number(pid) > 1
                })
                .map(|(&pid, _)| (pid, pid))
                .collect(),
            i32::MIN => Vec::new(),
            group => {
                let pgid = if group == 0 {
                    entries.get(&caller).ok_or(Errno(3))?.pgid
                } else {
                    Kernel::named(space, group.unsigned_abs())
                };
                entries
                    .iter()
                    .filter(|(_, entry)| entry.pgid == pgid)
                    .map(|(&pid, _)| (pid, pid))
                    .collect()
            }
        };
        if pids.is_empty() {
            return Err(Errno(3));
        }
        let signal = Self::from_process(number, caller, sender.uid);
        let (mut last, mut delivered) = (Ok(()), false);
        for (pid, named) in pids {
            let result = Self::check_kill(&entries, caller, &sender, pid, named, number)
                .and_then(|()| self.send_named(&mut entries, (pid, named), None, signal.clone()));
            delivered |= result.is_ok();
            // -1 does not report a process it may not signal, so with only
            // those it succeeds, as Linux's `kill_something_info`.
            if target != -1 || result != Err(Errno::EPERM) {
                last = result;
            }
        }
        if delivered && target != -1 {
            Ok(())
        } else {
            last
        }
    }
    /// Linux's `check_kill_permission` of `number` from a thread of `caller`
    /// to process `pid` through its thread `named`: an invalid signal is
    /// `EINVAL` before any permission is looked at, its own process may
    /// always be signalled, and SIGCONT may also be sent within the session.
    /// Then a Landlock domain that scopes signals keeps the sender from a
    /// thread outside it (`hook_task_kill`, `EPERM`).
    fn check_kill(
        entries: &BTreeMap<u32, Entry>,
        caller: u32,
        sender: &TaskIds,
        pid: u32,
        named: u32,
        number: i32,
    ) -> Result<(), Errno> {
        if !(0..=64).contains(&number) {
            return Err(Errno::EINVAL);
        }
        if pid == caller {
            return Ok(());
        }
        let entry = entries.get(&pid).ok_or(Errno(3))?;
        let session = entries.get(&caller).map(|c| c.sid);
        let target = entry.group.task_ids(pid, named);
        if (sender.may_signal(&target) || (number == SIGCONT && session == Some(entry.sid)))
            && !crate::landlock::scoped(
                &sender.landlock,
                &target.landlock,
                crate::landlock::SCOPE_SIGNAL,
            )
        {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }
    /// The processes (and, for a thread owner, the thread) `owner` names:
    /// a thread, a process (or the process of one of its threads), or a
    /// process group.
    fn owned_by(entries: &BTreeMap<u32, Entry>, owner: &FileOwner) -> Vec<(u32, Option<u32>)> {
        let id = owner.id;
        entries
            .iter()
            .filter_map(|(&pid, entry)| {
                let member = entry.status.is_none() && entry.group.has_member(id);
                match owner.kind {
                    OwnerKind::Thread => member.then_some((pid, Some(id))),
                    OwnerKind::Process => (pid == id || member).then_some((pid, None)),
                    OwnerKind::Group => (entry.pgid == id).then_some((pid, None)),
                }
            })
            .collect()
    }
    /// Whether anything is there in the role `owner` names it in: a thread,
    /// a process or a member of a group (Linux's `pid_task`).
    pub(crate) fn owner_present(&self, owner: &FileOwner) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.refers(owner.task) && !Self::owned_by(&entries, owner).is_empty()
    }
    /// Whether `owner`'s ID is in use, as Linux's `f_setown` and
    /// `SCM_CREDENTIALS` find it with `find_vpid` (ESRCH otherwise): a
    /// thread, or a process, group or session, whatever kind of owner it is.
    pub(crate) fn owner_exists(&self, owner: &FileOwner) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let id = owner.id;
        !Self::owned_by(&entries, owner).is_empty()
            || entries
                .iter()
                .any(|(&pid, entry)| pid == id || entry.pgid == id || entry.sid == id)
    }
    /// Sends `signal` to each process (or thread) `owner` names that the
    /// one who named the owner may reach ([`crate::fasync::Setter`]), as
    /// the IDs of the thread it goes to, a process's first one, stand.
    fn send_owner(&self, owner: &FileOwner, signal: signals::PendingSignal) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        // What it named is gone once the ID is free (Linux's `pid_task` of
        // the owner's `struct pid`), even handed out again.
        if !self.refers(owner.task) {
            return;
        }
        for (pid, thread) in Self::owned_by(&entries, owner) {
            let reached = entries.get(&pid).is_some_and(|entry| {
                let target = entry.group.task_ids(pid, thread.unwrap_or(pid));
                owner.setter.reaches(self.task_ref(pid), &target)
            });
            // At the limit the kernel's own SIGIO comes in place of the
            // signal `F_SETSIG` asked for.
            if reached
                && self
                    .send(&mut entries, pid, thread, signal.clone())
                    .is_err_and(|e| e == Errno::EAGAIN)
            {
                let _ = self.send(&mut entries, pid, thread, Self::from_kernel(29));
            }
        }
    }
    /// Sends SIGURG from the kernel to `owner`, as a socket's out-of-band
    /// byte does.
    pub(crate) fn send_urgent(&self, owner: &FileOwner) {
        self.send_owner(owner, Self::from_kernel(23));
    }
    /// Sends `owner` the signal of an `O_ASYNC` file, registered through
    /// descriptor `fd`, as Linux's `send_sigio`: SIGIO from the kernel, or
    /// with `F_SETSIG` that signal with `si_code`, `si_band` and `si_fd`. A
    /// `Priority` change sends only the latter, SIGURG telling the rest.
    pub(crate) fn send_io(&self, owner: &FileOwner, fd: i32, reason: Reason) {
        if owner.id == 0 {
            return;
        }
        let signal = match owner.signal {
            0 if reason == Reason::Priority => return,
            0 => Self::from_kernel(29),
            number => signals::PendingSignal {
                queued: Some(crate::fasync::siginfo(number, fd, reason)),
                ..signals::PendingSignal::user(number, reason as i32)
            },
        };
        self.send_owner(owner, signal);
    }
    /// The owner `F_SETOWN` gave `file`, which is not a pipe or a socket.
    pub(crate) fn file_owner(&self, file: &Arc<dyn FileHandle>) -> FileOwner {
        self.file_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(file)
    }
    pub(crate) fn set_file_owner(&self, file: &Arc<dyn FileHandle>, owner: FileOwner) {
        self.file_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .set(file, owner);
    }
    /// The owner of the open description at address `file`, if it has one.
    pub(crate) fn file_owner_at(&self, file: usize) -> FileOwner {
        self.file_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .at(file)
            .map_or_else(FileOwner::default, |owner| owner.clone())
    }
    /// Makes `owner` the owner of the open description at address `file`,
    /// if it has had one.
    pub(crate) fn set_file_owner_at(&self, file: usize, owner: FileOwner) {
        if let Some(kept) = self
            .file_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .at(file)
        {
            *kept = owner;
        }
    }
    /// `pidfd_send_signal` of `signal` from `caller` in `scope` to what `task`
    /// names, a process or a thread: that it is there still, that the caller
    /// may signal it and the sending are one hold of the table's lock, so
    /// that no other task has its ID by then.
    pub(crate) fn send_by_pidfd(
        &self,
        (caller, sender): (u32, &TaskIds),
        task: TaskRef,
        scope: u32,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.refers(task) {
            return Err(Errno(3));
        }
        // Sent now, not as the caller made it: a stop after the SIGCONTs
        // before it, which else discards it.
        let signal = signals::PendingSignal {
            born: signals::generation(),
            ..signal
        };
        match scope {
            PIDFD_SIGNAL_PROCESS_GROUP => {
                self.queue_group(&mut entries, (caller, sender), task.id, signal)
            }
            PIDFD_SIGNAL_THREAD => {
                let process = process_of(&entries, task.id).ok_or(Errno(3))?;
                self.queue_to_thread(&mut entries, (caller, sender), (process, task.id), signal)
            }
            _ => self.queue_to_process(&mut entries, (caller, sender), task.id, signal),
        }
    }
    /// The user namespace of thread `tid` of process `pid`.
    fn user_of(entries: &BTreeMap<u32, Entry>, pid: u32, tid: u32) -> crate::users::UserNs {
        entries
            .get(&pid)
            .map(|entry| entry.group.task_ids(pid, tid).user)
            .unwrap_or_default()
    }
    /// The siginfo of queued `signal` as a receiver in user namespace
    /// `receiver` sees it, as Linux's `send_signal_locked` rewrites it: when
    /// its layout has a sender and `sender`, the sender's namespace, is
    /// another, `si_uid` is read in the sender's (`make_kuid`) and shown in
    /// the receiver's (`from_kuid_munged`, the overflow ID for one it does
    /// not map).
    fn queued_uid(
        signal: &signals::PendingSignal,
        sender: &crate::users::UserNs,
        receiver: &crate::users::UserNs,
    ) -> Option<[u8; 48]> {
        let mut queued = signal.queued?;
        if sender != receiver && signals::names_sender(signal.number, signal.code) {
            let ids = crate::users::Ids::User;
            let uid = u32::from_le_bytes([queued[20], queued[21], queued[22], queued[23]]);
            let kernel = sender.kernel_of(ids, uid).unwrap_or(crate::users::INVALID);
            queued[20..24].copy_from_slice(&receiver.shown(ids, kernel).to_le_bytes());
        }
        Some(queued)
    }
    /// `rt_sigqueueinfo` of `signal` to `pid`, which a thread's ID also
    /// names, as `kill` finds it.
    fn queue(
        &self,
        caller: u32,
        sender: TaskIds,
        pid: u32,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.queue_to_process(&mut entries, (caller, &sender), pid, signal)
    }
    fn queue_to_process(
        &self,
        entries: &mut BTreeMap<u32, Entry>,
        (caller, sender): (u32, &TaskIds),
        pid: u32,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let found = entries
            .iter()
            .find(|&(&key, entry)| {
                key == pid || (entry.status.is_none() && entry.group.has_member(pid))
            })
            .map(|(&key, _)| key)
            .ok_or(Errno(3))?;
        Self::check_kill(entries, caller, sender, found, pid, signal.number)?;
        let receiver = Self::user_of(entries, found, pid);
        // The sender only decides whether the receiver sees it (`deliver`).
        let signal = signals::PendingSignal {
            sender: Some(caller),
            queued: Self::queued_uid(&signal, &sender.user, &receiver),
            ..signal
        };
        self.send_named(entries, (found, pid), None, signal)
    }
    /// `rt_tgsigqueueinfo` of `signal` to thread `tid` of process `tgid`,
    /// as `tkill` and `tgkill` of another process's thread send theirs. A
    /// leader is there until its process is reaped.
    pub(crate) fn queue_thread(
        &self,
        caller: u32,
        sender: TaskIds,
        tgid: u32,
        tid: u32,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.queue_to_thread(&mut entries, (caller, &sender), (tgid, tid), signal)
    }
    fn queue_to_thread(
        &self,
        entries: &mut BTreeMap<u32, Entry>,
        (caller, sender): (u32, &TaskIds),
        (tgid, tid): (u32, u32),
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        if !entries
            .get(&tgid)
            .is_some_and(|entry| tid == tgid || entry.group.has_member(tid))
        {
            return Err(Errno(3));
        }
        Self::check_kill(entries, caller, sender, tgid, tid, signal.number)?;
        let receiver = Self::user_of(entries, tgid, tid);
        let signal = signals::PendingSignal {
            sender: Some(caller),
            queued: Self::queued_uid(&signal, &sender.user, &receiver),
            ..signal
        };
        self.send(entries, tgid, Some(tid), signal)
    }
    /// `pidfd_send_signal`'s `PIDFD_SIGNAL_PROCESS_GROUP` of `signal` from
    /// `caller`, as Linux's `kill_pgrp_info`: to each process of group
    /// `pgid`, zombies included, each seeing the sender's user ID as its
    /// own user namespace does. With none it is `ESRCH`; otherwise it
    /// succeeds if any took the signal, and reports the last error if none
    /// did.
    fn queue_group(
        &self,
        entries: &mut BTreeMap<u32, Entry>,
        (caller, sender): (u32, &TaskIds),
        pgid: u32,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let pids: Vec<u32> = entries
            .iter()
            .filter(|(_, entry)| entry.pgid == pgid)
            .map(|(&pid, _)| pid)
            .collect();
        let (mut last, mut delivered) = (Err(Errno(3)), false);
        for pid in pids {
            let result = Self::check_kill(entries, caller, sender, pid, pid, signal.number)
                .and_then(|()| {
                    let receiver = Self::user_of(entries, pid, pid);
                    let signal = signals::PendingSignal {
                        sender: Some(caller),
                        queued: Self::queued_uid(&signal, &sender.user, &receiver),
                        ..signal.clone()
                    };
                    self.send(entries, pid, None, signal)
                });
            delivered |= result.is_ok();
            last = result;
        }
        if delivered { Ok(()) } else { last }
    }
    /// [`Self::deliver`] for a process's `kill` or queued signal, which wakes
    /// the waits for a child: the signal may interrupt one, or, a SIGCONT,
    /// resume a stopped child.
    fn send(
        &self,
        entries: &mut BTreeMap<u32, Entry>,
        pid: u32,
        thread: Option<u32>,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        self.send_named(entries, (pid, pid), thread, signal)
    }
    /// The same, to process `pid` through its thread `named`.
    fn send_named(
        &self,
        entries: &mut BTreeMap<u32, Entry>,
        (pid, named): (u32, u32),
        thread: Option<u32>,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let result = Self::deliver_named(entries, (pid, named), thread, signal);
        self.changed.notify();
        result
    }
    /// `reboot` in PID namespace `space`, as Linux's `reboot_pid_ns`: its
    /// init is killed (SIGKILL from the kernel) and ends with `signal`.
    pub(crate) fn reboot(&self, space: &Namespace, signal: i32) {
        space.set_reboot(signal);
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(init) = space.init() {
            let _ = Self::deliver(&mut entries, init, None, Self::from_kernel(9));
        }
        drop(entries);
        self.changed.notify();
    }
    /// A signal the kernel sends itself (`SI_KERNEL`).
    fn from_kernel(number: i32) -> signals::PendingSignal {
        signals::PendingSignal::user(number, signals::SI_KERNEL)
    }
    /// A signal process `sender`, of real user ID `uid`, sends with `kill`
    /// (`SI_USER`).
    fn from_process(number: i32, sender: u32, uid: u32) -> signals::PendingSignal {
        signals::PendingSignal {
            sender: Some(sender),
            sender_uid: Some(uid),
            ..signals::PendingSignal::user(number, 0)
        }
    }
    /// Lets the parent of process `pid`, which a SIGCONT has continued, see
    /// that in its wait, and sends it SIGCHLD unless it ignores it or asked
    /// for SA_NOCLDSTOP.
    fn report_continue(entries: &mut BTreeMap<u32, Entry>, pid: u32) {
        let Some(entry) = entries.get_mut(&pid) else {
            return;
        };
        entry.stop_report = None;
        entry.continue_report = true;
        let (parent, maker) = (entry.parent, entry.maker);
        let child = signals::ChildSignal {
            pid,
            uid: entry.group.task_ids(pid, pid).uid,
            status: 18,
            cpu: entry.group.process_times(),
        };
        if let Some(parent) = entries.get(&parent)
            && parent.group.wants_stop_notices()
        {
            let pid = parent.space.number(pid);
            parent.group.notify_child(
                signals::CLD_CONTINUED,
                signals::ChildSignal { pid, ..child },
                maker,
            );
        }
    }
    /// Continues `group` if it is stopped, for a SIGCONT that no process
    /// sends (a timer's): its parent sees it as one from [`Self::kill`].
    /// Under the table's lock, as [`Self::job_stop`].
    pub(crate) fn continue_group(&self, group: &ThreadGroup) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !group.resume() {
            return;
        }
        let pid = entries
            .iter()
            .find(|(_, entry)| {
                entry.status.is_none() && std::ptr::eq(Arc::as_ptr(&entry.group), group)
            })
            .map(|(&pid, _)| pid);
        if let Some(pid) = pid {
            Self::report_continue(&mut entries, pid);
        }
        self.changed.notify();
    }
    /// Sends `signal` to `pid`, or to its thread `thread`.
    fn deliver(
        entries: &mut BTreeMap<u32, Entry>,
        pid: u32,
        thread: Option<u32>,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        Self::deliver_named(entries, (pid, pid), thread, signal)
    }
    /// The same, to process `pid` through its thread `named`.
    fn deliver_named(
        entries: &mut BTreeMap<u32, Entry>,
        (pid, named): (u32, u32),
        thread: Option<u32>,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let number = signal.number;
        let entry = entries.get_mut(&pid).ok_or(Errno(3))?;
        // A zombie takes none, so that none counts for its user, as Linux's
        // `prepare_signal` drops one for a process that is on its way out.
        if number == 0 || entry.status.is_some() {
            return Ok(());
        }
        // A thread past its last signal takes none, though it is there to be
        // sent one until it is reaped, as a leader is.
        if let Some(tid) = thread
            && entry
                .group
                .member(tid)
                .map_or(tid == pid, |inbox| inbox.left())
        {
            return Ok(());
        }
        // `si_pid` is the sender as the receiver's PID namespace numbers it,
        // 0 from outside it, as Linux's `send_signal_locked` gives it; a
        // signal from outside, or from the kernel, is forced. A siginfo whose
        // layout has no sender there (a queued `SI_TIMER` or `SI_SIGIO`) is
        // neither: it keeps those bytes, and only the kernel forces it.
        let mut signal = signal;
        let mut forced = signal.code == signals::SI_KERNEL;
        if let Some(sender) = signal.sender {
            let number = entry.space.number(sender);
            signal.sender = Some(number);
            if signals::names_sender(signal.number, signal.code) {
                forced |= number == 0;
                // A queued siginfo keeps its own `si_pid`, but not from
                // outside.
                if number == 0
                    && let Some(queued) = signal.queued.as_mut()
                {
                    queued[16..20].fill(0);
                }
            }
        }
        // The init of a nested PID namespace drops what it has no handler
        // for, as the receiving thread (the leader for its process) blocks
        // it or not; a signal it blocked it drops when it takes it.
        let receiver = thread.unwrap_or(named);
        if (1..=64).contains(&number)
            && entry
                .group
                .drops_as_init(number, forced, Sent::Thread(receiver))
        {
            return Ok(());
        }
        let send = |group: &ThreadGroup, signal| match thread {
            Some(tid) => group.send_thread_signal(tid, signal),
            None => group.send_process_signal_to(signal, Sent::Thread(named)),
        };
        // SIGCONT resumes a stopped process at once, as Linux's
        // prepare_signal does, and its parent's wait can see that.
        if number == 18 && entry.group.is_stopped() {
            send(&entry.group, signal)?;
            entry.group.job_continue();
            Self::report_continue(entries, pid);
            return Ok(());
        }
        send(&entry.group, signal)
    }
}

/// What a wait reports, and whether it consumes it (see [`Processes::reap`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WaitFor {
    pub signals: ExitSignals,
    pub keep: bool,
    pub exits: bool,
    pub stops: bool,
    pub continues: bool,
}
/// The children a wait takes by the signal their exit sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ExitSignals {
    #[default]
    Sigchld,
    /// `__WCLONE`: any but `SIGCHLD`, or none.
    Others,
    /// `__WALL`, which `__WCLONE` with it does not narrow.
    Every,
}
impl ExitSignals {
    /// What a wait's `options` ask for.
    fn of(options: u64) -> Self {
        if options & WALL != 0 {
            Self::Every
        } else if options & WCLONE != 0 {
            Self::Others
        } else {
            Self::Sigchld
        }
    }
    fn take(self, number: i32) -> bool {
        match self {
            Self::Sigchld => number == signals::SIGCHLD,
            Self::Others => number != signals::SIGCHLD,
            Self::Every => true,
        }
    }
}
/// A child's event a wait reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChildEvent {
    Exited(ExitStatus),
    /// Ended by this signal after writing a core.
    Dumped(i32),
    Stopped(i32),
    /// In a ptrace stop with this code, which has the event above the
    /// signal.
    Trapped(i32),
    Continued,
}

/// Which children a wait looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    Any,
    Pid(u32),
    Pgid(u32),
}

/// `pidfd_send_signal`'s scopes.
const PIDFD_SIGNAL_THREAD: u32 = 1;
const PIDFD_SIGNAL_THREAD_GROUP: u32 = 2;
const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 4;

/// No task's ID: what a number a PID namespace has not handed out names.
pub(crate) const NOBODY: u32 = u32::MAX;
const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
/// `__WNOTHREAD`: only what the calling thread traces.
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;
const PIDFD_NONBLOCK: u64 = 0x800;
const PIDFD_THREAD: u64 = 0x80;
/// `O_CLOEXEC`, which a pidfd from `open_by_handle_at` keeps in its flags.
const O_CLOEXEC: u32 = 0o2000000;

/// A child's event a wait found: its number as the waiter's PID namespace
/// has it, the event, its CPU time and its user.
pub(crate) type Found = (u32, ChildEvent, crate::syscalls::ResourceUsage, u32);

/// What a wait finds, as Linux's `__do_wait` looks: the children of
/// `parent` ([`Processes::reap`]), then the tasks it traces
/// ([`Processes::reap_traced`]), those of thread `tid` alone with
/// `__WNOTHREAD` (`only_thread`). `ECHILD` only when neither has one it
/// wants.
pub(crate) fn reap_any(
    processes: &Processes,
    (parent, tid, only_thread): (u32, u32, bool),
    space: &Namespace,
    wanted: Wanted,
    wait: WaitFor,
) -> Result<Option<Found>, Errno> {
    let own = processes.reap((parent, tid, only_thread), space, wanted, wait);
    if matches!(own, Ok(Some(_))) || !processes.traces.any() {
        return own;
    }
    let waiter = crate::ptrace::Waiter {
        pid: parent,
        tid,
        only_thread,
    };
    let (traced, any) = processes.reap_traced(waiter, space, wanted, wait);
    match (traced, own) {
        (Some(found), _) => Ok(Some(found)),
        (None, Err(_)) if any => Ok(None),
        (None, own) => own,
    }
}

/// A `waitid` as Linux's `kernel_waitid_prepare` takes it, which the call
/// and io_uring's `IORING_OP_WAITID` share: the thread that waits, what for,
/// and its options.
#[derive(Clone)]
pub(crate) struct Waitid {
    parent: u32,
    tid: u32,
    space: Arc<Namespace>,
    wanted: Wanted,
    pub(crate) options: u32,
    /// A nonblocking pidfd names the child: the wait does not sleep
    /// (`O_NONBLOCK` adds `WNOHANG` to `wo_flags`).
    pub(crate) nonblocking: bool,
}

impl Waitid {
    /// `kernel_waitid_prepare` for thread `tid` of process `parent`:
    /// `options` must be known and want an event (`EINVAL`), and `which`
    /// with `id` names `P_ALL`, a `P_PID` above 0, a `P_PGID` from 0 (the
    /// caller's) or a `P_PIDFD`, whose descriptor must be a pidfd (`EBADF`).
    /// The numbers are those of `space`, the caller's PID namespace, and the
    /// child is the one they name now.
    pub(crate) fn prepare(
        (processes, files): (&Processes, &crate::files::Files),
        (parent, tid): (u32, u32),
        space: Arc<Namespace>,
        (which, id, options): (i32, i32, u32),
    ) -> Result<Self, Errno> {
        const KNOWN: u64 = WNOHANG | 2 | WEXITED | 8 | WNOWAIT | WNOTHREAD | WALL | WCLONE;
        if u64::from(options) & !KNOWN != 0 || u64::from(options) & (2 | WEXITED | 8) == 0 {
            return Err(Errno::EINVAL);
        }
        let mut nonblocking = false;
        let wanted = match which {
            0 => Wanted::Any,
            1 if id > 0 => Wanted::Pid(Kernel::named(&space, id as u32)),
            2 if id > 0 => Wanted::Pgid(Kernel::named(&space, id as u32)),
            2 if id == 0 => Wanted::Pgid(processes.pgid(parent)?),
            3 if id >= 0 => {
                let d = files.descriptor(id as u64)?;
                let pidfd = pidfd_of(&*d.file).ok_or(Errno::EBADF)?;
                nonblocking = u64::from(d.file.flags()) & PIDFD_NONBLOCK != 0;
                Wanted::Pid(pidfd.target())
            }
            _ => return Err(Errno::EINVAL),
        };
        Ok(Self {
            parent,
            tid,
            space,
            wanted,
            options,
            nonblocking,
        })
    }

    /// One look for the event it waits for (`__do_wait`): `None` when no
    /// child has it yet.
    pub(crate) fn reap(&self, processes: &Processes) -> Result<Option<Found>, Errno> {
        self.look(processes, false)
    }

    /// Whether a look would find an event or fail, without consuming it:
    /// what wakes a wait for a child (`pid_child_should_wake`).
    pub(crate) fn ready(&self, processes: &Processes) -> bool {
        !matches!(self.look(processes, true), Ok(None))
    }

    fn look(&self, processes: &Processes, keep: bool) -> Result<Option<Found>, Errno> {
        let options = u64::from(self.options);
        reap_any(
            processes,
            (self.parent, self.tid, options & WNOTHREAD != 0),
            &self.space,
            self.wanted,
            WaitFor {
                signals: ExitSignals::of(options),
                keep: keep || options & WNOWAIT != 0,
                exits: options & WEXITED != 0,
                stops: options & 2 != 0,
                continues: options & 8 != 0,
            },
        )
    }

    /// The wait sleeps for no event only as its pidfd is nonblocking: it
    /// gives `EAGAIN` for none.
    pub(crate) fn nonblocking(&self) -> bool {
        u64::from(self.options) & WNOHANG == 0 && self.nonblocking
    }

    /// The wait sleeps for no event: `WNOHANG`, or a nonblocking pidfd.
    pub(crate) fn nohang(&self) -> bool {
        u64::from(self.options) & WNOHANG != 0 || self.nonblocking
    }
}

/// Writes `waitid`'s siginfo at `addr`, as Linux's `waitid` and io_uring's
/// `io_waitid_copy_si` do: `si_signo` (`SIGCHLD` for a child, else 0),
/// `si_errno`, `si_code`, `si_pid`, `si_uid` (as `credentials` show it) and
/// `si_status`, zeros when no child is reported (a `si_uid` of 0 too, which
/// is not mapped into the caller's user namespace). Each field is an
/// `unsafe_put_user` of its own, in this order, whole or not at all, after
/// a range check of the whole siginfo (`EFAULT`); the bytes between them are
/// left as they were.
pub(crate) fn write_siginfo(
    mem: &AddressSpace,
    addr: u64,
    found: Option<&Found>,
    credentials: &crate::credentials::Credentials,
) -> Result<(), Errno> {
    let (signo, code, pid, uid, status) = match found.copied() {
        Some((pid, ChildEvent::Exited(ExitStatus::Exited(code)), _, uid)) => {
            (17, 1, pid, uid, code & 255)
        }
        Some((pid, ChildEvent::Exited(ExitStatus::Signaled(signal)), _, uid)) => {
            (17, 2, pid, uid, signal)
        }
        Some((pid, ChildEvent::Dumped(signal), _, uid)) => (17, 3, pid, uid, signal),
        // CLD_STOPPED and CLD_CONTINUED.
        Some((pid, ChildEvent::Stopped(signal), _, uid)) => (17, 5, pid, uid, signal),
        Some((pid, ChildEvent::Trapped(code), _, uid)) => {
            (17, crate::ptrace::CLD_TRAPPED, pid, uid, code)
        }
        Some((pid, ChildEvent::Continued, _, uid)) => (17, 6, pid, uid, 18),
        _ => (0, 0, 0, 0, 0),
    };
    crate::sockets::access_ok_u64(addr, 128)?;
    for (at, value) in [
        (0, signo),
        (4, 0),
        (8, code),
        (16, pid as i32),
        (
            20,
            if found.is_some() {
                credentials.user.shown(crate::users::Ids::User, uid) as i32
            } else {
                0
            },
        ),
        (24, status),
    ] {
        mem.write(GuestAddr(addr + at), &value.to_le_bytes())
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(())
}

/// The pidfd `file` is, if it is one opened for more than its path: an
/// `O_PATH` descriptor of a pidfd's link in `/proc` is no pidfd to the
/// calls that take one, as Linux's `fdget` does not take it (`EBADF`).
pub(crate) fn pidfd_of(file: &dyn FileHandle) -> Option<&PidFd> {
    if file.flags() & crate::files::O_PATH != 0 {
        return None;
    }
    file.as_any()?.downcast_ref::<PidFd>()
}

/// A pidfd (`pidfd_open`): readable once its process has exited, and hung
/// up once that process is reaped, as Linux's `pidfd_poll` reports. It is
/// only a handle; reading or writing it is `EINVAL`.
pub(crate) struct PidFd {
    task: TaskRef,
    processes: Arc<Processes>,
    flags: AtomicU32,
    /// What pidfs keeps of its task, shared by its pidfds.
    attr: Arc<PidAttr>,
}
/// A task a pidfd names, as `PIDFD_GET_INFO` describes it.
pub(crate) struct Described {
    /// Its ID, and its process's.
    pub tid: u32,
    pub pid: u32,
    /// Its process's parent.
    pub parent: u32,
    pub credentials: crate::credentials::Credentials,
    /// How dumpable its process is; one that has ended has the value still.
    pub dumpable: Dumpable,
}
/// What pidfs keeps of a task that pidfds name (Linux's `struct
/// pidfs_attr`): the wait status it had when it was reaped, the PID
/// namespace that numbers it, which `PIDFD_GET_INFO` still asks after, and
/// its extended attributes.
#[derive(Debug)]
pub(crate) struct PidAttr {
    exit: std::sync::OnceLock<i32>,
    space: Option<Arc<Namespace>>,
    xattrs: Mutex<crate::kept_xattrs::KeptXattrs>,
}
impl PidAttr {
    /// Of a task PID namespace `space` numbers, with no exit yet.
    fn new(space: Option<Arc<Namespace>>) -> Arc<Self> {
        Arc::new(Self {
            exit: std::sync::OnceLock::new(),
            space,
            xattrs: Mutex::default(),
        })
    }
}
impl PidFd {
    /// A pidfd of `task` with file flags `flags`.
    fn new(processes: &Arc<Processes>, task: TaskRef, flags: u32) -> Arc<Self> {
        Self::with(processes, task, flags, processes.pid_attr(task))
    }
    fn with(
        processes: &Arc<Processes>,
        task: TaskRef,
        flags: u32,
        attr: Arc<PidAttr>,
    ) -> Arc<Self> {
        Arc::new(Self {
            task,
            processes: Arc::clone(processes),
            flags: AtomicU32::new(flags),
            attr,
        })
    }
    /// A pidfd of `task`, reaped or not (`pidfd_prepare` with
    /// `PIDFD_STALE`), of the thread itself with `thread` (`PIDFD_THREAD`),
    /// that gives what `attr` kept of it: as an AF_UNIX socket makes one of
    /// the credentials it took, and fanotify of an event's task.
    pub(crate) fn kept(
        processes: &Arc<Processes>,
        task: TaskRef,
        attr: Arc<PidAttr>,
        thread: bool,
    ) -> Arc<Self> {
        let thread = if thread { PIDFD_THREAD as u32 } else { 0 };
        Self::with(processes, task, 2 | thread, attr)
    }
    /// The pidfd `open_by_handle_at` makes from a pidfs handle naming inode
    /// `inode`, as Linux's `pidfs_fh_to_dentry` finds its `struct pid`
    /// ([`PidFd::inode`]) and `pidfs_export_open` opens it: `ESTALE` for a
    /// task, a process or a thread, that nothing has named as a pidfd does
    /// (no `pid->attr`), once it is reaped, or for one the caller's PID
    /// namespace `space` does not number. It is always opened for reading
    /// and writing, with the access asked for added, and keeps `O_NONBLOCK`,
    /// `O_CLOEXEC` and `O_EXCL` (`PIDFD_THREAD`, since bb6bc13c53e2) of
    /// `flags`.
    pub(crate) fn by_inode(
        processes: &Arc<Processes>,
        space: &Namespace,
        inode: u64,
        flags: u32,
    ) -> Result<Arc<Self>, Errno> {
        let task = processes
            .task_of_serial(inode)
            .ok_or(crate::files::ESTALE)?;
        if !processes.registered(task)
            || processes.process_of_task(task.id).is_none()
            || space.number(task.id) == 0
        {
            return Err(crate::files::ESTALE);
        }
        Ok(Self::new(
            processes,
            task,
            2 | flags & (3 | (PIDFD_NONBLOCK | PIDFD_THREAD) as u32 | O_CLOEXEC),
        ))
    }
    /// The pidfs inode of the task it names (its process, or with
    /// `PIDFD_THREAD` its thread), which `fstat` gives as `st_ino` and its
    /// file handle holds: Linux numbers each `struct pid` once, from a
    /// counter, and so here the serial of the handing out of that ID
    /// ([`TaskRef`]).
    pub(crate) fn inode(&self) -> u64 {
        self.task.serial
    }
    /// The ID it names (its process's, or with `PIDFD_THREAD` its thread's)
    /// while that is in use from when the pidfd was made; then 0, which no
    /// task has, so that what it names is gone.
    pub(crate) fn target(&self) -> u32 {
        if self.processes.refers(self.task) {
            self.task.id
        } else {
            0
        }
    }
}
/// A `CLONE_PIDFD_AUTOKILL` pidfd kills its process as it closes, the
/// last of its descriptors gone (Linux's `pidfs_file_release`), while that
/// process is there.
impl Drop for PidFd {
    fn drop(&mut self) {
        if self.flags.load(Ordering::Relaxed) & PIDFD_AUTOKILL != 0
            && self.processes.refers(self.task)
        {
            self.processes.kill_from_kernel(self.task.id);
        }
    }
}
impl PidFd {
    /// The wait status its task had when it was reaped, once it is and if a
    /// pidfd of it was open then.
    pub(crate) fn exit(&self) -> Option<i32> {
        self.attr.exit.get().copied()
    }
    /// The PID namespace that numbers its task, if it was there when its
    /// first pidfd was made.
    pub(crate) fn space(&self) -> Option<&Arc<Namespace>> {
        self.attr.space.as_ref()
    }
    /// Whether PID namespace `space` does not number its task: neither that
    /// namespace nor one below it has it.
    pub(crate) fn outside(&self, space: &Namespace) -> bool {
        self.space().is_some_and(|own| !own.is_within(space))
    }
    /// Its task as `PIDFD_GET_INFO` describes it while it is there.
    pub(crate) fn described(&self) -> Option<Described> {
        let tid = self.target();
        let entries = self
            .processes
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pid = process_of(&entries, tid)?;
        let entry = entries.get(&pid)?;
        let credentials = entry
            .group
            .public(tid)
            .or_else(|| entry.group.public(pid))?
            .credentials;
        Some(Described {
            tid,
            pid,
            parent: entry.parent,
            credentials,
            dumpable: entry.dumpable.get(),
        })
    }
    /// What `/proc/self/fdinfo` adds for it, as Linux's
    /// `pidfd_show_fdinfo`: `Pid`, its task's number in `space`, the PID
    /// namespace of the proc file system read, 0 for a task outside it, or
    /// -1 once the task is reaped; then `NSpid`, that number and the task's
    /// in each namespace below it down to its own.
    pub(crate) fn fdinfo(&self, space: &Namespace) -> Vec<u8> {
        let Some(numbers) = self.processes.pid_numbers(self.target(), space) else {
            return b"Pid:\t-1\nNSpid:\t-1\n".to_vec();
        };
        let mut out = format!("Pid:\t{}\nNSpid:", numbers.first().copied().unwrap_or(0));
        for number in numbers {
            out.push('\t');
            out.push_str(&number.to_string());
        }
        out.push('\n');
        out.into_bytes()
    }
}
impl paludarium_host::FileHandle for PidFd {
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        let mut xattrs = self
            .attr
            .xattrs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        xattrs.with(&self.processes.xattrs_limit, f);
        Ok(())
    }
    fn reopens(&self) -> bool {
        true
    }
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Neither
    }
    /// The same process's pidfd as a new open file description, as root
    /// opens one through `/proc/self/fd` (Linux's pidfs gives it no `open`
    /// of its own): the access it is opened with and `O_NONBLOCK` of its
    /// own, even once the process is gone.
    fn reopen(&self, flags: u32) -> Result<Arc<dyn paludarium_host::FileHandle>, Errno> {
        Ok(Arc::new(Self {
            task: self.task,
            processes: Arc::clone(&self.processes),
            flags: AtomicU32::new(flags & (3 | PIDFD_NONBLOCK as u32)),
            attr: Arc::clone(&self.attr),
        }))
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        // POLLIN | POLLRDNORM after the exit, with POLLHUP after the reaping;
        // a child reaped automatically has both from its exit, as in Linux's
        // pidfd_poll once the task is gone.
        Ok(match self.processes.task_exited(self.target()) {
            Some(false) => (0, 0, 0),
            Some(true) => (0x41, 1, 0),
            None => (0x51, 2, 0),
        })
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<paludarium_host::FileStat, Errno> {
        // pidfs's inode: root's 0700, with its file type hidden as Linux's
        // anon_inode_getattr hides it, numbered for the process.
        Ok(paludarium_host::FileStat {
            mode: 0o700,
            links: 1,
            inode: self.inode(),
            ..paludarium_host::FileStat::default()
        })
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

impl Kernel {
    #[must_use]
    pub fn processes(&self) -> Arc<Processes> {
        self.processes.clone()
    }
    pub fn take_spawn_memory(&mut self) -> Option<Arc<AddressSpace>> {
        self.spawn_memory.take()
    }
    pub fn take_exec_memory(&mut self) -> Option<Arc<AddressSpace>> {
        self.exec_memory.take()
    }
    /// Ends an exec once the caller let go of the image it replaced: the
    /// scripts it ran close after that image's files, as the `fput`s Linux
    /// defers run newest first, the old `mm`'s after the scripts'.
    pub fn exec_finished(&mut self) {
        drop(self.exec_closes.take());
    }
    pub fn complete_process(&self, status: ExitStatus) {
        self.processes.finish(self.process.pid, status);
        if self.group.active_threads() == 0 {
            self.release_vfork();
        }
    }
    fn release_vfork(&self) {
        if let Some(release) = &self.vfork_release {
            release.store(true, Ordering::SeqCst);
            self.processes.changed().notify();
        }
    }
    /// Lets the thread go on that made this one with `CLONE_VFORK`.
    pub(crate) fn release_vfork_thread(&self) {
        if let Some(release) = &self.thread_release {
            release.store(true, Ordering::SeqCst);
            self.processes.changed().notify();
        }
    }
    pub fn abandon_child(&mut self, pid: u32, tid: u32) {
        if pid == self.process.pid {
            self.abandon_thread(tid);
            self.processes.free_abandoned(tid);
        } else {
            self.processes.remove(pid);
        }
        if let Some(release) = self.vfork_wait.take() {
            release.store(true, Ordering::SeqCst);
            self.processes.changed().notify();
        }
    }
    /// Waits for a `vfork` child to exec or exit, as Linux's
    /// `wait_for_vfork_done`, which a fatal signal ends (`TASK_KILLABLE`).
    pub fn wait_vfork(&mut self, thread: &mut Thread, kill: &AtomicBool) -> Result<(), Errno> {
        let Some(release) = self.vfork_wait.take() else {
            return Ok(());
        };
        let _apart = crate::waits::Apart::new();
        let _sleeps = self.group.sleep_killable(&self.inbox, thread.tid);
        let _shown = self.inbox.tif().sleep_uninterruptible();
        // The call that made the child is over: this shows the thread asleep.
        let _attached = paludarium_host::blocked::attach(self.inbox.blocked_flag());
        loop {
            let ticket = self.processes.changed().value();
            // Another thread's exec ends this one, its `SIGKILL` on Linux.
            if release.load(Ordering::SeqCst)
                || self.group.status().is_some()
                || self.group.retired(thread.tid)
            {
                return Ok(());
            }
            if kill.load(Ordering::SeqCst) {
                self.processes.stop_all(ExitStatus::Signaled(9));
                return Err(Errno(4));
            }
            let now = self.host.clock(ClockId::Monotonic)?;
            // It takes none of the process's signals as it sleeps on.
            self.group.expire_due(now);
            self.group.pass_process(&mut thread.state);
            self.inbox.drain(&mut thread.state);
            // `complete_signal` leaves a traced task's signals to its tracer,
            // but for SIGKILL.
            let killed = thread.state.pending.iter().any(|s| s.number == 9);
            if killed || self.group.status().is_some() {
                return Ok(());
            }
            // A signal it does not take keeps its inbox's wake set.
            let never = AtomicBool::new(false);
            self.wait_for_children_until(ticket, u64::MAX, &never)?;
        }
    }
    /// A wait for a child sleeps once: `EINTR` when a signal, an expired
    /// timer's too, or the group's end comes first.
    fn child_wait(&self, thread: &mut Thread, ticket: u32) -> Result<(), Errno> {
        let now = self.host.clock(ClockId::Monotonic)?;
        self.group.expire_timer(&mut thread.state, now);
        let receipt = self.inbox.drain(&mut thread.state);
        if receipt.interrupted
            || self.group.status().is_some()
            || signals::next_pending(&thread.state, true).is_some()
        {
            return Err(Errno(4));
        }
        let bound = signals::next_deadline(&thread.state);
        self.wait_for_children_until(ticket, bound.unwrap_or(u64::MAX), &self.cancellation)
    }
    /// Sleeps until a process changes or is sent a signal after `ticket`
    /// was taken from [`Processes::changed`], or at most 10 ms pass, as the
    /// thread's wake token (any other signal) is polled; a host without
    /// tickets waits out the time.
    pub(crate) fn wait_for_children(&self, ticket: u32) -> Result<(), Errno> {
        self.wait_for_children_until(ticket, u64::MAX, &self.cancellation)
    }
    /// [`Self::wait_for_children`], no later than `bound`, which `wake` ends.
    fn wait_for_children_until(
        &self,
        ticket: u32,
        bound: u64,
        wake: &AtomicBool,
    ) -> Result<(), Errno> {
        let end = self
            .host
            .clock(ClockId::Monotonic)?
            .saturating_add(10_000_000)
            .min(bound);
        let deadline = Some((ClockId::Monotonic, end));
        match crate::waits::on(
            &*self.host,
            self.processes.changed(),
            ticket,
            deadline,
            wake,
        ) {
            Err(error) if error == Errno::ENOSYS => {
                crate::waits::until(&*self.host, ClockId::Monotonic, end, wake).map(drop)
            }
            result => result.map(drop),
        }
    }
    pub(crate) fn process_syscall(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        n: u64,
        a: [u64; 6],
    ) -> Option<Next> {
        let result = match n {
            56 if a[0] & 0x10000 == 0 => self.fork_process(thread, mem, a),
            57 => self.fork_process(thread, mem, [17, 0, 0, 0, 0, 0]),
            58 => self.fork_process(thread, mem, [0x4111, 0, 0, 0, 0, 0]),
            59 | 322 => {
                // The exec'ing thread, by the number it had: it takes the
                // leader's, but its perf events are its own.
                let tid = thread.tid;
                match self.exec(thread, mem, n, a) {
                    Ok(None) => Ok(0),
                    Ok(Some((closed, fails))) => {
                        // They close in the new address space, as after
                        // Linux's `exec_mmap`: the old one is its sharers'.
                        let own = self.exec_memory.clone();
                        self.close_on_exec(thread, own.as_deref().unwrap_or(mem), closed);
                        // The events that wait for it start counting, as
                        // `begin_new_exec` runs `perf_event_exec` before the
                        // tracer's exec stop; then they take the new
                        // program's name and mappings.
                        let events = &self.processes.perf_events;
                        let memory = self
                            .exec_memory
                            .clone()
                            .filter(|_| crate::perf::wanted(events));
                        let root = memory.as_ref().map(|_| self.files.root());
                        let space = memory.as_deref().zip(root.as_deref()).map(|(mem, root)| {
                            crate::perf::Space {
                                group: &self.group,
                                who: crate::perf::Who {
                                    pid: thread.state.pid,
                                    tid: thread.tid,
                                    cpu: thread.state.cpu.on.map_or(0, |(cpu, _)| cpu),
                                },
                                mem,
                                root,
                            }
                        });
                        let image = space.as_ref().map(|space| (space, &thread.state.name[..]));
                        // Not left dumpable by its user, the process is no
                        // longer counted by what counted it (`begin_new_exec`'s
                        // `perf_event_exit_task`).
                        let exit = self
                            .processes
                            .view(self.process.pid)
                            .filter(|view| !view.dumpable.user())
                            .map(|view| view.parent);
                        crate::perf::exec(events, &self.group, tid, thread.tid, image, exit);
                        // The new program cannot start: past the point of
                        // no return, `bprm_execve` forces SIGSEGV, before
                        // any exec stop of a tracer.
                        if fails {
                            return Some(self.terminate(thread, crate::signal::SIGSEGV));
                        }
                        self.ptrace_exec(thread);
                        return Some(Next::Resume);
                    }
                    Err(error) => Err(error),
                }
            }
            61 => self.wait4(thread, mem, a),
            101 => self.ptrace(thread, mem, a),
            247 => self.waitid(thread, mem, a),
            434 => self.pidfd_open(thread, a),
            424 => self.pidfd_send_signal(thread, mem, a),
            312 => self.kcmp(thread, mem, a),
            274 => self.get_robust_list(thread, mem, a),
            310 | 311 => self.process_vm(thread, mem, a, n == 311),
            438 => self.pidfd_getfd(thread, a),
            440 => self.process_madvise(thread, mem, a),
            448 => self.process_mrelease(a),
            256 => self.migrate_pages(thread, mem, a),
            279 => self.move_pages(thread, mem, a),
            129 => self.sigqueueinfo(thread, mem, a),
            297 => self.tgsigqueueinfo(thread, mem, a),
            // The IDs these give are as the caller's PID namespace numbers
            // them: 0 for a process outside it.
            110 => Ok(u64::from(
                self.pid_space(thread.tid)
                    .number(self.processes.parent(self.process.pid)),
            )),
            157 => self.prctl(thread, mem, a),
            // setpgid, getpgid, getpgrp
            109 => self.setpgid(thread, a),
            121 => self
                .target_pid(thread.tid, a[0])
                .and_then(|pid| self.processes.pgid(pid))
                .map(|id| u64::from(self.pid_space(thread.tid).number(id))),
            111 => self
                .processes
                .pgid(self.process.pid)
                .map(|id| u64::from(self.pid_space(thread.tid).number(id))),
            // setsid, getsid
            112 => self
                .processes
                .set_sid(self.process.pid)
                .map(|id| u64::from(self.pid_space(thread.tid).number(id))),
            124 => self
                .target_pid(thread.tid, a[0])
                .and_then(|pid| self.processes.sid(pid))
                .map(|id| u64::from(self.pid_space(thread.tid).number(id))),
            // getpriority, setpriority
            140 => self.getpriority(thread, a),
            141 => self.setpriority(thread, a),
            252 => self.ioprio_get(thread, a),
            251 => self.ioprio_set(thread, a),
            // sched_setparam, sched_setscheduler, sched_setattr
            142 => self.sched_setscheduler(thread, mem, a[0], None, a[1]),
            144 => match a[1] as i32 {
                policy if policy < 0 => Err(Errno::EINVAL),
                policy => self.sched_setscheduler(thread, mem, a[0], Some(policy as u32), a[2]),
            },
            314 => self.sched_setattr(thread, mem, a),
            272 => self.unshare(thread, mem, a[0]),
            308 => self.setns(thread, mem, a),
            // prlimit64, getrlimit, setrlimit
            302 => self.prlimit(thread, mem, a[0], a[1], a[2], a[3]),
            97 => match self.prlimit(thread, mem, 0, a[0], 0, a[1]) {
                // Which writes it there whatever it is.
                Ok(_) if a[1] == 0 => Err(Errno::EFAULT),
                result => result,
            },
            160 if a[1] == 0 => Err(Errno::EFAULT),
            160 => self.prlimit(thread, mem, 0, a[0], a[1], 0),
            62 => self
                .processes
                .kill(
                    self.process.pid,
                    &self.pid_space(thread.tid),
                    thread.state.credentials.task_ids(),
                    a[0] as i32,
                    a[1] as i32,
                )
                .map(|()| 0),
            _ => return None,
        };
        thread.cpu.gpr[reg::RAX] = result.unwrap_or_else(Errno::to_syscall_return);
        Some(self.checkpoint(thread, mem))
    }
    /// A pid argument of thread `tid`: 0 is the caller, another its PID
    /// namespace's number of a task; anything that is not a pid is ESRCH.
    fn target_pid(&self, tid: u32, value: u64) -> Result<u32, Errno> {
        match value as u32 as i32 {
            0 => Ok(self.process.pid),
            pid if pid > 0 => Ok(Self::named(&self.pid_space(tid), pid as u32)),
            _ => Err(Errno(3)),
        }
    }
    /// The `who` of `getpriority` and the others for `which`, as the
    /// caller's PID namespace numbers it: a thread or a process group.
    fn priority_who(&self, tid: u32, which: i32, who: i32) -> i32 {
        if matches!(which, 0 | 1) && who > 0 {
            Self::named(&self.pid_space(tid), who.cast_unsigned()).cast_signed()
        } else {
            who
        }
    }
    /// `prctl(option, ...)`: PR_SET/GET_NAME, PR_SET/GET_SECCOMP and the
    /// capability module's options ([`crate::credentials::Credentials::prctl`])
    /// per thread, Yama's PR_SET_PTRACER, PR_SET/GET_PDEATHSIG,
    /// PR_SET/GET_DUMPABLE, PR_SET/GET_CHILD_SUBREAPER,
    /// PR_SET/GET_NO_NEW_PRIVS, PR_SET/GET_TSC and PR_SET_VMA
    /// ([`set_anon_vma_name`]); any
    /// other option is EINVAL, as Linux
    /// gives for options it does not know.
    fn prctl(&self, thread: &mut Thread, mem: &AddressSpace, a: [u64; 6]) -> Result<u64, Errno> {
        match a[0] {
            // PR_SET_VMA: only PR_SET_VMA_ANON_NAME (0), as Linux's
            // `prctl_set_vma` takes, which names `[a[2], a[2] + a[3])`.
            0x5356_4d41 => {
                if a[1] != 0 {
                    return Err(Errno::EINVAL);
                }
                return set_anon_vma_name(mem, a[2], a[3], a[4]).map(|()| 0);
            }
            // Yama's PR_SET_PTRACER (`yama_task_prctl`), which reads no
            // other argument: 0 clears it, PR_SET_PTRACER_ANY (-1 as an
            // int too) lets any process attach, and anything else is the
            // number of a task in the caller's PID namespace (`EINVAL` for
            // none). It is the process's, whichever thread sets it.
            0x5961_6d61 => {
                let ptracer = if a[1] == 0 {
                    None
                } else if a[1] as i32 == -1 {
                    Some(Ptracer::Any)
                } else {
                    let number = u32::try_from(a[1] as i32)
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or(Errno::EINVAL)?;
                    let tid = self
                        .pid_space(thread.tid)
                        .task(number)
                        .ok_or(Errno::EINVAL)?;
                    Some(Ptracer::Task(self.processes.task_ref(tid)))
                };
                self.processes.set_ptracer(self.process.pid, ptracer)?;
                return Ok(0);
            }
            // PR_SET_NAME: up to 15 bytes, ending at a NUL; the rest of the
            // name is cleared.
            15 => {
                let mut name = [0; 16];
                for (i, byte) in name.iter_mut().take(15).enumerate() {
                    let mut b = [0];
                    mem.read(GuestAddr(a[1].wrapping_add(i as u64)), &mut b)
                        .map_err(|_| Errno::EFAULT)?;
                    if b[0] == 0 {
                        break;
                    }
                    *byte = b[0];
                }
                thread.state.name = name;
                // `perf_event_comm` of the new name.
                if crate::perf::wanted(&self.processes.perf_events) {
                    let who = crate::perf::Who {
                        pid: thread.state.pid,
                        tid: thread.tid,
                        cpu: thread.state.cpu.on.map_or(0, |(cpu, _)| cpu),
                    };
                    crate::perf::comm(
                        &self.processes.perf_events,
                        &self.group,
                        &who,
                        (who.pid, who.tid),
                        &name,
                        false,
                    );
                }
                return Ok(0);
            }
            // PR_GET_NAME: all 16 bytes.
            16 => {
                mem.write(GuestAddr(a[1]), &thread.state.name)
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            // The capability module's options, kept per thread with its
            // credentials.
            7 | 8 | 23 | 24 | 27 | 28 | 47 => {
                if let Some(done) = thread.state.credentials.prctl(a) {
                    // The options that set something commit new credentials.
                    if done.is_ok() && (matches!(a[0], 8 | 24 | 28) || a[0] == 47 && a[1] != 1) {
                        self.group.own_keyrings(thread.tid);
                    }
                    return done;
                }
            }
            // PR_TASK_PERF_EVENTS_DISABLE and ENABLE: the events the thread
            // opened.
            31 | 32 => {
                crate::perf::prctl_task_events(
                    &self.processes.perf_events,
                    &self.group,
                    thread.tid,
                    a[0] == 32,
                );
                return Ok(0);
            }
            // PR_TIMER_CREATE_RESTORE_IDS: off (0), on (1), or whether it
            // is on (2), for the whole process; the arguments after must be
            // 0.
            77 => {
                if a[2] != 0 || a[3] != 0 || a[4] != 0 {
                    return Err(Errno::EINVAL);
                }
                return self
                    .group
                    .with_timers(&mut thread.state, |timers| match a[1] {
                        0 | 1 => {
                            timers.set_restore_ids(a[1] == 1);
                            Ok(0)
                        }
                        2 => Ok(u64::from(timers.restore_ids())),
                        _ => Err(Errno::EINVAL),
                    });
            }
            // PR_FUTEX_HASH: PR_FUTEX_HASH_SET_SLOTS (1), its size an
            // unsigned int and nothing after it, or PR_FUTEX_HASH_GET_SLOTS
            // (2), of the address space ([`crate::futex_hash`]).
            78 => {
                let hash = self.group.futex_hash().get();
                return match a[1] {
                    1 if a[3] != 0 => Err(Errno::EINVAL),
                    1 => hash.choose(a[2] as u32).map(|()| 0),
                    2 => Ok(u64::from(hash.slots())),
                    _ => Err(Errno::EINVAL),
                };
            }
            // PR_GET_TSC, which stores PR_TSC_ENABLE (1) or PR_TSC_SIGSEGV
            // (2) as an int at the second argument, and PR_SET_TSC, which
            // takes one of them: whether the calling thread's `rdtsc` and
            // `rdtscp` fault, with SIGSEGV, read as an unsigned int.
            25 => {
                let mode: u32 = if thread.cpu.tsc_faults { 2 } else { 1 };
                mem.write(GuestAddr(a[1]), &mode.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            26 => {
                thread.cpu.tsc_faults = match a[1] as u32 {
                    1 => false,
                    2 => true,
                    _ => return Err(Errno::EINVAL),
                };
                return Ok(0);
            }
            // PR_SET_TIMERSLACK, which leaves a real-time or deadline
            // thread's as it is, and PR_GET_TIMERSLACK, of the calling
            // thread.
            29 => {
                self.group.change_sched(thread.tid, |sched| {
                    if !sched.real_time_or_deadline() {
                        sched.set_slack(a[1]);
                    }
                });
                return Ok(0);
            }
            30 => return Ok(self.group.sched(thread.tid).slack),
            // PR_SET_NO_NEW_PRIVS (only to 1, for good) and
            // PR_GET_NO_NEW_PRIVS, the calling task's.
            38 if a[1] == 1 && a[2] == 0 && a[3] == 0 && a[4] == 0 => {
                thread.state.no_new_privs = true;
                return Ok(0);
            }
            39 if a[1] == 0 && a[2] == 0 && a[3] == 0 && a[4] == 0 => {
                return Ok(u64::from(thread.state.no_new_privs));
            }
            // PR_GET_SECCOMP, PR_SET_SECCOMP
            21 => return Ok(crate::seccomp::mode(&thread.state)),
            22 => {
                return crate::seccomp::prctl_set(
                    &mut crate::seccomp::Caller {
                        state: &mut thread.state,
                        tid: thread.tid,
                        mem,
                        group: &self.group,
                        files: None,
                        tsc_faults: &mut thread.cpu.tsc_faults,
                    },
                    a[1],
                    a[2],
                );
            }
            // PR_GET_THP_DISABLE, PR_SET_THP_DISABLE, of the address space
            // (`prctl_get_thp_disable`, `prctl_set_thp_disable`): 1, with
            // PR_THP_DISABLE_EXCEPT_ADVISED (2) for that kind, when disabled.
            42 => {
                if a[1..5].iter().any(|&arg| arg != 0) {
                    return Err(Errno::EINVAL);
                }
                return Ok(match mem.thp_disable() {
                    paludarium_mmu::ThpDisable::No => 0,
                    paludarium_mmu::ThpDisable::Completely => 1,
                    paludarium_mmu::ThpDisable::ExceptAdvised => 3,
                });
            }
            41 => {
                const EXCEPT_ADVISED: u64 = 2;
                let (disable, flags) = (a[1] != 0, a[2]);
                if a[3] != 0
                    || a[4] != 0
                    || (!disable && flags != 0)
                    || flags & !EXCEPT_ADVISED != 0
                {
                    return Err(Errno::EINVAL);
                }
                mem.set_thp_disable(if !disable {
                    paludarium_mmu::ThpDisable::No
                } else if flags == EXCEPT_ADVISED {
                    paludarium_mmu::ThpDisable::ExceptAdvised
                } else {
                    paludarium_mmu::ThpDisable::Completely
                });
                return Ok(0);
            }
            // PR_SET_MEMORY_MERGE, PR_GET_MEMORY_MERGE: KSM for every
            // mapping of the address space (Linux's `MMF_VM_MERGE_ANY`), for
            // any caller, as `prctl` asks for no capability.
            67 => {
                if a[2..5].iter().any(|&arg| arg != 0) {
                    return Err(Errno::EINVAL);
                }
                mem.set_merge_any(a[1] != 0);
                return Ok(0);
            }
            68 => {
                if a[1..5].iter().any(|&arg| arg != 0) {
                    return Err(Errno::EINVAL);
                }
                return Ok(u64::from(mem.merge_any()));
            }
            _ => {}
        }
        match self
            .processes
            .prctl(self.process.pid, thread.tid, a[0], a)?
        {
            Some(value) if a[0] == 2 || a[0] == 37 => {
                mem.write(GuestAddr(a[1]), &value.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)?;
                Ok(0)
            }
            Some(value) => Ok(value as u32 as u64),
            None => Ok(0),
        }
    }
    /// `getpriority(which, who)`: the highest priority among the threads,
    /// as `20 - nice` (1 to 40), or ESRCH when there are none.
    fn getpriority(&self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        let threads = self.processes.priority_threads(
            a[0] as i32,
            self.priority_who(thread.tid, a[0] as i32, a[1] as i32),
            self.process.pid,
            thread.tid,
            thread.state.credentials.uid,
        )?;
        threads
            .iter()
            .map(|found| (20 - found.nice) as u64)
            .max()
            .ok_or(Errno(3))
    }
    /// `ioprio_get(which, who)`: the I/O priority of a thread
    /// (`IOPRIO_WHO_PROCESS`), or the best of a process group's threads
    /// (`IOPRIO_WHO_PGRP`) or of a user's (`IOPRIO_WHO_USER`), found as
    /// `getpriority` finds them, as Linux's `ioprio_best` compares them. A
    /// thread reports the priority it was given, or 0
    /// ([`scheduling::reported_ioprio`]).
    /// None found is `ESRCH`.
    fn ioprio_get(&self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        let which = match a[0] as i32 {
            which @ 1..=3 => which - 1,
            _ => return Err(Errno::EINVAL),
        };
        let threads = self.processes.priority_threads(
            which,
            self.priority_who(thread.tid, which, a[1] as i32),
            self.process.pid,
            thread.tid,
            thread.state.credentials.uid,
        )?;
        threads
            .iter()
            .map(|found| scheduling::reported_ioprio(&found.group.sched(found.tid)))
            .reduce(scheduling::best_ioprio)
            .map(u64::from)
            .ok_or(Errno(3))
    }
    /// `ioprio_set(which, who, ioprio)`, as Linux's: the priority is checked
    /// first (`ioprio_check_cap`), then each thread found as `ioprio_get`
    /// finds them is given it in turn, stopping at the first the caller may
    /// not change (`EPERM`: its real user ID is not the caller's real or
    /// effective one, and the caller lacks CAP_SYS_NICE). The priority is
    /// kept and reported, and a new thread or process keeps one with a class.
    fn ioprio_set(&self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        let ioprio = a[2] as i32;
        let caller = thread.state.credentials.task_ids();
        scheduling::check_ioprio(
            ioprio,
            caller.capable(crate::credentials::CAP_SYS_NICE)
                || thread.state.credentials.may_administer(),
        )?;
        let which = match a[0] as i32 {
            which @ 1..=3 => which - 1,
            _ => return Err(Errno::EINVAL),
        };
        let threads = self.processes.priority_threads(
            which,
            self.priority_who(thread.tid, which, a[1] as i32),
            self.process.pid,
            thread.tid,
            caller.uid,
        )?;
        let mut result = Err(Errno(3));
        for found in threads {
            if found.ids.uid != caller.euid
                && found.ids.uid != caller.uid
                && !caller.capable(crate::credentials::CAP_SYS_NICE)
            {
                return Err(Errno::EPERM);
            }
            // Under the lock, so that no other change of the thread's
            // attributes (its timer slack) is lost.
            found.group.change_sched(found.tid, |sched| {
                sched.io = Some(ioprio as u16);
                // set_task_ioprio gives a thread without an I/O context one.
                if sched.io_context == 0 {
                    sched.io_context = scheduling::new_io_context();
                }
            });
            result = Ok(0);
        }
        result
    }
    /// The thread `pid` names for the `sched_set*` calls: 0 is the caller.
    fn sched_thread(&self, thread: &Thread, pid: i32) -> Result<PriorityThread, Errno> {
        self.processes
            .priority_threads(
                0,
                self.priority_who(thread.tid, 0, pid),
                self.process.pid,
                thread.tid,
                thread.state.credentials.uid,
            )?
            .into_iter()
            .next()
            .ok_or(Errno(3))
    }
    /// `sched_setscheduler(pid, policy, param)` and, with no policy,
    /// `sched_setparam(pid, param)`, as Linux's `do_sched_setscheduler`: a
    /// NULL `param` or a negative `pid` is `EINVAL`, then the parameter is
    /// read (`EFAULT`) and the thread found (`ESRCH`). `SCHED_RESET_ON_FORK`
    /// in the policy is the flag; the nice value stays.
    fn sched_setscheduler(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        pid: u64,
        policy: Option<u32>,
        param: u64,
    ) -> Result<u64, Errno> {
        let pid = pid as u32 as i32;
        if param == 0 || pid < 0 {
            return Err(Errno::EINVAL);
        }
        let mut priority = [0u8; 4];
        mem.read(GuestAddr(param), &mut priority)
            .map_err(|_| Errno::EFAULT)?;
        let target = self.sched_thread(thread, pid)?;
        let mut attr = scheduling::Attr {
            policy,
            priority: u32::from_le_bytes(priority),
            nice: target.nice,
            ..scheduling::Attr::default()
        };
        if let Some(policy) = policy
            && policy & scheduling::SCHED_RESET_ON_FORK != 0
        {
            attr.flags |= scheduling::FLAG_RESET_ON_FORK;
            attr.policy = Some(policy & !scheduling::SCHED_RESET_ON_FORK);
        }
        self.apply_sched(thread, &target, &attr)
    }
    /// `sched_setattr(pid, attr, flags)`, as Linux's: `EINVAL` for a NULL
    /// `attr`, a negative `pid` or any flag; `struct sched_attr` read as
    /// `sched_copy_attr` reads it (a size of 0 is 48; one below 48, above a
    /// page or with nonzero bytes past the 56 known is `E2BIG`, with 56
    /// written as the size; the clamps need all 56 bytes); a negative policy
    /// is `EINVAL`; `SCHED_FLAG_KEEP_POLICY` and `SCHED_FLAG_KEEP_PARAMS`
    /// keep the thread's.
    fn sched_setattr(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        let (pid, address, flags) = (a[0] as u32 as i32, a[1], a[2] as u32);
        if address == 0 || pid < 0 || flags != 0 {
            return Err(Errno::EINVAL);
        }
        let mut word = [0u8; 4];
        mem.read(GuestAddr(address), &mut word)
            .map_err(|_| Errno::EFAULT)?;
        let size = match u32::from_le_bytes(word) {
            0 => 48,
            size => size,
        };
        let too_big = || {
            let _ = mem.write(GuestAddr(address), &56u32.to_le_bytes());
            Err(Errno::E2BIG)
        };
        if !(48..=4096).contains(&size) {
            return too_big();
        }
        let bytes = match crate::files::copy_known(mem, address, u64::from(size), 56) {
            Err(Errno::E2BIG) => return too_big(),
            read => read?,
        };
        let u32_at =
            |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default());
        let u64_at =
            |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default());
        let sched_flags = u64_at(8);
        if sched_flags & (scheduling::FLAG_UTIL_CLAMP_MIN | scheduling::FLAG_UTIL_CLAMP_MAX) != 0
            && size < 56
        {
            return Err(Errno::EINVAL);
        }
        let policy = u32_at(4);
        if (policy as i32) < 0 {
            return Err(Errno::EINVAL);
        }
        let mut attr = scheduling::Attr {
            policy: (sched_flags & scheduling::FLAG_KEEP_POLICY == 0).then_some(policy),
            flags: sched_flags,
            nice: (u32_at(16) as i32).clamp(-20, 19),
            priority: u32_at(20),
            runtime: u64_at(24),
            deadline: u64_at(32),
            period: u64_at(40),
            util_min: u32_at(48),
            util_max: u32_at(52),
        };
        let target = self.sched_thread(thread, pid)?;
        if sched_flags & scheduling::FLAG_KEEP_PARAMS != 0 {
            // get_params.
            let current = target.group.sched(target.tid);
            if current.deadline_policy() {
                attr.priority = current.priority;
                attr.runtime = current.runtime;
                attr.deadline = current.deadline;
                attr.period = current.period;
                attr.flags = attr.flags & !0x1000_0006 | current.dl_flags;
            } else if scheduling::rt_policy(current.policy) {
                attr.priority = current.priority;
            } else {
                attr.nice = target.nice;
                attr.runtime = current
                    .slice
                    .unwrap_or_else(|| crate::syscalls::scheduler_slice(&*self.host).slice);
            }
        }
        self.apply_sched(thread, &target, &attr)
    }
    /// Decides and makes a change of scheduling attributes
    /// ([`scheduling::set`]), with the machine's share for deadline tasks
    /// ([`scheduling::Room`]).
    fn apply_sched(
        &self,
        thread: &Thread,
        target: &PriorityThread,
        attr: &scheduling::Attr,
    ) -> Result<u64, Errno> {
        let caller = thread.state.credentials.task_ids();
        let cpus = crate::cpus::online_count(&*self.host);
        let every_cpu = target.group.affinity(target.tid).is_none_or(|mask| {
            crate::cpus::online(&*self.host).within(&crate::cpus::Set::of(mask))
        });
        let mut decided = scheduling::Target {
            sched: scheduling::Sched::default(),
            nice: target.nice,
            nice_limit: target.nice_limit,
            rtprio_limit: target.rtprio_limit,
            same_owner: caller.euid == target.ids.euid || caller.euid == target.ids.uid,
            every_cpu,
            base_slice: crate::syscalls::scheduler_slice(&*self.host).slice,
        };
        // Held until the change is made ([`crate::sysctl::Machine`]).
        let share = self.processes.sysctls.rt_share();
        let room = scheduling::Room {
            share: *share,
            cpus,
            others: self
                .processes
                .deadline_taken(&*self.host, Some((&target.group, target.tid))),
        };
        let may_nice = caller.capable(crate::credentials::CAP_SYS_NICE);
        let now = self.host.clock(ClockId::Monotonic).unwrap_or(0);
        let cpu = target.group.last_thread_cpu(target.tid).unwrap_or(0);
        let inbox = target.group.inbox_of(target.tid);
        let who = (Arc::downgrade(&target.group), target.tid);
        // Decided and made under the lock, so that no other change of the
        // thread's attributes (a write of its timer slack) comes between.
        let change = target.group.change_sched(target.tid, |sched| {
            decided.sched = *sched;
            let change = scheduling::set(&decided, attr, may_nice, room)?;
            let mut change = change;
            // Whether it sleeps now, as its wake-up takes the lock too.
            // It is looked at once, for all that follows from it.
            let mut seen = inbox
                .as_ref()
                .map_or((Look::Awake, 0), |inbox| inbox.blocked_flag().seen());
            if target.tid == thread.tid {
                seen.0 = Look::Awake;
            }
            let deadline = change.sched.dl_set_from(sched, now, cpu, &seen);
            let mut left = self.processes.sysctls.dl_left();
            if change.sched.deadline_policy() {
                left.returns(&who);
            } else if sched.deadline_policy() {
                left.leaves(sched, now, seen.0, Some(who));
            }
            drop(left);
            *sched = change.sched;
            Ok::<_, Errno>((change, deadline))
        });
        drop(share);
        let change = change?;
        let (change, deadline) = change;
        target.group.mark_deadline(
            target.tid,
            change.sched.deadline_policy() || change.sched.dl_undecided(),
        );
        if let Some(nice) = change.nice {
            target.group.update_nice(target.tid, nice);
        }
        // A priority-inheritance wait of the thread moves, and what it
        // lends follows, as Linux's `rt_mutex_adjust_pi`; what it is lent
        // stays (`rt_effective_prio`).
        let nice = target.group.nice(target.tid).unwrap_or(0);
        let prio = scheduling::normal_prio(change.sched.policy, change.sched.priority, nice);
        target
            .group
            .futexes
            .retune(target.tid, prio, deadline, false);
        Ok(0)
    }
    /// `unshare(flags)`, as Linux's `ksys_unshare` with its checks in order.
    /// `CLONE_FILES` and `CLONE_FS` give the thread its own descriptor table
    /// and its own working directory and umask; `CLONE_THREAD`,
    /// `CLONE_SIGHAND` and `CLONE_VM` succeed where there is nothing to
    /// unshare (one thread, dispositions and memory no other process shares)
    /// and are `EINVAL` otherwise, as Linux has them. `CLONE_SYSVSEM` and
    /// `CLONE_NEWIPC` leave the semaphore undo list, as an exit does
    /// (`exit_sem`). A namespace flag gives the thread a new namespace of
    /// that kind ([`crate::namespaces::check`] has which).
    fn unshare(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        flags: u64,
    ) -> Result<u64, Errno> {
        const VM: u64 = 0x100;
        const FS: u64 = 0x200;
        const FILES: u64 = 0x400;
        const SIGHAND: u64 = 0x800;
        const THREAD: u64 = 0x1_0000;
        const NEWNS: u64 = crate::namespaces::CLONE_NEWNS;
        const SYSVSEM: u64 = 0x4_0000;
        const NEWUSER: u64 = crate::namespaces::CLONE_NEWUSER;
        const NAMESPACES: u64 = crate::namespaces::ALL;
        const EMPTY: u64 = crate::namespaces::UNSHARE_EMPTY_MNTNS;
        let mut flags = flags;
        if flags & NEWUSER != 0 {
            flags |= THREAD | FS;
        }
        if flags & VM != 0 {
            flags |= SIGHAND;
        }
        if flags & SIGHAND != 0 {
            flags |= THREAD;
        }
        if flags & EMPTY != 0 {
            flags |= NEWNS;
        }
        if flags & NEWNS != 0 {
            flags |= FS;
        }
        // check_unshare_flags.
        if flags
            & !(THREAD | FS | NEWNS | SIGHAND | VM | FILES | SYSVSEM | NEWUSER | NAMESPACES | EMPTY)
            != 0
        {
            return Err(Errno::EINVAL);
        }
        if flags & (THREAD | SIGHAND | VM) != 0 && self.group.active_threads() > 1 {
            return Err(Errno::EINVAL);
        }
        if flags & (SIGHAND | VM) != 0 && self.group.shares_actions() {
            return Err(Errno::EINVAL);
        }
        if flags & VM != 0 && self.processes.shares_memory(self.process.pid, mem) {
            return Err(Errno::EINVAL);
        }
        // unshare_fs and unshare_fd come first: the copy of a shared table
        // fails when `fs.nr_open` no longer lets one hold its numbers.
        let files = if flags & FILES != 0 {
            Some(self.files.unshared(flags & FS == 0, None)?)
        } else if flags & FS != 0 {
            Some(self.files.for_clone(true, false)?)
        } else {
            None
        };
        // unshare_userns, then unshare_nsproxy_namespaces with the
        // credentials it gave.
        let own = self.group.namespaces(thread.tid);
        let most = self
            .processes
            .namespace_most(self.process.pid, &thread.state.credentials);
        let credentials = crate::namespaces::user_for(
            &own,
            &thread.state.credentials,
            flags,
            most,
            self.files.chrooted(),
        )?;
        crate::namespaces::check(flags, credentials.administers_own())?;
        // unshare_nsproxy_namespaces takes UNSHARE_EMPTY_MNTNS as
        // CLONE_EMPTY_MNTNS, which copy_mnt_ns checks first.
        let empty = flags & EMPTY != 0;
        if empty {
            let flags = crate::namespaces::CLONE_EMPTY_MNTNS;
            crate::namespaces::empty_mounts_allowed(flags, &credentials, self.files.chrooted())?;
        }
        let mut mounts = None;
        if flags & NAMESPACES != 0 {
            let mut namespaces = own.unshared(flags & !EMPTY, &credentials)?;
            crate::netconf::inherit_new(&namespaces, flags, self.files.network.as_ref());
            namespaces.user = crate::namespaces::Entered::new(Arc::clone(&credentials.user.0));
            if flags & NEWNS != 0 {
                mounts = Some(crate::namespaces::copy_mounts(
                    &namespaces.mnt,
                    &own.mnt,
                    &credentials.user.0,
                    &self.files,
                    empty,
                ));
            }
            if flags & crate::namespaces::CLONE_NEWIPC != 0 {
                namespaces.ipc.space.mq.made_by(
                    credentials.fsuid,
                    credentials.fsgid,
                    self.host.clock(ClockId::Realtime).unwrap_or(0),
                );
            }
            self.group.set_namespaces(thread.tid, namespaces);
        }
        if credentials != thread.state.credentials {
            if credentials.user != thread.state.credentials.user
                && let Some(task) = self.processes.counted(&thread.state)
            {
                task.enter(credentials.place());
            }
            self.group.set_task_ids(thread.tid, credentials.task_ids());
            self.group.own_keyrings(thread.tid);
            thread.state.credentials = credentials;
        }
        if let Some(files) = files {
            self.files = files;
        }
        // CLONE_NEWNS took a working directory and root of the thread's own,
        // which are now on the new namespace's copies.
        if let Some(mounts) = mounts {
            if empty {
                self.files.set_empty_mount_table(mounts);
            } else {
                self.files.set_mount_table(mounts);
            }
        }
        if flags & (SYSVSEM | crate::namespaces::CLONE_NEWIPC) != 0 {
            self.group
                .leave_sem_undo_list(thread.tid, self.process.pid, self.wall_seconds());
        }
        // ksys_unshare: CLONE_NEWIPC orphans the segments it made in the old
        // namespace (`exit_shm`).
        if flags & crate::namespaces::CLONE_NEWIPC != 0 {
            self.group.leave_shm(thread.tid);
        }
        // Every unshare that succeeds tells perf the namespaces, new or not.
        self.namespaces_record(thread);
        Ok(0)
    }
    /// `perf_event_namespaces` of the thread, after its `unshare` or `setns`.
    fn namespaces_record(&self, thread: &Thread) {
        let events = &self.processes.perf_events;
        if !crate::perf::wanted(events) {
            return;
        }
        let who = crate::perf::Who {
            pid: self.process.pid,
            tid: thread.tid,
            cpu: thread.state.cpu.on.map_or(0, |(cpu, _)| cpu),
        };
        let namespaces = self.group.namespaces(thread.tid);
        crate::perf::namespaces(events, &self.group, &who, (who.pid, who.tid), &namespaces);
    }
    /// `setpriority(which, who, nice)`: sets the nice value of every thread
    /// the caller may change to `nice`, cut to -20..19, as Linux's
    /// `set_one_prio`. Going lower needs CAP_SYS_NICE or room in the thread's
    /// RLIMIT_NICE. A refusal is reported though other threads changed, the
    /// last one when there are several.
    fn setpriority(&self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        let sender = thread.state.credentials.task_ids();
        let threads = self.processes.priority_threads(
            a[0] as i32,
            self.priority_who(thread.tid, a[0] as i32, a[1] as i32),
            self.process.pid,
            thread.tid,
            sender.uid,
        )?;
        let nice = (a[2] as i32).clamp(-20, 19);
        let mut result = Err(Errno(3));
        for found in threads {
            if !sender.may_set_priority(&found.ids) {
                result = Err(Errno::EPERM);
            } else if nice < found.nice
                && (20 - nice) as u64 > found.nice_limit
                && !sender.capable(crate::credentials::CAP_SYS_NICE)
            {
                result = Err(Errno::EACCES);
            } else {
                found.group.update_nice(found.tid, nice);
                // Linux's `set_user_nice` gives a thread that is not
                // real-time or deadline its own priority again, taking back
                // what waiters for its locks lent it unless real-time.
                let sched = found.group.sched(found.tid);
                if nice != found.nice && !sched.real_time_or_deadline() {
                    let prio = scheduling::normal_prio(sched.policy, sched.priority, nice);
                    found.group.futexes.retune(found.tid, prio, None, true);
                }
                if result == Err(Errno(3)) {
                    result = Ok(0);
                }
            }
        }
        result
    }
    fn setpgid(&self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        let pgid = a[1] as u32 as i32;
        if pgid < 0 {
            return Err(Errno::EINVAL);
        }
        let pid = self.target_pid(thread.tid, a[0])?;
        let pgid = if pgid == 0 {
            pid
        } else {
            Self::named(&self.pid_space(thread.tid), pgid as u32)
        };
        self.processes
            .set_pgid(self.process.pid, pid, pgid)
            .map(|()| 0)
    }
    fn prlimit(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        pid: u64,
        resource: u64,
        new: u64,
        old: u64,
    ) -> Result<u64, Errno> {
        // Linux's order: read the new limit, find the process, check and set
        // the limit, and only then write the old one out.
        let new = if new == 0 {
            None
        } else {
            let soft = mem.read_u64(GuestAddr(new)).map_err(|_| Errno::EFAULT)?;
            let hard = mem
                .read_u64(GuestAddr(new + 8))
                .map_err(|_| Errno::EFAULT)?;
            Some((soft, hard))
        };
        let named = self.target_pid(thread.tid, pid)?;
        let own = pid as u32 == 0 || named == thread.tid;
        let resource = usize::try_from(resource as u32).map_err(|_| Errno::EINVAL)?;
        let sender = thread.state.credentials.task_ids();
        let (soft, hard) = self.processes.limit(sender, own, named, resource, new)?;
        // The old limits are one `copy_to_user`, up to the page that faults.
        if old != 0 {
            let bytes = [soft.to_le_bytes(), hard.to_le_bytes()].concat();
            crate::syscalls::copy_whole(mem, old, &bytes)?;
        }
        Ok(0)
    }
    /// `setns(fd, nstype)`, as Linux's: `fd` is a namespace file of
    /// `/proc/<pid>/ns`, whose kind `nstype` names or is 0, or a pidfd and
    /// the namespaces of its process to enter (`EINVAL` for none or another
    /// flag). Each is checked in Linux's order (`validate_nsset`) before
    /// any is entered: a user namespace must not be the thread's own, nor be
    /// entered by a thread sharing its memory or working directory
    /// (`EINVAL`), nor by a chrooted one without CAP_SYS_CHROOT in its own
    /// (`EPERM`, since Linux's 2f5b01184af4; 7.0 lets it), and needs
    /// CAP_SYS_ADMIN in it (`EPERM`), and is then the one the thread is to
    /// be in for the checks after it, which still ask the thread's
    /// capabilities as they are: nothing is its until each has passed; a mount
    /// namespace needs CAP_SYS_ADMIN and CAP_SYS_CHROOT, and a working
    /// directory no other thread shares (with other kinds too since Linux's
    /// 948e604aca8a; 7.0 then looks at a copy of it); a
    /// time namespace a thread alone in its memory (`EUSERS`); every one
    /// CAP_SYS_ADMIN over it, in the user namespace that owns it, and in
    /// the one the thread is to be in (`EPERM`); a PID namespace is the thread's own or
    /// one nested in it (`EINVAL`). Entering a mount namespace moves the
    /// working directory to its root; a PID namespace is the one children
    /// take, and a time namespace is the thread's and its children's.
    fn setns(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        use crate::namespaces::{self as ns, Kind};
        let flags = a[1];
        let d = self.files.descriptor(a[0])?;
        // `fdget` takes no `O_PATH` descriptor, of a namespace or a pidfd.
        if d.file.flags() & crate::files::O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        let any = d.file.as_any();
        let (flags, theirs) =
            if let Some(file) = any.and_then(|v| v.downcast_ref::<ns::NamespaceFile>()) {
                let kind = file.namespace.kind.flag();
                if flags != 0 && flags != kind {
                    return Err(Errno::EINVAL);
                }
                (kind, Err(file.namespace.clone()))
            } else if let Some(pidfd) = pidfd_of(&*d.file) {
                if flags == 0 || flags & !ns::ALL != 0 {
                    return Err(Errno::EINVAL);
                }
                // The task it names, a thread with `PIDFD_THREAD`, as Linux's
                // `pid_task` finds it, and that task's namespaces.
                let task = pidfd.target();
                let pid = self.processes.process_of_task(task).ok_or(Errno(3))?;
                let view = self
                    .processes
                    .view(pid)
                    .filter(|view| !view.zombie)
                    .ok_or(Errno(3))?; // ESRCH
                // ptrace_may_access with the real IDs.
                let target = view.group.task_ids(pid, task);
                if pid != self.process.pid
                    && !thread.state.credentials.may_read_ids(
                        &target,
                        (view.dumpable.user(), &view.exec_user),
                        true,
                    )
                {
                    return Err(Errno::EPERM);
                }
                // A task that has let go of its namespaces, as a leader
                // that ended before its other threads, has none to enter.
                (flags, Ok(view.group.held_namespaces(task).ok_or(Errno(3))?))
            } else {
                return Err(Errno::EINVAL);
            };
        let namespace = |kind: Kind| match &theirs {
            Err(one) => one.clone(),
            Ok(all) => match kind {
                Kind::Net => all.net.clone(),
                Kind::Uts => all.uts.clone(),
                Kind::Ipc => all.ipc.clone(),
                Kind::Pid => all.pid.clone(),
                Kind::User => Arc::clone(&all.user),
                Kind::Mnt => all.mnt.clone(),
                Kind::Cgroup => all.cgroup.clone(),
                Kind::Time => all.time.clone(),
            },
        };
        let caller = thread.state.credentials.clone();
        let mut credentials = caller.clone();
        let order = [
            Kind::User,
            Kind::Mnt,
            Kind::Uts,
            Kind::Ipc,
            Kind::Pid,
            Kind::Cgroup,
            Kind::Net,
            Kind::Time,
        ];
        let entered: Vec<Kind> = order
            .into_iter()
            .filter(|kind| flags & kind.flag() != 0)
            .collect();
        for &kind in &entered {
            credentials.landlock.namespaces(kind.flag())?;
            let target = namespace(kind);
            // The caller is asked as it is: what the user namespace's step
            // prepared says only which user namespace the second question
            // names, as nothing is the thread's until every step has passed.
            let has = |cap: u64, ns: &ns::Namespace| caller.capable_in(cap, ns);
            let admin = has(crate::credentials::CAP_SYS_ADMIN, target.owner())
                && has(crate::credentials::CAP_SYS_ADMIN, &credentials.user.0);
            match kind {
                // userns_install.
                Kind::User => {
                    if Arc::ptr_eq(&target, &credentials.user.0)
                        || self.group.active_threads() > 1
                        || self.processes.shares_memory(self.process.pid, mem)
                        || self.files.shares_fs()
                    {
                        return Err(Errno::EINVAL);
                    }
                    if self.files.chrooted() && !credentials.may_chroot()
                        || !credentials.capable_in(crate::credentials::CAP_SYS_ADMIN, &target)
                    {
                        return Err(Errno::EPERM);
                    }
                    credentials =
                        credentials.in_user_namespace(crate::users::UserNs(Arc::clone(&target)));
                }
                Kind::Mnt
                    if !admin || !has(crate::credentials::CAP_SYS_CHROOT, &credentials.user.0) =>
                {
                    return Err(Errno::EPERM);
                }
                Kind::Mnt if self.files.shares_fs() => {
                    return Err(Errno::EINVAL);
                }
                Kind::Time
                    if self.group.active_threads() > 1
                        || self.processes.shares_memory(self.process.pid, mem) =>
                {
                    return Err(Errno(87)); // EUSERS
                }
                _ if !admin => return Err(Errno::EPERM),
                // pidns_install: only the thread's own PID namespace or one
                // nested in it, so that its children stay within it.
                Kind::Pid if !target.is_within(&self.pid_space(thread.tid)) => {
                    return Err(Errno::EINVAL);
                }
                _ => {}
            }
        }
        let mut mine = (*self.group.namespaces(thread.tid)).clone();
        for kind in entered {
            let new = namespace(kind);
            match kind {
                Kind::Net => mine.net = new,
                Kind::Uts => mine.uts = new,
                // ipcns_install leaves the semaphore undo list (`exit_sem`),
                // and commit_nsset orphans the segments made (`exit_shm`).
                Kind::Ipc => {
                    mine.ipc = new;
                    self.group.leave_sem_undo_list(
                        thread.tid,
                        self.process.pid,
                        self.wall_seconds(),
                    );
                    self.group.leave_shm(thread.tid);
                }
                Kind::Pid => mine.pid_for_children = new,
                Kind::User => mine.user = crate::namespaces::Entered::new(new),
                Kind::Mnt => {
                    self.files
                        .set_mount_table(crate::namespaces::mount_table(&new, &self.files));
                    mine.mnt = new;
                    self.files.enter_root();
                }
                Kind::Cgroup => mine.cgroup = new,
                Kind::Time => {
                    new.offsets.freeze();
                    if !Arc::ptr_eq(&new, &mine.time) {
                        crate::namespaces::join_time(mem, &new);
                    }
                    mine.time = new.clone();
                    mine.time_for_children = new;
                }
            }
        }
        self.group.set_namespaces(thread.tid, mine);
        if credentials != thread.state.credentials {
            if credentials.user != thread.state.credentials.user
                && let Some(task) = self.processes.counted(&thread.state)
            {
                task.enter(credentials.place());
            }
            // As any change of credentials (`commit_creds`).
            if thread.state.credentials.resets_dumpable(&credentials) {
                self.processes
                    .credentials_changed(self.process.pid, thread.tid);
            }
            self.group.set_task_ids(thread.tid, credentials.task_ids());
            self.group.own_keyrings(thread.tid);
            thread.state.credentials = credentials;
        }
        self.namespaces_record(thread);
        Ok(0)
    }
    /// `clone` of a new process, `fork` and `vfork` ([`Self::clone_process`]);
    /// before the child runs, the `userfaultfd`s whose registrations it
    /// kept have their `UFFD_EVENT_FORK` read, as Linux's `dup_mmap` waits
    /// for them (`dup_userfaultfd_complete`).
    fn fork_process(
        &mut self,
        parent: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        let (number, events) = self.clone_process(parent, mem, a)?;
        let mut c = crate::syscalls::Context {
            number: 56,
            tid: parent.tid,
            host: &*self.host,
            shared_host: &self.host,
            files: &mut self.files,
            process: &mut parent.state,
            cpu: &mut parent.cpu,
            mem,
            cancellation: &self.cancellation,
            inbox: &self.inbox,
            group: &self.group,
            processes: &self.processes,
        };
        events.deliver(&mut c);
        Ok(number)
    }
    /// Refuses a `fork` (`ENOMEM`) whose copy of `mem` overcommit does not
    /// allow, as Linux's `dup_mmap` charges each VMA it copies that is
    /// charged ([`crate::processes::Processes::overcommit`]), not those of
    /// `MADV_DONTFORK`, before it copies the VMA.
    fn fork_charge(&self, parent: &Thread, mem: &AddressSpace) -> Result<(), Errno> {
        const CAP_SYS_ADMIN: u64 = 1 << 21;
        use paludarium_mmu::{Overcommit, vm};
        let admin = parent.state.credentials.capable(CAP_SYS_ADMIN);
        let mut overcommit = self.processes.overcommit(mem, admin);
        if overcommit == Overcommit::Always {
            return Ok(());
        }
        let view = mem.view();
        let mut next = 0;
        while let Some(vma) = view.vma_from(next) {
            if vma.flags & (vm::ACCOUNT | vm::DONTCOPY) == vm::ACCOUNT
                && !overcommit.take((vma.end - vma.start) / 4096)
            {
                return Err(Errno::ENOMEM);
            }
            next = vma.end;
        }
        Ok(())
    }
    /// With `CLONE_PIDFD`, a close-on-exec pidfd of task `tid`, which PID
    /// namespace `space` numbers, goes into the caller's descriptor table,
    /// after the child's copy of it, and its number to `address`, as
    /// Linux's `copy_process` makes it with `pidfd_prepare`: of the thread
    /// itself with `CLONE_THREAD` (`PIDFD_THREAD`), and with
    /// `CLONE_PIDFD_AUTOKILL` one whose closing kills the child. Where the
    /// number cannot be written the task is not made (`EFAULT`), and its ID
    /// is given back. So it is, the pidfd closed again, with
    /// `CLONE_INTO_CGROUP`, whose descriptor is asked only then (`EBADF`).
    pub(crate) fn clone_pidfd(
        &mut self,
        flags: u64,
        address: u64,
        tid: u32,
        space: &Arc<Namespace>,
        mem: &AddressSpace,
    ) -> Result<(), Errno> {
        let into_cgroup = flags & CLONE_INTO_CGROUP != 0;
        if flags & CLONE_PIDFD == 0 {
            if into_cgroup {
                self.processes.abandon(tid);
                return Err(Errno::EBADF);
            }
            return Ok(());
        }
        let mut file_flags = 2;
        if flags & 0x10000 != 0 {
            file_flags |= PIDFD_THREAD as u32;
        }
        if flags & CLONE_PIDFD_AUTOKILL != 0 {
            file_flags |= PIDFD_AUTOKILL;
        }
        let task = self.processes.task_ref(tid);
        let attr = self.processes.register(task, Arc::clone(space));
        let pidfd = PidFd::with(&self.processes, task, file_flags, attr);
        // The ID goes back before the pidfd does, so that one with
        // `CLONE_PIDFD_AUTOKILL` names no task as it closes.
        match self.files.install(pidfd, true, self.group.nofile()) {
            Ok(fd) => {
                let written = mem.write(GuestAddr(address), &fd.to_le_bytes()).is_ok();
                if written && !into_cgroup {
                    return Ok(());
                }
                self.processes.abandon(tid);
                self.files.uninstall(fd);
                Err(if written { Errno::EBADF } else { Errno::EFAULT })
            }
            Err(e) => {
                self.processes.abandon(tid);
                Err(e)
            }
        }
    }
    fn clone_process(
        &mut self,
        parent: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<(u64, crate::userfaultfd::Events), Errno> {
        let flags = a[0];
        let known = 0xff
            | 0x100
            | 0x200
            | 0x400
            | 0x800
            // CLONE_PTRACE, which ptrace_cloned follows.
            | 0x2000
            | 0x4000
            | CLONE_PARENT
            | 0x40000
            | 0x80000
            | 0x100000
            | 0x200000
            | 0x400000
            // CLONE_UNTRACED.
            | 0x800000
            | 0x1000000
            | CLONE_CLEAR_SIGHAND
            | CLONE_AUTOREAP
            | CLONE_NNP
            | CLONE_PIDFD
            | CLONE_PIDFD_AUTOKILL
            | CLONE_INTO_CGROUP
            | crate::namespaces::CLONE_EMPTY_MNTNS
            | crate::namespaces::ALL & !crate::namespaces::CLONE_NEWTIME
            | crate::namespaces::CLONE3_NEWTIME;
        // A new mount or user namespace needs a new working directory and
        // root, which CLONE_FS would share.
        let namespaces = namespace_flags(flags);
        if flags & 0x200 != 0
            && namespaces & (crate::namespaces::CLONE_NEWNS | crate::namespaces::CLONE_NEWUSER) != 0
        {
            return Err(Errno::EINVAL);
        }
        if flags & 0x800 != 0 && flags & 0x100 == 0 || flags & 0xff > 64 {
            return Err(Errno::EINVAL);
        }
        // The init of a PID namespace makes no sibling.
        if flags & !known != 0 || flags & CLONE_PARENT != 0 && self.group.unkillable() {
            return Err(Errno::EINVAL);
        }
        // An autoreaped child has no parent to name another, nor a signal
        // for it; nor does such a child make a sibling.
        if flags & CLONE_AUTOREAP != 0 && (flags & CLONE_PARENT != 0 || flags & 0xff != 0)
            || flags & CLONE_PARENT != 0 && self.processes.autoreaps(self.process.pid)
        {
            return Err(Errno::EINVAL);
        }
        pidfd_allowed(flags, &a, &parent.state.credentials)?;
        // sched_fork: a deadline task's child is EAGAIN.
        let (sched, reset_nice) = self
            .group
            .sched(parent.tid)
            .forked(self.group.nice(parent.tid).unwrap_or(0))?;
        // copy_namespaces; CLONE_NEWIPC leaves the semaphore undo list,
        // which CLONE_SYSVSEM would share.
        // copy_creds first, whose new user namespace the others are in.
        let own = self.group.namespaces(parent.tid);
        let most = self
            .processes
            .namespace_most(self.process.pid, &parent.state.credentials);
        let credentials = crate::namespaces::user_for(
            &own,
            &parent.state.credentials,
            namespaces,
            most,
            self.files.chrooted(),
        )?;
        // The child counts for its own user, in the new user namespace.
        let task = self.processes.charge_task(&parent.state, &credentials)?;
        // copy_files, before copy_mm: a copy of the table fails when
        // `fs.nr_open` no longer lets one hold its numbers (`EMFILE`).
        let mut files = self
            .files
            .for_clone(flags & 0x400 != 0, flags & 0x200 != 0)?;
        // copy_mm, before copy_namespaces: `dup_mm` fails with `ENOMEM` when a
        // pinned page's copy finds no room.
        let child_mem = if flags & 0x100 == 0 {
            self.fork_charge(parent, mem)?;
            Some(Arc::new(mem.fork()?))
        } else {
            None
        };
        crate::namespaces::check(namespaces, credentials.administers_own())?;
        if namespaces & crate::namespaces::CLONE_NEWIPC != 0 && flags & 0x40000 != 0 {
            return Err(Errno::EINVAL);
        }
        let empty = flags & crate::namespaces::CLONE_EMPTY_MNTNS;
        crate::namespaces::empty_mounts_allowed(empty, &credentials, self.files.chrooted())?;
        let mut child_namespaces = own.for_child(namespaces, flags & 0x100 != 0, &credentials)?;
        // A child that enters another time namespace (`timens_on_fork`).
        if let Some(child_mem) = &child_mem
            && !Arc::ptr_eq(&child_namespaces.time, &own.time)
        {
            crate::namespaces::join_time(child_mem, &child_namespaces.time);
        }
        crate::netconf::inherit_new(&child_namespaces, namespaces, self.files.network.as_ref());
        child_namespaces.user = crate::namespaces::Entered::new(Arc::clone(&credentials.user.0));
        let mounts = (namespaces & crate::namespaces::CLONE_NEWNS != 0).then(|| {
            crate::namespaces::copy_mounts(
                &child_namespaces.mnt,
                &own.mnt,
                &credentials.user.0,
                &self.files,
                empty != 0,
            )
        });
        if namespaces & crate::namespaces::CLONE_NEWIPC != 0 {
            child_namespaces.ipc.space.mq.made_by(
                credentials.fsuid,
                credentials.fsgid,
                self.host.clock(ClockId::Realtime).unwrap_or(0),
            );
        }
        clone_base(flags, a[4])?;
        let mut userfaults = crate::userfaultfd::Events::default();
        if let Some(child_mem) = &child_mem {
            crate::userfaultfd::fork(&child_mem.view(), &mut userfaults);
        }
        // Numbered in the PID namespace children take, and those it is in.
        let space = child_namespaces.pid.clone();
        let set_tid = std::mem::take(&mut self.set_tid);
        let pid = self
            .processes
            .allocate_in(&space, &set_tid, &parent.state.credentials)?;
        self.clone_pidfd(flags, a[5], pid, &space, mem)?;
        let group = Arc::new(self.group.fork(flags & 0x800 != 0));
        if !space.is_first() && space.init() == Some(pid) {
            group.set_unkillable();
        }
        // CLONE_CLEAR_SIGHAND resets the actions as execve does.
        if flags & CLONE_CLEAR_SIGHAND != 0 {
            group.exec_actions();
        }
        let inbox = Arc::new(SignalInbox::default());
        // The child's registers are a copy of the parent's in this call,
        // as Linux's `copy_thread` copies `pt_regs` (`/proc/<pid>/syscall`).
        inbox.enter_kernel(self.inbox.entry());
        inbox.count_in(group.account(task.counted()));
        group.count_pending(task.counted());
        group.set_process_inbox(inbox.clone());
        if let Some(value) = self.group.nice(parent.tid) {
            group.set_nice(pid, if reset_nice { 0 } else { value });
        }
        group.set_sched(pid, sched);
        group.set_login(pid, self.group.login(parent.tid));
        if let Some(mask) = self.group.affinity(parent.tid) {
            group.set_affinity(pid, mask);
        }
        self.group
            .numa()
            .new_process(group.numa(), parent.tid, pid, flags & 0x100 != 0);
        self.group
            .aio()
            .new_process(group.aio(), child_mem.as_deref(), group.numa());
        // With CLONE_VM it shares the address space's futex hash, which grows
        // by the maker's threads as for a thread; a copy has none.
        if child_mem.is_none() {
            let hash = self.group.futex_hash().get();
            hash.grow(
                self.group.threads().len(),
                crate::cpus::online_count(&*self.host),
            );
            group.futex_hash().set(hash);
        }
        // `copy_process` notes when the child was made (`start_boottime`).
        group.set_started(pid, self.host.clock(ClockId::Boottime).unwrap_or(0));
        inbox.tif().set_blocked(parent.state.signal_mask);
        group.register(pid, inbox.clone());
        // copy_semundo: CLONE_SYSVSEM shares the undo list, which the
        // parent is given first if it has none.
        if flags & 0x40000 != 0 {
            group.set_sem_undo_list(pid, self.group.sem_undo_list(parent.tid).share());
        }
        let mut state = parent.state.clone();
        state.credentials = credentials.clone();
        state.pid = pid;
        // A new process keeps the session keyring, not the thread's or the
        // process's keyring (`copy_creds`).
        group.set_keyrings(pid, self.group.keyrings(parent.tid).for_process());
        state.pending.clear();
        // Nothing has come for the new task yet, which its group counts.
        state.arrivals = 0;
        state.frames.clear();
        state.exit_status = None;
        state.timer = signals::RealTimer::default();
        // A new process has taken no `LANDLOCK_RESTRICT_SELF_TSYNC` of its own.
        state.credentials.landlock_sync = 0;
        // Nor any `SECCOMP_FILTER_FLAG_TSYNC`; it starts with the parent's
        // seccomp state as it is now.
        state.seccomp = self
            .group
            .seccomp_of_state(parent.tid, &parent.state.seccomp);
        state.seccomp_sync = 0;
        // The child is a user of its filters until it ends.
        if state.seccomp.mode != 0 {
            group.seccomp_threads().insert(pid, state.seccomp.clone());
        }
        state.clear_child_tid = if flags & 0x200000 != 0 { a[3] } else { 0 };
        // `sas_ss_reset`, but not for a vfork, whose maker sleeps on.
        if flags & 0x4100 == 0x100 {
            state.alt_stack = crate::AltStack::default();
        }
        if flags & 0x100 != 0 {
            // A child sharing the memory registers its own rseq area, as
            // Linux's rseq_fork gives a CLONE_VM child none.
            state.rseq = None;
            state.rseq_notify = false;
        }
        state.on_cpu = None;
        if flags & CLONE_CLEAR_SIGHAND != 0 {
            state.signal_actions = signals::flushed(&state.signal_actions);
        }
        if flags & CLONE_NNP != 0 {
            state.no_new_privs = true;
        }
        let mut cpu = parent.cpu.clone();
        cpu.gpr[reg::RAX] = 0;
        if a[1] != 0 {
            cpu.gpr[reg::RSP] = a[1];
        }
        // CLONE_SETTLS: `do_arch_prctl_64`'s ARCH_SET_FS, which also nulls
        // the fs selector.
        if flags & 0x80000 != 0 {
            cpu.fs_base = a[4];
            cpu.segments[paludarium_cpu::segments::FS] = 0;
        }
        // The parent's word has the child as the parent's PID namespace
        // numbers it, which `clone` returns; the child's, as its own does.
        let number = self.pid_space(parent.tid).number(pid);
        if flags & 0x100000 != 0 {
            let _ = mem.write(GuestAddr(a[2]), &number.to_le_bytes());
        }
        if flags & 0x1000000 != 0 {
            let _ = child_mem
                .as_deref()
                .unwrap_or(mem)
                .write(GuestAddr(a[3]), &space.number(pid).to_le_bytes());
        }
        let release = (flags & 0x4000 != 0).then(|| Arc::new(AtomicBool::new(false)));
        state.counted = task.counted();
        group.set_task_ids(pid, credentials.task_ids());
        group.set_namespaces(pid, child_namespaces);
        self.processes.insert(
            pid,
            (self.process.pid, parent.tid),
            group.clone(),
            (
                (flags & CLONE_PARENT == 0).then_some((flags & 0xff) as i32),
                release.clone(),
                flags & 0x100 != 0,
            ),
            task,
            space,
        );
        if flags & CLONE_AUTOREAP != 0 {
            self.processes.set_autoreap(pid);
        }
        files.opener = crate::files::Opener::new(&group, pid);
        let mut child = Kernel {
            host: self.host.clone(),
            process: crate::Process { pid },
            table: crate::SyscallTable::u1(),
            files,
            cancellation: inbox.wake_token(),
            inbox,
            group,
            copies: None,
            armed: false,
            pace: crate::Pace::default(),
            processes: self.processes.clone(),
            pending_child: None,
            spawn_memory: child_mem,
            exec_memory: None,
            exec_closes: None,
            vfork_release: release.clone(),
            thread_release: None,
            vfork_wait: None,
            unimplemented: self.unimplemented.clone(),
            task: None,
            published: None,
            set_tid: Vec::new(),
            seat: None,
        };
        if let Some(mounts) = mounts {
            if empty != 0 {
                child.files.set_empty_mount_table(mounts);
            } else {
                child.files.set_mount_table(mounts);
            }
        }
        // Shown in /proc from the start, before its first system call.
        let memory = child.spawn_memory.clone();
        child.publish(pid, &state, memory.as_deref().unwrap_or(mem));
        // perf_event_init_task: the process inherits the events of the
        // thread that made it that have `inherit`.
        crate::perf::clone(
            &self.processes.perf_events,
            &self.group,
            &crate::perf::Who {
                pid: self.process.pid,
                tid: parent.tid,
                cpu: parent.state.cpu.on.map_or(0, |(cpu, _)| cpu),
            },
            &child.group,
            pid,
            flags,
        );
        state.cpu.made();
        self.vfork_wait = release;
        self.pending_child = Some((
            Box::new(child),
            Thread {
                tid: pid,
                cpu,
                state,
            },
        ));
        Ok((u64::from(number), userfaults))
    }
    /// The PID namespace thread `tid` is in, which numbers the tasks it
    /// names and sees.
    pub(crate) fn pid_space(&self, tid: u32) -> Arc<Namespace> {
        self.group.namespaces(tid).pid.clone()
    }
    /// The task a thread of PID namespace `space` names by `number`, or
    /// [`NOBODY`] for one it does not number, which nothing matches.
    fn named(space: &Namespace, number: u32) -> u32 {
        space.task(number).unwrap_or(NOBODY)
    }
    fn wait4(&self, thread: &mut Thread, mem: &AddressSpace, a: [u64; 6]) -> Result<u64, Errno> {
        // An `int`, whose sign bit `__WCLONE` is.
        let options = u64::from(a[2] as u32);
        if options & !(WNOHANG | 2 | 8 | WNOTHREAD | WALL | WCLONE) != 0 {
            return Err(Errno::EINVAL);
        }
        // -1 is any child, 0 this process's group, below -1 that group, as
        // the caller's PID namespace numbers them, and so is what it gives.
        let space = self.pid_space(thread.tid);
        let wanted = match a[0] as i32 {
            -1 => Wanted::Any,
            0 => Wanted::Pgid(self.processes.pgid(self.process.pid)?),
            i32::MIN => return Err(Errno(3)),
            pgid if pgid < 0 => Wanted::Pgid(Self::named(&space, pgid.unsigned_abs())),
            pid => Wanted::Pid(Self::named(&space, pid as u32)),
        };
        let wait = WaitFor {
            signals: ExitSignals::of(options),
            exits: true,
            stops: options & 2 != 0,
            continues: options & 8 != 0,
            ..WaitFor::default()
        };
        loop {
            let ticket = self.processes.changed().value();
            if let Some((pid, event, usage, _)) =
                self.reap_any(thread, &space, wanted, wait, options & WNOTHREAD != 0)?
            {
                let raw = match event {
                    ChildEvent::Exited(ExitStatus::Exited(code)) => (code & 255) << 8,
                    ChildEvent::Exited(ExitStatus::Signaled(signal)) => signal & 127,
                    // WCOREDUMP.
                    ChildEvent::Dumped(signal) => signal & 127 | 0x80,
                    ChildEvent::Exited(_) => return Err(Errno::EINVAL),
                    ChildEvent::Stopped(signal) | ChildEvent::Trapped(signal) => {
                        (signal << 8) | 0x7f
                    }
                    ChildEvent::Continued => 0xffff,
                };
                // Native wait-fault oracle: Linux consumes the zombie before copyout.
                if a[1] != 0 {
                    mem.write(GuestAddr(a[1]), &raw.to_le_bytes())
                        .map_err(|_| Errno::EFAULT)?;
                }
                // The status is a `put_user`, whole or not at all; the
                // rusage one `copy_to_user`, up to the page that faults.
                if a[3] != 0 {
                    crate::syscalls::copy_whole(mem, a[3], &crate::syscalls::rusage(usage))?;
                }
                return Ok(u64::from(pid));
            }
            if options & 1 != 0 {
                return Ok(0);
            }
            self.child_wait(thread, ticket)?;
        }
    }
    /// [`reap_any`] for the calling thread.
    fn reap_any(
        &self,
        thread: &Thread,
        space: &Namespace,
        wanted: Wanted,
        wait: WaitFor,
        only_thread: bool,
    ) -> Result<Option<Found>, Errno> {
        reap_any(
            &self.processes,
            (self.process.pid, thread.tid, only_thread),
            space,
            wanted,
            wait,
        )
    }
    /// `waitid(idtype, id, infop, options, rusage)` with Linux's checks and
    /// copy-out ([`write_siginfo`]); the rusage (the child's CPU time) only
    /// with a child.
    fn waitid(&self, thread: &mut Thread, mem: &AddressSpace, a: [u64; 6]) -> Result<u64, Errno> {
        let found = self.waitid_child(thread, a);
        if let Ok(Some((_, _, usage, _))) = found
            && a[4] != 0
        {
            crate::syscalls::copy_whole(mem, a[4], &crate::syscalls::rusage(usage))?;
        }
        if a[2] != 0 {
            write_siginfo(
                mem,
                a[2],
                found.as_ref().ok().and_then(Option::as_ref),
                &thread.state.credentials,
            )?;
        }
        found.map(|_| 0)
    }
    fn waitid_child(&self, thread: &mut Thread, a: [u64; 6]) -> Result<Option<Found>, Errno> {
        let waitid = Waitid::prepare(
            (&self.processes, &self.files),
            (self.process.pid, thread.tid),
            self.pid_space(thread.tid),
            (a[0] as i32, a[1] as i32, a[3] as u32),
        )?;
        loop {
            let ticket = self.processes.changed().value();
            let found = waitid.reap(&self.processes)?;
            if found.is_some() || waitid.options & WNOHANG as u32 != 0 {
                return Ok(found);
            }
            // A nonblocking pidfd waits as WNOHANG, but reports EAGAIN.
            if waitid.nonblocking {
                return Err(Errno::EAGAIN);
            }
            self.child_wait(thread, ticket)?;
        }
    }
    /// `kcmp(pid1, pid2, type, idx1, idx2)`: each number, an `int`, names
    /// a thread as the caller's PID namespace numbers them (`ESRCH`), as
    /// Linux's `find_task_by_vpid`; the caller's own thread is taken as it
    /// is now, and another as of its last checkpoint. [`crate::kcmp`] does
    /// the rest.
    fn kcmp(&self, thread: &Thread, mem: &AddressSpace, a: [u64; 6]) -> Result<u64, Errno> {
        let space = self.pid_space(thread.tid);
        let find = |number: u64| -> Option<crate::kcmp::Task> {
            let tid = space.task(u32::try_from(number as i32).ok().filter(|&n| n > 0)?)?;
            if tid == thread.tid {
                let public = crate::threads::PublicThread {
                    credentials: thread.state.credentials.clone(),
                    memory: Some(mem.view()),
                    files: self.files.view(),
                    ..Default::default()
                };
                let own = self.processes.view(self.process.pid)?;
                return Some(crate::kcmp::Task::new(
                    tid,
                    Arc::clone(&self.group),
                    false,
                    (own.dumpable.user(), own.exec_user),
                    public,
                ));
            }
            let pid = match self.processes.view(tid) {
                Some(_) => tid,
                None => self.processes.thread_leader(tid)?,
            };
            let view = self.processes.view(pid)?;
            let public = view.group.public(tid)?;
            Some(crate::kcmp::Task::new(
                tid,
                Arc::clone(&view.group),
                view.zombie,
                (view.dumpable.user(), view.exec_user.clone()),
                public,
            ))
        };
        let (Some(first), Some(second)) = (find(a[0]), find(a[1])) else {
            return Err(Errno(3)); // ESRCH
        };
        let cookies = self.processes.kcmp_cookies.get_or_init(|| {
            let mut random = [0; crate::kcmp::TYPES * 16];
            // Linux draws them at boot and kcmp never fails for want of
            // them: without the host's bytes they come from std's randomly
            // keyed hasher, never all zeros.
            if self.host.random_bytes(&mut random).is_err() {
                crate::kcmp::fallback_random(&mut random);
            }
            crate::kcmp::cookies(&random)
        });
        crate::kcmp::compare(
            cookies,
            (&self.group, &thread.state.credentials),
            mem,
            [&first, &second],
            a[2] as i32,
            [a[3], a[4]],
        )
    }
    /// `process_vm_readv(pid, lvec, liovcnt, rvec, riovcnt, flags)` and
    /// `process_vm_writev`, as Linux's `process_vm_rw`: the iovecs are
    /// checked first ([`crate::process_vm::segments`]), then `pid`, an
    /// `int`, names a thread as the caller's PID namespace numbers them
    /// (`ESRCH`, as `find_get_task_by_vpid`), which has memory (`ESRCH` for
    /// a zombie, as `mm_access`), and which the caller may attach to unless
    /// it shares the caller's memory (`EPERM`). Then
    /// [`crate::process_vm::transfer`] copies.
    fn process_vm(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
        write: bool,
    ) -> Result<u64, Errno> {
        let Some(segments) = crate::process_vm::segments(mem, a)? else {
            return Ok(0);
        };
        let target = self.attachable(thread, mem, a[0] as i32)?;
        crate::process_vm::transfer(mem, &target, &segments, write)
    }
    /// The memory of the thread the caller's PID namespace numbers
    /// `number`, as Linux's `mm_access` with `PTRACE_MODE_ATTACH_REALCREDS`
    /// gives it: `ESRCH` for no such thread or one without memory (a
    /// zombie's), and `EPERM` unless it is the caller's own memory, the
    /// thread is of the caller's process, or the caller may attach to it
    /// ([`Self::may_attach`]).
    fn attachable(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        number: i32,
    ) -> Result<paludarium_mmu::MemoryView, Errno> {
        let esrch = Errno(3);
        let number = u32::try_from(number).ok().filter(|&n| n > 0).ok_or(esrch)?;
        let tid = self.pid_space(thread.tid).task(number).ok_or(esrch)?;
        if tid == thread.tid || self.group.has_member(tid) {
            return Ok(mem.view());
        }
        let pid = match self.processes.view(tid) {
            Some(_) => tid,
            None => self.processes.thread_leader(tid).ok_or(esrch)?,
        };
        let view = self.processes.view(pid).ok_or(esrch)?;
        let public = view.group.public(tid).ok_or(esrch)?;
        let memory = public
            .memory
            .clone()
            .filter(|_| !view.zombie)
            .ok_or(esrch)?;
        if !memory.is_of(mem) && !self.may_attach(thread, pid, &view, &public) {
            return Err(Errno::EPERM);
        }
        Ok(memory)
    }
    /// `get_robust_list(pid, head, length)`, as Linux's
    /// `futex_get_robust_list_common`: the task the caller's PID namespace
    /// numbers `pid`, an `int` (the caller for 0, `ESRCH` for none), must be
    /// of the caller's process or one it may read (`ptrace_may_access` with
    /// `PTRACE_MODE_READ_REALCREDS`, [`Self::may_read`], `EPERM`); then the
    /// length is written and the head (`EFAULT`). A zombie's list went as it
    /// ended, so its head is 0.
    fn get_robust_list(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        let esrch = Errno(3);
        let number = a[0] as i32;
        let tid = if number == 0 {
            thread.tid
        } else {
            let number = u32::try_from(number).map_err(|_| esrch)?;
            self.pid_space(thread.tid).task(number).ok_or(esrch)?
        };
        let head = if tid == thread.tid || self.group.has_member(tid) {
            self.group.robust_list(tid).ok_or(esrch)?
        } else {
            let pid = match self.processes.view(tid) {
                Some(_) => tid,
                None => self.processes.thread_leader(tid).ok_or(esrch)?,
            };
            let view = self.processes.view(pid).ok_or(esrch)?;
            let public = view.group.public(tid).ok_or(esrch)?;
            if !Self::may_read(thread, &view, &public) {
                return Err(Errno::EPERM);
            }
            if view.zombie {
                0
            } else {
                view.group.robust_list(tid).ok_or(esrch)?
            }
        };
        mem.write_u64(GuestAddr(a[2]), crate::futex::ROBUST_LIST_HEAD)
            .and_then(|()| mem.write_u64(GuestAddr(a[1]), head))
            .map_err(|_| Errno::EFAULT)?;
        Ok(0)
    }
    /// Whether the caller may read a thread of another process, as Linux's
    /// `__ptrace_may_access` with `PTRACE_MODE_READ_REALCREDS` decides
    /// ([`crate::credentials::Credentials::may_read_task`] with the real
    /// IDs). A zombie keeps its dumpability, as Linux 7.1 and later
    /// keep it in the task's `exec_state` (before, a task with no `mm`
    /// skipped the check).
    fn may_read(
        thread: &Thread,
        view: &ProcessView,
        public: &crate::threads::PublicThread,
    ) -> bool {
        thread.state.credentials.may_read_task(
            &public.credentials,
            (view.dumpable.user(), &view.exec_user),
            true,
        )
    }
    /// Whether the caller may attach to a thread of process `pid`, another
    /// process, as Linux's `__ptrace_may_access` with
    /// `PTRACE_MODE_ATTACH_REALCREDS` decides: it may read it
    /// ([`Self::may_read`]), and Yama lets it in ([`may_attach_task`]).
    pub(crate) fn may_attach(
        &self,
        thread: &Thread,
        pid: u32,
        view: &ProcessView,
        public: &crate::threads::PublicThread,
    ) -> bool {
        may_attach_task(
            &self.processes,
            (self.process.pid, &thread.state.credentials),
            (pid, view, public),
            true,
        )
    }
    /// `pidfd_getfd(pidfd, targetfd, flags)`, as Linux's: `flags` must be 0
    /// (`EINVAL`) and `pidfd` a pidfd (`EBADF`); its process must not be
    /// reaped (`ESRCH`), the caller must be able to attach to it (`EPERM`)
    /// and it must not have exited, a thread that leads its process and left
    /// the others running too (`ESRCH`, `PF_EXITING`); then `targetfd` must
    /// be open in it (`EBADF`). The copy shares the open file description
    /// and gets the lowest free number with `FD_CLOEXEC` set (`EMFILE`).
    fn pidfd_getfd(&mut self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        if a[2] as u32 != 0 {
            return Err(Errno::EINVAL);
        }
        let d = self.files.descriptor(u64::from(a[0] as u32))?;
        let pidfd = pidfd_of(&*d.file).ok_or(Errno::EBADF)?;
        let target = a[1] as u32;
        // The task it names, a thread with `PIDFD_THREAD`, as Linux's
        // `pidfd_getfd` finds it (`PIDTYPE_PID`), whose process's table the
        // descriptor comes from.
        let task = pidfd.target();
        let esrch = Errno(3);
        let pid = if task == thread.tid || self.group.has_member(task) {
            self.process.pid
        } else {
            self.processes.process_of_task(task).ok_or(esrch)?
        };
        let descriptor = if pid == self.process.pid {
            if task != thread.tid && !self.group.has_member(task) {
                return Err(esrch);
            }
            self.files.descriptor(u64::from(target))?
        } else {
            let view = self.processes.view(pid).ok_or(esrch)?;
            let public = view.group.public(task).ok_or(esrch)?;
            if !self.may_attach(thread, pid, &view, &public) {
                return Err(Errno::EPERM);
            }
            if view.zombie || !view.group.has_member(task) {
                return Err(esrch);
            }
            public.files.descriptor(target).ok_or(Errno::EBADF)?
        };
        let n = self.files.reserve(self.group.nofile())?;
        self.files.fill(n, descriptor.received(true));
        Ok(u64::from(n))
    }
    /// `process_madvise(pidfd, vec, vlen, advice, flags)`, as Linux's:
    /// `flags` must be 0 (`EINVAL`) and the iovecs are read as
    /// `import_iovec` reads them; then the task, `PIDFD_SELF_THREAD` or
    /// `PIDFD_SELF_THREAD_GROUP` for the caller's, or a pidfd's process
    /// (`EBADF` for no pidfd, `ESRCH` once it is reaped), and its memory
    /// (`ESRCH` for a zombie), which another process's must let the caller
    /// read it with its filesystem IDs (`EACCES`). Then the advice must be
    /// one Linux knows (`EINVAL`, before any range, as Linux master checks
    /// it; the CI's kernel checks it with each range); for another
    /// process's memory only `MADV_COLD`, `MADV_PAGEOUT`, `MADV_WILLNEED` and `MADV_COLLAPSE`
    /// (`EINVAL`), and with `CAP_SYS_NICE` (`EPERM`). Each range is then
    /// advised in turn, as `madvise` would advise the caller's memory
    /// ([`crate::syscalls::advise`]); another process's is collapsed by
    /// `MADV_COLLAPSE` ([`paludarium_mmu::MemoryView::collapse`]) and
    /// otherwise only needs to be mapped (`ENOMEM`), as the other three only
    /// hint at how pages will be used.
    /// The bytes of the ranges before the first that fails are the result,
    /// or its error when there are none.
    fn process_madvise(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        const PIDFD_SELF_THREAD: i32 = -10000;
        const PIDFD_SELF_THREAD_GROUP: i32 = -10001;
        const CAP_SYS_NICE: u64 = 1 << 23;
        if a[4] as u32 != 0 {
            return Err(Errno::EINVAL);
        }
        let ranges = crate::files::iovecs_checked(mem, a[1], a[2], |_, _| Ok(()))?;
        let esrch = Errno(3);
        let pidfd = a[0] as i32;
        let target = if pidfd == PIDFD_SELF_THREAD || pidfd == PIDFD_SELF_THREAD_GROUP {
            None
        } else {
            let d = self.files.descriptor(u64::from(pidfd as u32))?;
            let pidfd = pidfd_of(&*d.file).ok_or(Errno::EBADF)?;
            if pidfd.target() == self.process.pid {
                None
            } else {
                let view = self.processes.view(pidfd.target()).ok_or(esrch)?;
                let public = view.group.public(pidfd.target()).ok_or(esrch)?;
                let memory = public
                    .memory
                    .clone()
                    .filter(|_| !view.zombie)
                    .ok_or(esrch)?;
                if memory.is_of(mem) {
                    None
                } else {
                    let readable = thread.state.credentials.may_read_task(
                        &public.credentials,
                        (view.dumpable.user(), &view.exec_user),
                        false,
                    ) || thread.state.credentials.perfmon_capable();
                    if !readable {
                        return Err(Errno::EACCES);
                    }
                    Some(memory)
                }
            }
        };
        let advice = a[3] as i32;
        if !matches!(advice, 0..=4 | 8..=25 | 100..=103) {
            return Err(Errno::EINVAL);
        }
        if target.is_some() {
            // MADV_WILLNEED, MADV_COLD, MADV_PAGEOUT, MADV_COLLAPSE
            if !matches!(advice, 3 | 20 | 21 | 25) {
                return Err(Errno::EINVAL);
            }
            if !thread.state.credentials.capable(CAP_SYS_NICE) {
                return Err(Errno::EPERM);
            }
        }
        let mut done = 0u64;
        for (start, len) in ranges {
            let len = len as u64;
            // check_input_range: the lengths are cut short of wrapping.
            let result =
                if start & 4095 != 0 || start.checked_add(len.next_multiple_of(4096)).is_none() {
                    Err(Errno::EINVAL)
                } else if len == 0 {
                    Ok(())
                } else {
                    match &target {
                        None => self.advise_own(thread, mem, start, len, advice as u64),
                        // MADV_COLLAPSE collapses the other process's memory.
                        Some(memory) if advice == 25 => {
                            let end = start.saturating_add(len.next_multiple_of(4096));
                            if end > paludarium_types::USER_ADDRESS_LIMIT {
                                Err(Errno::ENOMEM)
                            } else {
                                memory.collapse(start, end)
                            }
                        }
                        Some(memory) => Self::mapped_whole(memory, start, len),
                    }
                };
            match result {
                Ok(()) => done += len,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(done)
    }
    /// `madvise` of the caller's own memory, for `process_madvise`, whose
    /// discards the `userfaultfd`s are told of as `madvise`'s are. An
    /// install of guards that has to start again
    /// ([`paludarium_mmu::GUARD_RESTART`]) is tried again here, until a
    /// fatal signal, which gives `EINTR`, as Linux's `vector_madvise` loops
    /// on `-ERESTARTNOINTR` rather than repeat the ranges before it: the
    /// signals in between run no handler.
    fn advise_own(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        start: u64,
        len: u64,
        advice: u64,
    ) -> Result<(), Errno> {
        let credentials = thread.state.credentials.clone();
        let mut c = crate::syscalls::Context {
            number: 440,
            tid: thread.tid,
            host: &*self.host,
            shared_host: &self.host,
            files: &mut self.files,
            process: &mut thread.state,
            cpu: &mut thread.cpu,
            mem,
            cancellation: &self.cancellation,
            inbox: &self.inbox,
            group: &self.group,
            processes: &self.processes,
        };
        loop {
            let mut removing =
                |from,
                 to,
                 check: &mut crate::syscalls::Part<'_>,
                 drop: &mut crate::syscalls::Part<'_>| {
                    crate::userfaultfd::remove(&mut c, from, to, check, drop)
                };
            let mut poisoned = None;
            let result = crate::syscalls::advise(
                mem,
                &credentials,
                start,
                len,
                advice,
                &mut removing,
                &mut poisoned,
            );
            if let Some(page) = poisoned {
                crate::signals::queue(c.process, crate::syscalls::poisoned_sigbus(page));
            }
            if result != Err(paludarium_mmu::GUARD_RESTART) {
                return result;
            }
            if crate::seccomp::fatal_pending(&mut c) {
                return Err(Errno(4));
            }
            let ticket = c.files.readiness.token.value();
            crate::seccomp::wait_through_signals(&c, ticket);
        }
    }
    /// `process_mrelease(pidfd, flags)`, as Linux master's: `flags` must be
    /// 0 (`EINVAL`); then the task, `PIDFD_SELF_THREAD` or
    /// `PIDFD_SELF_THREAD_GROUP` for the caller's, or a pidfd's process
    /// (`EBADF` for no pidfd, `ESRCH` once it is reaped). It must still have
    /// its memory (`ESRCH` once it has exited, as a zombie), and that memory
    /// must be on its way to be freed ([`Processes::will_free_memory`]), or
    /// there is nothing to release early (`EINVAL`). There is nothing to do then:
    /// the memory goes as the process's last thread ends, which is no later
    /// than Linux's reaper would free it.
    fn process_mrelease(&self, a: [u64; 6]) -> Result<u64, Errno> {
        const PIDFD_SELF_THREAD: i32 = -10000;
        const PIDFD_SELF_THREAD_GROUP: i32 = -10001;
        if a[1] as u32 != 0 {
            return Err(Errno::EINVAL);
        }
        let pid = match a[0] as i32 {
            PIDFD_SELF_THREAD | PIDFD_SELF_THREAD_GROUP => self.process.pid,
            _ => {
                let d = self.files.descriptor(u64::from(a[0] as u32))?;
                pidfd_of(&*d.file).ok_or(Errno::EBADF)?.target()
            }
        };
        match self.processes.will_free_memory(pid) {
            None => Err(Errno(3)),
            Some(true) => Ok(0),
            Some(false) => Err(Errno::EINVAL),
        }
    }
    /// Whether `[start, start + len)` of `memory` is mapped through, as
    /// `madvise_walk_vmas` finds a hole (`ENOMEM`).
    fn mapped_whole(
        memory: &paludarium_mmu::MemoryView,
        start: u64,
        len: u64,
    ) -> Result<(), Errno> {
        let end = start.saturating_add(len.next_multiple_of(4096));
        if end > paludarium_types::USER_ADDRESS_LIMIT {
            return Err(Errno::ENOMEM);
        }
        let mut mappings = memory.mappings().unwrap_or_default();
        mappings.sort_unstable_by_key(|m| m.start.0);
        let covered = mappings
            .iter()
            .filter(|m| m.start.0 < end && m.end() > start)
            .fold(start, |covered, m| {
                if m.start.0 <= covered {
                    covered.max(m.end())
                } else {
                    covered
                }
            });
        if covered < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }
    /// The memory of the task the caller's PID namespace numbers `number`
    /// (the caller's for 0), for a call that may change where its pages lie,
    /// as Linux's `find_get_task_by_vpid` and `ptrace_may_access` with
    /// `PTRACE_MODE_READ_REALCREDS` give it: `ESRCH` for no such task, and
    /// `EPERM` unless it is of the caller's process or the caller may read
    /// it ([`Self::may_read`]); `None` for a zombie, which has none.
    fn movable_memory(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        number: i32,
    ) -> Result<Option<paludarium_mmu::MemoryView>, Errno> {
        if number == 0 {
            return Ok(Some(mem.view()));
        }
        let esrch = Errno(3);
        let number = u32::try_from(number).map_err(|_| esrch)?;
        let tid = self.pid_space(thread.tid).task(number).ok_or(esrch)?;
        if tid == thread.tid || self.group.has_member(tid) {
            return Ok(Some(mem.view()));
        }
        let pid = match self.processes.view(tid) {
            Some(_) => tid,
            None => self.processes.thread_leader(tid).ok_or(esrch)?,
        };
        let view = self.processes.view(pid).ok_or(esrch)?;
        let public = view.group.public(tid).ok_or(esrch)?;
        if !Self::may_read(thread, &view, &public) {
            return Err(Errno::EPERM);
        }
        Ok(public.memory.clone().filter(|_| !view.zombie))
    }
    /// `migrate_pages(pid, maxnode, old_nodes, new_nodes)`, as Linux's
    /// `kernel_migrate_pages`: both masks are read first
    /// ([`crate::mempolicy::migration_masks`]), then the task
    /// ([`Self::movable_memory`]), then the nodes it may be given
    /// ([`crate::mempolicy::migration_targets`]), and a zombie is `EINVAL`.
    /// Every page is on node 0, so none moves and none is left behind.
    fn migrate_pages(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        let (_, new) = crate::mempolicy::migration_masks(mem, a[2], a[3], a[1])?;
        let memory = self.movable_memory(thread, mem, a[0] as i32)?;
        crate::mempolicy::migration_targets(&new, thread.state.credentials.capable(1 << 23))?;
        memory.map(|_| 0).ok_or(Errno::EINVAL)
    }
    /// `move_pages(pid, count, pages, nodes, status, flags)`, as Linux's
    /// `kernel_move_pages`: flags other than `MPOL_MF_MOVE` and
    /// `MPOL_MF_MOVE_ALL` are `EINVAL`, and the latter needs `CAP_SYS_NICE`
    /// (`EPERM`); then the task ([`Self::movable_memory`], `EINVAL` for a
    /// zombie), whose pages [`crate::mempolicy::move_pages`] reports.
    fn move_pages(&self, thread: &Thread, mem: &AddressSpace, a: [u64; 6]) -> Result<u64, Errno> {
        const MPOL_MF_MOVE: i32 = 2;
        const MPOL_MF_MOVE_ALL: i32 = 4;
        let flags = a[5] as i32;
        if flags & !(MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
            return Err(Errno::EINVAL);
        }
        if flags & MPOL_MF_MOVE_ALL != 0 && !thread.state.credentials.capable(1 << 23) {
            return Err(Errno::EPERM);
        }
        let target = self
            .movable_memory(thread, mem, a[0] as i32)?
            .ok_or(Errno::EINVAL)?;
        crate::mempolicy::move_pages(mem, &target, a[1], a[2], a[3], a[4])
    }
    /// `pidfd_open(pid, flags)`: a close-on-exec pidfd for a process, as
    /// Linux's `pidfd_prepare` makes one. With `PIDFD_THREAD`, which shows
    /// in `F_GETFL` as `O_EXCL` as on Linux, it is a thread's: any thread,
    /// which it then names alone; without, `pid` must lead its process
    /// (`ENOENT`).
    fn pidfd_open(&mut self, thread: &Thread, a: [u64; 6]) -> Result<u64, Errno> {
        let flags = u64::from(a[1] as u32);
        if flags & !(PIDFD_NONBLOCK | PIDFD_THREAD) != 0 || a[0] as i32 <= 0 {
            return Err(Errno::EINVAL);
        }
        let pid = Self::named(&self.pid_space(thread.tid), a[0] as u32);
        match self.processes.pidfd_target(pid) {
            Err(e) if e == Errno::ENOENT && flags & PIDFD_THREAD != 0 => {}
            result => result?,
        }
        let pidfd = PidFd::new(
            &self.processes,
            self.processes.task_ref(pid),
            (2 | flags & (PIDFD_NONBLOCK | PIDFD_THREAD)) as u32,
        );
        self.files
            .install(pidfd, true, self.group.nofile())
            .map(u64::from)
    }
    /// `rt_sigqueueinfo(pid, sig, info)`, as Linux's `do_rt_sigqueueinfo`:
    /// the caller's siginfo goes to `pid` as it is. Only a thread signalling
    /// itself may give a `si_code` that `kill` or `tkill` would (`EPERM`).
    fn sigqueueinfo(&self, thread: &Thread, mem: &AddressSpace, a: [u64; 6]) -> Result<u64, Errno> {
        let (pid, number) = (a[0] as i32, a[1] as i32);
        let signal = queued_siginfo(mem, a[2], number)?;
        let space = self.pid_space(thread.tid);
        if impersonates(signal.code) && pid != space.number(thread.tid) as i32 {
            return Err(Errno(1));
        }
        if pid <= 0 {
            return Err(Errno(3));
        }
        self.processes
            .queue(
                self.process.pid,
                thread.state.credentials.task_ids(),
                Self::named(&space, pid.cast_unsigned()),
                signal,
            )
            .map(|()| 0)
    }
    /// `rt_tgsigqueueinfo(tgid, tid, sig, info)`, as `do_rt_tgsigqueueinfo`:
    /// the same, directed at thread `tid` of process `tgid`.
    fn tgsigqueueinfo(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        let (tgid, tid, number) = (a[0] as i32, a[1] as i32, a[2] as i32);
        let signal = queued_siginfo(mem, a[3], number)?;
        if tgid <= 0 || tid <= 0 {
            return Err(Errno::EINVAL);
        }
        let space = self.pid_space(thread.tid);
        if impersonates(signal.code) && tid != space.number(thread.tid) as i32 {
            return Err(Errno(1));
        }
        self.processes
            .queue_thread(
                self.process.pid,
                thread.state.credentials.task_ids(),
                Self::named(&space, tgid.cast_unsigned()),
                Self::named(&space, tid.cast_unsigned()),
                signal,
            )
            .map(|()| 0)
    }
    /// `pidfd_send_signal(pidfd, sig, info, flags)`, as Linux's
    /// `do_pidfd_send_signal`. `PIDFD_SELF_THREAD` (-10000) names the
    /// calling thread, `PIDFD_SELF_THREAD_GROUP` (-10001) its process, and
    /// any other number must be a pidfd (`EBADF`) of a task the caller's PID
    /// namespace numbers (`EINVAL`), which names its process, or with
    /// `PIDFD_THREAD` its thread, which is then its default scope.
    /// One scope flag may take the place of that scope (`EINVAL` for an
    /// unknown flag or more than one): `PIDFD_SIGNAL_THREAD` sends to the
    /// thread the ID names, as `tkill` (`SI_TKILL`), `PIDFD_SIGNAL_THREAD_GROUP`
    /// to its process, as `kill`, and `PIDFD_SIGNAL_PROCESS_GROUP` to each
    /// process of the group the ID leads, as `kill` of its negative.
    ///
    /// A siginfo goes as `rt_sigqueueinfo`'s does: read whole, `si_signo`
    /// included ([`user_siginfo`]), which must be `sig` (`EINVAL`), and a
    /// `si_code` that `kill` or `tkill` would give only to the calling
    /// thread itself (`EPERM`): `PIDFD_SELF_THREAD`, or a pidfd or
    /// `PIDFD_SELF_THREAD_GROUP` whose process the caller leads, never to a
    /// process group.
    fn pidfd_send_signal(
        &self,
        thread: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        const PIDFD_SELF_THREAD: i32 = -10000;
        const PIDFD_SELF_THREAD_GROUP: i32 = -10001;
        let flags = a[3] as u32;
        if flags & !(PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP | PIDFD_SIGNAL_PROCESS_GROUP)
            != 0
            || flags.count_ones() > 1
        {
            return Err(Errno::EINVAL);
        }
        // The task the pidfd names, and the scope it names it in.
        let own = |id| self.processes.task_ref(id);
        let (task, scope) = match a[0] as i32 {
            PIDFD_SELF_THREAD => (own(thread.tid), PIDFD_SIGNAL_THREAD),
            PIDFD_SELF_THREAD_GROUP => (own(self.process.pid), PIDFD_SIGNAL_THREAD_GROUP),
            _ => {
                let d = self.files.descriptor(u64::from(a[0] as u32))?;
                let pidfd = pidfd_of(&*d.file).ok_or(Errno::EBADF)?;
                if pidfd.outside(&self.pid_space(thread.tid)) {
                    return Err(Errno::EINVAL);
                }
                let scope = if pidfd.flags() & PIDFD_THREAD as u32 == 0 {
                    PIDFD_SIGNAL_THREAD_GROUP
                } else {
                    PIDFD_SIGNAL_THREAD
                };
                (pidfd.task, scope)
            }
        };
        // Whether it is the calling thread, not one gone whose ID it has.
        let itself = task.id == thread.tid && task == own(thread.tid);
        let scope = if flags == 0 { scope } else { flags };
        let number = a[1] as i32;
        let given = if a[2] == 0 {
            None
        } else {
            let signal = user_siginfo(mem, a[2])?;
            if signal.number != number {
                return Err(Errno::EINVAL);
            }
            if impersonates(signal.code) && (!itself || scope == PIDFD_SIGNAL_PROCESS_GROUP) {
                return Err(Errno::EPERM);
            }
            Some(signal)
        };
        let sender = thread.state.credentials.task_ids();
        let uid = sender.user.sent_uid(sender.uid);
        let caller = self.process.pid;
        if scope == PIDFD_SIGNAL_THREAD
            && itself
            && given.is_none()
            && (0..=64).contains(&number)
            && number != SIGCONT
        {
            // The thread itself, which may always signal itself. SIGCONT
            // takes the table's lock below, as `tkill`'s does.
            let own = self.pid_space(thread.tid).number(caller);
            return self.group.send(thread.tid, number, own, uid).map(|()| 0);
        }
        let signal = given.unwrap_or_else(|| {
            if scope == PIDFD_SIGNAL_THREAD {
                signals::PendingSignal {
                    sender_uid: Some(uid),
                    ..signals::PendingSignal::thread(number, signals::SI_TKILL)
                }
            } else {
                Processes::from_process(number, caller, uid)
            }
        });
        self.processes
            .send_by_pidfd((caller, &sender), task, scope, signal)
            .map(|()| 0)
    }
    /// Waits for fanotify's answers to exec's permission events of
    /// `pending`, in their order ([`crate::fanotify::answers_through`]),
    /// with this thread's signals: how many were let through, and the
    /// denial's error.
    fn permission_answers(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        pending: Option<crate::fanotify::Pending>,
    ) -> (usize, Result<bool, Errno>) {
        let Some(pending) = pending else {
            return (usize::MAX, Ok(false));
        };
        let mut c = crate::syscalls::Context {
            number: 59,
            tid: thread.tid,
            host: &*self.host,
            shared_host: &self.host,
            files: &mut self.files,
            process: &mut thread.state,
            cpu: &mut thread.cpu,
            mem,
            cancellation: &self.cancellation,
            inbox: &self.inbox,
            group: &self.group,
            processes: &self.processes,
        };
        crate::fanotify::answers_through(&mut c, pending)
    }
    /// Asks what `gathering` still holds of exec's permission events, once
    /// exec fails before they were asked ([`Self::permission_answers`]),
    /// and tells what `opens` and the program's open `exe` held back of
    /// those let through: the error of a denial among them.
    fn settle(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        gathering: &mut Option<crate::fanotify::Gathering>,
        opens: &ExecOpens,
        exe: Option<&crate::inotify::Closing>,
    ) -> Result<(), Errno> {
        // Asked already, and told what was let through.
        let Some(gathering) = gathering.take() else {
            return Ok(());
        };
        let (through, answered) = self.permission_answers(thread, mem, Some(gathering.finish()));
        opens.release_through(through, exe);
        answered.map(drop)
    }
    /// Closes what exec closed, as Linux's `__fput` does on the way back to
    /// the new program: a socket's last descriptor waits for its linger
    /// time ([`crate::inet::linger`]).
    fn close_on_exec(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        closed: Vec<crate::files::Descriptor>,
    ) {
        let tid = thread.tid;
        let mut c = crate::syscalls::Context {
            // execve, whose closing descriptors these are.
            number: 59,
            tid,
            host: &*self.host,
            shared_host: &self.host,
            files: &mut self.files,
            process: &mut thread.state,
            cpu: &mut thread.cpu,
            mem,
            cancellation: &self.cancellation,
            inbox: &self.inbox,
            group: &self.group,
            processes: &self.processes,
        };
        for descriptor in closed {
            crate::record_locks::closed(&c, &descriptor);
            crate::mqueue::closed(&c, &descriptor);
            crate::dnotify::closed(&c, &descriptor);
            crate::inet::linger(&mut c, &descriptor.file);
            crate::sockets::closing(&descriptor.file);
        }
    }
    /// Replaces the program; returns the descriptors it closed
    /// (`FD_CLOEXEC`), for the caller to close, or none for a check of the
    /// program (`AT_EXECVE_CHECK`), which replaces nothing.
    fn exec(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        n: u64,
        a: [u64; 6],
    ) -> Result<Option<Execed>, Errno> {
        // Before anything the call names is looked at.
        if let Some(task) = self.processes.counted(&thread.state) {
            task.exec(|| {
                self.processes
                    .soft_limit(self.process.pid, crate::nproc::RLIMIT_NPROC)
            })?;
        }
        // Exec's opens of the files it runs, for inotify, in their order.
        let mut opens = ExecOpens::default();
        // Their permission events (`FAN_OPEN_EXEC_PERM`, `FAN_OPEN_PERM`,
        // `FAN_ACCESS_PERM` of their reads), gathered until the program is
        // loaded and then asked in their order, before exec commits.
        let mut gathering = Some(crate::fanotify::gather());
        self.files.call_begins();
        let done = self.exec_opening(thread, mem, n, a, &mut gathering, &mut opens);
        self.files.call_ends();
        // Its reads of the files count for the thread that ran it, which
        // keeps its counts as the leader, whether the exec failed or not.
        self.group.account_io(thread.tid, opens.reads());
        // An exec that fails before the program loads still asked what its
        // opens and reads asked, as Linux does at each: a denial among them
        // came first, and the opens let through tell their events and close.
        // So does a check, which loads none.
        if !matches!(done, Ok(Some(_))) {
            self.settle(thread, mem, &mut gathering, &opens, None)?;
        }
        done
    }
    /// The context in which exec, the call `number`, finds the files it runs.
    fn exec_context<'a>(
        &'a mut self,
        thread: &'a mut Thread,
        mem: &'a AddressSpace,
        number: u64,
    ) -> crate::syscalls::Context<'a> {
        crate::syscalls::Context {
            number,
            tid: thread.tid,
            host: &*self.host,
            shared_host: &self.host,
            files: &mut self.files,
            process: &mut thread.state,
            cpu: &mut thread.cpu,
            mem,
            cancellation: &self.cancellation,
            inbox: &self.inbox,
            group: &self.group,
            processes: &self.processes,
        }
    }
    /// [`Self::exec`], gathering its permission events in `gathering` and
    /// its opens in `opens`.
    fn exec_opening(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        n: u64,
        a: [u64; 6],
        gathering: &mut Option<crate::fanotify::Gathering>,
        opens: &mut ExecOpens,
    ) -> Result<Option<Execed>, Errno> {
        const AT_FDCWD: u64 = -100i64 as u64;
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const AT_EMPTY_PATH: u64 = 0x1000;
        const AT_EXECVE_CHECK: u64 = 0x1_0000;
        // execve(path, argv, envp), execveat(dir, path, argv, envp, flags)
        let (dir, a) = if n == 322 {
            (a[0], [a[1], a[2], a[3], a[4], 0, 0])
        } else {
            (AT_FDCWD, [a[0], a[1], a[2], 0, 0, 0])
        };
        if a[3] & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_EXECVE_CHECK) != 0 {
            return Err(Errno::EINVAL);
        }
        let raw = read_string(mem, a[0], 4096, Errno::ENAMETOOLONG)?;
        // The name the program gets (`AT_EXECFN`, and a script's argument),
        // as Linux's `alloc_bprm` makes it for a path from a descriptor.
        let fd = dir as i32;
        let named = if raw.first() == Some(&b'/') || fd == -100 {
            raw.clone()
        } else if raw.is_empty() {
            format!("/dev/fd/{fd}").into_bytes()
        } else {
            [format!("/dev/fd/{fd}/").as_bytes(), &raw].concat()
        };
        // A link in `/proc/self/fd`, as `fexecve` falls back to, runs the
        // file its descriptor holds while a path still names it, and a file
        // none names (a memfd, a removed one) from the descriptor. A link on
        // the way into `/proc` or `/dev`, or one of a process's `/proc`
        // links, is jumped through to the file it leads to.
        let program = {
            let c = self.exec_context(thread, mem, n);
            if !raw.is_empty() {
                let creds = &c.process.credentials;
                let follow = a[3] & AT_SYMLINK_NOFOLLOW == 0;
                crate::permissions::may_follow_links(c.files, creds, dir, &raw, follow)?;
            }
            crate::files::exec_program(&c, dir, &raw, a[3])?
        };
        // What runs: a path's program, whose scripts are followed below, or
        // the bytes of a file only a descriptor holds (`image`), which, if a
        // script, hands over to its interpreter by path.
        // The denial of writes to the file a path names, held from the
        // open on, as `do_open_execat` takes it, until exec ends; the program
        // it loads takes its own.
        let mut opened = None;
        let by_path = matches!(program, crate::files::Program::Path(_));
        let (start, program, mut unread, image) = match program {
            crate::files::Program::Path(path) => {
                let mut c = self.exec_context(thread, mem, n);
                let creds = &c.process.credentials;
                let (program, readable) = crate::permissions::exec(&c, creds, dir, &raw, &path)?;
                let unread = unread_by(&program, readable);
                match opens.open_path(&mut c, path.clone())? {
                    Opened::Path(now) => {
                        opened = deny_writes(&self.files, &now)?;
                        ((named.clone(), now, path), Some(program), unread, None)
                    }
                    Opened::Held(file) => {
                        let denied = self.files.caches.deny_write_access(file.key)?;
                        (
                            (Vec::new(), Route::from_root(""), path),
                            Some(program),
                            unread,
                            Some((file, denied)),
                        )
                    }
                }
            }
            crate::files::Program::File {
                file,
                name,
                entry,
                removed,
                above,
            } => {
                let mut c = self.exec_context(thread, mem, n);
                let creds = &c.process.credentials;
                let (stat, readable, device) = check_held(
                    c.files,
                    creds,
                    &file,
                    (removed.as_deref(), above.as_deref()),
                )?;
                // `do_open_execat` opens the descriptor's file again.
                let open = crate::inotify::Closing::of_handle(
                    &c.files.caches,
                    c.files.fs().whole(),
                    &file,
                    device,
                    &stat,
                    reported_open(),
                );
                opens.open(&mut c, open, Some((device, stat.inode)))?;
                let file = HeldFile::given(file, name, removed, (device, stat.inode));
                let denied = self.files.caches.deny_write_access(file.key)?;
                let unread = unread_by(&stat, readable);
                (
                    (Vec::new(), Route::from_root(""), Route::from_root(entry)),
                    Some(stat),
                    unread,
                    Some((file, denied)),
                )
            }
        };
        // `alloc_bprm`, before anything of the arguments is read.
        let mut strings = self.strings(thread);
        if !strings.take_pages(1) {
            return Err(Errno::ENOMEM);
        }
        // `do_execveat_common`: the pointers are counted, which with the
        // caller's RLIMIT_STACK bound the strings (`bprm_stack_limits`),
        // and then its name, the environment and the arguments are copied
        // within that, each vector from its last string to its first, so of
        // several that are wrong the last one's error is given; an exec
        // without arguments is given an empty one.
        let argc = count_vector(mem, a[1])?;
        let envc = count_vector(mem, a[2])?;
        strings.room = paludarium_loader::argument_limit(
            self.processes.soft_limit(self.process.pid, 3),
            argc,
            envc,
        )
        .and_then(|limit| usize::try_from(limit).ok())
        .ok_or(Errno::E2BIG)?;
        strings.take(&named)?;
        let envp = read_vector(mem, a[2], envc, &mut strings)?;
        let mut argv = read_vector(mem, a[1], argc, &mut strings)?;
        if argv.is_empty() {
            strings.take(b"")?;
            argv.push(Vec::new());
        }
        // A check ends here: the file may run, whatever it holds, and is
        // not read.
        if a[3] & AT_EXECVE_CHECK != 0 {
            return Ok(None);
        }
        let (named_first, first, comm) = start;
        let mut path = comm.into_shown();
        let image = match image {
            Some((file, denied)) => {
                let mut head = [0; SCRIPT_HEAD];
                // `prepare_binprm`'s read counts, failing or not.
                let got = read_from(&*file.file, &mut head);
                opens.read(*got.as_ref().unwrap_or(&0));
                got?;
                if let Some(Some(opened)) = opens.0.last() {
                    opened.read();
                }
                match script_interpreter(&head)? {
                    // Only an ELF program is read whole, and no more of it
                    // than the memory limit could hold (ENOMEM), as a file
                    // may be sparse and far larger.
                    None if head[..4] != *b"\x7fELF" => return Err(Errno(8)),
                    None => {
                        let held = held_image(mem, file)?;
                        for got in elf_reads(&head, &|at, out| bytes_at(&held.bytes, at, out)) {
                            opens.read(got);
                            if let Some(Some(opened)) = opens.0.last() {
                                opened.read_some(got > 0);
                            }
                        }
                        Some((held, denied))
                    }
                    // A script reads itself by its name, which a descriptor
                    // closed on exec leaves to nothing
                    // (`BINPRM_FLAGS_PATH_INACCESSIBLE`).
                    Some((interpreter, argument)) => {
                        if fd != -100 && raw.first() != Some(&b'/') && self.files.is_cloexec(dir) {
                            return Err(Errno::ENOENT);
                        }
                        splice_script(
                            &mut argv,
                            &mut strings,
                            &interpreter,
                            argument,
                            named.clone(),
                        )?;
                        if interpreter.is_empty() {
                            return Err(Errno::EACCES);
                        }
                        let mut c = self.exec_context(thread, mem, n);
                        let found = c.find(&interpreter)?;
                        let (first, program) =
                            take_interpreter(&mut c, &interpreter, found, &mut unread, opens)?;
                        let (loaded, program) = follow_scripts(
                            &mut c,
                            (interpreter, first),
                            program,
                            &mut unread,
                            (&mut argv, &mut strings),
                            opens,
                        )?;
                        // The script's own denial ends once its interpreter
                        // takes over (`exec_binprm`).
                        drop(denied);
                        // The process is named after the file that runs, as
                        // for any program a descriptor gives, or after a
                        // script by its path, which lost it since.
                        let (loaded, image, exe) = match loaded {
                            Running::Path(loaded) => {
                                if !by_path {
                                    path = loaded.shown().to_vec();
                                }
                                let exe = deny_writes(&self.files, &loaded)?
                                    .map(|exe| exe.closing(opens.0.pop().flatten()));
                                (loaded, None, exe)
                            }
                            Running::Held {
                                file,
                                entry,
                                denied,
                            } => {
                                if !by_path {
                                    path = entry;
                                }
                                let held = held_image(mem, file)?;
                                let exe = (*denied).closing(opens.0.pop().flatten());
                                (Route::from_root(""), Some(held), Some(exe))
                            }
                        };
                        let done = self.exec_image(
                            thread,
                            mem,
                            (named, path, loaded),
                            program,
                            unread,
                            (argv, envp, strings),
                            image,
                            exe,
                            (gathering, &*opens),
                        );
                        if done.is_ok() {
                            self.exec_closes = Some(opens.closes());
                        }
                        return done.map(Some);
                    }
                }
            }
            None => None,
        };
        let (loaded, program, image, exe) = match image {
            Some((held, denied)) => (
                Route::from_root(""),
                program,
                Some(held),
                Some(denied.closing(opens.0.pop().flatten())),
            ),
            None => {
                let mut c = self.exec_context(thread, mem, n);
                let (loaded, program) = follow_scripts(
                    &mut c,
                    (named_first, Running::Path(first)),
                    program,
                    &mut unread,
                    (&mut argv, &mut strings),
                    opens,
                )?;
                // The program's own open closes with the process's last use
                // of it (`exe_file`).
                match loaded {
                    Running::Path(loaded) => {
                        let exe = deny_writes(&self.files, &loaded)?
                            .map(|exe| exe.closing(opens.0.pop().flatten()));
                        (loaded, program, None, exe)
                    }
                    Running::Held { file, denied, .. } => {
                        let held = held_image(mem, file)?;
                        let exe = (*denied).closing(opens.0.pop().flatten());
                        (Route::from_root(""), program, Some(held), Some(exe))
                    }
                }
            }
        };
        let done = self.exec_image(
            thread,
            mem,
            (named, path, loaded),
            program,
            unread,
            (argv, envp, strings),
            image,
            exe,
            (gathering, &*opens),
        );
        drop(opened);
        // The scripts' opens close at the end of exec, as the `fput`s
        // `exec_binprm` defers, once the old image has gone.
        if done.is_ok() {
            self.exec_closes = Some(opens.closes());
        }
        done.map(Some)
    }
    /// The strings of an exec of `thread`, none taken yet, whose pages
    /// overcommit weighs.
    fn strings(&self, thread: &Thread) -> Strings {
        const CAP_SYS_ADMIN: u64 = 1 << 21;
        Strings {
            room: 0,
            held: 0,
            pages: 0,
            charge: Some(ExecCharge {
                processes: Arc::clone(&self.processes),
                admin: thread.state.credentials.capable(CAP_SYS_ADMIN),
                pages: 0,
            }),
        }
    }
    /// The rest of exec, once the program is known: `raw` is its name,
    /// `path` names the process, and `loaded` is what loads, unless `image`
    /// holds the bytes of a file no path names and what `/proc/self/exe`
    /// reads of it. `exe` denies writes to the program's file, which the
    /// process keeps while it runs it (Linux's `exe_file`).
    #[allow(clippy::too_many_arguments)]
    fn exec_image(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        (raw, path, loaded): (Vec<u8>, Vec<u8>, Route),
        program: Option<paludarium_host::FileStat>,
        mut unread: Vec<(u32, u32)>,
        (argv, envp, taken): (Vec<Vec<u8>>, Vec<Vec<u8>>, Strings),
        held: Option<HeldProgram>,
        program_file: Option<crate::page_cache::WriteAccess>,
        (gathering, opens): (&mut Option<crate::fanotify::Gathering>, &ExecOpens),
    ) -> Result<Execed, Errno> {
        let mut random = [0; 16];
        let early = self
            .host
            .random_bytes(&mut random)
            .map_err(|_| Errno::EIO)
            .and_then(|()| match &held {
                // The program's file capabilities: a held file's, read
                // before its bytes, or those of the file the path names.
                Some(held) => Ok(held.capabilities.clone()),
                None => program_capabilities(|f| self.files.fs().with_xattrs(&loaded, true, f)),
            });
        let capabilities = match early {
            Ok(capabilities) => capabilities,
            Err(error) => {
                let exe = program_file.as_ref().and_then(|exe| exe.opened());
                self.settle(thread, mem, gathering, opens, exe)?;
                return Err(error);
            }
        };
        let no_new_privs = thread.state.no_new_privs;
        // The file that runs is a script's interpreter, as Linux's
        // `bprm_creds_from_file` takes `bprm->file`: without, neither its
        // set-ID bits (`bprm_fill_uid`) nor its file capabilities
        // (`get_file_caps`) count.
        let creds = &thread.state.credentials;
        let may_suid = match &held {
            Some(held) => held.file.may_suid(&self.files, creds),
            None => may_suid(&self.files, creds, &loaded),
        };
        // Linux takes the new credentials once the loader has read the
        // program and opened its interpreter (`begin_new_exec`), so their
        // error comes after the loader's.
        let own = &thread.state.credentials;
        let after = |is_unsafe| {
            own.after_exec(
                program.as_ref().filter(|_| may_suid),
                capabilities.as_deref().filter(|_| may_suid),
                no_new_privs,
                is_unsafe,
            )
        };
        // What a trace would change of them is known before the trace is
        // looked at, so that the look decides, and nothing between it and
        // the decision's taking hold lets in a trace it did not see.
        let (exec_credentials, looked) = if self.files.shares_fs() {
            (after(true), None)
        } else {
            let (safe, held) = (after(false), after(true));
            let gains = safe.is_ok() && safe != held;
            let task = (thread.tid, &self.inbox);
            let (traced, looked) = self.processes.exec_looks(task, &own.user, gains);
            (if traced { held } else { safe }, looked)
        };
        let (credentials, secure) = exec_credentials
            .clone()
            .unwrap_or_else(|_| (thread.state.credentials.clone(), false));
        // The program's name, which `/proc/<pid>/exe`, the maps and a
        // core take as Linux's `d_path` gives it: resolved, and marked
        // ` (deleted)` once its file goes.
        let program_name = match &held {
            Some(held) => held.file.name.clone(),
            None => crate::program_name::ProgramName::of(&self.files, &loaded),
        };
        let program_keep = program_name.keep(None);
        let start = StartInfo {
            argv: &argv,
            envp: &envp,
            execfn: &raw,
            random,
            ids: [
                credentials.uid,
                credentials.euid,
                credentials.gid,
                credentials.egid,
            ],
            secure,
            program: Some(&program_keep),
            map_low: credentials.may_map_low(),
            // `bprm->rlim_stack`, which a secure exec lowers to `_STK_LIM`.
            stack_limit: {
                let limit = self.processes.soft_limit(self.process.pid, 3);
                if secure {
                    limit.min(paludarium_loader::STACK_SIZE)
                } else {
                    limit
                }
            },
        };
        let mut memory = match mem.memory_meter() {
            Some(meter) => AddressSpace::new().with_memory_meter(meter),
            None => AddressSpace::new(),
        }
        .with_min_addr(Arc::clone(&self.processes.sysctls.mmap_min_addr))
        .with_max_map_count(Arc::clone(&self.processes.sysctls.max_map_count));
        // `mm_init` takes the core dump filter from the old `mm`.
        memory.set_dump_filter(mem.dump_filter());
        // And `PR_SET_THP_DISABLE`'s flags (`MMF_INIT_LEGACY_MASK`).
        memory.set_thp_disable(mem.thp_disable());
        // And `PR_SET_MEMORY_MERGE`'s, which the mappings it loads take
        // (`ksm_execve`), but for the stack.
        memory.set_merge_any(mem.merge_any());
        // An exec that fails from here closes the program before the
        // interpreter it opened: `free_bprm`'s `fput` comes after
        // `load_elf_binary`'s, and runs first.
        let mut failing = FailingExec {
            exe: program_file,
            interpreters: Vec::new(),
        };
        // A 64-bit program drops READ_IMPLIES_EXEC (x86's
        // set_personality_64bit), and a set-ID one PER_CLEAR_ON_SETID too
        // (begin_new_exec), before the layout is picked.
        let mut personality = thread.state.personality & !crate::syscalls::READ_IMPLIES_EXEC;
        if secure {
            personality &= !crate::syscalls::PER_CLEAR_ON_SETID;
        }
        // ADDR_COMPAT_LAYOUT: Linux's legacy layout, upward from
        // TASK_UNMAPPED_BASE (a third of TASK_SIZE), not randomized here.
        if personality & crate::syscalls::ADDR_COMPAT_LAYOUT != 0 {
            memory.set_bottom_up(Some(GuestAddr(TASK_UNMAPPED_BASE)));
        }
        // The loader reads the files whole, which is no open of the guest's:
        // exec's own are told of as Linux makes them.
        let report = reported_open();
        // As Linux's `open_exec` of an interpreter: it needs execute
        // permission (EACCES), and an unreadable one makes the program as
        // dumpable as `fs.suid_dumpable` says (`would_dump`). Its set-ID
        // bits do not count.
        let fs = self.files.fs().at(&loaded);
        let mut c = self.exec_context(thread, mem, 59);
        let mut interpreter = |name: &[u8]| {
            // An empty name finds the working directory.
            if name.is_empty() {
                return Err(Errno::EACCES);
            }
            let found = crate::files::exec_interpreter(&c, name)?;
            let exe = failing.exe.as_ref().and_then(|exe| exe.opened());
            let (stat, may_read, open, opened) = match found {
                crate::files::Program::Path(path) => {
                    let creds = &c.process.credentials;
                    let (stat, may_read) =
                        crate::permissions::exec(&c, creds, -100i64 as u64, name, &path)?;
                    let leased = leased_at(c.files, &path);
                    let open = exec_open(c.files, &path, report, leased.as_ref());
                    let opened =
                        opens.open_path_loader(&mut c, open.as_ref(), (path, leased), exe)?;
                    (stat, may_read, open, opened)
                }
                crate::files::Program::File {
                    file,
                    name,
                    removed,
                    above,
                    ..
                } => {
                    let creds = &c.process.credentials;
                    let (stat, may_read, device) = check_held(
                        c.files,
                        creds,
                        &file,
                        (removed.as_deref(), above.as_deref()),
                    )?;
                    let (caches, fs) = (&c.files.caches, c.files.fs());
                    let open = crate::inotify::Closing::of_handle(
                        caches,
                        fs.whole(),
                        &file,
                        device,
                        &stat,
                        report,
                    );
                    let key = (device, stat.inode);
                    opens.open_loader(&mut c, open.as_ref(), Some(key), exe)?;
                    let held = HeldFile::given(file, name, removed, key);
                    (stat, may_read, open, Opened::Held(held))
                }
            };
            // Its mappings keep the open, which closes with the last of them
            // (`vm_file`), before they let go of the file. Opened before its
            // denial of writes is taken, it tells its open and close even
            // when that fails (`ETXTBSY`).
            let closing = Arc::new(Mutex::new(open));
            failing.interpreters.push(Arc::clone(&closing));
            let path = match opened {
                Opened::Path(path) => path,
                Opened::Held(HeldFile {
                    file, name, key, ..
                }) => {
                    drop(c.files.caches.deny_write_access(key)?);
                    let limit = mem.memory_meter().map_or(u64::MAX, |m| m.max());
                    let bytes: Arc<[u8]> = read_whole(&*file, limit)?.into();
                    if let Some(closing) = &*closing.lock().unwrap_or_else(PoisonError::into_inner)
                    {
                        closing.read();
                    }
                    let mut head = [0; SCRIPT_HEAD];
                    let got = bytes_at(&bytes, 0, &mut head);
                    count_interpreter_reads(
                        (&head, got),
                        &|at, out| bytes_at(&bytes, at, out),
                        opens,
                        closing
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .as_ref(),
                    );
                    unread.extend(unread_by(&stat, may_read));
                    // Its mappings hold the file itself, which no path keeps.
                    let keep: paludarium_loader::Keep = Arc::new((closing, file));
                    let keep = name.keep(Some(keep));
                    let held = paludarium_loader::Interpreter::Held {
                        bytes,
                        name: name.get(),
                        identity: key,
                    };
                    return Ok((held, Some(keep)));
                }
            };
            // Denied only while it loads, as `load_elf_binary` gives it back.
            drop(deny_writes(c.files, &path)?);
            exec_read_interpreter(
                c.files,
                &path,
                opens,
                closing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref(),
            );
            unread.extend(unread_by(&stat, may_read));
            let keep: paludarium_loader::Keep =
                Arc::new((closing, c.files.interpreter_keep(&path)));
            // Named as the program is, resolved and marked once removed.
            let keep = crate::program_name::ProgramName::of(c.files, &path).keep(Some(keep));
            Ok((path.into_shown().into(), Some(keep)))
        };
        let loaded_image = crate::inotify::unopened(|| match &held {
            Some(HeldProgram { file, bytes, .. }) => paludarium_loader::load_file_with(
                &*fs,
                bytes,
                (&file.name.get(), file.key),
                &start,
                &mut memory,
                &mut interpreter,
            ),
            None => {
                paludarium_loader::load_with(&*fs, &loaded, &start, &mut memory, &mut interpreter)
            }
        });
        // Linux asks each as it opens or reads the file, so a denial comes
        // before the loader's errors, and what follows a denied one is
        // never asked; the opens let through before it tell their held
        // `IN_OPEN` then, and close as the exec fails.
        let pending = gathering.take().map(crate::fanotify::Gathering::finish);
        let (through, answered) = self.permission_answers(thread, mem, pending);
        // The program's own open, which its denial of writes holds.
        let exe = failing.exe.as_ref().and_then(|exe| exe.opened());
        opens.release_through(through, exe);
        for interpreter in &failing.interpreters {
            if let Some(opened) = &*interpreter.lock().unwrap_or_else(PoisonError::into_inner) {
                opened.release_through(through);
            }
        }
        answered?;
        let image = loaded_image.map_err(|error| match error {
            // The new image did not fit under the memory limit.
            _ if memory.take_out_of_memory() => Errno::ENOMEM,
            LoadError::NotFound => Errno::ENOENT,
            LoadError::Interpreter(error) => error,
            LoadError::TooLarge => Errno::E2BIG,
            LoadError::Errno(error) => error,
            _ => Errno(8),
        })?;
        exec_credentials?;
        // MMAP_PAGE_ZERO: SVr4's read-only page 0, as load_elf_binary maps it
        // last, when the new credentials may map below mmap_min_addr
        // (CAP_SYS_RAWIO) or it is 0; a failure is ignored, as there.
        if personality & crate::syscalls::MMAP_PAGE_ZERO != 0
            && (credentials.may_map_low() || memory.min_addr() == 0)
        {
            let _ = memory.map_shared(
                Some(GuestAddr(0)),
                4096,
                paludarium_mmu::Prot::READ.union(paludarium_mmu::Prot::EXEC),
                paludarium_mmu::MappingKind::Anonymous,
            );
        }
        // Past the point of no return, the rest of what the new image
        // charges: `exec_mmap` has let go of the old space, uncharged unless
        // another process still uses it, and the new credentials weigh the
        // stack's expansion (`setup_arg_pages`), the segments, the heap and
        // what `create_elf_tables` grows, each VMA with the space's
        // `total_vm` before it. One overcommit refuses ends the process by
        // SIGSEGV.
        let overcommitted = {
            const CAP_SYS_ADMIN: u64 = 1 << 21;
            let admin = credentials.capable(CAP_SYS_ADMIN);
            let strings = paludarium_loader::argument_pages(&argv, &envp, &raw)
                .unwrap_or(1)
                .max(1);
            let new = memory.view();
            let old = mem.view();
            // What is charged once the old space is let go, the pages this
            // exec holds for its strings with it: asked only by a strict
            // overcommit.
            let base = std::cell::OnceCell::new();
            let base = || {
                *base.get_or_init(|| {
                    let all = self.processes.committed_pages();
                    if self
                        .processes
                        .memory_shared(self.process.pid, old.identity())
                    {
                        all
                    } else {
                        all.saturating_sub(crate::proc::committed_pages(std::slice::from_ref(&old)))
                    }
                })
            };
            let (mut total, mut taken) = (strings, 0u64);
            let mut next = 0;
            let mut refused = false;
            while let Some((start, end, charged)) = new.vma_from(next).map(|vma| {
                (
                    vma.start,
                    vma.end,
                    vma.flags & paludarium_mmu::vm::ACCOUNT != 0,
                )
            }) {
                next = end;
                let mut pages = (end - start) / 4096;
                // The pages the strings took are charged already.
                if start < paludarium_loader::STACK_TOP && end >= paludarium_loader::STACK_TOP {
                    pages = pages.saturating_sub(strings);
                }
                if charged && pages > 0 {
                    let committed = || base().saturating_add(taken);
                    if !self
                        .processes
                        .overcommit_counted(total, admin, committed)
                        .take(pages)
                    {
                        refused = true;
                        break;
                    }
                    taken = taken.saturating_add(pages);
                }
                total = total.saturating_add(pages);
            }
            refused
        };
        // All validation precedes retirement. Old siblings must stop touching
        // their image and shared descriptors before the replacement is visible.
        self.group.begin_exec(thread.tid)?;
        while self.group.active_threads() > 1 {
            if self.group.status().is_some() {
                return Err(Errno(4));
            }
            let now = self.host.clock(ClockId::Monotonic)?;
            crate::waits::until(
                &*self.host,
                ClockId::Monotonic,
                now.saturating_add(10_000_000),
                &self.cancellation,
            )?;
        }
        // Linux walks the robust list on the old image's memory
        // (`futex_exec_release`), and the new program has none.
        if let Some(head) = self.group.take_robust_list(thread.tid) {
            let number = self.pid_space(thread.tid).number(thread.tid);
            crate::futex::exit_robust_list(&self.group.futexes, mem, number, head);
        }
        // And its priority-inheritance locks go to their waiters.
        self.group.futexes.release_pi(thread.tid);
        // The program runs in the namespaces of the thread that ran it, and
        // in the time namespace its children take.
        let namespaces = self.group.namespaces(thread.tid).exec();
        if namespaces.time.time_page().is_some() {
            crate::namespaces::join_time(&memory, &namespaces.time);
        }
        // The new address space has no aio contexts.
        self.group.aio().release();
        // The thread is now the leader, which the process entry counts; the
        // one it replaces counts no more.
        if let Some(task) = self.task.take() {
            self.group.count_leader(task.counted());
            self.processes.count_leader(self.process.pid, task);
        }
        // exec deletes the POSIX timers (the interval timer stays).
        self.group
            .with_timers(&mut thread.state, |timers| timers.clear());
        // Those of their signals that wait for the thread or the process go
        // with them (`flush_itimer_signals`).
        self.group
            .flush_timer_signals(&mut thread.state, &self.inbox);
        // exec keeps the session keyring (`prepare_exec_creds`).
        let before = self.group.keyrings(thread.tid);
        let keyrings = before.after_exec();
        // The thread's undo list goes with its new number.
        if thread.tid != self.process.pid
            && let Some(list) = self.group.take_sem_undo_list(thread.tid)
        {
            self.group.set_sem_undo_list(self.process.pid, list);
        }
        // So do the segments it made, which stay its own (the task's
        // `shm_clist`).
        if thread.tid != self.process.pid {
            self.group
                .renumber_shm_creator(thread.tid, self.process.pid);
        }
        // A thread other than the leader takes the leader's number, and its
        // own goes, as Linux's `exchange_tids`: until then it is found by
        // that, in each PID namespace.
        self.processes
            .exec_renumber(&self.group, (thread.tid, self.process.pid), &self.inbox);
        thread.tid = self.process.pid;
        let closed = self.files.take_close_on_exec();
        // `unshare_files`, past the point of no return: a shared table that
        // `fs.nr_open` no longer lets a copy of hold ends the program.
        let unshared = self.files.for_exec();
        let copy_failed = unshared.is_err();
        if let Ok(files) = unshared {
            self.files = files;
        }
        self.group.exec_actions();
        // The new program starts with fresh registers, but a counter the
        // thread turned off stays off, as Linux keeps `TIF_NOTSC`.
        let tsc_faults = thread.cpu.tsc_faults;
        thread.cpu = CpuState::new(image.entry_point, image.initial_stack_pointer);
        thread.cpu.tsc_faults = tsc_faults;
        self.group.set_program(&image);
        self.group.set_executable(program_name);
        // The exec is done: the program and the interpreter close as the
        // process and the mappings end.
        failing.interpreters.clear();
        // The credentials from before the exec opened the program.
        self.group.set_exe_file(
            failing
                .exe
                .take()
                .map(|exe| Arc::new(exe.opened_with(before))),
        );
        let ignored = signals::flushed(&thread.state.signal_actions);
        // Its io_uring requests are cancelled and its task work runs, on the
        // old image's memory (`io_uring_task_cancel`).
        crate::io_uring::exec_task(&mut crate::syscalls::Context {
            number: u64::MAX,
            tid: thread.tid,
            host: &*self.host,
            shared_host: &self.host,
            files: &mut self.files,
            process: &mut thread.state,
            cpu: &mut thread.cpu,
            mem,
            cancellation: &self.cancellation,
            inbox: &self.inbox,
            group: &self.group,
            processes: &self.processes,
        });
        // exec keeps the thread's CPU time, as it keeps the process.
        let cpu = std::mem::take(&mut thread.state.cpu);
        let old = std::mem::take(&mut thread.state.credentials);
        thread.state = ThreadState {
            pid: self.process.pid,
            signal_mask: thread.state.signal_mask,
            signal_actions: ignored,
            // And the thread's pending signals: `de_thread` frees only the
            // other threads, with what is pending for each of them.
            pending: std::mem::take(&mut thread.state.pending),
            // The task, and so its count and page fragment, stays.
            counted: std::mem::take(&mut thread.state.counted),
            fragment: std::mem::take(&mut thread.state.fragment),
            cpu,
            personality,
            last_fault: thread.state.last_fault,
            arrivals: thread.state.arrivals,
            process_notices: thread.state.process_notices,
            // exec keeps the seccomp mode and filters.
            seccomp: std::mem::take(&mut thread.state.seccomp),
            seccomp_sync: thread.state.seccomp_sync,
            // And PR_SET_NO_NEW_PRIVS, which nothing clears.
            no_new_privs: thread.state.no_new_privs,
            // `begin_new_exec` leaves `sas_ss_flags`.
            alt_stack: crate::AltStack {
                flags: thread.state.alt_stack.flags,
                ..crate::AltStack::default()
            },
            // And the task's ptrace state: the call it is in, its ID before,
            // the syscall-exit stop to come.
            ptrace: std::mem::take(&mut thread.state.ptrace),
            ..ThreadState::default()
        };
        // `start_thread` loaded the selectors a new program starts with, in
        // the new CPU state above, and `flush_thread` clears the hardware
        // breakpoints.
        thread.state.ptrace.debug = crate::ptrace::Debug::default();
        thread.state.name_after(&path);
        // Linux decides from the IDs before exec, then installs the new ones
        // as a change of credentials (`commit_creds`). A program the thread
        // may not read runs as dumpable as `fs.suid_dumpable` says
        // (`would_dump`), and so does one of other IDs or with a permitted
        // capability the thread did not have.
        let changed = old.resets_dumpable(&credentials);
        let dumpable = old.euid == old.uid && old.egid == old.gid && unread.is_empty() && !changed;
        self.processes.executed_as(
            self.process.pid,
            (dumpable, old.exec_user(&unread)),
            secure || changed,
            secure,
        );
        self.group
            .reset_task_ids(self.process.pid, credentials.task_ids());
        self.group.reset_keyrings(self.process.pid, keyrings);
        self.group
            .reset_seccomp(self.process.pid, &thread.state.seccomp);
        self.group.reset_namespaces(self.process.pid, namespaces);
        thread.state.credentials = credentials;
        self.processes.mark_executed(self.process.pid);
        let memory = Arc::new(memory);
        // The address space it leaves keeps its peak (`exec_mm_put_old`).
        self.group.keep_peak(mem.resident_pages().0);
        // The process runs in the new space from here on, before its parent
        // goes on: what ends the parent for the old one
        // ([`Processes::kill_sharers`]) leaves it alone.
        // It has the strings' pages now.
        let mut publish = || self.publish(thread.tid, &thread.state, &memory);
        match taken.charge {
            Some(charge) => charge.hand_over(publish),
            None => publish(),
        }
        self.exec_memory = Some(memory);
        // Its credentials are in force: who asks from here on asks of them.
        drop(looked);
        self.release_vfork();
        self.release_vfork_thread();
        Ok((closed, image.fails || copy_failed || overcommitted))
    }
}
/// `copy_thread`'s check of the fs base `CLONE_SETTLS` asks for, as
/// `arch_prctl(ARCH_SET_FS)` takes it (`EPERM`): after the limit on tasks and
/// the new namespaces, before the task has an ID. The stack may be anywhere.
pub(crate) fn clone_base(flags: u64, base: u64) -> Result<(), Errno> {
    const CLONE_SETTLS: u64 = 0x80000;
    if flags & CLONE_SETTLS != 0 && base >= crate::vsyscall::TASK_SIZE_MAX {
        return Err(Errno::EPERM);
    }
    Ok(())
}
/// What an exec that loaded its program gives: the descriptors it closed,
/// and whether the program then cannot start
/// ([`paludarium_loader::LoadedImage::fails`]).
type Execed = (Vec<crate::files::Descriptor>, bool);

/// `CLONE_INTO_CGROUP`: the child starts in the cgroup of a descriptor.
pub(crate) const CLONE_INTO_CGROUP: u64 = 1 << 33;

/// `CLONE_PARENT`: the new process is a child of its maker's parent.
pub(crate) const CLONE_PARENT: u64 = 0x8000;
/// `clone3`'s own flag: reset the signal handlers in the child.
pub(crate) const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
/// `clone3`'s `CLONE_AUTOREAP`, new in Linux master: the child is reaped
/// as it exits, and its parent gets no signal.
pub(crate) const CLONE_AUTOREAP: u64 = 1 << 34;
/// `clone3`'s `CLONE_NNP`, new in Linux master: the child starts with
/// `no_new_privs`.
pub(crate) const CLONE_NNP: u64 = 1 << 35;
/// `CLONE_PIDFD`: the maker gets a pidfd of the new task.
pub(crate) const CLONE_PIDFD: u64 = 0x1000;
/// `clone3`'s `CLONE_PIDFD_AUTOKILL`, new in Linux master: closing that
/// pidfd kills the child.
pub(crate) const CLONE_PIDFD_AUTOKILL: u64 = 1 << 36;
/// `PIDFD_AUTOKILL`, which is `O_TRUNC`: the file flag of such a pidfd,
/// which `F_GETFL` shows.
const PIDFD_AUTOKILL: u32 = 0o1000;
/// What `kernel_clone` and then `copy_process` ask of `CLONE_PIDFD` and
/// `CLONE_PIDFD_AUTOKILL`, as Linux master does: a pidfd goes neither with
/// `CLONE_DETACHED` nor to the address `CLONE_PARENT_SETTID` writes
/// (`a[5]`, which for `clone` is that address); `CLONE_PIDFD_AUTOKILL`
/// needs `CLONE_PIDFD` and `CLONE_AUTOREAP` and no `CLONE_THREAD`
/// (`EINVAL`), and without `CLONE_NNP` CAP_SYS_ADMIN in the caller's own
/// user namespace (`EPERM`).
pub(crate) fn pidfd_allowed(
    flags: u64,
    a: &[u64; 6],
    credentials: &crate::credentials::Credentials,
) -> Result<(), Errno> {
    const PARENT_SETTID: u64 = 0x100000;
    const DETACHED: u64 = 0x400000;
    let pidfd = flags & CLONE_PIDFD != 0;
    if pidfd && (flags & PARENT_SETTID != 0 && a[5] == a[2] || flags & DETACHED != 0) {
        return Err(Errno::EINVAL);
    }
    if flags & CLONE_PIDFD_AUTOKILL != 0 {
        if !pidfd || flags & CLONE_AUTOREAP == 0 || flags & 0x10000 != 0 {
            return Err(Errno::EINVAL);
        }
        if flags & CLONE_NNP == 0 && !credentials.administers_own() {
            return Err(Errno(1));
        }
    }
    Ok(())
}
/// The namespace flags of `clone`'s flags, with `clone3`'s `CLONE_NEWTIME`
/// as itself, and `CLONE_NEWNS` for `clone3`'s `CLONE_EMPTY_MNTNS`, which
/// implies it (`kernel_clone`).
pub(crate) fn namespace_flags(flags: u64) -> u64 {
    let time = if flags & crate::namespaces::CLONE3_NEWTIME != 0 {
        crate::namespaces::CLONE_NEWTIME
    } else {
        0
    };
    let mounts = if flags & crate::namespaces::CLONE_EMPTY_MNTNS != 0 {
        crate::namespaces::CLONE_NEWNS
    } else {
        0
    };
    flags & crate::namespaces::ALL & !crate::namespaces::CLONE_NEWTIME | time | mounts
}

/// Reads `struct clone_args` for `clone3` with Linux's checks in Linux's
/// order (`copy_clone_args_from_user`, then `clone3_args_valid` and
/// `kernel_clone`), and returns the legacy `clone` arguments: flags with the
/// exit signal, the stack top, the parent and child TID addresses and the
/// TLS, then where `CLONE_PIDFD` writes the pidfd; and the numbers of `set_tid`, which [`Processes::allocate_in`]
/// checks. The descriptor of `CLONE_INTO_CGROUP` is no cgroup's, as none can
/// be opened here, which [`crate::Kernel::clone_pidfd`] finds.
pub(crate) fn clone3_args(
    mem: &AddressSpace,
    address: u64,
    size: u64,
) -> Result<([u64; 6], Vec<u32>), Errno> {
    const VER0: u64 = 64;
    const KNOWN: u64 = 88;
    if size > 4096 {
        return Err(Errno::E2BIG);
    }
    if size < VER0 {
        return Err(Errno::EINVAL);
    }
    let bytes = crate::files::copy_known(mem, address, size, KNOWN)?;
    let word =
        |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap_or_default());
    let [
        flags,
        pidfd,
        child_tid,
        parent_tid,
        exit_signal,
        stack,
        stack_size,
        tls,
        set_tid,
        set_tid_size,
        cgroup,
    ] = std::array::from_fn(word);
    if set_tid_size > 32
        || (set_tid == 0) != (set_tid_size == 0)
        || exit_signal & !0xff != 0
        || exit_signal > 64
        || flags & CLONE_INTO_CGROUP != 0 && (cgroup > i32::MAX as u64 || size < KNOWN)
    {
        return Err(Errno::EINVAL);
    }
    let mut numbers = vec![0; usize::try_from(set_tid_size).unwrap_or(0) * 4];
    if !numbers.is_empty() {
        mem.read(GuestAddr(set_tid), &mut numbers)
            .map_err(|_| Errno::EFAULT)?;
    }
    let set_tid = numbers
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&n| u32::from_le_bytes(n))
        .collect();
    const LEGACY: u64 = 0xffff_ffff & !0xff;
    const DETACHED: u64 = 0x400000;
    const SIGHAND: u64 = 0x800;
    const THREAD_OR_PARENT: u64 = 0x10000 | CLONE_PARENT;
    // CSIGNAL's bits are clone3's exit_signal; CLONE_NEWTIME (0x80) is the
    // one flag among them.
    if flags
        & !(LEGACY
            | 0x80
            | CLONE_CLEAR_SIGHAND
            | CLONE_AUTOREAP
            | CLONE_NNP
            | CLONE_PIDFD_AUTOKILL
            | CLONE_INTO_CGROUP
            | crate::namespaces::CLONE_EMPTY_MNTNS)
        != 0
        || flags & (DETACHED | 0x7f) != 0
        || flags & (SIGHAND | CLONE_CLEAR_SIGHAND) == SIGHAND | CLONE_CLEAR_SIGHAND
        || flags & THREAD_OR_PARENT != 0 && exit_signal != 0
    {
        return Err(Errno::EINVAL);
    }
    let top = match (stack, stack_size) {
        (0, 0) => 0,
        (0, _) | (_, 0) => return Err(Errno::EINVAL),
        (stack, size) => stack
            .checked_add(size)
            .filter(|&top| top <= paludarium_types::USER_ADDRESS_LIMIT)
            .ok_or(Errno::EINVAL)?,
    };
    // CLONE_NEWTIME moves out of the exit signal's bits.
    let flags = if flags & 0x80 != 0 {
        flags & !0x80 | crate::namespaces::CLONE3_NEWTIME
    } else {
        flags
    };
    Ok((
        [flags | exit_signal, top, parent_tid, child_tid, tls, pidfd],
        set_tid,
    ))
}
/// `set_anon_vma_name(addr, size, name)`, as Linux's `mm/madvise.c` gives
/// it: the name, unless `name` is 0, which clears it, is read as
/// `strndup_user` reads it, 80 bytes at most with its NUL (`EINVAL` past
/// them, `EFAULT` where it cannot be read), and may hold only printable
/// ASCII but `` \`$[] `` (`EINVAL`); then `madvise_set_anon_name` takes a
/// page-aligned start (`EINVAL`) and a size rounded up to pages (`EINVAL`
/// where that wraps), and names each VMA of the range
/// ([`paludarium_mmu::AddressSpace::set_anon_name`]).
fn set_anon_vma_name(mem: &AddressSpace, addr: u64, size: u64, name: u64) -> Result<(), Errno> {
    let name = if name == 0 {
        None
    } else {
        let bytes = read_string(mem, name, 80, Errno::EINVAL)?;
        if bytes
            .iter()
            .any(|&b| !(0x20..0x7f).contains(&b) || b"\\`$[]".contains(&b))
        {
            return Err(Errno::EINVAL);
        }
        Some(bytes)
    };
    if !addr.is_multiple_of(4096) {
        return Err(Errno::EINVAL);
    }
    let len = size.wrapping_add(4095) & !4095;
    if size != 0 && len == 0 {
        return Err(Errno::EINVAL);
    }
    let end = addr.checked_add(len).ok_or(Errno::EINVAL)?;
    if end == addr {
        return Ok(());
    }
    mem.set_anon_name(GuestAddr(addr), end, name.as_deref())
}
fn read_string(
    mem: &AddressSpace,
    address: u64,
    limit: usize,
    long: Errno,
) -> Result<Vec<u8>, Errno> {
    let mut bytes = Vec::new();
    for offset in 0..limit {
        let mut byte = [0];
        mem.read(
            GuestAddr(address.checked_add(offset as u64).ok_or(Errno::EFAULT)?),
            &mut byte,
        )
        .map_err(|_| Errno::EFAULT)?;
        if byte[0] == 0 {
            return Ok(bytes);
        }
        bytes.push(byte[0]);
    }
    Err(long)
}
/// The owner and group of a file exec runs, when its thread may not read it
/// (`would_dump`): such a program runs as dumpable as `fs.suid_dumpable`
/// says (undumpable by default), in the nearest user
/// namespace that maps them
/// ([`crate::credentials::Credentials::exec_user`]).
fn unread_by(file: &paludarium_host::FileStat, may_read: bool) -> Vec<(u32, u32)> {
    if may_read {
        Vec::new()
    } else {
        vec![(file.uid, file.gid)]
    }
}
/// Where exec finds and opens the files it runs.
pub(crate) trait ExecFiles: crate::permissions::Walked {
    fn credentials(&self) -> &crate::credentials::Credentials;
    /// The file an interpreter's name leads to.
    fn find(&self, name: &[u8]) -> Result<crate::files::Program, Errno>;
    /// Breaks the leases of the file `key` that exec's open of it to read
    /// conflicts with, and waits for them ([`crate::leases::opening`]):
    /// whether it did.
    fn break_leases(
        &mut self,
        key: crate::page_cache::Key,
        release: &dyn Fn(usize),
    ) -> Result<bool, Errno>;
}
impl ExecFiles for crate::syscalls::Context<'_> {
    fn credentials(&self) -> &crate::credentials::Credentials {
        &self.process.credentials
    }
    fn find(&self, name: &[u8]) -> Result<crate::files::Program, Errno> {
        crate::files::exec_interpreter(self, name)
    }
    fn break_leases(
        &mut self,
        key: crate::page_cache::Key,
        release: &dyn Fn(usize),
    ) -> Result<bool, Errno> {
        crate::leases::opening(self, key, release)
    }
}
/// What exec opened at a path, once the open no longer waits: the path the
/// file has now, or the file itself when no name leads to it.
enum Opened {
    Path(Route),
    Held(HeldFile),
}
/// A file exec runs that no name leads to.
pub(crate) struct HeldFile {
    file: Arc<dyn paludarium_host::FileHandle>,
    /// What `/proc/self/exe` reads.
    name: crate::program_name::ProgramName,
    key: crate::page_cache::Key,
    /// The path it had; none for a memfd, which is on no mount a namespace
    /// has.
    removed: Option<Vec<u8>>,
}
impl HeldFile {
    /// The file a descriptor gives, named `name`, which had the path
    /// `removed`.
    fn given(
        file: Arc<dyn paludarium_host::FileHandle>,
        name: Vec<u8>,
        removed: Option<Vec<u8>>,
        key: crate::page_cache::Key,
    ) -> Self {
        Self {
            name: crate::program_name::ProgramName::given(name, Arc::clone(&file), removed.clone()),
            file,
            key,
            removed,
        }
    }
    /// [`may_suid`] of the mount it was opened through, wherever that is now:
    /// one the caller's mount namespace does not have gives nothing.
    fn may_suid(
        &self,
        files: &crate::files::Files,
        creds: &crate::credentials::Credentials,
    ) -> bool {
        let Some(path) = &self.removed else {
            return false;
        };
        let on = match self.file.mount_held() {
            Some(mount) => files.namespaced().target_attached(mount),
            None if self.file.mount_device().is_some() => None,
            None => return may_suid(files, creds, &Route::from_root(&path[..])),
        };
        on.is_some_and(|on| {
            on.flags & paludarium_vfs::mount_flags::NOSUID == 0 && owner_holds(creds, &on)
        })
    }
}
/// `mnt_may_suid` of the mount the file at `path` is on: one that is
/// `nosuid`, or whose superblock is of a user namespace the caller is not
/// in, gives no set-ID bits and no file capabilities.
pub(crate) fn may_suid(
    files: &crate::files::Files,
    creds: &crate::credentials::Credentials,
    path: &Route,
) -> bool {
    !crate::files::mount_says(files, path, crate::files::ST_NOSUID)
        && crate::files::resolved(files, path)
            .and_then(|at| files.namespaced().target_of(files.fs().mount_id(&at)))
            .is_none_or(|on| owner_holds(creds, &on))
}
/// Whether the caller is in the user namespace that owns the superblock of
/// the mount `on` (`current_in_userns`).
fn owner_holds(creds: &crate::credentials::Credentials, on: &paludarium_vfs::Target) -> bool {
    on.owner
        .as_ref()
        .and_then(|owner| owner.downcast_ref::<crate::namespaces::Namespace>())
        .is_none_or(|owner| creds.in_user_namespace_of(owner))
}
/// What [`leased_at`] finds.
type Leased = (
    crate::page_cache::Key,
    Option<Arc<dyn paludarium_host::FileHandle>>,
);
/// The file at `path`, whose leases exec's open of it breaks, and the file
/// itself, as other tasks may take the path away while the open waits: none
/// without a lease to break, when it does not wait. It finds the file by its
/// path again, as [`deny_writes`] does.
fn leased_at(files: &crate::files::Files, path: &Route) -> Option<Leased> {
    if !crate::leases::any(&files.caches) {
        return None;
    }
    let key = key_at(files, path)?;
    if !crate::leases::conflict(&files.caches, key) {
        return None;
    }
    let file = crate::inotify::unnoticed(|| files.fs().open(path, 0, 0)).ok();
    Some((key, file))
}
/// The device and inode of the file at `path`.
fn key_at(files: &crate::files::Files, path: &Route) -> Option<crate::page_cache::Key> {
    let (stat, device) = files.fs().metadata_on(path, true).ok()?;
    Some((device, stat.inode))
}
/// The last name of `path`.
fn last_name(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}
/// A file exec runs on its way to the program: one a path names, or one only
/// a descriptor holds (a memfd, a removed file), which an interpreter's name
/// leads to through a descriptor's link.
pub(crate) enum Running {
    Path(Route),
    Held {
        file: HeldFile,
        /// The name of its directory entry, which names the process.
        entry: Vec<u8>,
        /// The denial of writes to it, held while it runs.
        denied: Box<crate::page_cache::WriteAccess>,
    },
}
/// Opens the interpreter `name` found as `found`, as Linux's `open_exec`
/// does: checks that the caller may run it, tells of its open, denies
/// writes to it, and gives its status; `unread` takes its owner and group
/// when it may not be read ([`unread_by`]). A path's denial is given back at
/// once and taken again if it is the program that runs.
fn take_interpreter(
    c: &mut dyn ExecFiles,
    name: &[u8],
    found: crate::files::Program,
    unread: &mut Vec<(u32, u32)>,
    opens: &mut ExecOpens,
) -> Result<(Running, Option<paludarium_host::FileStat>), Errno> {
    match found {
        crate::files::Program::Path(loaded) => {
            let (program, may_read) =
                crate::permissions::exec(c, c.credentials(), -100i64 as u64, name, &loaded)?;
            let opened = opens.open_path(c, loaded)?;
            let files = c.files();
            let running = match opened {
                Opened::Path(loaded) => {
                    drop(deny_writes(files, &loaded)?);
                    Running::Path(loaded)
                }
                Opened::Held(file) => Running::Held {
                    entry: last_name(file.removed.as_deref().unwrap_or_default()).to_vec(),
                    denied: Box::new(files.caches.deny_write_access(file.key)?),
                    file,
                },
            };
            *unread = unread_by(&program, may_read);
            Ok((running, Some(program)))
        }
        crate::files::Program::File {
            file,
            name,
            entry,
            removed,
            above,
        } => {
            let (stat, may_read, device) = check_held(
                c.files(),
                c.credentials(),
                &file,
                (removed.as_deref(), above.as_deref()),
            )?;
            let files = c.files();
            let open = crate::inotify::Closing::of_handle(
                &files.caches,
                files.fs().whole(),
                &file,
                device,
                &stat,
                reported_open(),
            );
            opens.open(c, open, Some((device, stat.inode)))?;
            let files = c.files();
            let file = HeldFile::given(file, name, removed, (device, stat.inode));
            let denied = Box::new(files.caches.deny_write_access(file.key)?);
            *unread = unread_by(&stat, may_read);
            let running = Running::Held {
                file,
                entry,
                denied,
            };
            Ok((running, Some(stat)))
        }
    }
}
/// The bytes of a file only a descriptor holds that runs as an ELF program,
/// with its file capabilities: read whole, but no more of it than the memory
/// limit of `mem` could hold (ENOMEM), as a file may be sparse and far larger.
fn held_image(mem: &AddressSpace, file: HeldFile) -> Result<HeldProgram, Errno> {
    let limit = mem.memory_meter().map_or(u64::MAX, |m| m.max());
    if file.file.stat()?.size > limit {
        return Err(Errno::ENOMEM);
    }
    let capabilities = program_capabilities(|f| file.file.with_xattrs(f))?;
    let bytes = read_whole(&*file.file, limit)?;
    Ok(HeldProgram {
        file,
        bytes,
        capabilities,
    })
}
/// Follows the `#!` lines from `named`, the program as exec was given it, at
/// `loaded`, to the program that runs, as Linux's `load_script` does: each
/// script runs its interpreter, which may be a script too, with the arguments
/// [`splice_script`] gives it. Returns the file loaded and its status, whose
/// set-ID bits are the ones exec takes; `unread` holds the owner and group of
/// the one loaded when it may not be read ([`unread_by`]). `c` finds the
/// interpreters and opens them.
pub(crate) fn follow_scripts(
    c: &mut dyn ExecFiles,
    (mut named, mut loaded): (Vec<u8>, Running),
    mut program: Option<paludarium_host::FileStat>,
    unread: &mut Vec<(u32, u32)>,
    (argv, strings): (&mut Vec<Vec<u8>>, &mut Strings),
    opens: &mut ExecOpens,
) -> Result<(Running, Option<paludarium_host::FileStat>), Errno> {
    for depth in 0.. {
        if program.is_some()
            && let Some(Some(opened)) = opens.0.last()
        {
            opened.read();
        }
        let head = |loaded: &Running| match loaded {
            Running::Path(path) => read_head(c.files(), path),
            Running::Held { file, .. } => {
                let mut head = [0; SCRIPT_HEAD];
                read_from(&*file.file, &mut head)
                    .ok()
                    .map(|got| (head, got))
            }
        };
        let Some((head, got)) = program.as_ref().and_then(|_| head(&loaded)) else {
            break;
        };
        opens.read(got);
        let Some((interpreter, argument)) = script_interpreter(&head)? else {
            // The program `load_elf_binary` takes reads more of itself.
            let reads = match &loaded {
                Running::Path(path) => elf_reads(&head, &path_reader(c.files(), path)),
                Running::Held { file, .. } => elf_reads(&head, &handle_reader(&*file.file)),
            };
            for got in reads {
                opens.read(got);
                if let Some(Some(opened)) = opens.0.last() {
                    opened.read_some(got > 0);
                }
            }
            break;
        };
        splice_script(argv, strings, &interpreter, argument, named)?;
        // `open_exec` of an empty name finds the working directory.
        if interpreter.is_empty() {
            return Err(Errno::EACCES);
        }
        // The script's own denial, if it holds one, ends once its
        // interpreter is open.
        let found = c.find(&interpreter)?;
        (loaded, program) = take_interpreter(c, &interpreter, found, unread, opens)?;
        named = interpreter;
        // `exec_binprm` takes six handlers at most.
        if depth == MAX_SCRIPT_DEPTH && program.is_some() {
            return Err(Errno(40));
        }
    }
    Ok((loaded, program))
}
/// Exec's opens of the files it runs, a script's first, for inotify: each
/// was `IN_OPEN` (`do_open_execat`), and closes when this drops, the last
/// first, as the `fput`s Linux defers to the end of the call run. With them,
/// what exec's reads of those files (its `kernel_read`s) add to the counts
/// of `/proc/<pid>/io`.
#[derive(Default)]
pub(crate) struct ExecOpens(
    Vec<Option<crate::inotify::Closing>>,
    std::cell::Cell<crate::io_accounting::Io>,
);
impl ExecOpens {
    /// Makes `open`, exec's open of the file `key`, once its leases are
    /// broken: only then is it told of.
    fn open(
        &mut self,
        c: &mut dyn ExecFiles,
        open: Option<crate::inotify::Closing>,
        key: Option<crate::page_cache::Key>,
    ) -> Result<(), Errno> {
        self.open_loader(c, open.as_ref(), key, None)?;
        self.0.push(open);
        Ok(())
    }
    /// [`Self::open`] of the file at `path`, and what it opened: the file that
    /// was there before it waited, as Linux looks a name up once.
    fn open_path(&mut self, c: &mut dyn ExecFiles, path: Route) -> Result<Opened, Errno> {
        let leased = leased_at(c.files(), &path);
        let open = exec_open(c.files(), &path, reported_open(), leased.as_ref());
        let opened = self.open_path_loader(c, open.as_ref(), (path, leased), None)?;
        self.0.push(open);
        Ok(opened)
    }
    /// [`Self::open_path`] as `open`, not kept here ([`Self::open_loader`]).
    fn open_path_loader(
        &self,
        c: &mut dyn ExecFiles,
        open: Option<&crate::inotify::Closing>,
        (path, leased): (Route, Option<Leased>),
        exe: Option<&crate::inotify::Closing>,
    ) -> Result<Opened, Errno> {
        self.open_loader(c, open, leased.as_ref().map(|(key, _)| *key), exe)?;
        let Some((key, Some(file))) = leased else {
            return Ok(Opened::Path(path));
        };
        let place = open.map(crate::inotify::Closing::place);
        // A name taken away stays so, though another link to the file has it
        // by now.
        let (now, gone) = place.map_or_else(
            || (path.clone(), false),
            |place| {
                let (now, gone) = crate::page_cache::Place::name(place);
                (Route::from_root(now), gone)
            },
        );
        if !gone {
            for name in [path, now.clone()] {
                if key_at(c.files(), &name) == Some(key) {
                    return Ok(Opened::Path(name));
                }
            }
        }
        let name = match place {
            Some(place) => {
                let namespace = c.files().mount_table().namespace_id();
                let place = Arc::clone(place);
                crate::program_name::ProgramName::opened(place, Arc::clone(&file), namespace)
            }
            None => {
                let name = [&now[..], b" (deleted)"].concat();
                crate::program_name::ProgramName::fixed(name)
            }
        };
        Ok(Opened::Held(HeldFile {
            file,
            name,
            key,
            removed: Some(now.into_shown()),
        }))
    }
    /// [`Self::open`] of a program's ELF interpreter, which is not kept
    /// here, as the program's own `exe` no longer is.
    fn open_loader(
        &self,
        c: &mut dyn ExecFiles,
        open: Option<&crate::inotify::Closing>,
        key: Option<crate::page_cache::Key>,
        exe: Option<&crate::inotify::Closing>,
    ) -> Result<(), Errno> {
        let release = |through| self.release_through(through, exe);
        let answered = match key {
            Some(key) => c.break_leases(key, &release)?,
            None => false,
        };
        if let Some(open) = open {
            open.exec_opened(answered);
        }
        Ok(())
    }
    /// Tells what these opens and the program's, `exe`, held back
    /// ([`crate::inotify::Closing::release_through`]).
    fn release_through(&self, through: usize, exe: Option<&crate::inotify::Closing>) {
        for opened in self.0.iter().flatten().chain(exe) {
            opened.release_through(through);
        }
    }
    /// Counts a `kernel_read` that read `got` bytes, as `__kernel_read`
    /// counts each read it makes, failing or not.
    fn read(&self, got: usize) {
        let mut io = self.1.get();
        io.add(crate::io_accounting::Io {
            rchar: got as u64,
            syscr: 1,
            ..Default::default()
        });
        self.1.set(io);
    }
    /// The opens, which close once the image exec replaced has gone; the
    /// counts stay.
    fn closes(&mut self) -> Self {
        Self(std::mem::take(&mut self.0), Default::default())
    }
    /// What exec's reads counted.
    pub(crate) fn reads(&self) -> crate::io_accounting::Io {
        self.1.get()
    }
}
impl Drop for ExecOpens {
    fn drop(&mut self) {
        while self.0.pop().is_some() {}
    }
}
/// What an exec that fails once its program is known closes: the program
/// first, then the ELF interpreter it opened, whoever still holds that.
struct FailingExec {
    exe: Option<crate::page_cache::WriteAccess>,
    interpreters: Vec<Arc<Mutex<Option<crate::inotify::Closing>>>>,
}
impl Drop for FailingExec {
    fn drop(&mut self) {
        drop(self.exe.take());
        for interpreter in &self.interpreters {
            drop(
                interpreter
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take(),
            );
        }
    }
}
/// A program that no path names, its bytes and its file capabilities.
struct HeldProgram {
    file: HeldFile,
    bytes: Vec<u8>,
    capabilities: Option<Vec<u8>>,
}

/// A program's `security.capability` attribute, which exec reads
/// (`get_vfs_caps_from_disk`) through `with`: none where the file keeps no
/// attributes, as a host's directory.
fn program_capabilities(
    with: impl FnOnce(&mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno>,
) -> Result<Option<Vec<u8>>, Errno> {
    let mut value = None;
    match with(&mut |map| value = map.get(crate::permissions::CAPS).cloned()) {
        Ok(()) | Err(Errno::EOPNOTSUPP) => Ok(value),
        Err(e) => Err(e),
    }
}

/// Exec's open of the file at `path`, whose permission events it asks: what
/// tells inotify of it (`IN_OPEN`, fanotify's `FAN_OPEN` with
/// `FAN_OPEN_EXEC`) once it is made ([`ExecOpens::open`]), and of the
/// file's read and its close: none for a file that cannot be looked at, or
/// when the open is not the guest's (`report`). The file is held besides
/// where its events may open it once its name leads elsewhere: while the open
/// waits for the leases `leased` found, or with a fanotify group to read them.
fn exec_open(
    files: &crate::files::Files,
    path: &Route,
    report: bool,
    leased: Option<&Leased>,
) -> Option<crate::inotify::Closing> {
    if !report {
        return None;
    }
    let path = crate::files::resolved(files, path)?;
    let (node, device) = files.fs().metadata_on(&path, false).ok()?;
    let file = match leased {
        Some((_, file)) => file.clone(),
        None if files.caches.fanotify_marks() => {
            crate::inotify::unnoticed(|| files.fs().open(&path, 0, 0)).ok()
        }
        None => None,
    };
    Some(crate::inotify::Closing::exec(
        &files.caches,
        &files.fs().at(&path),
        &files.namespaced(),
        &path,
        (device, &node),
        file,
    ))
}
/// What exec checks of a file no path names (a memfd, or a removed file
/// that had the path `removed`) before it runs it, as the program or as an
/// interpreter, as Linux's `do_open_execat` checks the file a descriptor's
/// link leads to: its status, whether the caller may read it, and the device
/// it is on. `above` are the objects that Landlock's rules may name.
fn check_held(
    files: &crate::files::Files,
    creds: &crate::credentials::Credentials,
    file: &Arc<dyn paludarium_host::FileHandle>,
    (removed, above): (Option<&[u8]>, Option<&[crate::landlock::Object]>),
) -> Result<(paludarium_host::FileStat, bool, u64), Errno> {
    let stat = file.stat()?;
    let on = |path: &[u8]| files.fs().device_at(&Route::from_root(path), false);
    if stat.mode & 0o170000 != 0o100000 {
        return Err(Errno::EACCES);
    }
    // A removed file is still on its mount (`path_noexec`).
    if let Some(path) = removed
        && crate::files::runs_nothing(files, &**file, &Route::from_root(path))
    {
        return Err(Errno::EACCES);
    }
    crate::permissions::permission(creds, &stat, crate::permissions::MAY_EXEC)?;
    let readable =
        crate::permissions::permission(creds, &stat, crate::permissions::MAY_READ).is_ok();
    // Landlock's check of the open for execution, of the file and what is
    // above it, wherever it is now; where nothing tells that, up from where it
    // was, the file itself still the object it was (a memfd is in no
    // hierarchy).
    let request = crate::landlock::READ_FILE | crate::landlock::EXECUTE;
    if let Some(above) = above {
        crate::landlock::check_among(&creds.landlock, above.iter().copied(), request)?;
    } else if let Some(path) = removed {
        let device = on(path);
        let object = |p: &Route| {
            if *p == path {
                Some((device, stat.inode))
            } else {
                crate::files::file_identity(files, p)
            }
        };
        crate::landlock::check_with(
            &creds.landlock,
            crate::landlock::Identity::on(files, &object),
            &Route::from_root(path),
            request,
        )?;
    }
    // A memfd is on a device of its own, a secret or huge one on its file
    // system's; a removed file still on that of the mount it was opened on,
    // whatever is at its path now.
    let device = match removed {
        Some(path) => file.mount_device().unwrap_or_else(|| on(path)),
        None => file
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::memfd::Memfd>())
            .map_or(crate::memfd::DEVICE, crate::memfd::device),
    };
    Ok((stat, readable, device))
}
/// Write access to the regular file `path` names denied (ETXTBSY while a
/// description has it open for writing), as Linux's `do_open_execat` denies
/// it to each file exec opens; none for another file, which fails later.
/// It finds the file by its path again, after the permission check did, where
/// Linux does both on the one file `do_open_execat` opened; a rename between
/// the two may check another file.
pub(crate) fn deny_writes(
    files: &crate::files::Files,
    path: &Route,
) -> Result<Option<crate::page_cache::WriteAccess>, Errno> {
    let Ok((stat, device)) = files.fs().metadata_on(path, true) else {
        return Ok(None);
    };
    if stat.mode & 0o170000 != 0o100000 {
        return Ok(None);
    }
    let key = (device, stat.inode);
    files.caches.deny_write_access(key).map(Some)
}
/// All of `file`, read from its start, for exec of a file only a
/// descriptor holds.
/// It grows as the bytes come, as [`paludarium_vfs`]'s `read_file` reads a
/// path's program, and stops past `limit` bytes (ENOMEM), however the file
/// grows meanwhile.
fn read_whole(file: &dyn paludarium_host::FileHandle, limit: u64) -> Result<Vec<u8>, Errno> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 65536];
    loop {
        match file.read_at(bytes.len() as u64, &mut chunk)? {
            0 => return Ok(bytes),
            n => bytes.extend_from_slice(&chunk[..n]),
        }
        if bytes.len() as u64 > limit {
            return Err(Errno::ENOMEM);
        }
    }
}
/// The first bytes of `file` into `head`, zero after its end: how many it
/// read.
fn read_from(file: &dyn paludarium_host::FileHandle, head: &mut [u8]) -> Result<usize, Errno> {
    let mut at = 0;
    while at < head.len() {
        match file.read_at(at as u64, &mut head[at..])? {
            0 => break,
            n => at += n,
        }
    }
    Ok(at)
}
/// Reads at an offset into a buffer: how many bytes it read.
pub(crate) type ReadAt<'a> = dyn Fn(u64, &mut [u8]) -> usize + 'a;
/// What the file at `path` reads at an offset, as exec's own reads of it
/// see it (none of the guest's opens, nothing told).
fn path_reader(files: &crate::files::Files, path: &Route) -> impl Fn(u64, &mut [u8]) -> usize {
    let file = crate::inotify::unnoticed(|| files.fs().open(path, 0, 0)).ok();
    move |at, out| {
        let mut got = 0;
        while let Some(file) = &file
            && got < out.len()
        {
            match file.read_at(at + got as u64, &mut out[got..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        got
    }
}
/// What `file` reads at an offset, as [`path_reader`] reads a path's file.
fn handle_reader(file: &dyn paludarium_host::FileHandle) -> impl Fn(u64, &mut [u8]) -> usize + '_ {
    move |at, out| {
        let mut got = 0;
        while got < out.len() {
            match file.read_at(at + got as u64, &mut out[got..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        got
    }
}
/// What `bytes` holds at an offset, as [`path_reader`] reads a file.
pub(crate) fn bytes_at(bytes: &[u8], at: u64, out: &mut [u8]) -> usize {
    let rest = usize::try_from(at)
        .ok()
        .and_then(|at| bytes.get(at..))
        .unwrap_or_default();
    let n = rest.len().min(out.len());
    out[..n].copy_from_slice(&rest[..n]);
    n
}
fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default())
}
/// `EM_X86_64`, the machine `elf_check_arch` takes.
const EM_X86_64: u16 = 62;
/// A `kernel_read` of `out.len()` bytes at `at` with `read`: how many it
/// read, or `None` when `rw_verify_area` refuses the position (`EINVAL`: it
/// or its end past `i64::MAX`), before it asks or counts anything.
fn kernel_read(read: &ReadAt<'_>, at: u64, out: &mut [u8]) -> Option<usize> {
    i64::try_from(at)
        .ok()?
        .checked_add(i64::try_from(out.len()).ok()?)?;
    Some(read(at, out))
}
/// `load_elf_phdrs` of the ELF header `head` with `read`: the program
/// headers, when their size is the one it takes and their read is made,
/// whose byte count goes to `reads`.
fn read_phdrs(head: &[u8], read: &ReadAt<'_>, reads: &mut Vec<usize>) -> Option<Vec<u8>> {
    // `e_phentsize` is `sizeof(struct elf_phdr)`, and `e_phnum` gives
    // some, but no more than 64 KiB.
    let size = usize::from(u16_at(head, 56)) * 56;
    if u16_at(head, 54) != 56 || size == 0 || size > 65536 {
        return None;
    }
    let mut phdrs = vec![0; size];
    let got = kernel_read(read, u64_at(head, 32), &mut phdrs)?;
    reads.push(got);
    phdrs.truncate(got);
    Some(phdrs)
}
/// The `kernel_read`s `load_elf_binary` makes of the program whose first
/// bytes are `head`, after `prepare_binprm`'s, with `read`, and how many
/// bytes each read: its program headers, then the name its `PT_INTERP`
/// gives (x86-64 has no `PT_GNU_PROPERTY` to read).
pub(crate) fn elf_reads(head: &[u8; SCRIPT_HEAD], read: &ReadAt<'_>) -> Vec<usize> {
    let mut reads = Vec::new();
    // ET_EXEC or ET_DYN, of this machine.
    if head[..4] != *b"\x7fELF"
        || !matches!(u16_at(head, 16), 2 | 3)
        || u16_at(head, 18) != EM_X86_64
    {
        return reads;
    }
    let Some(phdrs) = read_phdrs(head, read, &mut reads) else {
        return reads;
    };
    // A short read (`EIO`) ends the load.
    if phdrs.len() != usize::from(u16_at(head, 56)) * 56 {
        return reads;
    }
    // The first `PT_INTERP`, whose name is from 2 bytes to `PATH_MAX`.
    if let Some(interp) = phdrs
        .as_chunks::<56>()
        .0
        .iter()
        .find(|p| p[..4] == 3u32.to_le_bytes())
    {
        let size = u64_at(interp, 32);
        if (2..=4096).contains(&size) {
            let mut name = vec![0; size as usize];
            reads.extend(kernel_read(read, u64_at(interp, 8), &mut name));
        }
    }
    reads
}
/// The `kernel_read`s `load_elf_binary` makes of the ELF interpreter whose
/// first bytes are `head`, with `read`, after that of its ELF header, and
/// how many bytes each read: its program headers, if it is an ELF file of
/// this machine.
pub(crate) fn interpreter_reads(head: &[u8; SCRIPT_HEAD], read: &ReadAt<'_>) -> Vec<usize> {
    let mut reads = Vec::new();
    if head[..4] == *b"\x7fELF" && u16_at(head, 18) == EM_X86_64 {
        read_phdrs(head, read, &mut reads);
    }
    reads
}
/// `load_elf_binary`'s reads of the ELF interpreter at `path`, counted in
/// `opens` and told to the watches of `closing`: its ELF header, then, if it
/// read all of it (else `EIO`) and that is one of this machine's, its program
/// headers.
pub(crate) fn exec_read_interpreter(
    files: &crate::files::Files,
    path: &Route,
    opens: &ExecOpens,
    closing: Option<&crate::inotify::Closing>,
) {
    if let Some(closing) = closing {
        closing.read();
    }
    let Some(head) = read_head(files, path) else {
        return;
    };
    count_interpreter_reads((&head.0, head.1), &path_reader(files, path), opens, closing);
}
/// Counts the reads [`exec_read_interpreter`] tells of an interpreter whose
/// first bytes are `head`, `got` of them there, with `read` reading the rest.
fn count_interpreter_reads(
    (head, got): (&[u8; SCRIPT_HEAD], usize),
    read: &ReadAt<'_>,
    opens: &ExecOpens,
    closing: Option<&crate::inotify::Closing>,
) {
    const ELF_HEADER: usize = 64;
    opens.read(got.min(ELF_HEADER));
    if got < ELF_HEADER {
        return;
    }
    for got in interpreter_reads(head, read) {
        opens.read(got);
        if let Some(closing) = closing {
            closing.read_some(got > 0);
        }
    }
}
/// A script's interpreter, and its argument if any.
pub(crate) type Script = (Vec<u8>, Option<Vec<u8>>);
/// How many scripts deep the last one may be counted from 0.
const MAX_SCRIPT_DEPTH: usize = 5;
/// `BINPRM_BUF_SIZE`: how much of a file exec looks at.
const SCRIPT_HEAD: usize = 256;
/// The first [`SCRIPT_HEAD`] bytes of the file at `path`, zero after its end,
/// and how many there were, or `None` when it cannot be read, which loading
/// it then reports.
fn read_head(files: &crate::files::Files, path: &Route) -> Option<([u8; SCRIPT_HEAD], usize)> {
    let file = crate::inotify::unnoticed(|| files.fs().open(path, 0, 0)).ok()?;
    let mut head = [0; SCRIPT_HEAD];
    let mut at = 0;
    while at < SCRIPT_HEAD {
        match file.read(&mut head[at..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => at += n,
        }
    }
    Some((head, at))
}
/// A script's interpreter and its one optional argument, as Linux's
/// `load_script` parses them from the first line of `head`, or `None` for a
/// file that does not start with `#!`. The line is cut at the buffer's end,
/// which is `ENOEXEC` when the interpreter's name may be cut, or when there is
/// no name. Spaces and tabs separate them, and the argument runs on to the end
/// of the line, without the spaces and tabs that end it.
pub(crate) fn script_interpreter(head: &[u8; SCRIPT_HEAD]) -> Result<Option<Script>, Errno> {
    const ENOEXEC: Errno = Errno(8);
    let blank = |b: u8| b == b' ' || b == b'\t';
    let terminator = |b: u8| blank(b) || b == 0;
    if &head[..2] != b"#!" {
        return Ok(None);
    }
    // The last byte of the buffer does not count.
    let last = SCRIPT_HEAD - 1;
    // `strnchr` stops at a zero byte.
    let line = head[..last]
        .iter()
        .take_while(|&&b| b != 0)
        .position(|&b| b == b'\n');
    let next_non_blank = |from: usize, to: usize| (from..to).find(|&at| !blank(head[at]));
    let next_terminator = |from: usize, to: usize| (from..to).find(|&at| terminator(head[at]));
    let mut end = match line {
        Some(line) => line,
        None => {
            let first = next_non_blank(2, last).ok_or(ENOEXEC)?;
            next_terminator(first, last).ok_or(ENOEXEC)?;
            last
        }
    };
    while blank(head[end - 1]) {
        end -= 1;
    }
    let name = next_non_blank(2, end)
        .filter(|&name| name != end)
        .ok_or(ENOEXEC)?;
    let separator = next_terminator(name, end);
    let argument = separator
        .filter(|&at| head[at] != 0)
        .and_then(|at| next_non_blank(at, end));
    let string = |from: usize, to: usize| {
        let bytes = &head[from..to];
        let length = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        bytes[..length].to_vec()
    };
    Ok(Some((
        string(name, separator.unwrap_or(end)),
        argument.map(|argument| string(argument, end)),
    )))
}
/// What an exec's strings take as each is copied to the new stack: its room
/// within the limit on them all, and then the pages it reaches, each weighed by
/// overcommit, so that what comes after a string refused is not looked at.
pub(crate) struct Strings {
    /// The bytes left of the limit.
    pub(crate) room: usize,
    /// The bytes taken.
    pub(crate) held: u64,
    /// The most pages they have taken, which the stack keeps.
    pub(crate) pages: u64,
    /// What weighs the pages and holds them, unless nothing does.
    pub(crate) charge: Option<ExecCharge>,
}
/// The pages an exec under way has charged against overcommit for its
/// strings, which count for every other task as well
/// ([`Processes::charged_memories`]) while the exec waits. They go back as
/// this drops, however the exec fails, unless its new address space takes
/// them over ([`Self::hand_over`]).
pub(crate) struct ExecCharge {
    processes: Arc<Processes>,
    admin: bool,
    pages: u64,
}
impl ExecCharge {
    /// Whether overcommit lets the stack have `pages` more, one at a time,
    /// the old image still counted: weighed against what is charged now, and
    /// held at once.
    fn take(&mut self, pages: u64) -> bool {
        let mut execs = self.processes.exec_pages();
        let others = std::cell::OnceCell::new();
        for _ in 0..pages {
            let held = *execs;
            let committed = || {
                others
                    .get_or_init(|| {
                        self.processes
                            .committed_but_execs(&self.processes.memories().0)
                    })
                    .saturating_add(held)
            };
            if !self
                .processes
                .overcommit_counted(self.pages, self.admin, committed)
                .take(1)
            {
                return false;
            }
            self.pages += 1;
            *execs += 1;
        }
        true
    }
    /// Lets the pages go as `publish` shows the address space that has them,
    /// with no count of the charged pages between the two.
    fn hand_over(mut self, publish: impl FnOnce()) {
        let mut execs = self.processes.exec_pages();
        publish();
        *execs -= std::mem::take(&mut self.pages);
    }
}
impl Drop for ExecCharge {
    fn drop(&mut self) {
        if self.pages > 0 {
            *self.processes.exec_pages() -= self.pages;
        }
    }
}
impl Strings {
    /// Takes the room and the pages of `string` and its null (`E2BIG`).
    fn take(&mut self, string: &[u8]) -> Result<(), Errno> {
        let size = string.len() + 1;
        self.room = self.room.checked_sub(size).ok_or(Errno::E2BIG)?;
        self.held += size as u64;
        let pages = paludarium_loader::string_pages(self.held).map_err(|_| Errno::E2BIG)?;
        if self.take_pages(pages.saturating_sub(self.pages)) {
            Ok(())
        } else {
            Err(Errno::E2BIG)
        }
    }
    /// Gives back the room of `string`, but none of its pages.
    fn give_back(&mut self, string: &[u8]) {
        let size = string.len() + 1;
        self.room += size;
        self.held = self.held.saturating_sub(size as u64);
    }
    /// Whether the stack may have `pages` more ([`ExecCharge::take`]).
    fn take_pages(&mut self, pages: u64) -> bool {
        self.pages += pages;
        pages == 0 || self.charge.as_mut().is_none_or(|charge| charge.take(pages))
    }
}
/// The arguments of a script's interpreter, as Linux's `load_script` splices
/// them: the first of `argv` gives back its room, and the script's path, its
/// argument if any and then its name take theirs in front (`E2BIG`), within
/// what `bprm_stack_limits` left, which their pointers do not take from.
fn splice_script(
    argv: &mut Vec<Vec<u8>>,
    strings: &mut Strings,
    interpreter: &[u8],
    argument: Option<Vec<u8>>,
    script: Vec<u8>,
) -> Result<(), Errno> {
    if !argv.is_empty() {
        strings.give_back(&argv.remove(0));
    }
    strings.take(&script)?;
    if let Some(argument) = &argument {
        strings.take(argument)?;
    }
    strings.take(interpreter)?;
    argv.insert(0, script);
    if let Some(argument) = argument {
        argv.insert(0, argument);
    }
    argv.insert(0, interpreter.to_vec());
    Ok(())
}
/// The pointer at `index` of the vector at `address` (`EFAULT`).
fn vector_pointer(mem: &AddressSpace, address: u64, index: u64) -> Result<u64, Errno> {
    let at = index
        .checked_mul(8)
        .and_then(|offset| address.checked_add(offset))
        .ok_or(Errno::EFAULT)?;
    mem.read_u64(GuestAddr(at)).map_err(|_| Errno::EFAULT)
}
/// How many strings the vector at `address` points to, as Linux's `count`
/// reads its pointers: none for a null vector, and `E2BIG` past
/// `MAX_ARG_STRINGS`.
fn count_vector(mem: &AddressSpace, address: u64) -> Result<u64, Errno> {
    const MAX_ARG_STRINGS: u64 = 0x7FFF_FFFF;
    if address == 0 {
        return Ok(0);
    }
    for index in 0..=MAX_ARG_STRINGS {
        if vector_pointer(mem, address, index)? == 0 {
            return Ok(index);
        }
    }
    Err(Errno::E2BIG)
}
/// The `count` strings of the vector at `address`, taken from the last to the
/// first: each of at most `MAX_ARG_STRLEN` (32 pages) with its null (`E2BIG`),
/// and `EFAULT` for one that is not there up to its end or that length.
fn read_vector(
    mem: &AddressSpace,
    address: u64,
    count: u64,
    strings: &mut Strings,
) -> Result<Vec<Vec<u8>>, Errno> {
    const MAX_ARG_STRLEN: usize = 32 * 4096;
    let mut read = Vec::new();
    for index in (0..count).rev() {
        let pointer = vector_pointer(mem, address, index)?;
        let string = read_string(mem, pointer, MAX_ARG_STRLEN, Errno::E2BIG)?;
        strings.take(&string)?;
        read.push(string);
    }
    read.reverse();
    Ok(read)
}

/// Whether a `si_code` is one only the kernel, `kill` or `tkill` gives:
/// zero or more (`SI_USER`, `SI_KERNEL` and the signal-specific codes) or
/// `SI_TKILL`.
fn impersonates(code: i32) -> bool {
    code >= 0 || code == signals::SI_TKILL
}

/// The siginfo at `addr` for signal `number`, as Linux's
/// `__copy_siginfo_from_user` takes it: the first 48 bytes
/// (`kernel_siginfo`), with `si_signo` set to the signal. For a `si_code`
/// whose layout Linux does not know, the other 80 bytes must be zero
/// (`E2BIG`).
fn queued_siginfo(
    mem: &AddressSpace,
    addr: u64,
    number: i32,
) -> Result<signals::PendingSignal, Errno> {
    read_siginfo(mem, addr, Some(number))
}

/// The siginfo at `addr` as it is, for the signal its `si_signo` names, as
/// Linux's `copy_siginfo_from_user` takes it (`pidfd_send_signal`): the
/// same as [`queued_siginfo`] for that signal.
fn user_siginfo(mem: &AddressSpace, addr: u64) -> Result<signals::PendingSignal, Errno> {
    read_siginfo(mem, addr, None)
}

/// The siginfo at `addr`, for signal `number` or, without one, the signal
/// its `si_signo` names.
fn read_siginfo(
    mem: &AddressSpace,
    addr: u64,
    number: Option<i32>,
) -> Result<signals::PendingSignal, Errno> {
    let mut queued = [0u8; 48];
    mem.read(GuestAddr(addr), &mut queued)
        .map_err(|_| Errno::EFAULT)?;
    let number =
        number.unwrap_or_else(|| i32::from_le_bytes([queued[0], queued[1], queued[2], queued[3]]));
    let code = i32::from_le_bytes([queued[8], queued[9], queued[10], queued[11]]);
    if !known_layout(number, code) {
        let mut rest = [0u8; 80];
        mem.read(GuestAddr(addr.wrapping_add(48)), &mut rest)
            .map_err(|_| Errno::EFAULT)?;
        if rest.iter().any(|&b| b != 0) {
            return Err(Errno::E2BIG);
        }
    }
    queued[0..4].copy_from_slice(&number.to_le_bytes());
    Ok(signals::PendingSignal {
        queued: Some(queued),
        ..signals::PendingSignal::user(number, code)
    })
}

/// Linux's `known_siginfo_layout`: `SI_KERNEL`; another positive code up to
/// the last one of its signal (`NSIGILL`, `NSIGFPE`, ...; `NSIGPOLL` for the
/// rest); `SI_USER` down to `SI_DETHREAD`; and `SI_ASYNCNL`.
pub(crate) fn known_layout(number: i32, code: i32) -> bool {
    let last = match number {
        4 => 11,  // SIGILL
        5 => 6,   // SIGTRAP
        7 => 5,   // SIGBUS
        8 => 15,  // SIGFPE
        11 => 10, // SIGSEGV
        17 => 6,  // SIGCHLD
        31 => 2,  // SIGSYS
        _ => 6,   // NSIGPOLL
    };
    if code == signals::SI_KERNEL {
        true
    } else if code > 0 {
        code <= last
    } else {
        code >= -7 || code == -60
    }
}

/// Whether `reader`, of process `reader_pid`, may attach to a thread of
/// process `pid` (`view`, `public`) of another process, as Linux's
/// `__ptrace_may_access` decides in attach mode: it may read it
/// ([`crate::credentials::Credentials::may_read_task`], with the real IDs
/// for `real`, else the filesystem ones), and Yama lets it in, as
/// `yama_ptrace_access_check` decides by the machine's `ptrace_scope`
/// ([`crate::sysctl::Machine::ptrace_scope`]): 0 always, 1 for a relation
/// ([`Processes::yama_allows`]) or `CAP_SYS_PTRACE` in the target's user
/// namespace, 2 for that capability alone, 3 never.
pub(crate) fn may_attach_task(
    processes: &Processes,
    (reader_pid, reader): (u32, &crate::credentials::Credentials),
    (pid, view, public): (u32, &ProcessView, &crate::threads::PublicThread),
    real: bool,
) -> bool {
    let capable =
        || reader.capable_in(crate::credentials::CAP_SYS_PTRACE, &public.credentials.user);
    reader.may_read_task(
        &public.credentials,
        (view.dumpable.user(), &view.exec_user),
        real,
    ) && match processes.sysctls.ptrace_scope() {
        0 => true,
        1 => processes.yama_allows(reader_pid, pid) || capable(),
        2 => capable(),
        _ => false,
    }
}
