//! Shared process termination, signal dispositions, registry and futex queues.
//! Each worker owns its Kernel thread context; no process lock spans CPU/I/O/wait.
use crate::credentials::TaskIds;
use crate::scheduling::Wake;
use crate::sigpending::{Account, Beside, RLIMIT_SIGPENDING, Share, joins, joins_own};
use crate::targets::{Sent, Targets, Tif};
use crate::{
    AltStack, Kernel, Next, SignalAction, SignalInbox, Thread, ThreadState, futex::Futexes, signals,
};
use paludarium_cpu::reg;
use paludarium_host::blocked::Look;
use paludarium_host::{ClockId, WaitOutcome};
use paludarium_mmu::AddressSpace;
use paludarium_types::{Errno, ExitStatus, GuestAddr};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering},
    },
};

/// The signal actions a group's threads share (Linux's `sighand_struct`),
/// which `CLONE_SIGHAND` shares with another process too, in the slot that
/// `execve` puts the process's own copy in.
pub(crate) type Actions = Arc<Mutex<BTreeMap<i32, SignalAction>>>;
pub(crate) type ActionSlot = Arc<Mutex<Actions>>;

/// A thread's audit login user and session, as Linux's `task_struct` keeps
/// them (`loginuid`, `sessionid`): passed on by `clone` and kept across
/// `execve`; [`crate::users::INVALID`] for none (`AUDIT_UID_UNSET`,
/// `AUDIT_SID_UNSET`), as the first task has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Login {
    /// A kernel user ID.
    pub user: u32,
    pub session: u32,
}
impl Default for Login {
    fn default() -> Self {
        Self {
            user: crate::users::INVALID,
            session: crate::users::INVALID,
        }
    }
}
/// What a process keeps for one of its threads, as Linux's `task_struct`
/// keeps it per thread. Each field is `None` until the thread has it; a
/// record with none is dropped.
#[derive(Default)]
struct Task {
    /// Its nice value. The leader's stays after it exits, as its zombie
    /// task does, until the process is reaped.
    nice: Option<i32>,
    /// When it was made, on the boot-time clock (Linux's `start_boottime`),
    /// kept as its nice value is; the
    /// leader's stays for the thread that ends its `execve`, as Linux's
    /// `de_thread` gives it the leader's.
    started: Option<u64>,
    /// Its scheduling attributes and I/O priority, kept as its nice value
    /// is; one without has the defaults.
    sched: Option<crate::scheduling::Sched>,
    /// Its audit login user and session ([`Login`]), kept as its
    /// scheduling attributes are; one without has neither.
    login: Option<Login>,
    /// The CPU mask `sched_setaffinity` gave it; one without lets every CPU
    /// run it.
    affinity: Option<Vec<u64>>,
    /// What signalling it looks at, for other processes to read; a thread
    /// without one is root's ([`TaskIds`]).
    ids: Option<TaskIds>,
    /// Its keyrings ([`crate::keys::Keyrings`]), which Linux keeps in its
    /// credentials, for the thread and for a child giving it a session
    /// keyring.
    keyrings: Option<crate::keys::Keyrings>,
    /// Its namespaces (`nsproxy`), for the thread itself and for other
    /// processes to read; a thread without them has the group's first ones.
    namespaces: Option<Held>,
    /// The head `set_robust_list` gave it.
    robust_list: Option<u64>,
    /// Its System V semaphore undo list, once it has one, which
    /// `CLONE_SYSVSEM` shares (Linux's `sysvsem.undo_list`).
    sem_undo: Option<Arc<crate::sem::UndoList>>,
    /// What tells the System V shared memory segments it made that it still
    /// runs (Linux's `sysvshm.shm_clist`).
    shm_creator: Option<Arc<crate::shm::Creator>>,
    /// What it keeps itself that other processes read in `/proc`, as of its
    /// last checkpoint. The leader's stays while it is a zombie.
    public: Option<PublicThread>,
    /// The name a write to `comm` gave it, which it takes at its next
    /// system call or checkpoint (Linux's `set_task_comm` of it).
    rename: Option<[u8; 16]>,
    /// Its read and write counts (Linux's `ioac`).
    io: Option<crate::io_accounting::Io>,
}
impl Task {
    fn is_empty(&self) -> bool {
        self.nice.is_none()
            && self.started.is_none()
            && self.sched.is_none()
            && self.login.is_none()
            && self.affinity.is_none()
            && self.ids.is_none()
            && self.keyrings.is_none()
            && self.namespaces.is_none()
            && self.robust_list.is_none()
            && self.sem_undo.is_none()
            && self.shm_creator.is_none()
            && self.public.is_none()
            && self.rename.is_none()
            && self.io.is_none()
    }
}
/// A task's namespaces: those it lives in, or what its exit left of them
/// ([`crate::namespaces::Namespaces::of_ended`]; none kept for a task that
/// had no record of its own, and so lived in the group's first ones), which
/// is no set of namespaces for another task to enter or to look at.
enum Held {
    Whole(Arc<crate::namespaces::Namespaces>),
    Left(Option<Arc<crate::namespaces::Namespaces>>),
}
impl Held {
    /// Those kept here, if any: a task without has the group's first ones.
    fn kept(&self) -> Option<&Arc<crate::namespaces::Namespaces>> {
        match self {
            Self::Whole(all) => Some(all),
            Self::Left(left) => left.as_ref(),
        }
    }
}
/// The records of a group's threads ([`Task`]), and the read and write
/// counts of the threads and reaped children that are gone (with the
/// threads', Linux's `signal->ioac`).
#[derive(Default)]
struct Tasks {
    by_tid: BTreeMap<u32, Task>,
    gone_io: crate::io_accounting::Io,
}
impl Tasks {
    fn get(&self, tid: u32) -> Option<&Task> {
        self.by_tid.get(&tid)
    }
    /// Thread `tid`'s record, made now if it has none.
    fn entry(&mut self, tid: u32) -> &mut Task {
        self.by_tid.entry(tid).or_default()
    }
    /// Takes what `field` takes from thread `tid`'s record, dropping the
    /// record if that left it empty.
    fn take<T>(&mut self, tid: u32, field: impl FnOnce(&mut Task) -> Option<T>) -> Option<T> {
        let task = self.by_tid.get_mut(&tid)?;
        let value = field(task);
        if task.is_empty() {
            self.by_tid.remove(&tid);
        }
        value
    }
    /// Takes what `field` takes from every record but thread `keep`'s, for
    /// the caller to drop once the lock is let go of.
    fn take_others<T>(
        &mut self,
        keep: u32,
        mut field: impl FnMut(&mut Task) -> Option<T>,
    ) -> Vec<T> {
        let mut taken = Vec::new();
        self.by_tid.retain(|&tid, task| {
            if tid != keep
                && let Some(value) = field(task)
            {
                taken.push(value);
            }
            !task.is_empty()
        });
        taken
    }
}
/// The group stops of a process: odd while it is stopped, and one more as a
/// stop starts and as it ends. One word, so that no thread sees a stop with
/// the number of the one before.
#[derive(Default)]
struct GroupStops(std::sync::atomic::AtomicU64);

impl GroupStops {
    /// Starts a stop; false when there is one.
    fn start(&self) -> bool {
        self.0.fetch_or(1, Ordering::SeqCst) & 1 == 0
    }
    /// Ends the stop; false when there is none.
    fn end(&self) -> bool {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |stops| {
                (stops & 1 != 0).then(|| stops.wrapping_add(1))
            })
            .is_ok()
    }
    fn stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst) & 1 != 0
    }
    /// How many stops have started.
    fn number(&self) -> u64 {
        self.0.load(Ordering::SeqCst).div_ceil(2)
    }
}

/// That a [`ThreadGroup::sending`] is held. The steps that decide what
/// becomes of a signal ask for one (`prepare`, `fatal_at_send`,
/// `end_at_send`, `queue_sent`), so none of them is called with no such lock
/// held. It does not say whose lock it is, nor that one lock was held from
/// the first step to the last, and what queues a signal does not ask for it:
/// those the senders keep to themselves.
#[must_use = "the lock is let go as this is dropped"]
pub(crate) struct Sending<'a> {
    _held: std::sync::MutexGuard<'a, ()>,
}
/// What becomes of a signal as it is sent ([`ThreadGroup::end_at_send`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    /// It ends the process at once.
    Ends,
    /// It is one with another that waits already.
    Dropped,
    /// It is queued for a thread to take.
    Goes,
}

/// The core of a process that ends ([`ThreadGroup::ending`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Core {
    /// It leaves none.
    None,
    /// Whether it leaves one is not known yet: its file is being made.
    Opens,
    /// It leaves one, written yet or not: its exit code has 0x80.
    Left,
}

pub struct ThreadGroup {
    exec_owner: AtomicU32,
    retired: Mutex<BTreeSet<u32>>,
    stops: GroupStops,
    members: Mutex<BTreeMap<u32, Arc<SignalInbox>>>,
    /// What it keeps for each of its threads ([`Task`]), under one lock.
    tasks: Mutex<Tasks>,
    /// How many times a CPU mask has been set, so that a thread on a
    /// virtual CPU reads its mask again only after a change.
    affinity_changes: std::sync::atomic::AtomicU64,
    /// The NUMA memory policies of its threads and of its address space.
    numa: crate::mempolicy::Numa,
    /// The aio contexts of its address space.
    aio: crate::aio::Contexts,
    /// The futex hash of its address space ([`crate::futex_hash`]).
    futex_hash: crate::futex_hash::Slot,
    /// The namespaces of a thread without its own ([`Task::namespaces`]),
    /// which every process made from this one shares.
    first_namespaces: Arc<crate::namespaces::Namespaces>,
    /// The last `LANDLOCK_RESTRICT_SELF_TSYNC`: its number and the domain
    /// every thread takes when it next enters the kernel.
    landlock_syncs: AtomicU64,
    /// Whether a `SECCOMP_FILTER_FLAG_TSYNC` or a
    /// `LANDLOCK_RESTRICT_SELF_TSYNC` of a thread with PR_SET_NO_NEW_PRIVS
    /// gave it to every thread ([`Self::no_new_privs`]).
    no_new_privs: std::sync::atomic::AtomicBool,
    landlock_sync: Mutex<crate::landlock::Landlock>,
    /// Every thread's seccomp state, for `SECCOMP_FILTER_FLAG_TSYNC`, and
    /// how many of those there have been, which a thread entering the
    /// kernel compares with the count it took last.
    seccomp: Mutex<crate::seccomp::Threads>,
    seccomp_syncs: AtomicU64,
    status: Mutex<Option<ExitStatus>>,
    /// The wait status the leader's own `exit` left while other threads
    /// go on, 0 until then (the leader's `exit_code` in Linux's
    /// `do_task_stat`); `execve` gives the process a new leader without one.
    leader_exit: AtomicI32,
    /// The signal dispositions, which clone with `CLONE_SIGHAND` also shares
    /// with another process (Linux's `sighand_struct`).
    actions: ActionSlot,
    process_inbox: Mutex<Arc<SignalInbox>>,
    process_pending: Mutex<ThreadState>,
    /// The threads one of which a signal for the process wakes.
    pub(crate) targets: Arc<Targets>,
    discards: Arc<signals::Discards>,
    /// The signals the threads' drains made pending, for the signal files
    /// of the other threads ([`SignalInbox::others_arrivals`]). A process
    /// that shares the dispositions through `CLONE_SIGHAND` shares these
    /// too, as Linux's `signalfd_notify` wakes the `signalfd_wqh` of the
    /// `sighand_struct`, which every signal file of those processes waits
    /// on; `execve` gives the process its own ([`Self::exec_actions`]).
    arrivals: Mutex<Arc<crate::signalfd::Arrivals>>,
    /// How many of the process-directed signals made pending
    /// (`process_pending`'s arrivals) were added to [`Self::arrivals`], for
    /// the processes sharing them; changed under `process_pending`'s lock.
    process_published: AtomicU64,
    timer_generation: AtomicU64,
    /// The RLIMIT_NOFILE soft limit, which bounds the descriptor numbers this
    /// process allocates, and the RLIMIT_FSIZE one, which bounds the files it
    /// writes. The process entry keeps the limit pairs `prlimit` reports.
    nofile: AtomicU64,
    fsize: AtomicU64,
    /// The RLIMIT_MEMLOCK soft limit, which a fault of a `memfd_secret`
    /// page counts against ([`crate::memfd::enter`]).
    memlock: Arc<AtomicU64>,
    /// Its RLIMIT_SIGPENDING soft limit, which its inboxes ask too.
    sigpending: Arc<crate::sigpending::Limit>,
    pub(crate) futexes: Futexes,
    pub(crate) timers: Mutex<crate::timers::Timers>,
    /// Every thread's CPU time, live or exited, for the process's total,
    /// with the thread's ID, for its own clock.
    cpu: Mutex<Vec<(u32, Arc<crate::Usage>)>>,
    /// The interval timers of the process's CPU time and its `RLIMIT_CPU`,
    /// and whether either asks for the CPU time to be checked. Locked
    /// before `cpu` and `process_inbox`.
    cpu_timers: Mutex<CpuTimers>,
    cpu_timers_armed: std::sync::atomic::AtomicBool,
    /// Whether a POSIX timer on a CPU-time clock is armed
    /// ([`crate::timers::Timers::cpu_armed`]).
    posix_cpu_armed: std::sync::atomic::AtomicBool,
    /// How far the boot-time clock was last seen ahead of the monotonic
    /// one: the time the host was suspended, which the POSIX timers on the
    /// boot-time clocks are converted by ([`Self::note_suspended`]).
    suspended: AtomicU64,
    /// How far the realtime clock was last seen ahead of the monotonic one
    /// (behind if negative), which the POSIX timers kept on the realtime
    /// clock are converted by ([`Self::note_realtime`]).
    real: std::sync::atomic::AtomicI64,
    /// Whether a POSIX timer kept on the realtime clock is armed to send a
    /// signal ([`crate::timers::Timers::wall_armed`]), and the host whose
    /// realtime clock the expiry then looks at.
    wall_armed: std::sync::atomic::AtomicBool,
    wall_host: std::sync::OnceLock<Arc<dyn paludarium_host::Host>>,
    /// Whether the host's sets of its realtime clock are told to the
    /// process as they are noticed ([`Self::arm_wall`]).
    wall_listening: std::sync::atomic::AtomicBool,
    /// Whether a thread watches the host's clocks while a POSIX timer on a
    /// boot-time clock, or one kept on the realtime clock, is armed
    /// ([`Self::watch_clocks`]).
    clocks_watched: std::sync::atomic::AtomicBool,
    /// The threads sleeping on the process's CPU clock ([`CpuSleep`]).
    cpu_sleepers: std::sync::atomic::AtomicUsize,
    /// The processes with a POSIX timer armed on this one's CPU time, which
    /// its checkpoints expire, as Linux's tick of this process does
    /// ([`Self::watch_cpu`]); this process as they name it, its ID's
    /// handing out; and whether there are any. Each locked alone.
    cpu_watchers: Mutex<Vec<std::sync::Weak<ThreadGroup>>>,
    cpu_watched_as: Mutex<crate::processes::TaskRef>,
    cpu_watched: std::sync::atomic::AtomicBool,
    /// The core dump a fatal signal started, which the last thread to end
    /// writes. The outermost lock: a thread that ends holds it as it locks
    /// `members`, the process table (`Processes::entries`) and more, so
    /// whoever locks it holds none of them.
    pub(crate) core: Mutex<Option<crate::coredump::Dump>>,
    /// The process ends with a core dump that has a file, begun or written,
    /// which anyone may ask, whatever lock it holds.
    dumps: std::sync::atomic::AtomicBool,
    /// It ends with a core dump whose file is being made.
    opens_core: std::sync::atomic::AtomicBool,
    /// The initial stack pointer of the running program (argc, argv, envp
    /// and the auxiliary vector), for a core dump.
    start_stack: AtomicU64,
    /// The running program's auxiliary vector as its exec wrote it, which
    /// `/proc/<pid>/auxv` shows (Linux's `mm->saved_auxv`).
    auxv: Mutex<Vec<u8>>,
    /// Where the running program's code starts and ends (Linux's
    /// `start_code` and `end_code`), which `stat` and `statm` show.
    code: Mutex<(u64, u64)>,
    /// Where its data starts and ends (`start_data` and `end_data`), which
    /// `stat` shows.
    data: Mutex<(u64, u64)>,
    /// The path of the program the process runs, which `/proc/self/exe`
    /// names (Linux's `exe_file`).
    executable: Mutex<crate::program_name::ProgramName>,
    /// The denial of writes to that program's file, which the process holds
    /// while it runs it, and a fork shares (Linux's `exe_file`, which
    /// `dup_mm_exe_file` denies again); none for a program of no regular
    /// file.
    exe_file: Mutex<Option<Arc<crate::page_cache::WriteAccess>>>,
    /// The peak resident pages of the address spaces it left by `execve`
    /// and of the one it exited in (Linux's `signal->maxrss`), and the
    /// largest of its reaped children's (`signal->cmaxrss`).
    peak: AtomicU64,
    children_peak: AtomicU64,
    /// The minor and major faults of its reaped children and theirs
    /// (Linux's `signal->cmin_flt` and `cmaj_flt`).
    children_faults: AtomicU64,
    children_major_faults: AtomicU64,
    /// The voluntary context switches of its reaped children and theirs
    /// (Linux's `signal->cnvcsw`).
    children_switches: AtomicU64,
    /// The system time of its reaped children and theirs (Linux's
    /// `signal->cstime`); the processes keep their CPU time.
    children_system: AtomicU64,
    /// A fatal signal was sent to the process, which Linux's
    /// `complete_signal` marks as the whole group's exit (SIGNAL_GROUP_EXIT)
    /// as it sends it.
    killed: std::sync::atomic::AtomicBool,
    /// How many of its threads are traced ([`crate::ptrace`]).
    traced: AtomicU32,
    /// Held as a signal is sent ([`Self::sending`]): one for the processes
    /// that share the actions, as Linux's siglock lies with them.
    sending: Arc<Mutex<()>>,
    /// The signal of its last group stop (Linux's `group_exit_code` while
    /// stopped).
    stop_signal: std::sync::atomic::AtomicI32,
    /// What is due in the session with no system call.
    deadlines: std::sync::OnceLock<Arc<crate::deadlines::Deadlines>>,
    /// The process table the group is in, whose parent hears of a continue
    /// a timer makes ([`Self::continue_stopped`]).
    processes: std::sync::OnceLock<std::sync::Weak<crate::Processes>>,
}
/// An interval timer of the process's CPU time, as Linux's `cpu_itimer`:
/// when it expires, in the process's CPU time (0 while it is disarmed), and
/// the interval it is then set again by, which it keeps while disarmed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CpuTimer {
    pub expires: u64,
    pub incr: u64,
}
/// What the process's CPU time is checked against (Linux's `signal->it`
/// and `RLIMIT_CPU`, which `check_process_timers` looks at).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CpuTimers {
    /// `ITIMER_VIRTUAL` and `ITIMER_PROF`, in that order.
    pub itimers: [CpuTimer; 2],
    /// The `RLIMIT_CPU` soft and hard limits, in seconds, which the
    /// process entry's copy is kept from: sending SIGXCPU raises the soft
    /// limit.
    pub limit: (u64, u64),
}
impl Default for CpuTimers {
    fn default() -> Self {
        Self {
            itimers: [CpuTimer::default(); 2],
            limit: (u64::MAX, u64::MAX),
        }
    }
}
impl CpuTimers {
    /// Whether the CPU time needs to be checked: an interval timer is
    /// armed or the soft limit is not infinite (Linux's `timers_active`).
    fn armed(&self) -> bool {
        self.itimers.iter().any(|t| t.expires != 0) || self.limit.0 != u64::MAX
    }
}
/// Linux's `TICK_NSEC` on the CI runners' kernels (`CONFIG_HZ=1000`), which
/// a CPU-time interval timer is set later by and shows as left when it is
/// about to fire.
pub(crate) const TICK_NSEC: u64 = 1_000_000;
/// What `/proc/<pid>` shows another process of a thread: its name, signal
/// state and credentials, and its process's memory and files, which it
/// does not keep alive.
#[derive(Clone, Default)]
pub(crate) struct PublicThread {
    pub name: [u8; 16],
    pub blocked: u64,
    pub credentials: crate::credentials::Credentials,
    pub memory: Option<paludarium_mmu::MemoryView>,
    pub files: crate::files::FilesView,
    /// Its seccomp mode and number of filters.
    pub seccomp: (u8, u32),
    /// Its PR_SET_NO_NEW_PRIVS ([`crate::ThreadState::no_new_privs`]).
    pub no_new_privs: bool,
    /// Its execution domain and flags (`personality`).
    pub personality: u32,
}
impl Default for ThreadGroup {
    fn default() -> Self {
        let targets = Arc::<Targets>::default();
        let process_inbox = SignalInbox::default();
        process_inbox.join(Arc::clone(&targets));
        Self {
            exec_owner: AtomicU32::new(0),
            retired: Mutex::new(BTreeSet::new()),
            stops: GroupStops::default(),
            members: Mutex::new(BTreeMap::new()),
            tasks: Mutex::default(),
            affinity_changes: std::sync::atomic::AtomicU64::new(0),
            numa: crate::mempolicy::Numa::default(),
            aio: crate::aio::Contexts::default(),
            futex_hash: crate::futex_hash::Slot::default(),
            first_namespaces: Arc::default(),
            landlock_syncs: AtomicU64::new(0),
            no_new_privs: std::sync::atomic::AtomicBool::new(false),
            landlock_sync: Mutex::default(),
            seccomp: Mutex::default(),
            seccomp_syncs: AtomicU64::new(0),
            status: Mutex::new(None),
            leader_exit: AtomicI32::new(0),
            actions: ActionSlot::default(),
            process_inbox: Mutex::new(Arc::new(process_inbox)),
            process_pending: Mutex::new(ThreadState::default()),
            targets,
            discards: Arc::default(),
            arrivals: Mutex::default(),
            process_published: AtomicU64::new(0),
            timer_generation: AtomicU64::new(0),
            nofile: AtomicU64::new(1024),
            fsize: AtomicU64::new(u64::MAX),
            memlock: Arc::new(AtomicU64::new(8 << 20)),
            sigpending: Arc::new(crate::sigpending::Limit::new(
                crate::namespace_counts::half_the_threads(crate::syscalls::SYSINFO_RAM),
            )),
            futexes: Futexes::machine(),
            timers: Mutex::default(),
            cpu: Mutex::default(),
            cpu_timers: Mutex::default(),
            cpu_timers_armed: std::sync::atomic::AtomicBool::new(false),
            posix_cpu_armed: std::sync::atomic::AtomicBool::new(false),
            suspended: AtomicU64::new(0),
            real: std::sync::atomic::AtomicI64::new(0),
            wall_armed: std::sync::atomic::AtomicBool::new(false),
            wall_listening: std::sync::atomic::AtomicBool::new(false),
            wall_host: std::sync::OnceLock::new(),
            clocks_watched: std::sync::atomic::AtomicBool::new(false),
            cpu_sleepers: std::sync::atomic::AtomicUsize::new(0),
            cpu_watchers: Mutex::default(),
            cpu_watched_as: Mutex::default(),
            cpu_watched: std::sync::atomic::AtomicBool::new(false),
            core: Mutex::default(),
            dumps: std::sync::atomic::AtomicBool::new(false),
            opens_core: std::sync::atomic::AtomicBool::new(false),
            start_stack: AtomicU64::new(0),
            auxv: Mutex::default(),
            code: Mutex::default(),
            data: Mutex::default(),
            executable: Mutex::default(),
            exe_file: Mutex::default(),
            peak: AtomicU64::new(0),
            children_peak: AtomicU64::new(0),
            children_faults: AtomicU64::new(0),
            children_major_faults: AtomicU64::new(0),
            children_switches: AtomicU64::new(0),
            children_system: AtomicU64::new(0),
            killed: std::sync::atomic::AtomicBool::new(false),
            traced: AtomicU32::new(0),
            sending: Arc::default(),
            stop_signal: std::sync::atomic::AtomicI32::new(0),
            deadlines: std::sync::OnceLock::new(),
            processes: std::sync::OnceLock::new(),
        }
    }
}
/// `signals` as a signal set.
fn set_of(signals: &[signals::PendingSignal]) -> u64 {
    signals
        .iter()
        .fold(0, |set, signal| set | signals::bit(signal.number))
}
impl ThreadGroup {
    /// Whether the process is the init of a nested PID namespace, which
    /// takes only the signals it handles, and SIGKILL and SIGSTOP from
    /// outside (Linux's SIGNAL_UNKILLABLE), until a fault ends it. Its
    /// [`Targets`] keep it, for the signals its threads' inboxes count.
    pub(crate) fn unkillable(&self) -> bool {
        self.targets.unkillable()
    }
    /// Whether the init of a nested PID namespace drops signal `number`
    /// (1 to 64) as it is sent to `sent`, as Linux's `sig_ignored` with
    /// SIGNAL_UNKILLABLE: it has no handler for it, the receiving thread
    /// does not keep it ([`crate::targets::Targets::keeps`]), and it is not
    /// SIGKILL or SIGSTOP `forced`, from outside the namespace or by the
    /// kernel.
    pub(crate) fn drops_as_init(&self, number: i32, forced: bool, sent: Sent) -> bool {
        let handled = self
            .shared_actions()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&number)
            .is_some_and(|action| action.handler != 0);
        self.unkillable()
            && !handled
            && !self.targets.keeps(sent, number)
            && !(forced && matches!(number, 9 | 19))
    }
    /// Whether signal `number`, sent now to `sent` for the process, or for
    /// that thread `alone`, ends the whole process at once, as Linux's
    /// `complete_signal` starts a group exit as it sends it: its action is
    /// the default (`sig_fatal`: neither ignored nor stopping), which
    /// writes no core (`sig_kernel_coredump`), and the thread chosen for it
    /// leaves it open ([`crate::targets::Targets::open`]); a stopped process,
    /// but for a thread's own signal, or a traced task it is sent to, takes
    /// none but SIGKILL then.
    ///
    /// No action and no mask changes while it looks, so that they were all
    /// as it says at one moment, which is when the signal counts as sent: a
    /// process that sets a handler, then unblocks the signal, is never taken
    /// for one without.
    pub(crate) fn fatal_at_send(
        &self,
        _sending: &Sending<'_>,
        number: i32,
        sent: Sent,
        alone: bool,
    ) -> bool {
        if number == 9 {
            // A thread past its last signal is sent none, nor its process.
            let left = match sent {
                Sent::Thread(tid) if alone => self.member(tid).is_none_or(|inbox| inbox.left()),
                _ => false,
            };
            return !self.past(number) && !left;
        }
        if !signals::kills_at_send(number) {
            return false;
        }
        let actions = self.shared_actions();
        let actions = actions.lock().unwrap_or_else(PoisonError::into_inner);
        actions
            .get(&number)
            .is_none_or(|action| action.handler == 0)
            && self.targets.open(number, sent, alone)
            && (matches!(sent, Sent::Itself(_)) || !self.is_stopped())
    }
    /// Ends the process at once if `signal`, sent as [`Self::fatal_at_send`]
    /// has it, is fatal then, and says what becomes of the signal.
    ///
    /// How a signal ends the process, in this order:
    /// 1. [`Self::fatal_at_send`] chooses the thread and decides, at one
    ///    moment, which is when the signal counts as sent.
    /// 2. A standard signal that already waits there, in a queue or in the
    ///    hands of a thread that did not take it yet, is one with it: the
    ///    new one is dropped (`legacy_queue`), and ends nothing. Asked last,
    ///    it answers also for one sent while the first step looked.
    /// 3. It is counted, for the thread that [`Self::counts_for`] gives, as
    ///    it is when it is queued. `EAGAIN` is told here, and changes nothing.
    /// 4. [`Self::set_killed`] fixes how the process ends. The first to do
    ///    so has it.
    /// 5. It is queued, which can fail or drop it and matters no more. Queued
    ///    first, a thread could take it and go on, and be ended all the same.
    ///    SIGKILL, and one from outside the emulator, is not queued.
    ///
    /// The sender holds [`Self::sending`] from the first step to the last.
    ///
    /// One that dumps core is decided as a thread takes it, not here:
    /// [`Self::begin_core`] fixes the end with it as step 4 does, and only
    /// then is the core's file made ([`Self::open_core`]).
    pub(crate) fn end_at_send(
        &self,
        sending: &Sending<'_>,
        signal: &mut signals::PendingSignal,
        sent: Sent,
        alone: bool,
    ) -> Result<Fate, Errno> {
        if !self.fatal_at_send(sending, signal.number, sent, alone) {
            return Ok(Fate::Goes);
        }
        // Not SIGKILL: the first has ended the process.
        if signal.number < 32 && signal.number != 9 {
            let waits = match sent {
                Sent::Thread(tid) | Sent::Itself(tid) if alone => self.own_pending(tid),
                _ => self.shared_pending(),
            };
            if waits & signals::bit(signal.number) != 0 {
                return Ok(Fate::Dropped);
            }
        }
        self.counts_for(sent).account().queue(signal)?;
        self.set_killed(signal.number);
        Ok(Fate::Ends)
    }
    /// The inbox whose account a signal sent to `sent` counts in: its
    /// thread's, and the process's once that thread is gone.
    fn counts_for(&self, sent: Sent) -> Arc<SignalInbox> {
        let named = match sent {
            Sent::Leader => None,
            Sent::Thread(tid) | Sent::Itself(tid) => self.member(tid),
            Sent::Alive(_) => self.targets.named(sent).and_then(|tid| self.member(tid)),
        };
        named.unwrap_or_else(|| self.inbox_of_process())
    }
    /// Ends the process by the fatal signal `number` that was sent to it
    /// ([`Self::fatal_at_send`]), whichever thread takes it, or none: the one
    /// it was sent to may be about to exit. The first one ends it.
    pub(crate) fn set_killed(&self, number: i32) {
        self.killed.store(true, Ordering::SeqCst);
        self.stop(ExitStatus::Signaled(number));
    }
    /// Whether a fatal signal was sent to the process ([`Self::set_killed`]):
    /// for a traced thread it is sent to, only SIGKILL.
    pub(crate) fn killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }
    /// Whether the process is on its way out with nothing left to run, as
    /// Linux's `__task_will_free_mem` asks: a fatal signal was sent to it
    /// ([`Self::fatal_at_send`]) or it has begun to exit, and it is not
    /// writing a core dump, which still reads its memory.
    pub(crate) fn will_free_memory(&self) -> bool {
        let ending = self.killed() || self.status().is_some();
        ending
            && self
                .core
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
    }
    /// [`paludarium_mmu::MemoryView::barrier`] of each address space its
    /// threads run in.
    pub(crate) fn memory_barrier(&self) {
        let memories: Vec<_> = {
            let tasks = self.tasks();
            let public = tasks
                .by_tid
                .values()
                .filter_map(|task| task.public.as_ref());
            public.filter_map(|public| public.memory.clone()).collect()
        };
        for memory in memories {
            memory.barrier();
        }
    }
    /// The address spaces its threads run in, as they last published them.
    pub(crate) fn memory_identities(&self) -> Vec<usize> {
        self.tasks()
            .by_tid
            .values()
            .filter_map(|task| {
                task.public
                    .as_ref()?
                    .memory
                    .as_ref()
                    .map(paludarium_mmu::MemoryView::identity)
            })
            .collect()
    }
    fn tasks(&self) -> std::sync::MutexGuard<'_, Tasks> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Makes the process the init of a nested PID namespace.
    pub(crate) fn set_unkillable(&self) {
        self.targets.set_unkillable();
    }
    /// Keeps the robust list head of `tid`.
    pub(crate) fn set_robust_list(&self, tid: u32, head: u64) {
        self.tasks().entry(tid).robust_list = Some(head);
    }
    /// The robust list head of `tid`, 0 if it has none, or `None` if no such
    /// thread is in this group.
    pub(crate) fn robust_list(&self, tid: u32) -> Option<u64> {
        if !self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&tid)
        {
            return None;
        }
        Some(
            self.tasks()
                .get(tid)
                .and_then(|task| task.robust_list)
                .unwrap_or(0),
        )
    }
    /// Takes the robust list head of `tid`, as it ends or calls `execve`.
    pub(crate) fn take_robust_list(&self, tid: u32) -> Option<u64> {
        self.tasks().take(tid, |task| task.robust_list.take())
    }
    /// The undo list of `tid`, which it is given now if it has none
    /// (Linux's `get_undo_list`).
    pub(crate) fn sem_undo_list(&self, tid: u32) -> Arc<crate::sem::UndoList> {
        Arc::clone(
            self.tasks()
                .entry(tid)
                .sem_undo
                .get_or_insert_with(crate::sem::UndoList::new),
        )
    }
    /// What tells `tid`'s undo list apart, if it has one, without giving it
    /// one (Linux's `sysvsem.undo_list` for `kcmp`).
    pub(crate) fn sem_undo_identity(&self, tid: u32) -> Option<usize> {
        self.tasks()
            .get(tid)?
            .sem_undo
            .as_ref()
            .map(|list| Arc::as_ptr(list) as usize)
    }
    /// Gives `tid` the undo list `list`.
    pub(crate) fn set_sem_undo_list(&self, tid: u32, list: Arc<crate::sem::UndoList>) {
        let old = self.tasks().entry(tid).sem_undo.replace(list);
        drop(old);
    }
    /// Takes the undo list of `tid`, as it ends or leaves it.
    pub(crate) fn take_sem_undo_list(&self, tid: u32) -> Option<Arc<crate::sem::UndoList>> {
        self.tasks().take(tid, |task| task.sem_undo.take())
    }
    /// Thread `tid` of process `pid` leaves its undo list, if it has one,
    /// which the last thread to leave applies (`exit_sem`).
    pub(crate) fn leave_sem_undo_list(&self, tid: u32, pid: u32, now: i64) {
        if let Some(list) = self.take_sem_undo_list(tid) {
            // The process's numbers, as Linux's `exit_sem` takes
            // `task_tgid`: every thread is in the process's PID namespace
            // (`setns` changes only the one its children go in), and the
            // leader keeps its numbers until the process is reaped.
            list.leave(&self.namespaces(tid).pid.keep(pid), now);
        }
    }
    /// What marks the segments of `segments` that thread `tid` makes as its
    /// own, which it is given now if it has none for them.
    pub(crate) fn shm_creator(
        &self,
        tid: u32,
        segments: &crate::shm::Segments,
    ) -> Arc<crate::shm::Creator> {
        let mut tasks = self.tasks();
        let creator = tasks
            .entry(tid)
            .shm_creator
            .get_or_insert_with(|| segments.creator());
        let old = (!creator.of(segments)).then(|| std::mem::replace(creator, segments.creator()));
        let creator = Arc::clone(creator);
        drop(tasks);
        drop(old);
        creator
    }
    /// Thread `tid` leaves the segments it made, as it ends or leaves its
    /// IPC namespace (Linux's `exit_shm`).
    pub(crate) fn leave_shm(&self, tid: u32) {
        let creator = self.tasks().take(tid, |task| task.shm_creator.take());
        if let Some(creator) = creator {
            crate::shm::leave(creator);
        }
    }
    /// The segments thread `from` made are its again under the number `to`,
    /// as an exec gives it the leader's.
    /// One the leader still had is left first, as the leader's exit does.
    pub(crate) fn renumber_shm_creator(&self, from: u32, to: u32) {
        let left = {
            let mut tasks = self.tasks();
            match tasks.take(from, |task| task.shm_creator.take()) {
                Some(creator) => tasks.entry(to).shm_creator.replace(creator),
                None => None,
            }
        };
        if let Some(creator) = left {
            crate::shm::leave(creator);
        }
    }
    pub(crate) fn retired(&self, tid: u32) -> bool {
        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&tid)
    }
    /// Thread `tid` begins to exit (`synchronize_group_exit`).
    pub(crate) fn begin_exit(&self, tid: u32) {
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(inbox) = members.get(&tid) {
            inbox.begin_exit();
        }
    }
    /// Whether the whole process exits (`SIGNAL_GROUP_EXIT`): its exit
    /// began, or each of its threads' did. The end of the other threads for
    /// an `execve` is no such exit.
    pub(crate) fn exiting(&self) -> bool {
        self.status().is_some() || {
            let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
            members.values().all(|inbox| inbox.exits())
        }
    }
    /// Whether signal `number` is sent to the process no more, as it exits
    /// (`prepare_signal`): a SIGKILL does not end it again, nor the stop for
    /// its exit a thread of it is in.
    fn past(&self, number: i32) -> bool {
        number == 9 && self.exiting()
    }
    pub(crate) fn begin_exec(&self, tid: u32) -> Result<(), Errno> {
        self.exec_owner
            .compare_exchange(0, tid, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| Errno(4))?;
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let mut retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
        for (&other, inbox) in members.iter() {
            if other != tid {
                retired.insert(other);
                inbox.interrupt();
            }
        }
        Ok(())
    }
    /// Thread `old_tid`, which runs a new program, takes the process's number,
    /// and what the group keeps by it goes along, but for what its `execve`
    /// moved or ended before, such as its semaphore undo list. What the ended
    /// threads showed, for the caller to let go of with no lock held.
    #[must_use]
    pub(crate) fn end_exec(
        &self,
        old_tid: u32,
        pid: u32,
        inbox: Arc<SignalInbox>,
    ) -> Vec<PublicThread> {
        let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        members.remove(&old_tid);
        self.targets.exec(old_tid, pid, inbox.tif());
        members.insert(pid, inbox);
        // The new leader has not exited, whatever the old one left.
        self.leader_exit.store(0, Ordering::SeqCst);
        let mut tasks = self.tasks();
        // The thread that ran execve keeps its nice value as the leader.
        if let Some(value) = tasks.take(old_tid, |task| task.nice.take()) {
            tasks.entry(pid).nice = Some(value);
        }
        // execve waited for the other threads to finish, which dropped their
        // values, so only the PID's value is kept.
        tasks.take_others(pid, |task| task.nice.take());
        if let Some(at) = tasks.take(old_tid, |task| task.started.take()) {
            tasks.entry(pid).started.get_or_insert(at);
        }
        tasks.take_others(pid, |task| task.started.take());
        drop(tasks);
        // Its counts, which Linux's `de_thread` leaves with the thread as it
        // takes the leader's ID: those the old leader kept stay the
        // process's (`signal->min_flt` and the CPU time) under no thread's.
        if old_tid != pid {
            for (owner, _) in self
                .cpu
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter_mut()
            {
                if *owner == pid {
                    *owner = 0;
                } else if *owner == old_tid {
                    *owner = pid;
                }
            }
        }
        let mut tasks = self.tasks();
        if let Some(value) = tasks.take(old_tid, |task| task.sched.take()) {
            tasks.entry(pid).sched = Some(value);
        }
        tasks.take_others(pid, |task| task.sched.take());
        if let Some(value) = tasks.take(old_tid, |task| task.login.take()) {
            tasks.entry(pid).login = Some(value);
        }
        tasks.take_others(pid, |task| task.login.take());
        // Its namespaces are the leader's too, in place of what the old
        // leader's exit left, which waits under the old number for
        // `reset_namespaces` to let go of with no lock held.
        if old_tid != pid {
            let own = tasks.take(old_tid, |task| task.namespaces.take());
            let left = std::mem::replace(&mut tasks.entry(pid).namespaces, own);
            if left.is_some() {
                tasks.entry(old_tid).namespaces = left;
            }
        }
        // So is the record of the thread that ran it, until it publishes
        // what the new program shows.
        let mut ended = Vec::new();
        if let Some(record) = tasks.take(old_tid, |task| task.public.take()) {
            ended.extend(tasks.entry(pid).public.replace(record));
        }
        ended.extend(tasks.take_others(pid, |task| task.public.take()));
        // The thread that ran it keeps its counts as the leader; the others
        // added theirs to the process's when they ended.
        let kept = tasks.take(old_tid, |task| task.io.take());
        let mut gone = tasks.gone_io;
        for counts in tasks.take_others(u32::MAX, |task| task.io.take()) {
            gone.add(counts);
        }
        tasks.gone_io = gone;
        if let Some(counts) = kept {
            tasks.entry(pid).io = Some(counts);
        }
        // A rename of a thread execve ended, which must not name the new
        // program when the thread that ran it takes the leader's TID; that
        // thread took its own at the system call's entry.
        tasks.take_others(u32::MAX, |task| task.rename.take());
        // So does its CPU mask.
        let kept = tasks.take(old_tid, |task| task.affinity.take());
        tasks.take_others(u32::MAX, |task| task.affinity.take());
        if let Some(mask) = kept {
            tasks.entry(pid).affinity = Some(mask);
        }
        drop(tasks);
        // And its memory policy; the new address space has none of its own
        // and no futex hash.
        self.numa.exec(old_tid, pid);
        self.futex_hash.renew();
        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&pid);
        self.exec_owner.store(0, Ordering::SeqCst);
        ended
    }
    /// A new process's group: a copy of the dispositions, or with
    /// `share_actions` (`CLONE_SIGHAND`) the same ones.
    pub(crate) fn fork(&self, share_actions: bool) -> Self {
        // The child keeps the limits, and so RLIMIT_CPU's check, but starts
        // with no interval timers and no CPU time.
        let cpu_timers = CpuTimers {
            limit: self
                .cpu_timers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .limit,
            ..CpuTimers::default()
        };
        let actions = self.shared_actions();
        let actions = if share_actions {
            actions
        } else {
            let copy = actions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            Arc::new(Mutex::new(copy))
        };
        let arrivals = if share_actions {
            self.signal_arrivals()
        } else {
            Arc::default()
        };
        Self {
            actions: Arc::new(Mutex::new(actions)),
            arrivals: Mutex::new(arrivals),
            nofile: AtomicU64::new(self.nofile()),
            fsize: AtomicU64::new(self.fsize()),
            memlock: Arc::new(AtomicU64::new(self.memlock.load(Ordering::SeqCst))),
            sigpending: Arc::new(crate::sigpending::Limit::new(
                self.sigpending.soft.load(Ordering::SeqCst),
            )),
            cpu_timers: Mutex::new(cpu_timers),
            cpu_timers_armed: std::sync::atomic::AtomicBool::new(cpu_timers.armed()),
            // A fork keeps the memory, and so the program's initial stack
            // and the program itself (Linux's `exe_file`).
            start_stack: AtomicU64::new(self.start_stack()),
            auxv: Mutex::new(self.auxv()),
            code: Mutex::new(self.code()),
            data: Mutex::new(self.data()),
            executable: Mutex::new(
                self.executable
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ),
            first_namespaces: self.first_namespaces.clone(),
            deadlines: self.deadlines.clone(),
            processes: self.processes.clone(),
            exe_file: Mutex::new(
                self.exe_file
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ),
            sending: if share_actions {
                Arc::clone(&self.sending)
            } else {
                Arc::default()
            },
            ..Self::default()
        }
    }
    pub(crate) fn nofile(&self) -> u64 {
        self.nofile.load(Ordering::SeqCst)
    }
    pub(crate) fn fsize(&self) -> u64 {
        self.fsize.load(Ordering::SeqCst)
    }
    /// The process's RLIMIT_MEMLOCK soft limit, as it changes.
    pub(crate) fn memlock(&self) -> &Arc<AtomicU64> {
        &self.memlock
    }
    /// The signals for the thread that is `task` count in this.
    pub(crate) fn account(&self, task: crate::nproc::Counted) -> Account {
        Account::new(task, &self.sigpending)
    }
    /// The signals for the process count for the thread that is `task` now,
    /// its new leader.
    pub(crate) fn count_leader(&self, task: crate::nproc::Counted) {
        self.count_pending(task.clone());
        self.inbox_of_process().count_in(self.account(task));
    }
    /// So do those that a timer of the process queues for it.
    pub(crate) fn count_pending(&self, task: crate::nproc::Counted) {
        self.process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .counted = task;
    }
    /// Counts a POSIX timer that `task`, a thread of the process, makes.
    pub(crate) fn count_timer(&self, task: &crate::nproc::Charge) -> Result<Share, Errno> {
        crate::sigpending::count_timer(task, self.sigpending.soft.load(Ordering::Relaxed))
    }
    /// The signals queued for the user of thread `tid`, or of the leader once
    /// that is no longer a member.
    pub(crate) fn queued_signals(&self, tid: u32) -> u64 {
        let inbox = self.member(tid);
        inbox
            .unwrap_or_else(|| self.inbox_of_process())
            .account()
            .queued()
    }
    pub(crate) fn member(&self, tid: u32) -> Option<Arc<SignalInbox>> {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
            .cloned()
    }
    /// The number the thread of `inbox` has now, unless it has gone.
    pub(crate) fn number_of(&self, inbox: &Arc<SignalInbox>) -> Option<u32> {
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let mut own = members
            .iter()
            .filter(|(_, member)| Arc::ptr_eq(member, inbox));
        own.next().map(|(&tid, _)| tid)
    }
    /// The process is reaped: nothing is pending for it any more.
    pub(crate) fn release_signals(&self) {
        self.process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .clear();
        self.inbox_of_process().clear();
    }
    /// exec takes away the timers' signals (`SI_TIMER`) that wait for the
    /// process, or for its one thread, whose are `local` and `own`.
    pub(crate) fn flush_timer_signals(&self, local: &mut ThreadState, own: &SignalInbox) {
        let stays = |signal: &signals::PendingSignal| signal.code != signals::SI_TIMER;
        local.pending.retain(stays);
        signals::refresh_own(local);
        self.process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .retain(stays);
        self.inbox_of_process().retain(stays);
        own.retain(stays);
    }
    /// Takes the new soft limit of an enforced resource (RLIMIT_FSIZE,
    /// RLIMIT_NOFILE, RLIMIT_MEMLOCK or RLIMIT_SIGPENDING); the others are
    /// only recorded.
    pub(crate) fn set_soft_limit(&self, resource: usize, soft: u64) {
        match resource {
            1 => self.fsize.store(soft, Ordering::SeqCst),
            7 => self.nofile.store(soft, Ordering::SeqCst),
            8 => self.memlock.store(soft, Ordering::SeqCst),
            RLIMIT_SIGPENDING => self.sigpending.soft.store(soft, Ordering::SeqCst),
            _ => {}
        }
    }
    pub(crate) fn shared_actions(&self) -> Arc<Mutex<BTreeMap<i32, SignalAction>>> {
        self.actions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// Lists what thread `tid` has used, and marks it if it is a deadline task
    /// ([`crate::Usage::deadline`]): one made so before it was listed is one
    /// still, and [`Self::mark_deadline`] finds it for a change after that.
    pub(crate) fn register_cpu(&self, tid: u32, used: Arc<crate::Usage>) {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tid, Arc::clone(&used)));
        // Under the lock of the change, which marks it after.
        let tasks = self.tasks();
        let sched = tasks.get(tid).and_then(|task| task.sched);
        used.deadline.store(
            sched.is_some_and(|sched| sched.deadline_policy()),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
    /// The process's CPU time now: the sum of its threads', each brought up
    /// to now ([`crate::Usage::sample`]).
    pub(crate) fn process_cpu(&self) -> u64 {
        self.sum_cpu(|used| {
            used.sample();
        })
    }
    /// The process's CPU time and system time now, as [`Self::process_cpu`].
    pub(crate) fn process_times(&self) -> crate::CpuTime {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, used)| {
                used.sample();
                used.times()
            })
            .fold(crate::CpuTime::default(), crate::CpuTime::plus)
    }
    /// The process's CPU time as of its threads' latest accounts, for what
    /// looks at it at every system call and checkpoint, as Linux's
    /// `fastpath_timer_check` looks at the `cputimer` its threads add to as
    /// they run.
    fn accounted_cpu(&self) -> u64 {
        self.sum_cpu(|_| ())
    }
    /// The process's CPU time and user time as of its threads' latest
    /// accounts, as [`Self::accounted_cpu`]: Linux's `ITIMER_VIRTUAL`
    /// counts the user time alone (`CPUCLOCK_VIRT`), its `ITIMER_PROF` and
    /// `RLIMIT_CPU` the whole (`CPUCLOCK_PROF`).
    fn accounted_times(&self) -> crate::CpuTime {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, used)| used.times())
            .fold(crate::CpuTime::default(), crate::CpuTime::plus)
    }
    fn sum_cpu(&self, look: impl Fn(&crate::Usage)) -> u64 {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, used)| {
                look(used);
                used.cpu_time()
            })
            .fold(0u64, u64::saturating_add)
    }
    /// Adds what the process's threads, live or exited, have used to
    /// `times`, the CPU time brought up to now.
    pub(crate) fn add_cpu_times(&self, times: &mut crate::proc::CpuTimes) {
        for (_, used) in self
            .cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            used.sample();
            times.add(used);
        }
    }
    /// The accounts of the process's threads, live or exited.
    pub(crate) fn usages(&self) -> Vec<Arc<crate::Usage>> {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, used)| Arc::clone(used))
            .collect()
    }
    /// The CPU time of thread `tid` now, while it is live (0 before it has
    /// started).
    pub(crate) fn thread_cpu(&self, tid: u32) -> Option<u64> {
        if !self.has_member(tid) {
            return None;
        }
        Some(self.last_thread_cpu(tid).unwrap_or(0))
    }
    /// The CPU time thread `tid` has used, live or not: what `/proc` shows
    /// of one.
    pub(crate) fn last_thread_cpu(&self, tid: u32) -> Option<u64> {
        let used = self.last_thread_usage(tid)?;
        used.sample();
        Some(used.cpu_time())
    }
    /// [`Self::last_thread_cpu`] with the system time.
    pub(crate) fn last_thread_times(&self, tid: u32) -> Option<crate::CpuTime> {
        let used = self.last_thread_usage(tid)?;
        used.sample();
        Some(used.times())
    }
    /// The CPU time of live thread `tid` as of its latest account, as
    /// [`Self::accounted_cpu`].
    fn accounted_thread_cpu(&self, tid: u32) -> Option<u64> {
        self.has_member(tid).then(|| {
            self.last_thread_usage(tid)
                .map_or(0, |used| used.cpu_time())
        })
    }
    /// What thread `tid` last accounted ([`crate::Usage`]), live or not.
    pub(crate) fn last_thread_usage(&self, tid: u32) -> Option<Arc<crate::Usage>> {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(owner, _)| *owner == tid)
            .map(|(_, used)| Arc::clone(used))
    }
    /// The time of a POSIX timer's CPU-time clock; ESRCH once the thread
    /// whose clock it is has exited (Linux's `timer_lock_sighand` finds no
    /// task), and the monotonic clock's `mono` for the others.
    pub(crate) fn timer_clock_now(
        &self,
        clock: crate::timers::TimerClock,
        mono: u64,
    ) -> Result<u64, Errno> {
        use crate::timers::TimerClock;
        match clock {
            TimerClock::Process => Ok(self.process_cpu()),
            TimerClock::Thread(tid) => self.thread_cpu(tid).ok_or(Errno(3)), // ESRCH
            TimerClock::Monotonic | TimerClock::Realtime | TimerClock::Boottime => Ok(mono),
            // The caller looks for the other process ([`crate::processes`]).
            TimerClock::OtherProcess(_) => Err(Errno(3)),
        }
    }
    /// Lets process `watcher` expire its POSIX timers on this process's CPU
    /// time from this process's checkpoints, this process being `task` to
    /// it; it stops once the watcher has none armed or has gone.
    pub(crate) fn watch_cpu(&self, task: crate::processes::TaskRef, watcher: &Arc<ThreadGroup>) {
        let mut watchers = self
            .cpu_watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !watchers
            .iter()
            .any(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(watcher)))
        {
            watchers.push(Arc::downgrade(watcher));
        }
        *self
            .cpu_watched_as
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = task;
        self.cpu_watched.store(true, Ordering::SeqCst);
    }
    /// Expires the timers other processes have on this process's CPU time
    /// ([`Self::watch_cpu`]), forgetting the processes that have none armed
    /// any more or have gone.
    fn expire_watchers(&self) {
        if !self.cpu_watched.load(Ordering::SeqCst) {
            return;
        }
        let task = *self
            .cpu_watched_as
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cpu = self.accounted_cpu();
        let watchers: Vec<_> = self
            .cpu_watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut done = Vec::new();
        for weak in &watchers {
            let armed = weak
                .upgrade()
                .is_some_and(|watcher| watcher.expire_foreign(task, cpu));
            if !armed {
                done.push(weak.as_ptr());
            }
        }
        if !done.is_empty() {
            let mut watchers = self
                .cpu_watchers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            watchers.retain(|w| !done.contains(&w.as_ptr()));
            self.cpu_watched
                .store(!watchers.is_empty(), Ordering::SeqCst);
        }
    }
    /// Expires this process's POSIX timers on process `task`'s CPU time,
    /// which is `cpu`, and wakes its threads for their signals; whether any
    /// is still armed.
    fn expire_foreign(&self, task: crate::processes::TaskRef, cpu: u64) -> bool {
        let prepares = RefCell::default();
        let continues;
        let sending = self.sending();
        let armed = {
            let mut pending = self
                .process_pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
            let queued = pending.pending.len();
            let directed = timers.expire_foreign(&mut pending, task, cpu, |number, thread| {
                self.timer_sends(number, thread, Sent::Leader, &prepares)
            });
            // Counted as they are queued, for the processes sharing the
            // dispositions too ([`Self::count_queued`]).
            self.count_queued(&mut pending, queued);
            let fired: Vec<(i32, Sent)> = pending.pending[queued..]
                .iter()
                .map(|s| (s.number, Sent::Leader))
                .collect();
            let ends = self.timers_end(&sending, &pending, queued, &fired);
            pending
                .pending
                .change(|list| crate::sigpending::replace_bare(list, queued));
            continues = self.timer_prepares(&sending, &mut pending, &prepares.take());
            let ends = ends.or(self.send_directed(&sending, &mut timers, directed));
            let armed = timers.foreign_armed(task);
            // Before the timers' lock is let go: see [`Self::send_directed`].
            if let Some(number) = ends {
                self.set_killed(number);
            }
            drop(timers);
            (armed, fired)
        };
        drop(sending);
        if continues {
            self.continue_stopped();
        }
        // A signal for the process waits in its pending set: the thread it
        // is for looks again.
        if !armed.1.is_empty() {
            self.timers_changed();
        }
        for (number, sent) in armed.1 {
            self.inbox_of_process().queued_elsewhere(number, sent);
        }
        armed.0
    }
    /// Whether an interval timer of the process's CPU time is armed, its
    /// `RLIMIT_CPU` is set, a POSIX timer runs on a CPU clock or a thread
    /// sleeps on the process's, so that a checkpoint brings the thread's CPU
    /// time up to date for them.
    pub(crate) fn cpu_timers_armed(&self) -> bool {
        self.cpu_timers_armed.load(Ordering::SeqCst)
            || self.posix_cpu_armed.load(Ordering::SeqCst)
            || self.cpu_sleepers.load(Ordering::SeqCst) != 0
            || self.cpu_watched.load(Ordering::SeqCst)
    }
    /// Marks a thread as sleeping on the process's CPU clock until the
    /// returned guard is dropped, so that the other threads account their
    /// CPU time at each checkpoint, as Linux's tick does for the timer its
    /// `do_cpu_nanosleep` arms.
    pub(crate) fn cpu_sleep(&self) -> CpuSleep<'_> {
        self.cpu_sleepers.fetch_add(1, Ordering::SeqCst);
        CpuSleep(self)
    }
    /// The CPU-time interval timer `index` (0 for `ITIMER_VIRTUAL`, 1 for
    /// `ITIMER_PROF`) as its interval and the time left, replaced by `new`
    /// (a value and an interval) when there is one, as Linux's
    /// `get_cpu_itimer` and `set_cpu_itimer`. `ITIMER_VIRTUAL` counts the
    /// process's user time, and `ITIMER_PROF` its whole CPU time, its
    /// system time too. A new value is set one tick later, and an expiry
    /// that has come shows one tick left.
    pub(crate) fn swap_cpu_timer(&self, index: usize, new: Option<(u64, u64)>) -> (u64, u64) {
        let mut timers = self
            .cpu_timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = timers.itimers[index];
        let times = self.process_times();
        let now = if index == 0 {
            times.user()
        } else {
            times.total
        };
        let left = match old.expires {
            0 => 0,
            expires if expires <= now => TICK_NSEC,
            expires => expires - now,
        };
        if let Some((value, interval)) = new {
            timers.itimers[index] = CpuTimer {
                expires: match value {
                    0 => 0,
                    value => value.saturating_add(TICK_NSEC).saturating_add(now),
                },
                incr: interval,
            };
            self.cpu_timers_armed
                .store(timers.armed(), Ordering::SeqCst);
        }
        (old.incr, left)
    }
    /// The process's `RLIMIT_CPU` soft limit, which sending SIGXCPU raises.
    pub(crate) fn cpu_soft_limit(&self) -> u64 {
        self.cpu_timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .limit
            .0
    }
    /// Sets the process's `RLIMIT_CPU`, as `setrlimit` and `prlimit64` do
    /// (Linux's `update_rlimit_cpu`, which arms the check).
    pub(crate) fn set_cpu_limit(&self, soft: u64, hard: u64) {
        let mut timers = self
            .cpu_timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timers.limit = (soft, hard);
        self.cpu_timers_armed
            .store(timers.armed(), Ordering::SeqCst);
    }
    /// Expires the CPU-time interval timers whose time the process has
    /// used, each once, sending the process SIGPROF and SIGVTALRM as
    /// Linux's `check_cpu_itimer` does from the tick, then checks
    /// `RLIMIT_CPU` as its `check_process_timers` does: SIGKILL at the hard
    /// limit, or else SIGXCPU at the soft limit, which then goes up a
    /// second, so that one comes every second. The limits are taken to
    /// nanoseconds as Linux's `u64` products are, wrapping. The signals go
    /// through the process's inbox, which wakes a thread that waits.
    ///
    /// Only thread `runner`, which ran out the time it looks at, does: the
    /// tick that checks these runs on the task that runs, and the signals
    /// go to it (`current`). It sees the process's CPU time `behind` what
    /// it is ([`Self::expire_due_by`]).
    pub(crate) fn expire_cpu_timers(&self, runner: Option<u32>, behind: u64) {
        let Some(runner) = runner.filter(|_| self.cpu_timers_armed()) else {
            return;
        };
        let mut timers = self
            .cpu_timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let times = self.accounted_times();
        let now = times.total.saturating_sub(behind);
        // The tick lag is in CPU time, and taking it off the user time as
        // well can only make SIGVTALRM later than Linux's, never earlier.
        let user = times.user().saturating_sub(behind);
        // `check_cpu_itimer` and `check_rlimit` send to the thread that runs,
        // whose user the signal counts for. It is sent under the timers'
        // lock, as under Linux's `siglock`: once a thread has set a timer
        // anew, no signal of its last setting comes.
        let send = |number| {
            let signal = signals::PendingSignal::user(number, 128);
            let _ = self.send_process_signal_to(signal, Sent::Thread(runner));
        };
        // Linux checks ITIMER_PROF first.
        for (index, number, now) in [(1, 27, now), (0, 26, user)] {
            let timer = &mut timers.itimers[index];
            if timer.expires != 0 && now >= timer.expires {
                timer.expires = match timer.incr {
                    0 => 0,
                    incr => timer.expires.saturating_add(incr),
                };
                send(number);
            }
        }
        let (soft, hard) = timers.limit;
        if soft != u64::MAX {
            if hard != u64::MAX && now >= hard.wrapping_mul(1_000_000_000) {
                send(9);
            } else if now >= soft.wrapping_mul(1_000_000_000) {
                send(24);
                timers.limit.0 = soft.wrapping_add(1);
            }
        }
        self.cpu_timers_armed
            .store(timers.armed(), Ordering::SeqCst);
    }
    pub(crate) fn inbox_of_process(&self) -> Arc<SignalInbox> {
        Arc::clone(
            &self
                .process_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }
    /// Whether Linux's `prepare_signal` queues a timer's signal `number` for
    /// thread `thread`, or for the process, whose signal goes to `sent`: not
    /// one it ignores that the thread neither blocks nor is traced
    /// (`sig_ignored`). The init of a nested PID namespace ignores one it
    /// has no handler for, as `sig_task_ignored` does with
    /// SIGNAL_UNKILLABLE for a signal not forced.
    fn timer_queues(&self, number: i32, thread: Option<u32>, sent: Sent) -> bool {
        let handler = self
            .shared_actions()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&number)
            .map_or(0, |action| action.handler);
        let ignored = signals::ignores(handler, number, self.targets.unkillable());
        !ignored
            || self
                .targets
                .keeps(thread.map_or(sent, Sent::Thread), number)
    }
    /// [`Self::timer_queues`], which notes in `prepares` a SIGCONT or a
    /// stop signal for [`Self::timer_prepares`], whether it is queued or
    /// not.
    fn timer_sends(
        &self,
        number: i32,
        thread: Option<u32>,
        sent: Sent,
        prepares: &RefCell<Vec<(i32, Option<u32>)>>,
    ) -> bool {
        if matches!(number, 18..=22) {
            prepares.borrow_mut().push((number, thread));
        }
        self.timer_queues(number, thread, sent)
    }
    /// What Linux's `prepare_signal` does for the SIGCONT and the stop
    /// signals timers `sent` before it looks whether they are ignored:
    /// SIGCONT takes the pending stop signals away and continues the process
    /// if it is stopped, which its parent hears of, and a stop signal takes
    /// a pending SIGCONT away. Each is with the thread its timer names, none
    /// for the process; one that has exited is sent nothing.
    ///
    /// Called under [`Self::sending`] and the lock of `pending`, the
    /// process's pending signals, once the process's signals are queued
    /// there and before the threads' are ([`Self::send_directed`]), the
    /// order they had when all of this came after the locks: of those that
    /// expired together only the last takes others away, and a thread's,
    /// queued after that, is taken away as its thread catches up, which
    /// keeps a periodic timer's aside (but beside what takes it away for
    /// the same thread, which takes it away in the thread's hands, on main
    /// too). So nothing that is sent later, as a
    /// thread's handler of the SIGCONT raises a stop signal, is taken away
    /// with them. Whether a SIGCONT found the process stopped: the caller
    /// continues it once the locks are let go
    /// ([`Self::continue_stopped`]), and not one that stops after this.
    fn timer_prepares(
        &self,
        _sending: &Sending<'_>,
        pending: &mut ThreadState,
        sent: &[(i32, Option<u32>)],
    ) -> bool {
        let mut last = None;
        let mut continues = false;
        for &(number, thread) in sent {
            if thread.is_none_or(|tid| self.has_member(tid)) {
                last = Some(number);
                continues |= number == 18;
            }
        }
        match last {
            Some(18) => (19..=22).for_each(|stop| self.flush_held(pending, stop)),
            Some(_) => self.flush_held(pending, 18),
            None => {}
        }
        continues && self.is_stopped()
    }
    /// Continues the process if it is stopped, and lets its parent see that
    /// ([`crate::Processes::continue_group`]).
    pub(crate) fn continue_stopped(&self) {
        if !self.is_stopped() {
            return;
        }
        match self.processes.get().and_then(std::sync::Weak::upgrade) {
            Some(processes) => processes.continue_group(self),
            None => {
                self.resume();
            }
        }
    }
    /// Ends the group stop, if there is one, and wakes the threads: whether
    /// there was one.
    pub(crate) fn resume(&self) -> bool {
        let stopped = self.stops.end();
        if stopped {
            self.targets.resume();
            self.inbox_of_process().passed_on();
        }
        stopped
    }
    /// Sends the signals of SIGEV_THREAD_ID timers to their threads'
    /// inboxes, and gives the first of them that ends the process. A thread
    /// that has exited loses its timer's signal, as on Linux; one Linux
    /// drops as ignored, with none of its timer's pending there, is kept
    /// aside.
    ///
    /// One ends the process if it is fatal as it is sent
    /// ([`Self::fatal_at_send`]) and no signal of its number is pending for
    /// its thread already, in its inbox or in its hands: then it is one with
    /// that, and left to the thread. It is decided first and queued next, as
    /// any other sender's ([`Self::end_at_send`]), and one that is not sent
    /// after all, to a thread that left, ends nothing.
    ///
    /// Called under [`Self::sending`], the process's pending signals' lock
    /// and that of `timers`, as [`Self::timers_end`] is. Every sender holds
    /// the first, so between the look and the queueing no other sends the
    /// thread a signal; the thread itself can take in what waits, and
    /// queue one that is forced on it. No signal is decided in one place
    /// and queued in another, after the locks. The caller ends the process
    /// by what this gives before it lets the timers' lock go: a thread
    /// that reads its signals as data (a signal file, `rt_sigtimedwait`)
    /// takes that lock first, so it does not get the fatal one of a
    /// process that is not yet ended.
    fn send_directed(
        &self,
        sending: &Sending<'_>,
        timers: &mut crate::timers::Timers,
        directed: Vec<crate::timers::Directed>,
    ) -> Option<i32> {
        // Each is decided before any is queued, as if it came alone: one
        // that is queued marks its thread, which would hide a later one.
        let decided: Vec<_> = directed
            .into_iter()
            .filter_map(|directed| {
                let inbox = self.member(directed.tid)?;
                let timer = directed.signal.timer?;
                let number = directed.signal.number;
                let fatal = directed.queued
                    && inbox.own_pending() & signals::bit(number) == 0
                    && self.fatal_at_send(sending, number, Sent::Thread(directed.tid), true);
                Some((inbox, timer, directed, fatal))
            })
            .collect();
        let mut ends = None;
        for (inbox, timer, directed, fatal) in decided {
            let number = directed.signal.number;
            let sent = inbox.send_timer(directed.signal, directed.queued);
            match sent {
                Some((id, overrun)) => timers.set_overrun(id, overrun),
                None if !directed.queued => timers.set_aside(timer, number),
                None => {}
            }
            if fatal && sent.is_some() && ends.is_none() {
                ends = Some(number);
            }
        }
        ends
    }
    /// Keeps aside the periodic timers' signals threads handed over as they
    /// caught up on a discard while those signals were ignored
    /// ([`signals::Discards::apply`]), as Linux kept them aside as
    /// `sigaction` made them ignored.
    fn keep_handed_aside(&self) -> Vec<i32> {
        let handed = self.discards.take_handed();
        if handed.is_empty() {
            return Vec::new();
        }
        let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut numbers: Vec<i32> = handed.iter().map(|signal| signal.number).collect();
        for signal in handed {
            if let Some(timer) = signal.timer {
                timers.set_aside(timer, signal.number);
            }
        }
        numbers.sort_unstable();
        numbers.dedup();
        numbers
    }
    /// [`Self::keep_handed_aside`], and queues again those of a signal
    /// whose `SIG_IGN` a `sigaction` lifted after their discard
    /// ([`signals::Discards::lifted`]), which it did not find aside as it
    /// lifted the ignore. Those of a signal ignored by default that a
    /// handler replaced stay aside for their timer's next expiry, as on
    /// Linux.
    fn settle_handed(&self) {
        for number in self.keep_handed_aside() {
            if self.discards.lifted(1 << (number - 1)) != 0 {
                self.queue_aside(number, None);
            }
        }
    }
    /// Queues again the signals kept aside of the timers that send signal
    /// `number`, which `sigaction` no longer ignores, as Linux's
    /// `posixtimer_sig_unignore` does: one for the process through thread
    /// `caller`, which called `sigaction` (`current`), or the leader if it
    /// is not known; one for a thread to that thread, unless it has exited.
    pub(crate) fn unignore_timers(&self, number: i32, caller: Option<u32>) {
        self.discards.lift(number);
        self.queue_aside(number, caller);
    }
    /// [`Self::unignore_timers`] past recording the lift.
    fn queue_aside(&self, number: i32, caller: Option<u32>) {
        // Those a thread handed over since are kept aside first.
        self.keep_handed_aside();
        let sending = self.sending();
        let queued = {
            let mut pending = self
                .process_pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let before = pending.pending.len();
            let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
            let taken = timers.take_aside(number);
            let mut directed = Vec::new();
            let mut queued = false;
            for (thread, signal) in taken {
                match thread {
                    Some(tid) => directed.push(crate::timers::Directed {
                        tid,
                        signal,
                        queued: true,
                    }),
                    None => {
                        pending.pending.push(signal);
                        queued = true;
                    }
                }
            }
            let fired = queued.then_some((number, caller.map_or(Sent::Leader, Sent::Thread)));
            let ends = self.timers_end(&sending, &pending, before, fired.as_slice());
            let ends = ends.or(self.send_directed(&sending, &mut timers, directed));
            // Before the timers' lock is let go: see [`Self::send_directed`].
            if let Some(number) = ends {
                self.set_killed(number);
            }
            drop(timers);
            self.count_queued(&mut pending, before);
            pending
                .pending
                .change(|list| crate::sigpending::replace_bare(list, before));
            queued
        };
        drop(sending);
        if queued {
            self.inbox_of_process()
                .queued_elsewhere(number, caller.map_or(Sent::Leader, Sent::Thread));
        }
    }
    /// The signal that ends the process, of those its timers send it now:
    /// of `fired`, queued in `pending`, the process's, from `before` on and
    /// each sent to the task beside it. One ends it if it is fatal as it is
    /// sent, as one of any other sender ([`Self::fatal_at_send`]), and no
    /// signal of its number waits for the process already: then the expiry
    /// may only add to the count of the timer's last signal, which is sent
    /// no more, and it is left to the thread that takes it. One waits in
    /// `pending`, in the process's inbox or in a thread's hands; what waits
    /// in that inbox for the leader alone is not the process's.
    ///
    /// Asked under [`Self::sending`], the process's pending signals' lock
    /// and the timers', as the signals are queued: so none is seen before it
    /// is decided, and a timer is neither set anew nor deleted between its
    /// expiry and this. Each is asked as if it came alone: the threads are
    /// told of the process's only after the locks. A thread's own are
    /// decided before any of them is queued ([`Self::send_directed`]).
    fn timers_end(
        &self,
        sending: &Sending<'_>,
        pending: &ThreadState,
        before: usize,
        fired: &[(i32, Sent)],
    ) -> Option<i32> {
        if fired.is_empty() {
            return None;
        }
        let waits = self.shared_pending_of(&pending.pending[..before])
            | self.inbox_of_process().queued_for_process();
        fired.iter().find_map(|&(number, sent)| {
            (waits & signals::bit(number) == 0 && self.fatal_at_send(sending, number, sent, false))
                .then_some(number)
        })
    }
    /// `prepare_signal` of signal `number`, sent to `sent`: a stop signal
    /// takes the pending SIGCONTs away, and SIGCONT the stop signals. Whether
    /// it is queued, not if it is ignored (`sig_ignored`): the init of a
    /// nested PID namespace ignores one it has no handler for, as
    /// `sig_task_ignored` does with SIGNAL_UNKILLABLE, whoever sends it (a
    /// CPU timer's too). SIGKILL and SIGSTOP pass here, as the kernel's own
    /// are forced; a sender inside the namespace drops them first
    /// ([`Self::drops_as_init`]).
    fn prepare(&self, _sending: &Sending<'_>, number: i32, sent: Sent) -> bool {
        if !(1..=64).contains(&number) {
            return true;
        }
        if self.past(number) {
            return false;
        }
        match number {
            18 => (19..=22).for_each(|stop| self.flush(stop)),
            19..=22 => self.flush(18),
            _ => {}
        }
        let handler = self
            .shared_actions()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&number)
            .map_or(0, |action| action.handler);
        let ignored = signals::ignores(handler, number, self.targets.unkillable());
        if number == 18 {
            self.resume();
        }
        !ignored || matches!(number, 9 | 19) || self.targets.keeps(sent, number)
    }
    /// Takes the pending instances of signal `number` away from the process
    /// and from each of its threads.
    fn flush(&self, number: i32) {
        self.discards.mark(number);
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.pending.retain(|signal| signal.number != number);
        drop(pending);
        self.purge_inboxes(number);
    }
    /// [`Self::flush`] by one that holds the lock of `pending`, the
    /// process's pending signals, and keeps it: a timer's expiry
    /// ([`Self::timer_prepares`]).
    fn flush_held(&self, pending: &mut ThreadState, number: i32) {
        self.discards.mark(number);
        pending.pending.retain(|signal| signal.number != number);
        self.purge_inboxes(number);
    }
    fn purge_inboxes(&self, number: i32) {
        self.inbox_of_process().purge(number);
        for inbox in self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            inbox.purge(number);
        }
    }
    /// Sends this process SIGCHLD about `child`, made by its thread `maker`
    /// (`real_parent`), with its `CLD_*` `code`.
    pub(crate) fn notify_child(&self, code: i32, child: signals::ChildSignal, maker: u32) {
        self.notify_exit(signals::SIGCHLD, code, child, maker);
    }
    /// The same by signal `number`, which a child's `clone` may have named
    /// for its exit; 0 sends none. The init of a nested PID namespace drops
    /// even SIGKILL and SIGSTOP, which no one forces here.
    pub(crate) fn notify_exit(
        &self,
        number: i32,
        code: i32,
        child: signals::ChildSignal,
        maker: u32,
    ) {
        let dropped =
            matches!(number, 9 | 19) && self.drops_as_init(number, false, Sent::Alive(maker));
        if number == 0 || dropped {
            return;
        }
        let signal = signals::PendingSignal {
            child: Some(child),
            ..signals::PendingSignal::user(number, code)
        };
        let _ = self.send_process_signal_to(signal, Sent::Alive(maker));
    }
    /// Thread `tid` is traced from now.
    pub(crate) fn trace_thread(&self, tid: u32) -> Option<Arc<Tif>> {
        let tif = self.targets.receiver(Sent::Thread(tid))?;
        tif.set_traced(true);
        Some(tif)
    }
    /// `exit_signals` of thread `tid`: no signal wakes it any more, and the
    /// process's in `local`, which it took in and did not deliver, are the
    /// others'. Its own count no more, though a core dump still shows them.
    pub(crate) fn exit_signals(&self, tid: u32, local: &mut ThreadState) {
        self.targets.remove(tid);
        if let Some(inbox) = self.member(tid) {
            inbox.leave();
        }
        let mut held = ThreadState {
            pending: local.pending.clone(),
            ..ThreadState::default()
        };
        let mut given = self.give_back(&mut held, !0);
        local.pending.uncharge();
        local.pending.hide_process();
        let Some(tif) = local.seat.tif() else {
            return;
        };
        if tif.take_look() {
            given |= self.process_pending_set().0 & !local.signal_mask;
        }
        if given != 0 {
            self.targets.retarget(tif, given);
            self.inbox_of_process().passed_on();
        }
    }
    /// The process's signals of `set` that `local` took in are pending for
    /// the process again, before those that came since; their set.
    fn give_back(&self, local: &mut ThreadState, set: u64) -> u64 {
        let given = |s: &signals::PendingSignal| {
            s.target == signals::PendingTarget::Process
                && !s.synchronous
                && (1..=64).contains(&s.number)
                && set & signals::bit(s.number) != 0
        };
        if !local.pending.iter().any(given) {
            return 0;
        }
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut back: Vec<_> = local
            .pending
            .change(|list| list.extract_if(.., |s| given(s)).collect());
        let numbers = back.iter().fold(0, |set, s| set | signals::bit(s.number));
        // Another thread's took one in with its number alone, which its
        // sender could not see here.
        let bare = back.iter().any(|s| matches!(s.share, Share::Bare));
        // A standard signal sent since is one with it (`legacy_queue`), and a
        // timer's with that timer's; those sent since were compared as they
        // came.
        let mut since = Vec::new();
        for mut signal in pending.pending.change(std::mem::take) {
            if bare && let Share::Held(_, beside) = &mut signal.share {
                *beside = Beside::Maybe;
            }
            let joined = match &signal.timer {
                Some(timer) => joins_own(&mut back, timer),
                None => joins(&mut back, &signal),
            };
            if !joined {
                since.push(signal);
            }
        }
        let from = back.len();
        back.append(&mut since);
        crate::sigpending::replace_bare(&mut back, from);
        pending.pending = back.into();
        numbers
    }
    /// Tells the signals `local` blocks now (`__set_task_blocked`): those it
    /// took in and blocks since are other threads', and it looks for those
    /// it blocks no more.
    pub(crate) fn settle_mask(&self, local: &mut ThreadState) {
        let mask = local.signal_mask;
        let Some(tif) = local.seat.tif() else {
            return;
        };
        let old = tif.blocked();
        if old == mask {
            return;
        }
        let tif = Arc::clone(tif);
        self.targets.block(&tif, mask);
        self.sent_before();
        let looked = tif.looks();
        if old & !mask != 0 {
            tif.set_look();
        }
        let new = mask & !old;
        if new == 0 {
            return;
        }
        let mut given = self.give_back(local, new);
        if looked {
            given |= self.process_pending_set().0 & new;
        }
        if given != 0 {
            self.targets.retarget(&tif, given);
            self.inbox_of_process().passed_on();
        }
    }
    /// Sends this process a signal from process `sender`, whose real user
    /// ID is `uid`, as `kill` does.
    #[cfg(test)]
    pub(crate) fn send_process_from(
        &self,
        number: i32,
        sender: u32,
        uid: u32,
    ) -> Result<(), Errno> {
        self.send_process_signal(signals::PendingSignal {
            sender: Some(sender),
            sender_uid: Some(uid),
            ..signals::PendingSignal::user(number, 0)
        })
    }
    /// Sends this process `signal` as it is.
    #[cfg(test)]
    pub(crate) fn send_process_signal(&self, signal: signals::PendingSignal) -> Result<(), Errno> {
        self.send_process_signal_to(signal, Sent::Leader)
    }
    /// The same, through its task `sent`, which ends the process at once if
    /// the signal is fatal ([`Self::end_at_send`]).
    pub(crate) fn send_process_signal_to(
        &self,
        mut signal: signals::PendingSignal,
        sent: Sent,
    ) -> Result<(), Errno> {
        let number = signal.number;
        let sending = self.sending();
        let Some(fate) = self.decide(&sending, &mut signal, sent, false)? else {
            return Ok(());
        };
        self.queue_sent(&sending, number, fate, || {
            self.queue_process_signal(signal, sent)
        })
    }
    /// The process is sent a signal while this is held: what becomes of it is
    /// decided and it is queued in one step, as under Linux's siglock. A
    /// timer's signal is decided under this too, and under the lock it is
    /// queued under: one for the process ([`Self::timers_end`]) and one for
    /// a thread ([`Self::send_directed`]).
    ///
    /// The order of the locks, each taken before those after it:
    /// 1. The table of processes, or the tracees', then the CPU timers'.
    /// 2. This one. Under it there is no wait, no call to another process, and
    ///    nothing let go of but signals: never what may end a file or a
    ///    process, whose end can need the table.
    /// 3. The process's pending signals, then the POSIX timers', then an
    ///    inbox's queue; or the actions. The members' comes before their
    ///    queues.
    /// 4. [`Targets`]', a leaf.
    ///
    /// So no one asks for this one ([`Self::sent_before`] does too) who holds
    /// any of 3 or 4, and one who sends asks for none of 1 under it.
    pub(crate) fn sending(&self) -> Sending<'_> {
        Sending {
            _held: self.sending.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }
    /// The first steps of sending `signal` to `sent`, for the process or for
    /// that thread `alone`: `prepare_signal` ([`Self::prepare`]), then what
    /// becomes of it ([`Self::end_at_send`]). `None` for one that is not
    /// sent at all, as `prepare` says. For a signal made before `prepare`,
    /// handed in or the sender's own ([`Self::send_as_outside`]):
    /// [`Self::send`] and [`Self::send_own`] make theirs, which is stamped
    /// as it is made, only after `prepare`.
    fn decide(
        &self,
        sending: &Sending<'_>,
        signal: &mut signals::PendingSignal,
        sent: Sent,
        alone: bool,
    ) -> Result<Option<Fate>, Errno> {
        if !self.prepare(sending, signal.number, sent) {
            return Ok(None);
        }
        self.end_at_send(sending, signal, sent, alone).map(Some)
    }
    /// Every signal decided by a mask or an action before it was changed is
    /// queued once this returns, so that the thread that changed it finds the
    /// signal there: it was not decided to end a wait that begins later. A
    /// timer's signal for one thread is queued under this as well
    /// ([`Self::send_directed`]).
    fn sent_before(&self) {
        drop(self.sending());
    }
    /// Has `queue` queue signal `number`, which had `fate` as it was sent:
    /// not a dropped one, nor the SIGKILL that ended the process, which is
    /// sent no other. It has ended the process, queued or not.
    fn queue_sent(
        &self,
        _sending: &Sending<'_>,
        number: i32,
        fate: Fate,
        queue: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        match fate {
            Fate::Goes => queue(),
            Fate::Ends if number != 9 => {
                let _ = queue();
                Ok(())
            }
            Fate::Ends | Fate::Dropped => Ok(()),
        }
    }
    /// Queues `signal` for the process, sent to its task `sent`.
    ///
    /// A signal it queues counts as an arrival as it is sent, for the signal
    /// files of this process and of those sharing its dispositions, as
    /// Linux's `signalfd_notify` wakes them then, not as a thread takes it
    /// in later; but a standard one already pending for the process, which
    /// queues nothing (`legacy_queue`), does not. The process's pending
    /// signals stay locked from that look until it is queued, so that no
    /// drain moves one there in between. Every sender takes these locks in
    /// one order: the CPU timers', the pending signals', the inbox's.
    pub(crate) fn queue_process_signal(
        &self,
        signal: signals::PendingSignal,
        sent: Sent,
    ) -> Result<(), Errno> {
        let number = signal.number;
        let inbox = self.inbox_of_process();
        let receiver = self.counts_for(sent);
        let process = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // One with a signal pending there is not sent, as another thread may
        // take that one before this is drained.
        let waits = (1..32).contains(&number)
            && process.pending.iter().any(|s| {
                // Not one a SIGCONT or stop signal took away as it moved
                // here from the inbox.
                s.number == number
                    && s.target == signals::PendingTarget::Process
                    && !self.discards.discarded_since(number, s.born)
            });
        if waits {
            return Ok(());
        }
        let queued = inbox.send_queued(
            signals::PendingSignal {
                counted: true,
                ..signal
            },
            sent,
            &receiver,
        )?;
        drop(process);
        if queued {
            self.signal_arrivals().add(1);
        }
        Ok(())
    }
    /// Sends thread `tid` of this process `signal`, directed at it.
    pub(crate) fn send_thread_signal(
        &self,
        tid: u32,
        signal: signals::PendingSignal,
    ) -> Result<(), Errno> {
        let number = signal.number;
        let inbox = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
            .cloned()
            .ok_or(Errno(3))?;
        let sending = self.sending();
        // One past its last signal is sent none (`task_can_queue_signal`).
        if inbox.left() {
            return Ok(());
        }
        let mut signal = signals::PendingSignal {
            target: signals::PendingTarget::Thread,
            ..signal
        };
        let Some(fate) = self.decide(&sending, &mut signal, Sent::Thread(tid), true)? else {
            return Ok(());
        };
        self.queue_sent(&sending, number, fate, || inbox.send_pending(signal))
    }
    /// Sends this process signal `number` from outside the emulator
    /// ([`SignalInbox::send`]). The inbox is the session's, whose next program
    /// has it too: one that ends this one is not queued, and takes those that
    /// wait along, which no thread drains any more.
    pub(crate) fn send_outside(&self, number: i32) -> Result<(), Errno> {
        // As `kill` has it, SIGCONT comes wholly before or after a stop that a
        // thread begins ([`crate::Processes::job_stop`]).
        let table = self.processes.get().and_then(std::sync::Weak::upgrade);
        // The run is over once no process of its table has a thread left, as
        // the run itself waits for: a process that ended with others left is
        // sent the signal as while it ran. Read before the send's lock, which
        // the table's lock comes before; a table without threads gets none
        // again, as only a thread makes one.
        let over = table.as_ref().map_or_else(
            || self.active_threads() == 0,
            |processes| processes.active_threads() == 0,
        );
        match table {
            Some(processes) if number == 18 => {
                processes.locked(|| self.send_as_outside(number, over))
            }
            _ => self.send_as_outside(number, over),
        }
    }
    fn send_as_outside(&self, number: i32, over: bool) -> Result<(), Errno> {
        let mut signal = signals::PendingSignal {
            sender: Some(0),
            sender_uid: Some(0),
            ..signals::PendingSignal::user(number, 0)
        };
        let sending = self.sending();
        // The run is over, though something still holds this process: the
        // signal is for the session's next program to decide, by its own
        // actions. Only stops and SIGCONT take each other away, as they do
        // when sent.
        if over {
            match number {
                18 => (19..=22).for_each(|stop| self.flush(stop)),
                19..=22 => self.flush(18),
                _ => {}
            }
            return self.inbox_of_process().send_pending(signal);
        }
        match self.decide(&sending, &mut signal, Sent::Leader, false)? {
            Some(Fate::Goes) => return self.queue_process_signal(signal, Sent::Leader),
            Some(Fate::Ends) => self.inbox_of_process().clear(),
            Some(Fate::Dropped) | None => {}
        }
        Ok(())
    }
    /// Sends thread `tid`, whose state is `process` and whose inbox is
    /// `inbox`, the standard signal `number` that it raises itself (`send_sig`
    /// to `current`), as any other that is sent to it alone.
    pub(crate) fn send_own(
        &self,
        (tid, inbox): (u32, &SignalInbox),
        process: &mut ThreadState,
        number: i32,
    ) {
        let sent = Sent::Itself(tid);
        let sending = self.sending();
        if !self.prepare(&sending, number, sent) {
            return;
        }
        // Made only now: it is stamped as it is made, after `prepare`.
        let mut signal = signals::PendingSignal::thread(number, 0);
        if let Ok(Fate::Goes | Fate::Ends) = self.end_at_send(&sending, &mut signal, sent, true) {
            inbox.send_own(process, signal);
        }
    }
    /// Resets the actions as execve does ([`signals::flushed`]). The process
    /// gets its own copy, so a process sharing the dispositions through
    /// `CLONE_SIGHAND` keeps its handlers.
    pub(crate) fn exec_actions(&self) {
        let mut slot = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = signals::flushed(&slot.lock().unwrap_or_else(PoisonError::into_inner));
        *slot = Arc::new(Mutex::new(kept));
        drop(slot);
        self.sent_before();
        // Its own count goes on from the shared one's, so a signal file
        // the process kept sees no arrival in the change.
        let own = Arc::new(self.signal_arrivals().continued());
        *self.arrivals.lock().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&own);
        for inbox in self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            inbox.attach(Arc::clone(&self.discards), Arc::clone(&own));
        }
    }
    pub(crate) fn sync_timer(&self, local: &mut ThreadState) {
        local.timer = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .timer;
        local.posix_deadline = self.posix_deadline();
    }
    fn posix_deadline(&self) -> Option<u64> {
        self.timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_deadline(
                self.suspended.load(Ordering::SeqCst),
                self.real.load(Ordering::SeqCst),
            )
    }
    /// Keeps how far the realtime clock `real` is ahead of the monotonic
    /// clock `mono`, read one after the other. A change of 1 ms or more is
    /// a set of the clock, and every wait looks at the deadlines again; a
    /// smaller one (slewing, or the time between the two reads) is kept
    /// without waking them.
    pub(crate) fn note_realtime(&self, mono: u64, real: u64) {
        self.note_offset(paludarium_host::offset_of(real, mono));
    }
    /// Keeps `offset` as how far the realtime clock is ahead of the
    /// monotonic one, waking every wait if it moved by 1 ms or more.
    fn note_offset(&self, offset: i64) {
        const SKEW: i64 = 1_000_000;
        let kept = self.real.swap(offset, Ordering::SeqCst);
        if offset.abs_diff(kept) >= SKEW as u64 {
            self.timers_changed();
        }
    }
    /// Notes that a POSIX timer kept on the realtime clock of `host` was
    /// armed to send a signal, at `mono` and `real`: the expiry looks at
    /// the realtime clock from then on, and a thread watches it
    /// ([`Self::watch_clocks`]). A host that tells of the sets of its clock
    /// tells the process too, as each is noticed, so that its waits look at
    /// the timers then, as Linux's `clock_was_set` fires them at the set.
    pub(crate) fn arm_wall(
        self: &Arc<Self>,
        host: &Arc<dyn paludarium_host::Host>,
        (mono, real): (u64, u64),
    ) {
        let _ = self.wall_host.set(Arc::clone(host));
        if !self.wall_listening.swap(true, Ordering::SeqCst)
            && let Some(sets) = host.realtime_sets()
        {
            let group = Arc::downgrade(self);
            sets.listen(move |set| {
                let Some(group) = group.upgrade() else {
                    return false;
                };
                if let Some(set) = set {
                    group.note_offset(set.offset);
                }
                true
            });
        }
        self.note_realtime(mono, real);
        self.wall_armed.store(true, Ordering::SeqCst);
        self.watch_clocks(host);
    }
    /// The realtime clock's offset from the monotonic one at `now`, looked
    /// at again while a timer kept on it is armed, so that an expiry sees a
    /// set of the clock as Linux's `clock_was_set` makes the hrtimers see
    /// it: in WebAssembly, which has no thread to watch it, this is where
    /// a set is noticed.
    fn real_offset(&self, now: u64) -> i64 {
        if self.wall_armed.load(Ordering::SeqCst)
            && let Some(host) = self.wall_host.get()
            && let Ok(real) = host.clock(ClockId::Realtime)
        {
            self.note_realtime(now, real);
        }
        self.real.load(Ordering::SeqCst)
    }
    /// Keeps how far the boot-time clock `boot` is ahead of the monotonic
    /// clock `mono`, read one after the other; if that grew by 1 ms or
    /// more, the host was suspended, and every wait looks at the deadlines
    /// again. Less is taken as the time between the two reads, which would
    /// otherwise wake the waits for nothing.
    pub(crate) fn note_suspended(&self, mono: u64, boot: u64) {
        const SKEW: u64 = 1_000_000;
        let suspended = boot.saturating_sub(mono);
        let mut kept = self.suspended.load(Ordering::SeqCst);
        while suspended >= kept.saturating_add(SKEW) {
            match self.suspended.compare_exchange(
                kept,
                suspended,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.timers_changed();
                    return;
                }
                Err(now) => kept = now,
            }
        }
    }
    /// While a POSIX timer on a boot-time clock, or one kept on the
    /// realtime clock, is armed to send a signal, a thread of the host's
    /// looks at the clocks every 10 ms, as a wait does
    /// ([`crate::deadlines`]). Once a suspension of the host has ended, or
    /// the realtime clock was set, it wakes the process's waits, whose
    /// deadlines it moves ([`Self::note_suspended`],
    /// [`Self::note_realtime`]): a timer due by then expires as the host
    /// resumes or as the clock is set, as Linux's `alarmtimer`, boot-time
    /// and realtime hrtimers do. The waits themselves run on the monotonic
    /// clock, which neither moves. WebAssembly has no thread to spare: its
    /// boot-time clock is the monotonic one, and its expiries look at the
    /// realtime clock themselves ([`Self::real_offset`]).
    pub(crate) fn watch_clocks(self: &Arc<Self>, host: &Arc<dyn paludarium_host::Host>) {
        if cfg!(target_arch = "wasm32") || self.clocks_watched.swap(true, Ordering::SeqCst) {
            return;
        }
        let group = Arc::downgrade(self);
        let host = Arc::clone(host);
        let started = std::thread::Builder::new()
            .name("clocks".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    let Some(group) = group.upgrade() else { return };
                    let armed = || {
                        let timers = group.timers.lock().unwrap_or_else(PoisonError::into_inner);
                        (timers.next_boot_deadline().is_some(), timers.wall_armed())
                    };
                    let (boot_armed, wall_armed) = armed();
                    if !(boot_armed || wall_armed) || group.status().is_some() {
                        group.clocks_watched.store(false, Ordering::SeqCst);
                        // A timer armed as this one stopped watching starts
                        // none of its own.
                        let (boot_again, wall_again) = armed();
                        if !(boot_again || wall_again)
                            || group.status().is_some()
                            || group.clocks_watched.swap(true, Ordering::SeqCst)
                        {
                            return;
                        }
                        continue;
                    }
                    if let Ok(mono) = host.clock(ClockId::Monotonic) {
                        if boot_armed && let Ok(boot) = host.clock(ClockId::Boottime) {
                            group.note_suspended(mono, boot);
                        }
                        if wall_armed && let Ok(real) = host.clock(ClockId::Realtime) {
                            group.note_realtime(mono, real);
                        }
                    }
                }
            });
        if started.is_err() {
            self.clocks_watched.store(false, Ordering::SeqCst);
        }
    }
    #[cfg(test)]
    pub(crate) fn set_timer(&self, timer: signals::RealTimer) {
        self.process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .timer = timer;
        self.timers_changed();
    }
    /// The process's interval timer, once what is due at `now` has expired,
    /// replaced by `new` when there is one; what it was before.
    pub(crate) fn swap_timer(
        &self,
        local: &mut ThreadState,
        now: u64,
        new: Option<signals::RealTimer>,
    ) -> signals::RealTimer {
        self.expire_timer(local, now);
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = pending.timer;
        if let Some(new) = new {
            pending.timer = new;
        }
        local.timer = pending.timer;
        drop(pending);
        if new.is_some() {
            self.timers_changed();
        }
        old
    }
    /// The POSIX timers `/proc/<pid>/timers` lists, read only
    /// ([`crate::timers::Timers::listed`]).
    pub(crate) fn listed_timers(&self) -> Vec<(i32, crate::timers::PosixTimer)> {
        self.timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .listed()
    }
    /// Runs `f` on the POSIX timers, then lets waits see the new deadlines.
    pub(crate) fn with_timers<T>(
        &self,
        local: &mut ThreadState,
        f: impl FnOnce(&mut crate::timers::Timers) -> T,
    ) -> T {
        let result = {
            let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
            let result = f(&mut timers);
            self.posix_cpu_armed
                .store(timers.cpu_armed(), Ordering::SeqCst);
            result
        };
        local.posix_deadline = self.posix_deadline();
        self.timers_changed();
        result
    }
    fn timers_changed(&self) {
        self.timer_generation.fetch_add(1, Ordering::SeqCst);
        // A timer update is a deadline change, not a signal. Existing Host waits
        // must return so they can recompute the shared deadline.
        for inbox in self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            inbox.timer_changed();
        }
    }
    pub(crate) fn timer_generation(&self) -> u64 {
        self.timer_generation.load(Ordering::SeqCst)
    }
    /// The process's threads run what is due in the session.
    pub(crate) fn watch(&self, deadlines: &Arc<crate::deadlines::Deadlines>) {
        let _ = self.deadlines.set(Arc::clone(deadlines));
    }
    /// The group is in `processes`, as are those of its forks.
    pub(crate) fn enter_table(&self, processes: &Arc<crate::Processes>) {
        let _ = self.processes.set(Arc::downgrade(processes));
    }
    /// The thread of `inbox` sleeps until a time it knows beforehand, for as
    /// long as what this gives is kept ([`crate::deadlines`]).
    pub(crate) fn sleeping(
        &self,
        inbox: &Arc<SignalInbox>,
    ) -> Option<crate::deadlines::Sleeping<'_>> {
        let deadlines = self.deadlines.get()?;
        Some(deadlines.sleeping(inbox))
    }
    /// Runs what is due at `now`: what is due in the session, with no lock
    /// held, and [`Self::expire_due_by`], whose signals `local` then takes
    /// in with the process's others. `local`'s thread counts as the one
    /// that runs if its CPU time grew since it last looked: it ran up to
    /// the system call it is in.
    pub(crate) fn expire_timer(&self, local: &mut ThreadState, now: u64) {
        self.expire_timer_by(local, now, false);
    }
    /// [`Self::expire_timer`] at a checkpoint between runs of `local`'s
    /// thread's code, which runs whether its CPU time grew or not.
    pub(crate) fn expire_timer_running(&self, local: &mut ThreadState, now: u64) {
        self.expire_timer_by(local, now, true);
    }
    fn expire_timer_by(&self, local: &mut ThreadState, now: u64, runs: bool) {
        local.due = self.deadlines.get().and_then(|deadlines| {
            deadlines.run(|| Some(now));
            deadlines.next()
        });
        let finder = Finder {
            tid: self.tid_of(local),
            ran: local.cpu.ran_since_look() || runs,
            full: local.cpu.ran_a_tick(),
        };
        local.timer = self.expire_due_by(now, finder);
        local.posix_deadline = self.posix_deadline();
        self.drain_process(local);
    }
    /// The ID of the thread whose state `local` is: the one its seat names,
    /// or the only one there is.
    fn tid_of(&self, local: &ThreadState) -> Option<u32> {
        match &local.seat {
            crate::targets::Seat::Thread(tif) => self.targets.tid_of(tif),
            crate::targets::Seat::Alone => self.targets.alive(),
            crate::targets::Seat::Copy => None,
        }
    }
    /// Queues the signals of the process's timers due at `now`, for its
    /// threads to take in; its interval timer after it. A thread that waits
    /// calls this, as it looks around in its wait: the CPU-time clocks'
    /// timers are left to the threads that run ([`Self::expire_timer`]).
    pub(crate) fn expire_due(&self, now: u64) -> signals::RealTimer {
        self.expire_due_by(
            now,
            Finder {
                tid: None,
                ran: false,
                full: false,
            },
        )
    }
    /// [`Self::expire_due`], looked for by `finder`, which stands for
    /// Linux's `current` as a timer fires. Linux's tick checks the timers
    /// on the CPU-time clocks on the task that runs, and a thread's clock's
    /// own on that thread: here the thread that ran since it last looked
    /// expires them, and they send their signals to it. A POSIX timer on a
    /// wall clock sends its signal to the thread its interrupt finds
    /// running (`posixtimer_get_target`), here the finder if it ran, or
    /// else, as an interrupt on an idle CPU does, to the leader; and
    /// `it_real_fn` sends `ITIMER_REAL`'s to the leader. Then
    /// `complete_signal` picks another thread if that one cannot take it.
    fn expire_due_by(&self, now: u64, finder: Finder) -> signals::RealTimer {
        let runner = finder.tid.filter(|_| finder.ran);
        // A thread that has run less than a tick since it slept is seldom
        // what a tick finds: it leaves the CPU-time clocks to another
        // thread that runs, whose own checkpoint finds them, and with none
        // sees them a tick behind, so that a timer is up to a tick late, as
        // on Linux. One that has run a whole tick finds them at once.
        let ticked = runner.filter(|&tid| finder.full || !self.targets.another_runs(tid));
        let behind = if finder.full { 0 } else { TICK_NSEC };
        self.expire_cpu_timers(ticked, behind);
        self.expire_watchers();
        // The CPU times of the process and its live threads, taken before
        // the timers are locked.
        let cpu = ticked
            .filter(|_| self.posix_cpu_armed.load(Ordering::SeqCst))
            .map(|runner| {
                let process = self.accounted_cpu().saturating_sub(behind);
                let live: Vec<u32> = self
                    .members
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .keys()
                    .copied()
                    .collect();
                let threads: BTreeMap<u32, u64> = live
                    .into_iter()
                    .filter_map(|tid| {
                        let used = self.accounted_thread_cpu(tid)?;
                        Some((tid, used.saturating_sub(behind)))
                    })
                    .collect();
                (process, threads, runner)
            });
        // Before the locks, as a set it notices wakes the waits.
        let real = self.real_offset(now);
        let sending = self.sending();
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let queued = pending.pending.len();
        signals::expire_timer(&mut pending, now, || {
            self.timer_queues(14, None, Sent::Leader)
        });
        let posix = pending.pending.len();
        let wall = match runner {
            Some(runner) => Sent::Thread(runner),
            None => Sent::Leader,
        };
        let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        let suspended = self.suspended.load(Ordering::SeqCst);
        let prepares = RefCell::default();
        let mut directed = timers.expire(&mut pending, now, (suspended, real), |number, thread| {
            self.timer_sends(number, thread, wall, &prepares)
        });
        self.wall_armed.store(timers.wall_armed(), Ordering::SeqCst);
        let running = pending.pending.len();
        if let Some((process, threads, runner)) = &cpu {
            // A thread's clock's timers run out on that thread alone.
            directed.extend(timers.expire_cpu(
                &mut pending,
                *process,
                |tid| {
                    (tid == *runner)
                        .then(|| threads.get(&tid).copied())
                        .flatten()
                },
                |number, thread| self.timer_sends(number, thread, Sent::Thread(*runner), &prepares),
            ));
            self.posix_cpu_armed
                .store(timers.cpu_armed(), Ordering::SeqCst);
        }
        // `it_real_fn` sends to the leader, a POSIX timer on a wall clock to
        // the thread its interrupt finds, and one on a CPU clock to the
        // thread that runs it out.
        let fired: Vec<(i32, Sent)> = pending.pending[queued..]
            .iter()
            .enumerate()
            .map(|(at, s)| {
                let at = queued + at;
                let sent = match runner {
                    Some(runner) if at >= running => Sent::Thread(runner),
                    _ if at >= posix => wall,
                    _ => Sent::Leader,
                };
                (s.number, sent)
            })
            .collect();
        let ends = self.timers_end(&sending, &pending, queued, &fired);
        // The signals the timers queued count as they are queued, for the
        // processes sharing the dispositions too, as Linux's
        // `signalfd_notify` wakes their signal files then.
        self.publish_process(&pending);
        self.count_queued(&mut pending, queued);
        let timer = pending.timer;
        pending
            .pending
            .change(|list| crate::sigpending::replace_bare(list, queued));
        let continues = self.timer_prepares(&sending, &mut pending, &prepares.take());
        let ends = ends.or(self.send_directed(&sending, &mut timers, directed));
        // Before the timers' lock is let go: see [`Self::send_directed`].
        if let Some(number) = ends {
            self.set_killed(number);
        }
        drop(timers);
        drop(pending);
        drop(sending);
        if continues {
            self.continue_stopped();
        }
        for (number, sent) in fired {
            self.inbox_of_process().queued_elsewhere(number, sent);
        }
        timer
    }
    /// The thread is gone, as its end leaves the group.
    #[cfg(test)]
    pub(crate) fn unregister(&self, tid: u32) {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&tid);
    }
    pub(crate) fn register(&self, tid: u32, inbox: Arc<SignalInbox>) {
        inbox.attach(Arc::clone(&self.discards), self.signal_arrivals());
        inbox.follow_actions(Arc::clone(&self.actions));
        inbox.enter();
        let wake = inbox.wake_token();
        // Before it is a member, so before a timer can name it.
        if !self.has_member(tid) {
            self.timers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .forget_thread(tid);
        }
        let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let owner = self.exec_owner.load(Ordering::SeqCst);
        if owner != 0 && owner != tid {
            self.retired
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(tid);
            inbox.interrupt();
        }
        let tif = Arc::clone(inbox.tif());
        let old = members.insert(tid, inbox);
        let new = old.is_none();
        if new {
            // A new thread looks, also one with the inbox of the program before
            // it: a signal that came between the two waits there.
            tif.set_look();
        }
        if old.is_none_or(|old| !Arc::ptr_eq(old.tif(), &tif)) {
            self.targets.add(tid, &tif);
        }
        drop(members);
        self.tasks().entry(tid).nice.get_or_insert(0);
        if new {
            self.process_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .subscribe(&wake);
        }
    }
    /// Thread `tid`'s priority as Linux numbers them (`normal_prio`), from
    /// its scheduling attributes and nice value
    /// ([`crate::scheduling::normal_prio`]).
    pub(crate) fn normal_prio(&self, tid: u32) -> i32 {
        let sched = self.sched(tid);
        let nice = self.nice(tid).unwrap_or(0);
        crate::scheduling::normal_prio(sched.policy, sched.priority, nice)
    }
    /// Thread `tid`'s absolute deadline, if it is a deadline task, with the
    /// CPU time it has used counted
    /// ([`crate::scheduling::Sched::dl_charge`]); 0 for another task.
    pub(crate) fn absolute_deadline(&self, tid: u32) -> u64 {
        if !self.sched(tid).deadline_policy() {
            return 0;
        }
        let cpu = self.last_thread_cpu(tid).unwrap_or(0);
        self.change_sched(tid, |sched| {
            sched.dl_charge(cpu);
            sched.absolute_deadline()
        })
    }
    /// Where thread `tid`, a deadline task, stands, with the CPU time it has
    /// used counted ([`crate::scheduling::Sched::dl_charge`]).
    pub(crate) fn deadline_now(&self, tid: u32) -> crate::scheduling::Dl {
        let cpu = self.last_thread_cpu(tid).unwrap_or(0);
        self.change_sched(tid, |sched| {
            sched.dl_charge(cpu);
            sched.dl
        })
    }
    /// Thread `tid` is a deadline task now, or was one and has to tell with
    /// what it left, or is not, as its waits are to know without a lock
    /// ([`crate::Usage::deadline`]).
    pub(crate) fn mark_deadline(&self, tid: u32, deadline: bool) {
        if let Some(used) = self.last_thread_usage(tid) {
            used.deadline
                .store(deadline, std::sync::atomic::Ordering::SeqCst);
        }
    }
    /// How many parts of sleeps thread `tid` has begun.
    fn parts_of(&self, tid: u32) -> u64 {
        self.inbox_of(tid)
            .map_or(0, |inbox| inbox.blocked_flag().parts())
    }
    /// A wait of thread `tid`, a deadline task, which it started with
    /// `asleep` of CPU time, has ended; its CPU time counts from `awake`, so
    /// that a host clock that counts the wait does not charge it. Whether it
    /// has woken, its system call's end tells ([`Self::deadline_throttle`]):
    /// until then, unless the host `measured` its CPU time, what passes after
    /// a wait is a part of its sleep too, however long its host leaves it.
    /// Returns when its next period starts if it has no runtime left, for it
    /// to wait until then ([`Self::deadline_goes_on`]).
    pub(crate) fn deadline_waited(
        &self,
        tid: u32,
        asleep: u64,
        awake: u64,
        measured: bool,
    ) -> Option<u64> {
        let parts = self.parts_of(tid);
        self.change_sched(tid, |sched| {
            if !sched.deadline_policy() {
                return None;
            }
            // One made as it was awake pays until it slept.
            let first = sched.dl.changed_awake();
            let due = sched.dl_due(parts, measured);
            if first && due == Wake::Counted {
                // The wait was over before the change.
                return None;
            }
            if !measured && !first && due != Wake::Counted {
                sched.dl.cpu = sched.dl.cpu.max(asleep);
            }
            sched.dl_charge(asleep);
            sched.dl.cpu = sched.dl.cpu.max(awake);
            // One made a deadline task as it slept has no period to wait for.
            let until = sched
                .dl_throttled_until()
                .filter(|_| sched.dl.deadline != 0);
            sched.dl.stopped = until.is_some();
            sched.dl.wake = match until {
                Some(_) => Wake::Counted,
                None if measured => Wake::Waited,
                None => Wake::Set,
            };
            until
        })
    }
    /// The attributes of thread `tid`, a deadline task whose wait has ended,
    /// before its wake-up is counted: [`Self::deadline_sleeps_on`] gives them
    /// back. None where its runtime is used up, or its attributes changed since
    /// the wait ended (the same ones set again leave it): what is counted then
    /// is not the wake-up alone.
    pub(crate) fn deadline_asleep(&self, tid: u32) -> Option<crate::scheduling::Sched> {
        let sched = self.sched(tid);
        (sched.deadline_policy()
            && sched.dl.runtime > 0
            && matches!(sched.dl.wake, Wake::Waited | Wake::Set))
        .then_some(sched)
    }
    /// The wake-up of thread `tid` counted since `was` is taken to be none, as
    /// another task took what it was for: the thread has the deadline and runtime it
    /// slept with, less no CPU time, and a wake-up still to count. Whether
    /// that is so: not if its attributes have been set since.
    pub(crate) fn deadline_sleeps_on(&self, tid: u32, was: &crate::scheduling::Sched) -> bool {
        self.change_sched(tid, |sched| {
            let same = sched.dl.wake == Wake::Counted
                && (sched.policy, sched.dl_flags) == (was.policy, was.dl_flags)
                && (sched.runtime, sched.deadline, sched.period)
                    == (was.runtime, was.deadline, was.period);
            if same {
                (sched.dl.deadline, sched.dl.runtime) = (was.dl.deadline, was.dl.runtime);
                sched.dl.wake = was.dl.wake;
            }
            same
        })
    }
    /// Thread `tid`, a deadline task, has used `cpu` of CPU time: when its
    /// next period starts if it has no runtime left
    /// ([`crate::scheduling::Sched::dl_throttled_until`]).
    /// A wake-up still to be counted ([`Wake`]) is, as of `now`.
    pub(crate) fn deadline_throttle(
        &self,
        tid: u32,
        now: u64,
        cpu: u64,
        measured: bool,
    ) -> Option<u64> {
        let parts = self.parts_of(tid);
        let (until, left) = self.change_sched(tid, |sched| {
            sched.dl_settle(now, cpu, parts, measured);
            sched.dl_charge(cpu);
            let until = sched.dl_throttled_until();
            sched.dl.stopped = until.is_some();
            (until, !sched.deadline_policy())
        });
        // One that left the class has told by now with what: it is marked no
        // more, unless another change has come.
        if left && let Some(used) = self.last_thread_usage(tid) {
            self.change_sched(tid, |sched| {
                if !sched.deadline_policy() && !sched.dl_undecided() {
                    used.deadline
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
        until
    }
    /// Thread `tid`, which had stopped, throttled
    /// ([`crate::scheduling::Dl::stopped`]), goes on and counts its CPU time
    /// from `awake`: in its next period, which has come `now`
    /// ([`crate::scheduling::Sched::dl_replenish`]), or in none, as it was made
    /// other than a deadline task.
    pub(crate) fn deadline_goes_on(&self, tid: u32, now: Option<u64>, awake: u64) {
        self.change_sched(tid, |sched| {
            if let Some(now) = now {
                sched.dl_replenish(now);
            }
            sched.dl.stopped = false;
            sched.dl.cpu = sched.dl.cpu.max(awake);
        });
    }
    /// The runtime thread `tid` has left, if it is a deadline task with
    /// some: the CPU time until it is throttled.
    pub(crate) fn deadline_runtime_left(&self, tid: u32) -> Option<u64> {
        let sched = self.sched(tid);
        if !sched.deadline_policy() {
            return None;
        }
        u64::try_from(sched.dl.runtime)
            .ok()
            .filter(|&left| left > 0)
    }
    /// The nice value of thread `tid`, if it has one (a live thread, or the
    /// leader of an unreaped process).
    pub(crate) fn nice(&self, tid: u32) -> Option<i32> {
        self.tasks().get(tid)?.nice
    }
    /// Notes that thread `tid` was made at `at` nanoseconds of the
    /// monotonic clock, unless it was noted already.
    pub(crate) fn set_started(&self, tid: u32, at: u64) {
        self.tasks().entry(tid).started.get_or_insert(at);
    }
    /// When thread `tid` was made ([`Self::set_started`]), if it is a live
    /// thread or the leader of an unreaped process.
    pub(crate) fn started(&self, tid: u32) -> Option<u64> {
        self.tasks().get(tid)?.started
    }
    /// The NUMA memory policies ([`crate::mempolicy`]).
    pub(crate) fn numa(&self) -> &crate::mempolicy::Numa {
        &self.numa
    }
    /// The aio contexts of the address space ([`crate::aio`]).
    pub(crate) fn aio(&self) -> &crate::aio::Contexts {
        &self.aio
    }
    /// The futex hash of the address space ([`crate::futex_hash`]).
    pub(crate) fn futex_hash(&self) -> &crate::futex_hash::Slot {
        &self.futex_hash
    }
    /// The lowest CPU thread `tid`'s mask allows, which a thread without
    /// `rseq` reports it runs on (`getcpu`).
    pub(crate) fn lowest_cpu(&self, tid: u32) -> u32 {
        self.tasks()
            .get(tid)
            .and_then(|task| task.affinity.as_ref())
            .map_or(0, |set| {
                set.iter()
                    .enumerate()
                    .find(|(_, word)| **word != 0)
                    .map_or(0, |(index, word)| {
                        index * 64 + word.trailing_zeros() as usize
                    })
            }) as u32
    }
    /// The CPU mask of thread `tid`, if `sched_setaffinity` gave it one.
    pub(crate) fn affinity(&self, tid: u32) -> Option<Vec<u64>> {
        self.tasks().get(tid)?.affinity.clone()
    }
    /// `sched_setaffinity`'s new mask for thread `tid`: what the thread
    /// counts from now is its new lowest CPU's ([`crate::Usage::moved_to`]),
    /// though it looks the CPU up again only at its next account.
    pub(crate) fn set_affinity(&self, tid: u32, mask: Vec<u64>) {
        self.tasks().entry(tid).affinity = Some(mask);
        self.affinity_changes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(usage) = self.last_thread_usage(tid) {
            usage.moved_to(self.lowest_cpu(tid));
        }
    }
    /// Changes with every [`Self::set_affinity`].
    pub(crate) fn affinity_generation(&self) -> u64 {
        self.affinity_changes
            .load(std::sync::atomic::Ordering::SeqCst)
    }
    pub(crate) fn set_nice(&self, tid: u32, value: i32) {
        self.tasks().entry(tid).nice = Some(value);
    }
    /// `setpriority`'s change: only a thread that still has a value, so one
    /// that exited since it was found is not given one again.
    pub(crate) fn update_nice(&self, tid: u32, value: i32) {
        if let Some(nice) = self
            .tasks()
            .by_tid
            .get_mut(&tid)
            .and_then(|task| task.nice.as_mut())
        {
            *nice = value;
        }
    }
    /// The scheduling attributes of thread `tid`.
    pub(crate) fn sched(&self, tid: u32) -> crate::scheduling::Sched {
        self.tasks()
            .get(tid)
            .and_then(|task| task.sched)
            .unwrap_or_default()
    }
    pub(crate) fn set_sched(&self, tid: u32, value: crate::scheduling::Sched) {
        self.tasks().entry(tid).sched = Some(value);
    }
    /// Changes the scheduling attributes of thread `tid` with `change`,
    /// which no other change of them comes between.
    pub(crate) fn change_sched<T>(
        &self,
        tid: u32,
        change: impl FnOnce(&mut crate::scheduling::Sched) -> T,
    ) -> T {
        change(self.tasks().entry(tid).sched.get_or_insert_default())
    }
    /// The audit login user and session of thread `tid`.
    pub(crate) fn login(&self, tid: u32) -> Login {
        self.tasks()
            .get(tid)
            .and_then(|task| task.login)
            .unwrap_or_default()
    }
    pub(crate) fn set_login(&self, tid: u32, value: Login) {
        self.tasks().entry(tid).login = Some(value);
    }
    /// The inbox of thread `tid`, which tells whether it is blocked.
    pub(crate) fn inbox_of(&self, tid: u32) -> Option<Arc<SignalInbox>> {
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        members.get(&tid).cloned()
    }
    /// The bandwidth the group's deadline threads take, but `except`'s and
    /// those that ended, which count as ones that left.
    pub(crate) fn deadline_bandwidth(&self, except: Option<u32>) -> u64 {
        self.tasks()
            .by_tid
            .iter()
            .filter(|&(&tid, _)| Some(tid) != except)
            .filter_map(|(_, task)| task.sched.as_ref())
            .filter(|sched| !sched.ended)
            .map(crate::scheduling::Sched::bandwidth)
            .sum()
    }
    /// The nice values of every thread, for `PRIO_PGRP` and `PRIO_USER`.
    pub(crate) fn nices(&self) -> Vec<(u32, i32)> {
        self.tasks()
            .by_tid
            .iter()
            .filter_map(|(&tid, task)| Some((tid, task.nice?)))
            .collect()
    }
    /// Records what acting on thread `tid` looks at, when its credentials
    /// change or it starts.
    pub(crate) fn set_task_ids(&self, tid: u32, ids: TaskIds) {
        let old = self.tasks().entry(tid).ids.replace(ids);
        drop(old);
    }
    /// What acting on thread `tid` of process `pid` looks at: a thread no
    /// longer here counts as the leader, whose credentials a zombie keeps.
    pub(crate) fn task_ids(&self, pid: u32, tid: u32) -> TaskIds {
        let tasks = self.tasks();
        let ids = |tid| tasks.get(tid).and_then(|task| task.ids.as_ref());
        ids(tid).or_else(|| ids(pid)).cloned().unwrap_or_default()
    }
    /// Thread `tid`'s namespaces.
    pub(crate) fn namespaces(&self, tid: u32) -> Arc<crate::namespaces::Namespaces> {
        self.tasks()
            .get(tid)
            .and_then(|task| task.namespaces.as_ref())
            .and_then(Held::kept)
            .map_or_else(|| self.first_namespaces.clone(), Arc::clone)
    }
    /// The namespaces thread `tid` lives in, for another task to enter or
    /// to look at: none once its exit let go of them, and none for a thread
    /// that is no more, as Linux's task then has no `nsproxy`. The exit
    /// writes what it leaves ([`Self::leave_namespaces`]) before the thread
    /// stops being a member, and this reads in that order too, so a thread
    /// that is still a member afterwards had not been removed when its
    /// record was read: it lived in what was read, or had left already.
    pub(crate) fn held_namespaces(&self, tid: u32) -> Option<Arc<crate::namespaces::Namespaces>> {
        let held = match self
            .tasks()
            .get(tid)
            .and_then(|task| task.namespaces.as_ref())
        {
            Some(Held::Left(_)) => return None,
            Some(Held::Whole(all)) => all.clone(),
            None => self.first_namespaces.clone(),
        };
        self.has_member(tid).then_some(held)
    }
    /// Thread `tid`, which ends, lets go of its namespaces but its PID and
    /// user ones ([`crate::namespaces::Namespaces::of_ended`]).
    pub(crate) fn leave_namespaces(&self, tid: u32) {
        let mut tasks = self.tasks();
        let own = &mut tasks.entry(tid).namespaces;
        let left = own
            .as_ref()
            .and_then(Held::kept)
            .map(|all| Arc::new(all.of_ended(&self.first_namespaces)));
        let old = own.replace(Held::Left(left));
        drop(tasks);
        drop(old);
    }
    pub(crate) fn set_namespaces(&self, tid: u32, namespaces: crate::namespaces::Namespaces) {
        let old = self
            .tasks()
            .entry(tid)
            .namespaces
            .replace(Held::Whole(Arc::new(namespaces)));
        drop(old);
    }
    /// After exec, thread `pid` is all there is, with `namespaces`.
    pub(crate) fn reset_namespaces(&self, pid: u32, namespaces: crate::namespaces::Namespaces) {
        let mut tasks = self.tasks();
        let mut old = tasks.take_others(pid, |task| task.namespaces.take());
        old.extend(
            tasks
                .entry(pid)
                .namespaces
                .replace(Held::Whole(Arc::new(namespaces))),
        );
        drop(tasks);
        drop(old);
    }
    /// `LANDLOCK_RESTRICT_SELF_TSYNC` of thread `tid`: every thread takes
    /// `domain`, which is what acting on them looks at from now on, in new
    /// credentials. Returns the number the caller, which takes it itself,
    /// records as taken.
    pub(crate) fn sync_landlock(&self, tid: u32, domain: &crate::landlock::Landlock) -> u64 {
        let mut sync = self
            .landlock_sync
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *sync = domain.clone();
        // Every thread commits new credentials before the call returns, as
        // Linux's task works do: a thread that shared the caller's takes the
        // caller's new ones, and any other a copy of its own.
        let mut tasks = self.tasks();
        let callers = tasks
            .by_tid
            .get(&tid)
            .and_then(|task| task.keyrings.clone());
        let new = callers.as_ref().map(crate::keys::Keyrings::own);
        let mut old = Vec::new();
        for (&each, task) in &mut tasks.by_tid {
            if let Some(ids) = task.ids.as_mut() {
                ids.landlock = domain.clone();
            }
            let shared = each == tid
                || callers
                    .as_ref()
                    .zip(task.keyrings.as_ref())
                    .is_some_and(|(callers, its)| callers.same(its));
            let next = match (&new, &task.keyrings) {
                (Some(new), Some(_)) if shared => Some(new.clone()),
                (_, its) => its.as_ref().map(crate::keys::Keyrings::own),
            };
            old.extend(next.and_then(|next| task.keyrings.replace(next)));
        }
        drop(tasks);
        drop(callers);
        drop(old);
        self.landlock_syncs.fetch_add(1, Ordering::SeqCst) + 1
    }
    /// A TSYNC (seccomp's or Landlock's) of a thread with
    /// PR_SET_NO_NEW_PRIVS gives it to every other thread of the group, as
    /// Linux's `seccomp_sync_threads` and Landlock's task works set it.
    pub(crate) fn sync_no_new_privs(&self) {
        self.no_new_privs.store(true, Ordering::SeqCst);
    }
    /// Whether a TSYNC gave every thread PR_SET_NO_NEW_PRIVS: a thread takes
    /// it as it enters the kernel, and `/proc` shows it of each thread at
    /// once. A thread made since has it from its maker, which had it.
    pub(crate) fn no_new_privs(&self) -> bool {
        self.no_new_privs.load(Ordering::SeqCst)
    }
    /// A thread entering the kernel takes the domain of a
    /// `LANDLOCK_RESTRICT_SELF_TSYNC` it has not taken yet, as Linux's task
    /// work does before it returns to the thread.
    pub(crate) fn take_landlock(&self, credentials: &mut crate::credentials::Credentials) {
        let syncs = self.landlock_syncs.load(Ordering::SeqCst);
        if syncs != credentials.landlock_sync {
            let sync = self
                .landlock_sync
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            credentials.landlock = sync.clone();
            credentials.landlock_sync = self.landlock_syncs.load(Ordering::SeqCst);
        }
    }
    /// The seccomp state of every thread, locked while a seccomp operation
    /// reads or changes it.
    pub(crate) fn seccomp_threads(&self) -> std::sync::MutexGuard<'_, crate::seccomp::Threads> {
        self.seccomp.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Records the count of `SECCOMP_FILTER_FLAG_TSYNC` operations, which
    /// every other thread then takes the state of.
    pub(crate) fn seccomp_synced(&self, syncs: u64) {
        self.seccomp_syncs.store(syncs, Ordering::SeqCst);
    }
    /// A thread entering the kernel takes the seccomp state a
    /// `SECCOMP_FILTER_FLAG_TSYNC` gave it, as Linux's threads see it on
    /// their next call.
    pub(crate) fn take_seccomp(&self, tid: u32, state: &mut ThreadState) {
        if self.seccomp_syncs.load(Ordering::SeqCst) != state.seccomp_sync {
            Self::refresh_seccomp(&self.seccomp_threads(), tid, state);
        }
    }
    /// [`Self::take_seccomp`], with the states locked.
    pub(crate) fn refresh_seccomp(
        threads: &crate::seccomp::Threads,
        tid: u32,
        state: &mut ThreadState,
    ) {
        if state.seccomp_sync != threads.syncs {
            if let Some(own) = threads.get(tid) {
                state.seccomp = own.clone();
            }
            state.seccomp_sync = threads.syncs;
        }
    }
    /// The seccomp state a new thread `child` of thread `parent` starts
    /// with: its creator's as it is now, recorded for both.
    pub(crate) fn seccomp_for_thread(
        &self,
        parent: u32,
        own: &crate::seccomp::Seccomp,
        child: u32,
    ) -> (crate::seccomp::Seccomp, u64) {
        let mut threads = self.seccomp_threads();
        let state = threads.get(parent).cloned().unwrap_or_else(|| own.clone());
        threads.insert(parent, state.clone());
        threads.insert(child, state.clone());
        (state, threads.syncs)
    }
    /// After exec, thread `pid`, with `state`, is all there is.
    pub(crate) fn reset_seccomp(&self, pid: u32, state: &crate::seccomp::Seccomp) {
        let mut threads = self.seccomp_threads();
        threads.clear();
        if state.mode != 0 {
            threads.insert(pid, state.clone());
        }
    }
    /// Thread `tid` has ended, and no `SECCOMP_FILTER_FLAG_TSYNC` waits for
    /// it.
    pub(crate) fn forget_seccomp(&self, tid: u32) {
        self.seccomp_threads().remove(tid);
    }
    /// Thread `tid`'s seccomp state, or `own` when the group has not
    /// recorded it.
    pub(crate) fn seccomp_of_state(
        &self,
        tid: u32,
        own: &crate::seccomp::Seccomp,
    ) -> crate::seccomp::Seccomp {
        self.seccomp_threads()
            .get(tid)
            .cloned()
            .unwrap_or_else(|| own.clone())
    }
    /// Thread `tid` of process `pid` is gone: its record goes, but for what
    /// the leader's zombie keeps (what acting on it looks at, its keyrings,
    /// its namespaces and what it showed) and, with `nice_stays`, its nice
    /// value, start, scheduling attributes, CPU mask, login and I/O counts
    /// too. Its I/O counts that go join the process's, as `__exit_signal`
    /// adds them, and it leaves its seccomp state.
    fn forget_thread(&self, pid: u32, tid: u32, nice_stays: bool) {
        let mut tasks = self.tasks();
        if !nice_stays {
            tasks.take(tid, |task| {
                task.nice = None;
                task.started = None;
                task.sched = None;
                // Not for a thread that takes its TID again.
                task.affinity = None;
                task.login = None;
                // A rename it did not live to take.
                task.rename = None;
                None::<()>
            });
            if let Some(counts) = tasks.take(tid, |task| task.io.take()) {
                tasks.gone_io.add(counts);
            }
        }
        let (ids, keyrings, namespaces) = if tid == pid {
            (None, None, None)
        } else {
            (
                tasks.take(tid, |task| task.ids.take()),
                tasks.take(tid, |task| task.keyrings.take()),
                tasks.take(tid, |task| task.namespaces.take()),
            )
        };
        drop(tasks);
        drop(ids);
        drop(keyrings);
        // Its number goes with it; the leader's waits for the process.
        if let Some(namespaces) = namespaces.as_ref().and_then(Held::kept) {
            namespaces.pid.leave(tid);
        }
        self.forget_seccomp(tid);
        if tid != pid {
            let public = self.tasks().take(tid, |task| task.public.take());
            drop(public);
        }
    }
    /// Thread `tid`'s keyrings.
    pub(crate) fn keyrings(&self, tid: u32) -> crate::keys::Keyrings {
        self.tasks()
            .get(tid)
            .and_then(|task| task.keyrings.clone())
            .unwrap_or_default()
    }
    pub(crate) fn set_keyrings(&self, tid: u32, keyrings: crate::keys::Keyrings) {
        let old = self.tasks().entry(tid).keyrings.replace(keyrings);
        drop(old);
    }
    /// Thread `tid` changed its credentials (`commit_creds`): its keyrings
    /// are no longer the ones it shared.
    pub(crate) fn own_keyrings(&self, tid: u32) {
        let mut tasks = self.tasks();
        // A thread with no record has no keyrings to copy; make none.
        let old = tasks.by_tid.get_mut(&tid).and_then(|task| {
            let own = task.keyrings.as_ref().map(crate::keys::Keyrings::own)?;
            task.keyrings.replace(own)
        });
        drop(tasks);
        drop(old);
    }
    /// The thread and keyrings of a group of one thread.
    pub(crate) fn only_keyrings(&self) -> Option<(u32, crate::keys::Keyrings)> {
        let tid = {
            let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
            let mut tids = members.keys();
            match (tids.next(), tids.next()) {
                (Some(&tid), None) => tid,
                _ => return None,
            }
        };
        Some((tid, self.keyrings(tid)))
    }
    /// After exec, thread `pid`, with `keyrings`, is all there is.
    pub(crate) fn reset_keyrings(&self, pid: u32, keyrings: crate::keys::Keyrings) {
        let old = self
            .tasks()
            .take_others(u32::MAX, |task| task.keyrings.take());
        self.set_keyrings(pid, keyrings);
        drop(old);
    }
    /// After exec, thread `pid` is all there is.
    pub(crate) fn reset_task_ids(&self, pid: u32, ids: TaskIds) {
        let mut tasks = self.tasks();
        let mut old = tasks.take_others(pid, |task| task.ids.take());
        old.extend(tasks.entry(pid).ids.replace(ids));
        drop(tasks);
        drop(old);
    }
    /// Counts `io` for thread `tid`.
    pub(crate) fn account_io(&self, tid: u32, io: crate::io_accounting::Io) {
        self.tasks().entry(tid).io.get_or_insert_default().add(io);
    }
    /// The counts of thread `tid`, or with `None` of the whole process: its
    /// threads' and those of the threads and reaped children that are gone,
    /// as Linux's `do_io_accounting` sums them.
    pub(crate) fn io(&self, tid: Option<u32>) -> crate::io_accounting::Io {
        let tasks = self.tasks();
        match tid {
            Some(tid) => tasks.get(tid).and_then(|task| task.io).unwrap_or_default(),
            None => tasks.by_tid.values().filter_map(|task| task.io).fold(
                tasks.gone_io,
                |mut sum, counts| {
                    sum.add(counts);
                    sum
                },
            ),
        }
    }
    /// Adds counts that are the process's and no thread's of it: a reaped
    /// child's, as `wait_task_zombie` adds them to its parent's, or those of
    /// an io_uring request that a worker runs on Linux.
    pub(crate) fn others_io(&self, child: crate::io_accounting::Io) {
        self.tasks().gone_io.add(child);
    }
    /// Keeps `pages`, the peak resident size of an address space it is
    /// done with, as Linux's `setmax_mm_hiwater_rss` into `signal->maxrss`
    /// at `execve` and at the group's exit.
    pub(crate) fn keep_peak(&self, pages: u64) {
        self.peak.fetch_max(pages, Ordering::Relaxed);
    }
    /// The peak resident pages `getrusage(RUSAGE_SELF)` gives: the kept
    /// one, or `live`'s, the address space it runs in, if larger.
    pub(crate) fn peak(&self, live: u64) -> u64 {
        self.peak.load(Ordering::Relaxed).max(live)
    }
    /// The largest peak of its reaped children (`RUSAGE_CHILDREN`).
    pub(crate) fn children_peak(&self) -> u64 {
        self.children_peak.load(Ordering::Relaxed)
    }
    /// What a wait reports of it (Linux's `getrusage(RUSAGE_BOTH)`): its
    /// kept peak, its children's and, while a thread still runs, its address
    /// space's.
    pub(crate) fn waited_peak(&self) -> u64 {
        // The views are read once the lock is let go of, as no other
        // record's is needed for them.
        let views: Vec<_> = self
            .tasks()
            .by_tid
            .values()
            .filter_map(|task| task.public.as_ref()?.memory.clone())
            .collect();
        let live = views
            .iter()
            .filter_map(paludarium_mmu::MemoryView::resident_pages)
            .map(|(peak, _)| peak)
            .max()
            .unwrap_or(0);
        self.peak(live).max(self.children_peak())
    }
    /// The process's faults (`RUSAGE_SELF`): the sum of its threads'
    /// latest accounts, live or not, from before an `execve` too.
    pub(crate) fn process_faults(&self) -> crate::Faults {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, used)| used.fault_counts())
            .fold(crate::Faults::default(), crate::Faults::plus)
    }
    /// The faults of thread `tid` as of its latest account, live or not
    /// (Linux's `task->min_flt` and `maj_flt`), none before its first.
    pub(crate) fn thread_faults(&self, tid: u32) -> crate::Faults {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(owner, _)| *owner == tid)
            .map_or_else(crate::Faults::default, |(_, used)| used.fault_counts())
    }
    /// The account of thread `tid`, its latest, live or not: where its
    /// faults count.
    pub(crate) fn usage_of(&self, tid: u32) -> Option<Arc<crate::Usage>> {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(owner, _)| *owner == tid)
            .map(|(_, used)| Arc::clone(used))
    }
    /// The faults of its reaped children and theirs (`RUSAGE_CHILDREN`).
    pub(crate) fn children_faults(&self) -> crate::Faults {
        crate::Faults {
            minor: self.children_faults.load(Ordering::Relaxed),
            major: self.children_major_faults.load(Ordering::Relaxed),
        }
    }
    /// What a wait reports of its faults (`RUSAGE_BOTH`): its own and its
    /// reaped children's.
    pub(crate) fn waited_faults(&self) -> crate::Faults {
        self.process_faults().plus(self.children_faults())
    }
    /// Takes a reaped child's faults, its own and its children's
    /// (`wait_task_zombie`'s `cmin_flt` and `cmaj_flt`).
    pub(crate) fn reaped_faults(&self, faults: crate::Faults) {
        self.children_faults
            .fetch_add(faults.minor, Ordering::Relaxed);
        self.children_major_faults
            .fetch_add(faults.major, Ordering::Relaxed);
    }
    /// The process's voluntary context switches (`RUSAGE_SELF`): the sum of
    /// its threads' latest accounts, live or not, as Linux adds the live
    /// threads' `nvcsw` to `signal->nvcsw`.
    pub(crate) fn process_switches(&self) -> u64 {
        self.cpu
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, used)| used.switches.load(Ordering::SeqCst))
            .fold(0u64, u64::saturating_add)
    }
    /// The voluntary context switches of its reaped children and theirs
    /// (`RUSAGE_CHILDREN`).
    pub(crate) fn children_switches(&self) -> u64 {
        self.children_switches.load(Ordering::Relaxed)
    }
    /// What a wait reports of its voluntary context switches
    /// (`RUSAGE_BOTH`): its own and its reaped children's.
    pub(crate) fn waited_switches(&self) -> u64 {
        self.process_switches()
            .saturating_add(self.children_switches())
    }
    /// Takes a reaped child's voluntary context switches, its own and its
    /// children's (`wait_task_zombie`'s `cnvcsw`).
    pub(crate) fn reaped_switches(&self, switches: u64) {
        self.children_switches
            .fetch_add(switches, Ordering::Relaxed);
    }
    /// The CPU time of its reaped children and theirs, `cpu` in all, and
    /// their system time (`RUSAGE_CHILDREN`).
    pub(crate) fn children_times(&self, cpu: u64) -> crate::CpuTime {
        crate::CpuTime {
            total: cpu,
            system: self.children_system.load(Ordering::Relaxed).min(cpu),
        }
    }
    /// What a wait reports of its CPU time (`RUSAGE_BOTH`): its own and its
    /// reaped children's, `children` in all.
    pub(crate) fn waited_times(&self, children: u64) -> crate::CpuTime {
        self.process_times().plus(self.children_times(children))
    }
    /// Takes a reaped child's system time, its own and its children's
    /// (`wait_task_zombie`'s `cstime`).
    pub(crate) fn reaped_system(&self, system: u64) {
        self.children_system.fetch_add(system, Ordering::Relaxed);
    }
    /// Takes a reaped child's peak, its own or its children's
    /// (`wait_task_zombie`'s `cmaxrss`).
    pub(crate) fn reaped_peak(&self, pages: u64) {
        self.children_peak.fetch_max(pages, Ordering::Relaxed);
    }
    /// Publishes what thread `tid` shows in `/proc`.
    pub(crate) fn publish(&self, tid: u32, thread: PublicThread) {
        let old = self.tasks().entry(tid).public.replace(thread);
        drop(old);
    }
    /// Renames thread `tid` to `name`, as `/proc` shows it at once and the
    /// thread takes at its next system call or checkpoint ([`Self::take_rename`]).
    /// A thread that is gone is not renamed.
    pub(crate) fn rename(&self, tid: u32, name: [u8; 16]) {
        let mut tasks = self.tasks();
        let Some(task) = tasks.by_tid.get_mut(&tid) else {
            return;
        };
        let Some(record) = task.public.as_mut() else {
            return;
        };
        record.name = name;
        task.rename = Some(name);
    }
    /// The name a write to `comm` gave thread `tid` since it last looked.
    pub(crate) fn take_rename(&self, tid: u32) -> Option<[u8; 16]> {
        self.tasks().take(tid, |task| task.rename.take())
    }
    /// How many descriptors thread `tid` has open: 0 for one that ended, as
    /// a leader may before the other threads.
    pub(crate) fn open_descriptors(&self, tid: u32) -> u64 {
        self.files(tid).map_or(0, |files| files.open_count() as u64)
    }
    /// The files of thread `tid`, none of one that ended.
    pub(crate) fn files(&self, tid: u32) -> Option<crate::files::FilesView> {
        let member = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&tid);
        self.tasks()
            .get(tid)
            .filter(|_| member)
            .and_then(|task| Some(task.public.as_ref()?.files.clone()))
    }
    /// The table of the descriptors of thread `tid` and its number, none of
    /// one that ended.
    pub(crate) fn descriptor_table(&self, tid: u32) -> Option<crate::files::FdTable> {
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let member = members.contains_key(&tid);
        drop(members);
        let tasks = self.tasks();
        let task = tasks.get(tid).filter(|_| member)?;
        task.public.as_ref()?.files.fd_table()
    }
    /// What thread `tid` last published, if it is here.
    pub(crate) fn public(&self, tid: u32) -> Option<PublicThread> {
        self.tasks().get(tid)?.public.clone()
    }
    /// The memory thread `tid` last published, if it has published itself.
    pub(crate) fn public_memory(&self, tid: u32) -> Option<Option<paludarium_mmu::MemoryView>> {
        let tasks = self.tasks();
        Some(tasks.get(tid)?.public.as_ref()?.memory.clone())
    }
    /// The registers of live thread `tid`'s last entry into the kernel.
    pub(crate) fn kernel_entry(&self, tid: u32) -> Option<crate::inbox::KernelEntry> {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
            .map(|inbox| inbox.entry())
    }
    /// The live threads, in order, and whether each is blocked in a wait.
    pub(crate) fn threads(&self) -> Vec<(u32, bool)> {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(&tid, inbox)| (tid, inbox.blocked()))
            .collect()
    }
    /// Whether thread `tid` is in a wait Linux's task sleeps
    /// `TASK_KILLABLE` in ([`crate::targets::Tif::sleep_uninterruptible`]).
    pub(crate) fn sleeps_uninterruptible(&self, tid: u32) -> bool {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
            .is_some_and(|inbox| inbox.tif().uninterruptible())
    }
    /// Whether, and to whom, the process is dumpable (`get_dumpable`), for
    /// whoever asks from outside it: the value of the address space it runs
    /// in, as its threads last published it; as a process is at first while
    /// none has shown its memory.
    pub(crate) fn dumpable(&self) -> crate::processes::Dumpable {
        self.tasks()
            .by_tid
            .values()
            .find_map(|task| task.public.as_ref()?.memory.as_ref())
            .map(|view| crate::processes::Dumpable::read(view.dumpable()))
            .unwrap_or_default()
    }
    /// Whether a thread of this group runs in `space`, as it last published.
    pub(crate) fn uses_memory(&self, space: &paludarium_mmu::AddressSpace) -> bool {
        self.tasks().by_tid.values().any(|task| {
            task.public
                .as_ref()
                .and_then(|thread| thread.memory.as_ref())
                .is_some_and(|view| view.is_of(space))
        })
    }
    /// Whether another process shares these signal dispositions
    /// (`CLONE_SIGHAND`), as Linux's `sighand->count` above one.
    pub(crate) fn shares_actions(&self) -> bool {
        Arc::strong_count(&self.actions.lock().unwrap_or_else(PoisonError::into_inner)) > 1
    }
    /// Whether thread `tid` is a member that has not begun to exit
    /// ([`Self::begin_exit`]), as a priority-inheritance futex's owner must
    /// be: Linux has one that is exiting waited for, and then finds it gone.
    pub(crate) fn lives(&self, tid: u32) -> bool {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
            .is_some_and(|inbox| !inbox.exits())
    }
    pub(crate) fn has_member(&self, tid: u32) -> bool {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&tid)
    }
    pub fn status(&self) -> Option<ExitStatus> {
        *self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The wait status of the leader's own `exit`, 0 while it has none.
    pub(crate) fn leader_exit(&self) -> i32 {
        self.leader_exit.load(Ordering::SeqCst)
    }
    pub fn active_threads(&self) -> usize {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
    /// The program's name, which its file's renames and removal change.
    pub(crate) fn program(&self) -> crate::program_name::ProgramName {
        self.executable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// Keeps the denial of writes to the program's file, giving back the
    /// one of the program before.
    pub(crate) fn set_exe_file(&self, denied: Option<Arc<crate::page_cache::WriteAccess>>) {
        *self.exe_file.lock().unwrap_or_else(PoisonError::into_inner) = denied;
    }
    /// The last thread's exit ends the process's use of its program
    /// (`exit_mm`, before `exit_notify`): its file may be written again,
    /// and its name keeps the file no longer, so that a removed program
    /// ends (`IN_DELETE_SELF`) before a parent's wait does. No reader sees
    /// the name a zombie keeps.
    /// The last thread has left: no thread runs the program any more
    /// ([`Self::release_program`]), and no process uses the address space's
    /// aio contexts (`exit_aio`).
    fn last_thread_left(&self) {
        // `exit_itimers`: its timers count no more, unless a signal of theirs
        // is still pending.
        self.timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.release_program();
        self.aio.release();
    }
    pub(crate) fn release_program(&self) {
        self.set_exe_file(None);
        let held = {
            let mut name = self
                .executable
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let fixed = crate::program_name::ProgramName::fixed(name.get());
            std::mem::replace(&mut *name, fixed)
        };
        // Its end is told outside the lock.
        drop(held);
    }
    pub(crate) fn set_executable(&self, name: crate::program_name::ProgramName) {
        *self
            .executable
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = name;
    }
    /// The program's path, as `/proc/<pid>/exe` reads it now: marked
    /// ` (deleted)` once nothing links its file.
    pub(crate) fn executable(&self) -> Vec<u8> {
        self.executable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get()
    }
    pub(crate) fn set_start_stack(&self, stack: u64) {
        self.start_stack.store(stack, Ordering::SeqCst);
    }
    pub(crate) fn start_stack(&self) -> u64 {
        self.start_stack.load(Ordering::SeqCst)
    }
    /// Records the stack, the auxiliary vector and the code range of the
    /// program an exec loaded.
    pub(crate) fn set_program(&self, image: &paludarium_loader::LoadedImage) {
        self.set_start_stack(image.initial_stack_pointer.0);
        *self.auxv.lock().unwrap_or_else(PoisonError::into_inner) = image
            .auxv
            .iter()
            .flat_map(|&(kind, value)| [kind.to_le_bytes(), value.to_le_bytes()])
            .flatten()
            .collect();
        *self.code.lock().unwrap_or_else(PoisonError::into_inner) = image.code;
        *self.data.lock().unwrap_or_else(PoisonError::into_inner) = image.data;
    }
    pub(crate) fn code(&self) -> (u64, u64) {
        *self.code.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(crate) fn data(&self) -> (u64, u64) {
        *self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(crate) fn auxv(&self) -> Vec<u8> {
        self.auxv
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// Whether a core dump is under way ([`Self::begin_core`]).
    pub(crate) fn dumping_core(&self) -> bool {
        self.core
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
    /// Whether the process ends with a core that has a file, written yet or
    /// not: its exit code has 0x80, which each of its threads gives.
    pub(crate) fn leaves_core(&self) -> bool {
        self.dumps.load(Ordering::SeqCst)
    }
    /// Ends the process by the signal of `dump`, unless it is ending already,
    /// and starts its core dump; whether it did. From here no other signal
    /// ends it, and [`Self::open_core`] must follow.
    pub(crate) fn begin_core(&self, dump: crate::coredump::Dump) -> bool {
        let mut core = self.core.lock().unwrap_or_else(PoisonError::into_inner);
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        if status.is_some() {
            return false;
        }
        *status = Some(ExitStatus::Signaled(dump.signal));
        self.opens_core.store(true, Ordering::SeqCst);
        *core = Some(dump);
        true
    }
    /// Gives the dump begun its file, or none if none could be made. It is
    /// made with no lock held, as its path may lead through `/proc`, which
    /// asks about the dump.
    pub(crate) fn open_core(&self, file: Option<crate::coredump::File>) {
        let mut core = self.core.lock().unwrap_or_else(PoisonError::into_inner);
        let _status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        self.dumps.store(file.is_some(), Ordering::SeqCst);
        if let Some(dump) = core.as_mut() {
            dump.file = file;
        }
        self.opens_core.store(false, Ordering::SeqCst);
    }
    /// How the process ends, if it does, and what its core adds to that, as
    /// they are at one moment.
    pub(crate) fn ending(&self) -> Option<(ExitStatus, Core)> {
        let status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        let core = if self.opens_core.load(Ordering::SeqCst) {
            Core::Opens
        } else if self.leaves_core() {
            Core::Left
        } else {
            Core::None
        };
        status.map(|status| (status, core))
    }
    pub fn stop(&self, status: ExitStatus) {
        let mut current = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        if current.is_none() {
            *current = Some(status);
        }
        for inbox in self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            inbox.interrupt();
        }
    }
    /// `tkill` of thread `tid` from a thread of this process, `sender` as
    /// their PID namespace numbers the process. The init of a nested one
    /// drops what it would from any thread of the namespace.
    pub(crate) fn send(&self, tid: u32, number: i32, sender: u32, uid: u32) -> Result<(), Errno> {
        let inbox = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
            .cloned()
            .ok_or(Errno(3))?;
        let sending = self.sending();
        if number == 0
            || inbox.left()
            || self.drops_as_init(number, false, Sent::Thread(tid))
            || !self.prepare(&sending, number, Sent::Thread(tid))
        {
            return Ok(());
        }
        // Made only now: it is stamped as it is made, after `prepare`.
        let mut signal = signals::PendingSignal {
            sender: Some(sender),
            sender_uid: Some(uid),
            ..signals::PendingSignal::thread(number, -6)
        };
        let fate = self.end_at_send(&sending, &mut signal, Sent::Thread(tid), true)?;
        self.queue_sent(&sending, number, fate, || inbox.send_pending(signal))
    }
    pub(crate) fn set_process_inbox(&self, inbox: Arc<SignalInbox>) {
        inbox.join(Arc::clone(&self.targets));
        *self
            .process_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = inbox;
    }
    pub(crate) fn is_stopped(&self) -> bool {
        self.stops.stopped()
    }
    /// Whether this process ignores SIGCHLD and whether it set
    /// SA_NOCLDWAIT, which decide if an exiting child is reaped at once.
    pub(crate) fn child_exit_disposition(&self) -> (bool, bool) {
        self.shared_actions()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&signals::SIGCHLD)
            .map_or((false, false), |action| {
                (
                    action.handler == signals::SIG_IGN,
                    action.flags & signals::SA_NOCLDWAIT != 0,
                )
            })
    }
    /// Whether a child's stop or continue sends this process SIGCHLD: not
    /// when it ignores SIGCHLD or set SA_NOCLDSTOP, as in Linux's
    /// `do_notify_parent_cldstop`.
    pub(crate) fn wants_stop_notices(&self) -> bool {
        self.shared_actions()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&signals::SIGCHLD)
            .is_none_or(|action| {
                action.handler != signals::SIG_IGN && action.flags & signals::SA_NOCLDSTOP == 0
            })
    }
    /// Starts a group stop; false when the group was already stopped.
    pub(crate) fn job_stop(&self) -> bool {
        self.stops.start()
    }
    /// How many group stops have started so far.
    pub(crate) fn stops(&self) -> u64 {
        self.stops.number()
    }
    /// Counts one more traced thread, or one fewer.
    pub(crate) fn set_traced(&self, traced: bool) {
        if traced {
            self.traced.fetch_add(1, Ordering::SeqCst);
        } else {
            self.traced.fetch_sub(1, Ordering::SeqCst);
        }
    }
    /// Whether any of its threads is traced.
    pub(crate) fn traced(&self) -> bool {
        self.traced.load(Ordering::SeqCst) != 0
    }
    /// Records the signal of the group stop that starts.
    pub(crate) fn set_stop_signal(&self, signal: i32) {
        self.stop_signal.store(signal, Ordering::SeqCst);
    }
    /// The signal of the last group stop.
    pub(crate) fn stop_signal(&self) -> i32 {
        self.stop_signal.load(Ordering::SeqCst)
    }
    /// Wakes thread `tid` from a wait, as Linux's `signal_wake_up` does
    /// for a ptrace trap: a call it waits in ends to run again, but for a
    /// `poll` or a `select` that finds a file ready then.
    pub(crate) fn interrupt_thread(&self, tid: u32) {
        if let Some(inbox) = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tid)
        {
            inbox.interrupt();
        }
    }
    /// Whether a SIGCONT took signal `number`, sent at generation `born`,
    /// away since ([`Self::flush`]).
    pub(crate) fn discarded_since(&self, number: i32, born: u64) -> bool {
        self.discards.discarded_since(number, born)
    }
    pub(crate) fn job_continue(&self) {
        self.stops.end();
    }
    /// Discards the pending instances of signal `number` in the process and
    /// in every thread of it, as `sigaction` does when it makes the signal
    /// ignored (Linux's `flush_sigqueue_mask`). Threads drop the ones they
    /// already took in when they next take in signals or queue one
    /// themselves; `local`, the caller's, drops them now.
    ///
    /// A periodic timer's signal taken away is kept aside, as Linux's
    /// `sigqueue_free_ignored` does ([`crate::timers::Timers::set_aside`]);
    /// one another thread has taken in already is handed over as that
    /// thread catches up ([`signals::Discards::apply`]).
    pub(crate) fn discard_pending(&self, number: i32, local: &mut ThreadState) {
        let mut timers: Vec<signals::TimerSignal> = local
            .pending
            .iter()
            .filter(|signal| signal.number == number)
            .filter_map(|signal| signal.timer)
            .collect();
        self.discards.mark(number);
        self.discards.apply(local);
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.pending.retain(|signal| {
            let purged = signal.number == number;
            if purged && let Some(timer) = signal.timer {
                timers.push(timer);
            }
            !purged
        });
        timers.extend(
            self.process_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .purge(number),
        );
        for inbox in self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            timers.extend(inbox.purge(number));
        }
        let mut table = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        for timer in timers {
            table.set_aside(timer, number);
        }
    }
    /// Drops what `local` holds of signals discarded since they were sent.
    pub(crate) fn apply_discards(&self, local: &mut ThreadState) {
        self.discards.apply(local);
        self.settle_handed();
    }
    /// How many signals have been sent to the process inbox so far
    /// ([`SignalInbox::notices`]). A wait reads it before its own inbox
    /// clears its wake: a send wholly before the read set a wake the drain
    /// clears, and one after it, which can wake the wait even when the drain
    /// before the wait takes the signal in, shows in a later count.
    pub(crate) fn process_notices(&self) -> u64 {
        self.process_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .notices()
    }
    /// Takes in the process's signals, if this thread is to look at them
    /// ([`crate::targets`]); whether a signal has been sent to the process
    /// inbox since this thread last did, which is what woke a thread its own
    /// inbox has nothing for.
    pub(crate) fn drain_process(&self, local: &mut ThreadState) -> bool {
        self.settle_mask(local);
        let take = local.seat.take_look();
        local.looked |= take;
        self.see_process(local, take)
    }
    /// The thread of `inbox`, `tid`, sleeps in a wait that takes no signal in
    /// and that only a fatal one ends, until what is returned goes. It may be
    /// to look as its call's mask opened some or a stop ended, and with none
    /// pending it is one a signal can choose
    /// ([`crate::targets::Targets::sleep_killable`]).
    pub(crate) fn sleep_killable(&self, inbox: &SignalInbox, tid: u32) -> crate::targets::Killable {
        let tif = inbox.tif();
        self.targets.sleep_killable(tif, || {
            (self.shared_pending() | self.own_pending(tid)) & !tif.blocked() == 0
        })
    }
    /// [`Self::drain_process`] of a thread that takes none of them, as in a
    /// wait only a fatal signal ends, or a ptrace stop.
    pub(crate) fn pass_process(&self, local: &mut ThreadState) -> bool {
        self.see_process(local, false)
    }
    /// Takes in those it may, whether it was to look or not, as `get_signal`
    /// does for a thread with a signal of its own.
    pub(crate) fn take_process(&self, local: &mut ThreadState) {
        self.settle_mask(local);
        if !matches!(local.seat, crate::targets::Seat::Copy) {
            local.seat.take_look();
            self.see_process(local, true);
        }
    }
    fn see_process(&self, local: &mut ThreadState, take: bool) -> bool {
        // The actions are the process's, as Linux's sighand_struct is: a
        // thread that has waited since another one set a handler would
        // otherwise take a signal in as ignored and wait on past it.
        for (&number, &action) in self
            .shared_actions()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            local.signal_actions.insert(number, action);
        }
        self.discards.apply(local);
        self.settle_handed();
        let inbox = self.inbox_of_process();
        // Counted before they are moved: one sent between shows later.
        let notices = inbox.notices();
        let sent = notices != local.process_notices;
        local.process_notices = notices;
        if take || sent {
            let mut pending = self
                .process_pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inbox.drain_process(&mut pending);
            self.publish_process(&pending);
            if pending.pending.iter().any(|s| s.number == 18) {
                self.stops.end();
            }
            if take && !pending.pending.is_empty() {
                pending.signal_mask = local.signal_mask;
                pending.signal_actions = local.signal_actions.clone();
                while let Some(index) = signals::next_pending(&pending, false) {
                    let s = pending.pending.remove(index);
                    signals::queue(local, s);
                }
            }
        }
        local.stopped = self.stops.stopped();
        sent
    }
    /// Takes the lowest process-directed signal in `set`, even a blocked one
    /// that [`Self::drain_process`] leaves for another thread
    /// (`rt_sigtimedwait`), dropping a timer's signal of an earlier setting
    /// on the way ([`Self::delivers`]).
    pub(crate) fn take_process_signal(&self, set: u64) -> Option<signals::PendingSignal> {
        loop {
            let signal = {
                let mut pending = self
                    .process_pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                self.process_inbox
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .drain_process(&mut pending);
                self.publish_process(&pending);
                let index = signals::lowest_in(&pending.pending, set)?;
                pending.pending.remove(index)
            };
            if self.delivers(&signal) {
                return Some(signal);
            }
        }
    }
    /// Takes the lowest of `local`'s own pending signals in `set`, dropping
    /// a timer's signal of an earlier setting on the way, as
    /// `rt_sigtimedwait` and a signal file's read take them.
    pub(crate) fn take_own(
        &self,
        local: &mut ThreadState,
        set: u64,
    ) -> Option<signals::PendingSignal> {
        while let Some(index) = signals::lowest_in(&local.pending, set) {
            let signal = signals::take_pending(local, index);
            if self.delivers(&signal) {
                return Some(signal);
            }
        }
        None
    }
    /// Whether `signal`, just taken, is delivered: not a timer's signal
    /// queued before `timer_settime` set its timer again, nor one of a
    /// deleted timer, which Linux's `posixtimer_deliver_signal` drops as
    /// `dequeue_signal` takes it, to look for the next one. The timer's
    /// overrun is then that signal's.
    pub(crate) fn delivers(&self, signal: &signals::PendingSignal) -> bool {
        signal.timer.is_none_or(|timer| {
            let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
            let current = timers.is_current(&timer);
            if current {
                timers.set_overrun(timer.id, timer.overrun);
            }
            current
        })
    }
    /// The signals pending for the whole process, in the order they came
    /// (Linux's `shared_pending` list).
    pub(crate) fn process_pending_signals(&self) -> Vec<crate::signals::PendingSignal> {
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.process_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain_process(&mut pending);
        self.publish_process(&pending);
        pending.pending.to_vec()
    }
    /// The count of the signals the threads made pending, and the waits
    /// each wakes, shared with the processes that share the dispositions.
    pub(crate) fn signal_arrivals(&self) -> Arc<crate::signalfd::Arrivals> {
        Arc::clone(&self.arrivals.lock().unwrap_or_else(PoisonError::into_inner))
    }
    /// Counts the POSIX timers' signals put into `pending` (the process's)
    /// from index `from` on, which they push there themselves, as they are
    /// queued, waking the signal files of the processes sharing the
    /// dispositions; marked counted, so that taking them in adds nothing.
    /// Under `process_pending`'s lock.
    fn count_queued(&self, pending: &mut ThreadState, from: usize) {
        let added = pending.pending.count_timers(from);
        self.signal_arrivals().add(added);
    }
    /// Adds the process-directed signals made pending since this was last
    /// done to [`Self::arrivals`], which wakes the signal files of the
    /// processes sharing them; under `process_pending`'s lock.
    fn publish_process(&self, pending: &ThreadState) {
        let added = pending.arrivals.wrapping_sub(
            self.process_published
                .swap(pending.arrivals, Ordering::SeqCst),
        );
        self.signal_arrivals().add(added);
    }
    /// The process-directed signals waiting here, as a signal set, and how
    /// many have come so far, less those added to the shared count
    /// ([`Self::publish_process`]), which [`SignalInbox::others_arrivals`]
    /// counts.
    pub(crate) fn process_pending_set(&self) -> (u64, u64) {
        let pending = self.waiting();
        let published = self.process_published.load(Ordering::SeqCst);
        (
            set_of(&pending.pending),
            pending.arrivals.wrapping_sub(published),
        )
    }
    /// The signals waiting for the process, those just sent too, locked.
    fn waiting(&self) -> std::sync::MutexGuard<'_, ThreadState> {
        let mut pending = self
            .process_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.process_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain_process(&mut pending);
        self.publish_process(&pending);
        pending
    }
    /// The signals pending for the whole process (Linux's `shared_pending`),
    /// as a signal set: those that wait here, and those in the hands of its
    /// threads, looked at under the lock they are taken in under.
    pub(crate) fn shared_pending(&self) -> u64 {
        let pending = self.waiting();
        self.shared_pending_of(&pending.pending)
    }
    /// [`Self::shared_pending`] with `waiting` for those that wait here, under
    /// the lock of the process's pending signals.
    fn shared_pending_of(&self, waiting: &[signals::PendingSignal]) -> u64 {
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let inboxes: Vec<_> = members.values().cloned().collect();
        drop(members);
        let hands: Vec<_> = inboxes.iter().map(|inbox| inbox.in_hands()).collect();
        // Not one a thread gave back that was discarded in its hands.
        let kept = |signal: &&signals::PendingSignal| {
            let periodic = signal.timer.is_some_and(|timer| timer.periodic);
            !self.discards.gone(signal.number, signal.born, periodic)
        };
        let waiting = waiting
            .iter()
            .filter(kept)
            .fold(0, |set, signal| set | signals::bit(signal.number));
        inboxes
            .iter()
            .zip(hands)
            .fold(waiting, |set, (inbox, hands)| {
                set | inbox.kept(&hands, signals::PendingTarget::Process)
            })
    }
    /// The signals pending for thread `tid` alone (Linux's `pending`), as a
    /// signal set.
    pub(crate) fn own_pending(&self, tid: u32) -> u64 {
        self.member(tid).map_or(0, |inbox| inbox.own_pending())
    }
    /// Sets signal `n`'s action, which a thread changed in its own copy.
    /// An action made `SA_IMMUTABLE` since that thread last synced (another
    /// process sharing the actions was killed by seccomp meanwhile) stays
    /// so: it takes the change as Linux's siglock would have ordered it,
    /// before [`Self::force_exit_action`].
    pub(crate) fn set_action(&self, n: i32, a: SignalAction) {
        let actions = self.shared_actions();
        let mut actions = actions.lock().unwrap_or_else(PoisonError::into_inner);
        let immutable = actions
            .get(&n)
            .is_some_and(|old| old.flags & signals::SA_IMMUTABLE != 0);
        let a = if immutable {
            SignalAction {
                handler: 0,
                flags: a.flags | signals::SA_IMMUTABLE,
                ..a
            }
        } else {
            a
        };
        actions.insert(n, a);
        drop(actions);
        self.sent_before();
    }
    /// Leaves signal `n`'s action at its default and `SA_IMMUTABLE`, as
    /// Linux's `force_sig_info_to_task` does for `HANDLER_EXIT`: the other
    /// fields stay. A process that shares the actions (`CLONE_SIGHAND`)
    /// keeps it after this one ends, and a process forked from that one
    /// copies it, until an `execve`.
    pub(crate) fn force_exit_action(&self, n: i32) {
        let actions = self.shared_actions();
        let mut actions = actions.lock().unwrap_or_else(PoisonError::into_inner);
        let action = actions.entry(n).or_default();
        action.handler = 0;
        action.flags |= signals::SA_IMMUTABLE;
    }
}
impl Kernel {
    #[must_use]
    pub fn thread_group(&self) -> Arc<ThreadGroup> {
        self.group.clone()
    }
    pub fn take_child(&mut self) -> Option<(Box<Kernel>, Thread)> {
        self.pending_child.take()
    }
    pub fn abandon_thread(&self, tid: u32) {
        // perf_event_exit_task, while the thread is still a member: an
        // `execve` that waits for it gives its number to the thread that
        // runs it only afterwards.
        // The thread is one the host could not start (`abandon_child`), whose
        // state went with it: its CPU is not known here, and is taken as 0.
        let who = crate::perf::Who {
            pid: self.process.pid,
            tid,
            cpu: 0,
        };
        let ppid = self.processes.parent_of(self.process.pid);
        crate::perf::exit_thread(&self.processes.perf_events, &self.group, &who, ppid);
        let alone = {
            let mut members = self
                .group
                .members
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            members.remove(&tid);
            self.group.targets.remove(tid);
            self.group.targets.reaped(tid);
            members.is_empty()
        };
        self.leave_ipc(tid);
        // As in `finish_thread`: no thread left runs the program.
        if alone {
            self.group.last_thread_left();
        }
        self.group.forget_thread(self.process.pid, tid, false);
    }
    /// `exit_sem`, where the last thread sharing the undo list applies it,
    /// and `exit_shm`, which makes orphans of the segments thread `tid` made.
    fn leave_ipc(&self, tid: u32) {
        self.group
            .leave_sem_undo_list(tid, self.process.pid, self.wall_seconds());
        self.group.leave_shm(tid);
    }
    /// Thread `tid`, which ends, counts in the machine's share of deadline
    /// tasks until its 0-lag time if it is one ([`crate::scheduling::Left`]).
    fn leave_deadline(&self, tid: u32) {
        let sysctls = &self.processes.sysctls;
        let _share = sysctls.rt_share();
        sysctls.dl_left().ends(&(Arc::downgrade(&self.group), tid));
        if !self.group.sched(tid).deadline_policy() {
            return;
        }
        let now = self.host.clock(ClockId::Monotonic).unwrap_or(0);
        let cpu = self.group.last_thread_cpu(tid).unwrap_or(0);
        let measured = crate::waits::measured(&*self.host);
        let parts = self.group.parts_of(tid);
        self.group.change_sched(tid, |sched| {
            sched.dl_settle(now, cpu, parts, measured);
            sched.dl_charge(cpu);
            sysctls.dl_left().leaves(sched, now, Look::Awake, None);
            sched.ended = true;
        });
    }
    /// The time of day in seconds, for System V semaphores' times.
    pub(crate) fn wall_seconds(&self) -> i64 {
        self.host
            .clock(ClockId::Realtime)
            .map_or(0, |nanos| (nanos / 1_000_000_000) as i64)
    }
    /// Ends `thread`, and says whether it was the last of its process, whose
    /// exit is then the process's. A leader that another thread's `execve` ends is not, though
    /// the new program may end before this host thread goes on.
    pub fn finish_thread(&mut self, thread: &mut Thread, mem: &AddressSpace) -> bool {
        // Its exit is the kernel's work for it, whose faults (a core
        // dump's reads, the child TID's clearing) count to it.
        let _faults = crate::KernelFaults::enter(&thread.state);
        // Whether it is the last thread to exit is told first
        // (`synchronize_group_exit`).
        self.group.begin_exit(thread.tid);
        // Then a traced thread reports its exit (`PTRACE_EVENT_EXIT`).
        let status = self
            .group
            .status()
            .or(thread.state.exit_status)
            .unwrap_or(ExitStatus::Exited(0));
        self.ptrace_exit_event(thread, status);
        // Its io_uring requests are cancelled while it still runs
        // (`io_uring_files_cancel`), with its process's exit nearly all.
        {
            let group = self.group.exiting();
            let mut ctx = crate::syscalls::Context {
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
            };
            let _walks = crate::page_cache::WalkScope::new();
            crate::io_uring::exit_cancel(&mut ctx, group);
        }
        // `exit_signals`: from here no signal wakes it.
        self.group.exit_signals(thread.tid, &mut thread.state);
        // Its tracees are let go of, and its tracer told, before it goes.
        self.ptrace_exit(thread, status);
        // What task work it still has runs as an exiting task's.
        crate::io_uring::exit_task(&self.processes.io_uring, &self.inbox);
        // The last task to let go of the table closes its files
        // (`put_files_struct`), each close dropping that task's process's
        // message queue registrations (`mqueue_flush_file`).
        let (table, descriptors) = self.files.release_descriptors();
        if let Some(table) = table {
            self.processes.locks().release_table(table);
            let notify = &self.files.caches.notify;
            // Each close of a directory's file is a `dnotify_flush` of that
            // directory, whichever table asked for its watches; with no
            // watch or mark there, none needs its file looked at.
            if notify.dn.active() || notify.dn.marking() {
                let fs = self.files.fs();
                let directories: Vec<_> = descriptors
                    .iter()
                    .flat_map(|d| crate::dnotify::directories_in(&**fs.whole(), d))
                    .collect();
                notify.dn.release_table(table, &directories, &notify.fan);
            }
        }
        crate::mqueue::exited(descriptors.iter().map(|d| &d.file), self.process.pid);
        for d in &descriptors {
            crate::sockets::closing(&d.file);
        }
        // Each whole, in turn: some files tell of their close by what the
        // descriptor keeps beside them.
        drop(descriptors);
        crate::aio::complete_ready(&self.processes.aio, &self.files.readiness);
        crate::io_uring::complete_ready(&self.processes.io_uring, &*self.host);
        // Then `exit_fs`: the last task sharing the working directory lets
        // go of it.
        self.files.release_home();
        let addr = thread.state.clear_child_tid;
        let robust = self.group.take_robust_list(thread.tid);
        let number = self.pid_space(thread.tid).number(thread.tid);
        // While a core dump is under way, a thread leaves its state for it
        // and its clear_child_tid word stays until the core is written, as
        // Linux dumps before the threads exit.
        let mut core = self
            .group
            .core
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(dump) = core.as_mut() {
            dump.threads.push(crate::coredump::ThreadCore {
                tid: thread.tid,
                cpu: thread.cpu.clone(),
                pending: thread
                    .state
                    .pending
                    .iter()
                    .fold(0, |set, s| set | 1u64 << (s.number - 1)),
                blocked: thread.state.signal_mask,
                name: thread.state.name,
            });
            if let Some(head) = robust {
                dump.robust_lists.push((number, head));
            }
            dump.futex_owners.push(thread.tid);
            if addr != 0 {
                dump.clear_tids.push(addr);
            }
        } else {
            if let Some(head) = robust {
                crate::futex::exit_robust_list(&self.group.futexes, mem, number, head);
            }
            // Its priority-inheritance locks go to their waiters after the
            // robust list (`futex_cleanup`).
            self.group.futexes.release_pi(thread.tid);
            Self::clear_child_tid(&self.group, mem, addr);
        }
        // The last thread writes the core while it still counts, so that no
        // other thread's completion records the exit before it is dumped.
        let last = {
            let members = self
                .group
                .members
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            members.len() == 1 && members.contains_key(&thread.tid)
        };
        if last && let Some(dump) = core.take() {
            self.write_core(&dump, mem);
            for (number, head) in dump.robust_lists {
                crate::futex::exit_robust_list(&self.group.futexes, mem, number, head);
            }
            for tid in dump.futex_owners {
                self.group.futexes.release_pi(tid);
            }
            for addr in dump.clear_tids {
                Self::clear_child_tid(&self.group, mem, addr);
            }
        }
        self.leave_ipc(thread.tid);
        self.leave_deadline(thread.tid);
        // Its CPU time is told for good, to the perf events that count it
        // and to the wait for its process (`__exit_signal`).
        thread.state.cpu.used.retire();
        // perf_event_exit_task: the events it opened have no owner.
        let who = crate::perf::Who {
            pid: self.process.pid,
            tid: thread.tid,
            cpu: thread.state.cpu.on.map_or(0, |(cpu, _)| cpu),
        };
        let ppid = self.processes.parent_of(self.process.pid);
        crate::perf::exit_thread(&self.processes.perf_events, &self.group, &who, ppid);
        // exit_task_namespaces, before the exit is told (`exit_notify`), so
        // that whoever waits for it may make as many namespaces again. A
        // mount namespace that ends with the task takes out its mounts as
        // this task (`put_mnt_ns`), which fanotify's mount events name.
        crate::fanotify::enter(thread.state.pid, thread.tid);
        self.files.leave_mount_namespace();
        self.group.leave_namespaces(thread.tid);
        // The group's exit keeps the peak its address space reached
        // (`do_exit`'s `setmax_mm_hiwater_rss` once the group is dead), under
        // the members' lock, so that no wait sees the exit before it.
        let (peak, _) = mem.resident_pages();
        let alone = {
            let mut members = self
                .group
                .members
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            members.remove(&thread.tid);
            self.group.targets.reaped(thread.tid);
            if members.is_empty() {
                self.group.keep_peak(peak);
            }
            members.is_empty()
        };
        drop(core);
        // The last thread's exit ends the process's use of its program and
        // of its address space's contexts (`exit_mm`, `exit_aio`), before
        // the exit is told.
        if alone {
            self.group.last_thread_left();
        }
        // `exit_notify`'s `forget_original_parent`: the children it made
        // go to a thread still alive, and learn of it.
        let alive = if alone {
            None
        } else {
            self.group.targets.alive()
        };
        self.processes.thread_exited(
            (self.process.pid, thread.tid),
            status,
            self.group.task_ids(self.process.pid, thread.tid),
            alive,
        );
        // A leader's zombie keeps its nice value, as Linux's does.
        self.group
            .forget_thread(self.process.pid, thread.tid, thread.tid == self.process.pid);
        alone
    }
    fn clear_child_tid(group: &ThreadGroup, mem: &AddressSpace, addr: u64) {
        if addr != 0 && mem.write(GuestAddr(addr), &0u32.to_le_bytes()).is_ok() {
            let _ = group.futexes.wake(mem, addr, false, 1, u32::MAX);
        }
    }
    /// Writes the core of `dump` to `core` in the working directory. Once the
    /// file is made the process counts as dumped, even if the core is cut at
    /// the limit, as Linux's binfmt_elf sets `has_dumped` before it writes.
    /// Its reads of the memory fault as the dumping thread's: Linux's
    /// `vfs_coredump` runs in the thread that took the signal, while the
    /// others wait (`coredump_wait`), so `get_dump_page`'s faults count to
    /// its `min_flt`, whichever thread here is the last to exit.
    fn write_core(&self, dump: &crate::coredump::Dump, mem: &AddressSpace) {
        let pid = self.process.pid;
        let Some(identity) = self.processes.core_identity(
            pid,
            self.group.task_ids(pid, pid),
            self.group.process_times(),
            self.group.start_stack(),
            self.group.auxv(),
        ) else {
            return;
        };
        let Some(file) = &dump.file else {
            return;
        };
        self.processes.set_dumped(pid);
        let root = self.files.root();
        let write = || {
            crate::coredump::write(dump, &identity, mem, &root, &mut |piece| {
                let mut at = 0;
                while at < piece.len() {
                    match file.write(&piece[at..]) {
                        Ok(0) | Err(_) => return false,
                        Ok(n) => at += n,
                    }
                }
                true
            });
        };
        match self.group.usage_of(dump.dumper) {
            Some(dumper) => paludarium_mmu::faults::counted_to(dumper, write),
            None => write(),
        }
    }
    pub(crate) fn sync_actions(&mut self, thread: &mut Thread) {
        let actions = self.group.shared_actions();
        let shared = actions.lock().unwrap_or_else(PoisonError::into_inner);
        for (&n, &a) in shared.iter() {
            thread.state.signal_actions.insert(n, a);
        }
    }
    pub(crate) fn thread_syscall(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        n: u64,
        a: [u64; 6],
    ) -> Option<Next> {
        let result = match n {
            56 => self.clone_thread(thread, mem, a),
            // As the thread's PID namespace numbers it.
            186 => Ok(u64::from(self.pid_space(thread.tid).number(thread.tid))),
            218 => {
                thread.state.clear_child_tid = a[0];
                Ok(u64::from(self.pid_space(thread.tid).number(thread.tid)))
            }
            60 => {
                let code = (a[0] & 255) as i32;
                // The leader's own code, which its process's `stat` shows
                // while the other threads go on.
                if thread.tid == self.process.pid {
                    self.group.leader_exit.store(code << 8, Ordering::SeqCst);
                }
                // The thread's own, which its exit tells (`PTRACE_EVENT_EXIT`,
                // pidfs's exit info).
                let status = ExitStatus::Exited(code);
                thread.state.exit_status = Some(status);
                return Some(Next::Exit(status));
            }
            // reboot(magic1, magic2, cmd, arg): the commands that end the
            // PID namespace's init end the calling thread too.
            169 => match crate::admin::reboot(
                &self.processes,
                &self.pid_space(thread.tid),
                &thread.state.credentials,
                mem,
                a,
            ) {
                Ok(true) => return Some(Next::Exit(ExitStatus::Exited(0))),
                result => result.map(|_| 0),
            },
            231 => {
                let status = ExitStatus::Exited((a[0] & 255) as i32);
                thread.state.exit_status = Some(status);
                self.group.stop(status);
                return Some(Next::Exit(status));
            }
            202 => self.futex_wait(thread, mem, a),
            // futex_waitv, futex_wake, futex_wait (futex2)
            449 => self.futex_waitv(thread, mem, a),
            454 => futex2_flags(a[3] as u32).and_then(|(private, numa)| {
                if a[1] >> 32 != 0 {
                    return Err(Errno::EINVAL);
                }
                self.group.futexes.wake_word(
                    mem,
                    a[0],
                    private,
                    numa,
                    a[2] as i32,
                    a[1] as u32,
                    true,
                )
            }),
            455 => self.futex2_wait(thread, mem, a),
            // futex_requeue(waiters, flags, nr_wake, nr_requeue): no flags
            // and a list of two (`EINVAL`), read as `futex_waitv` reads its
            // own, with the same flags for both, as Linux after 6.12 asks;
            // the first's value is compared.
            456 => (|| {
                if a[1] != 0 || a[0] == 0 {
                    return Err(Errno::EINVAL);
                }
                let words = futex_words(mem, a[0], 2)?;
                let flags = |w: &crate::futex::Word| (w.private, w.numa);
                if flags(&words[0]) != flags(&words[1]) {
                    return Err(Errno::EINVAL);
                }
                let word = |w: &crate::futex::Word| (w.addr, w.private, w.numa);
                self.group.futexes.requeue(
                    mem,
                    word(&words[0]),
                    word(&words[1]),
                    a[2] as i32,
                    a[3] as i32,
                    Some(words[0].value),
                )
            })(),
            // restart_syscall resuming a timed futex wait a stop interrupted.
            219 if matches!(
                thread.state.restart_block,
                Some(signals::RestartBlock::Futex { .. })
            ) =>
            {
                let Some(signals::RestartBlock::Futex {
                    uaddr,
                    value,
                    private,
                    mask,
                    clock,
                    deadline,
                }) = thread.state.restart_block.take()
                else {
                    unreachable!("matched above")
                };
                self.futex_wait_until(
                    thread,
                    mem,
                    uaddr,
                    value,
                    private,
                    mask,
                    clock,
                    Some(deadline),
                )
            }
            200 | 234 => {
                let (tgid, tid, number) = if n == 234 {
                    (Some(a[0] as i32), a[1] as i32, a[2] as i32)
                } else {
                    (None, a[0] as i32, a[1] as i32)
                };
                self.tkill(thread, tgid, tid, number).map(|()| 0)
            }
            _ => return None,
        };
        thread.cpu.gpr[reg::RAX] = result.unwrap_or_else(Errno::to_syscall_return);
        Some(self.checkpoint(thread, mem))
    }
    /// `tkill(tid, number)`, or `tgkill(tgid, tid, number)` with `tgid`, as
    /// Linux's `do_send_specific`: an ID not above 0 is `EINVAL`; then the
    /// thread the caller's PID namespace numbers `tid`, of any process, and
    /// of process `tgid` if given (`ESRCH`); then, as `check_kill_permission`
    /// decides, an invalid signal is `EINVAL` and a thread of another process
    /// the caller may not signal `EPERM`. It goes to that thread alone, as
    /// from `tkill` (`SI_TKILL`).
    fn tkill(
        &self,
        thread: &Thread,
        tgid: Option<i32>,
        tid: i32,
        number: i32,
    ) -> Result<(), Errno> {
        if tid <= 0 || tgid.is_some_and(|tgid| tgid <= 0) {
            return Err(Errno::EINVAL);
        }
        let space = self.pid_space(thread.tid);
        let target = space.task(tid.cast_unsigned()).ok_or(Errno(3))?;
        let caller = self.process.pid;
        let member = self.group.has_member(target);
        let process = if member {
            caller
        } else {
            self.processes.process_of_task(target).ok_or(Errno(3))?
        };
        if tgid.is_some_and(|tgid| space.task(tgid.cast_unsigned()) != Some(process)) {
            return Err(Errno(3));
        }
        if !(0..=64).contains(&number) {
            return Err(Errno::EINVAL);
        }
        let ids = &thread.state.credentials;
        let uid = ids.user.sent_uid(ids.uid);
        // SIGCONT goes through the process table all the same: under its lock
        // it comes wholly before or after a stop another thread starts, and
        // the parent hears of the continue ([`crate::Processes::job_stop`]).
        // So does one to a leader that has ended, which no longer is a
        // member but still is there.
        if member && number != crate::processes::SIGCONT {
            return self.group.send(target, number, space.number(caller), uid);
        }
        let signal = signals::PendingSignal {
            sender_uid: Some(uid),
            ..signals::PendingSignal::thread(number, signals::SI_TKILL)
        };
        self.processes
            .queue_thread(caller, ids.task_ids(), process, target, signal)
    }
    fn clone_thread(
        &mut self,
        parent: &Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        const VM: u64 = 0x100;
        const SIGHAND: u64 = 0x800;
        const THREAD: u64 = 0x10000;
        use crate::processes::CLONE_PARENT;
        let flags = a[0];
        let known = VM
            | 0x200
            | 0x400
            | SIGHAND
            | CLONE_PARENT
            | THREAD
            | 0x40000
            | 0x80000
            | 0x100000
            | 0x200000
            // musl's pthread clone retains this obsolete, ignored Linux bit.
            // The events Tokio native trace observes it on both worker creations.
            | 0x400000
            | 0x1000000
            | crate::processes::CLONE_PIDFD
            | crate::processes::CLONE_INTO_CGROUP
            | crate::namespaces::CLONE_EMPTY_MNTNS
            | crate::namespaces::ALL & !crate::namespaces::CLONE_NEWTIME
            | crate::namespaces::CLONE3_NEWTIME;
        let namespaces = crate::processes::namespace_flags(flags);
        // copy_process: a new mount or user namespace needs a working
        // directory and root of its own, and a thread can have neither a
        // new user nor a new PID namespace.
        if flags & 0x200 != 0
            && namespaces & (crate::namespaces::CLONE_NEWNS | crate::namespaces::CLONE_NEWUSER) != 0
        {
            return Err(Errno::EINVAL);
        }
        if flags & THREAD != 0 && flags & SIGHAND == 0 || flags & SIGHAND != 0 && flags & VM == 0 {
            return Err(Errno::EINVAL);
        }
        // CLONE_PARENT says nothing more of a thread, which has its
        // process's parent, but the init of a PID namespace may not ask it,
        // nor a process `CLONE_AUTOREAP` made.
        if flags & CLONE_PARENT != 0
            && (self.group.unkillable() || self.processes.autoreaps(self.process.pid))
        {
            return Err(Errno::EINVAL);
        }
        // Nor can it be numbered in another PID namespace than its process,
        // as after `unshare(CLONE_NEWPID)` or `setns` to one.
        let own = self.group.namespaces(parent.tid);
        if flags & THREAD != 0
            && (namespaces & (crate::namespaces::CLONE_NEWUSER | crate::namespaces::CLONE_NEWPID)
                != 0
                || !Arc::ptr_eq(&own.pid, &own.pid_for_children))
        {
            return Err(Errno::EINVAL);
        }
        if flags & THREAD == 0 {
            return Err(Errno::ENOSYS);
        } // Process clone/fork is handled by the processes code.
        if flags & !known != 0 || flags & VM == 0 {
            return Err(Errno::EINVAL);
        }
        crate::processes::pidfd_allowed(flags, &a, &parent.state.credentials)?;
        if a[1] >= paludarium_types::USER_ADDRESS_LIMIT
            || flags & 0x80000 != 0 && a[4] >= paludarium_types::USER_ADDRESS_LIMIT
        {
            return Err(Errno::EPERM);
        }
        // sched_fork: a deadline thread's child is EAGAIN.
        let forked = self
            .group
            .sched(parent.tid)
            .forked(self.group.nice(parent.tid).unwrap_or(0))?;
        let task = self
            .processes
            .charge_task(&parent.state, &parent.state.credentials)?;
        // copy_files: a copy of the table fails when `fs.nr_open` no longer
        // lets one hold its numbers (`EMFILE`).
        let files = self
            .files
            .for_clone(flags & 0x400 != 0, flags & 0x200 != 0)?;
        // copy_namespaces; CLONE_NEWIPC leaves the semaphore undo list,
        // which CLONE_SYSVSEM would share.
        crate::namespaces::check(namespaces, parent.state.credentials.administers_own())?;
        if namespaces & crate::namespaces::CLONE_NEWIPC != 0 && flags & 0x40000 != 0 {
            return Err(Errno::EINVAL);
        }
        let empty = flags & crate::namespaces::CLONE_EMPTY_MNTNS;
        let credentials = &parent.state.credentials;
        crate::namespaces::empty_mounts_allowed(empty, credentials, self.files.chrooted())?;
        let child_namespaces = own.for_child(namespaces, true, credentials)?;
        crate::netconf::inherit_new(&child_namespaces, namespaces, self.files.network.as_ref());
        let mounts = (namespaces & crate::namespaces::CLONE_NEWNS != 0).then(|| {
            crate::namespaces::copy_mounts(
                &child_namespaces.mnt,
                &own.mnt,
                &parent.state.credentials.user.0,
                &self.files,
                empty != 0,
            )
        });
        let set_tid = std::mem::take(&mut self.set_tid);
        let tid = self.processes.allocate_in(
            &child_namespaces.pid,
            &set_tid,
            &parent.state.credentials,
        )?;
        self.clone_pidfd(flags, a[5], tid, &child_namespaces.pid, mem)?;
        // A task that shares the address space grows its futex hash, by
        // the threads there are before it.
        self.group.futex_hash().get().grow(
            self.group.threads().len(),
            crate::cpus::online_count(&*self.host),
        );
        // Its number in the maker's PID namespace, which is its own.
        let number = child_namespaces.pid.number(tid);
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
        let mut state = parent.state.clone();
        state.counted = task.counted();
        self.group
            .set_task_ids(tid, parent.state.credentials.task_ids());
        // A new thread shares its maker's credentials, keyrings and all,
        // unless the maker has a thread keyring: then it gets credentials
        // and a thread keyring of its own, and the same process keyring
        // (`copy_creds`).
        let keyrings = self.group.keyrings(parent.tid).for_thread(|| {
            crate::keys::thread_keyring_for(&self.processes, &*self.host, &parent.state.credentials)
        });
        self.group.set_keyrings(tid, keyrings);
        (state.seccomp, state.seccomp_sync) =
            self.group
                .seccomp_for_thread(parent.tid, &parent.state.seccomp, tid);
        self.group.set_namespaces(tid, child_namespaces);
        state.timer = signals::RealTimer::default();
        state.pending.clear();
        // Nothing has come for the new thread yet, which its group counts.
        state.arrivals = 0;
        state.frames.clear();
        state.alt_stack = AltStack::default();
        state.exit_status = None;
        state.clear_child_tid = if flags & 0x200000 != 0 { a[3] } else { 0 };
        // A new thread registers its own rseq area (Linux's rseq_fork).
        state.rseq = None;
        state.on_cpu = None;
        state.rseq_notify = false;
        let inbox = Arc::new(SignalInbox::default());
        inbox.count_in(self.group.account(task.counted()));
        // Its registers are a copy of this thread's in this call, as Linux's
        // `copy_thread` copies `pt_regs` (`/proc/<pid>/syscall`).
        inbox.enter_kernel(self.inbox.entry());
        let mut child = Kernel {
            host: self.host.clone(),
            process: self.process.clone(),
            table: crate::SyscallTable::u1(),
            files,
            cancellation: inbox.wake_token(),
            inbox: inbox.clone(),
            group: self.group.clone(),
            copies: None,
            armed: false,
            pace: crate::Pace::default(),
            pending_child: None,
            processes: self.processes.clone(),
            spawn_memory: None,
            exec_memory: None,
            exec_closes: None,
            vfork_release: self.vfork_release.clone(),
            vfork_wait: None,
            unimplemented: self.unimplemented.clone(),
            task: Some(task),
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
        // A new thread starts with its creator's nice value, set before it
        // is registered so that no one sees it without one, and its
        // scheduling attributes as sched_fork passes them on.
        let nice = self.group.nice(parent.tid);
        let (sched, reset_nice) = forked;
        self.group.set_sched(tid, sched);
        self.group.set_login(tid, self.group.login(parent.tid));
        if let Some(value) = nice {
            self.group.set_nice(tid, if reset_nice { 0 } else { value });
        }
        // And its CPU mask, as Linux's `dup_task_struct` copies it.
        if let Some(mask) = self.group.affinity(parent.tid) {
            self.group.set_affinity(tid, mask);
        }
        // And its memory policy.
        self.group.numa().new_thread(parent.tid, tid);
        // And when it was made (`start_boottime`).
        self.group.set_started(
            tid,
            self.host
                .clock(paludarium_host::ClockId::Boottime)
                .unwrap_or(0),
        );
        inbox.tif().set_blocked(state.signal_mask);
        self.group.register(tid, inbox);
        // copy_semundo: CLONE_SYSVSEM shares the undo list, which the
        // creator is given first if it has none.
        if flags & 0x40000 != 0 {
            let list = self.group.sem_undo_list(parent.tid).share();
            self.group.set_sem_undo_list(tid, list);
        }
        // Linux ignores unsuccessful parent/child TID stores (native case 23).
        if flags & 0x100000 != 0 {
            let _ = mem.write(GuestAddr(a[2]), &number.to_le_bytes());
        }
        if flags & 0x1000000 != 0 {
            let _ = mem.write(GuestAddr(a[3]), &number.to_le_bytes());
        }
        child.publish(tid, &state, mem);
        // perf_event_init_task: the thread inherits the events of its
        // creator that have `inherit`.
        crate::perf::clone(
            &self.processes.perf_events,
            &self.group,
            &crate::perf::Who {
                pid: self.process.pid,
                tid: parent.tid,
                cpu: parent.state.cpu.on.map_or(0, |(cpu, _)| cpu),
            },
            &self.group,
            tid,
            flags,
        );
        state.cpu.made();
        self.pending_child = Some((Box::new(child), Thread { tid, cpu, state }));
        Ok(u64::from(number))
    }
    fn futex_wait(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        // FUTEX_ROBUST_UNLOCK and FUTEX_ROBUST_LIST32 are flags, as
        // FUTEX_PRIVATE_FLAG is, outside the command (Linux master's
        // FUTEX_CMD_MASK, since 7010c39d8f); the first only for the wakes
        // and FUTEX_UNLOCK_PI, else ENOSYS.
        let robust = a[1] & ROBUST_UNLOCK != 0;
        let list32 = a[1] & ROBUST_LIST32 != 0;
        let op = a[1] & !(128 | ROBUST_UNLOCK | ROBUST_LIST32);
        let private = a[1] & 128 != 0;
        if robust && !matches!(op, 1 | 7 | 10) {
            return Err(Errno::ENOSYS);
        }
        let mask = if matches!(op, 9 | 10 | 265) {
            a[5] as u32
        } else {
            u32::MAX
        };
        // FUTEX_REQUEUE and FUTEX_CMP_REQUEUE: `val` waiters woken and up
        // to `val2`, which Linux takes from the timeout argument, moved to
        // `uaddr2`; the second compares `val3` first.
        if matches!(op, 3 | 4) {
            let word = |addr| (addr, private, false);
            let compare = (op == 4).then_some(a[5] as u32);
            return self.group.futexes.requeue(
                mem,
                word(a[0]),
                word(a[4]),
                a[2] as u32 as i32,
                a[3] as u32 as i32,
                compare,
            );
        }
        // FUTEX_WAKE_OP: `val` waiters of `uaddr` woken, and up to `val2`,
        // the timeout argument's low 32 bits, of `uaddr2` when `val3`'s
        // operation on it compares true.
        if op == 5 {
            return self.group.futexes.wake_op(
                mem,
                a[0],
                a[4],
                private,
                a[2] as u32 as i32,
                a[3] as u32 as i32,
                a[5] as u32,
            );
        }
        if matches!(op, 1 | 10) && robust {
            // A pending operation that is the caller's own robust list's
            // and cannot be cleared lets go of the list, as Linux's
            // `robust_list_clear_pending` does; a 4-byte one is the 32-bit
            // list's, which a 64-bit task has none of.
            let (group, tid) = (&self.group, thread.tid);
            let own = !list32
                && group
                    .robust_list(tid)
                    .is_some_and(|head| head != 0 && a[4] == head.wrapping_add(16));
            return self.group.futexes.wake_unlocking(
                mem,
                a[0],
                private,
                a[2] as u32 as i32,
                mask,
                (a[4], list32),
                || {
                    if own {
                        group.take_robust_list(tid);
                    }
                },
            );
        }
        if matches!(op, 1 | 10) {
            return self
                .group
                .futexes
                .wake(mem, a[0], private, a[2] as u32 as i32, mask);
        }
        if matches!(op & !256, 6 | 7 | 8 | 13) {
            return self.futex_pi(thread, mem, a, op, robust.then_some(list32));
        }
        if matches!(op, 11 | 267 | 12) {
            return self.futex_requeue_pi(thread, mem, a, op);
        }
        if !matches!(op, 0 | 9 | 265) {
            return Err(Errno::ENOSYS);
        }
        if a[0] & 3 != 0 || mask == 0 {
            return Err(Errno::EINVAL);
        }
        let clock = if op == 265 {
            ClockId::Realtime
        } else {
            ClockId::Monotonic
        };
        let deadline = if a[3] != 0 {
            let mut b = [0; 16];
            mem.read(GuestAddr(a[3]), &mut b)
                .map_err(|_| Errno::EFAULT)?;
            let seconds = i64::from_le_bytes(b[..8].try_into().map_err(|_| Errno::EINVAL)?);
            let ns = i64::from_le_bytes(b[8..].try_into().map_err(|_| Errno::EINVAL)?);
            if seconds < 0 || !(0..1_000_000_000).contains(&ns) {
                return Err(Errno::EINVAL);
            }
            // Linux's ktime saturates at KTIME_MAX, as does adding the
            // relative wait of FUTEX_WAIT to now (`ktime_add_safe`).
            let value = ktime(seconds, ns);
            // FUTEX_WAIT_BITSET's absolute time on the monotonic clock is
            // the caller's time namespace's.
            Some(match op {
                0 => self
                    .host
                    .clock(clock)?
                    .saturating_add(value)
                    .min(i64::MAX as u64),
                9 => crate::namespaces::host_time(self.time_offsets(thread.tid), 1, value),
                _ => value,
            })
        } else {
            None
        };
        self.futex_wait_until(
            thread,
            mem,
            a[0],
            a[2] as u32,
            private,
            mask,
            clock,
            deadline,
        )
    }
    /// The priority-inheritance futexes: `FUTEX_LOCK_PI` (6), with an
    /// absolute timeout on `CLOCK_REALTIME`; `FUTEX_LOCK_PI2` (13), whose
    /// timeout is on `CLOCK_MONOTONIC`, in the caller's time namespace,
    /// or with `FUTEX_CLOCK_REALTIME` on that clock; `FUTEX_TRYLOCK_PI` (8);
    /// and `FUTEX_UNLOCK_PI` (7), in [`crate::futex::Futexes::lock_pi`] and
    /// [`crate::futex::Futexes::unlock_pi`]. As Linux's `futex`, the
    /// timeout of the first two is read first (`EFAULT`, then `EINVAL` when
    /// it is not valid); then `FUTEX_CLOCK_REALTIME` with another than
    /// `FUTEX_LOCK_PI2` is `ENOSYS`. A waiter the lock is handed to returns
    /// 0, having made the word its own when its owner ended
    /// ([`crate::futex::Futexes::claim_pi`]); one whose timeout passes
    /// `ETIMEDOUT`; and one a signal interrupts runs the call again, after
    /// a handler too (`ERESTARTNOINTR`). With `FUTEX_ROBUST_UNLOCK`
    /// (`robust`, which tells whether `FUTEX_ROBUST_LIST32` came with it),
    /// as Linux master's `futex_unlock_pi` since 3ca9595d9f, an unlock that
    /// succeeded clears the robust list's pending operation at `uaddr2`,
    /// 4 bytes of it for the 32-bit list, else 8: `EFAULT` when it cannot,
    /// which lets go of the caller's robust list when its head holds it.
    fn futex_pi(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
        op: u64,
        robust: Option<bool>,
    ) -> Result<u64, Errno> {
        let (command, realtime) = (op & !256, op & 256 != 0);
        let private = a[1] & 128 != 0;
        let deadline = if matches!(command, 6 | 13) && a[3] != 0 {
            let mut b = [0; 16];
            mem.read(GuestAddr(a[3]), &mut b)
                .map_err(|_| Errno::EFAULT)?;
            let seconds = i64::from_le_bytes(b[..8].try_into().map_err(|_| Errno::EINVAL)?);
            let ns = i64::from_le_bytes(b[8..].try_into().map_err(|_| Errno::EINVAL)?);
            if seconds < 0 || !(0..1_000_000_000).contains(&ns) {
                return Err(Errno::EINVAL);
            }
            let value = ktime(seconds, ns);
            Some(if command == 13 && !realtime {
                crate::namespaces::host_time(self.time_offsets(thread.tid), 1, value)
            } else {
                value
            })
        } else {
            None
        };
        if realtime && command != 13 {
            return Err(Errno::ENOSYS);
        }
        let space = self.pid_space(thread.tid);
        let prio = self.group.normal_prio(thread.tid);
        let dl_deadline = self.group.absolute_deadline(thread.tid);
        let processes = &self.processes;
        let caller = crate::futex::PiCaller {
            task: thread.tid,
            number: space.number(thread.tid),
            prio,
            deadline: dl_deadline,
            number_of: &|task| space.number(task),
            task_of: &|number| {
                let task = space.task(number)?;
                Some((task, processes.live_thread_in(task, mem)?))
            },
        };
        let futexes = &self.group.futexes;
        if command == 7 {
            futexes.unlock_pi(mem, a[0], private, &caller)?;
            let Some(list32) = robust else {
                return Ok(0);
            };
            let width = if list32 { 4 } else { 8 };
            if mem.write(GuestAddr(a[4]), &[0; 8][..width]).is_err() {
                let (group, tid) = (&self.group, thread.tid);
                if !list32
                    && group
                        .robust_list(tid)
                        .is_some_and(|head| head != 0 && a[4] == head.wrapping_add(16))
                {
                    group.take_robust_list(tid);
                }
                return Err(Errno::EFAULT);
            }
            return Ok(0);
        }
        let waiter = match futexes.lock_pi(mem, a[0], private, &caller, command == 8)? {
            crate::futex::PiLocked::Taken => return Ok(0),
            crate::futex::PiLocked::Wait(waiter) => waiter,
        };
        let clock = if command == 6 || realtime {
            ClockId::Realtime
        } else {
            ClockId::Monotonic
        };
        let result = self.futex_sleep(thread, std::slice::from_ref(&waiter), clock, deadline);
        if result == Err(Errno(4)) {
            thread.state.restart = Some(202);
            thread.state.seccomp_restart = Some(true);
        }
        result?;
        if waiter.orphaned() {
            let number = self.pid_space(thread.tid).number(thread.tid);
            self.group.futexes.claim_pi(mem, a[0], number, &waiter)?;
        }
        Ok(0)
    }
    /// `FUTEX_WAIT_REQUEUE_PI` (11, with `FUTEX_CLOCK_REALTIME` too) and
    /// `FUTEX_CMP_REQUEUE_PI` (12), as Linux's.
    ///
    /// The wait reads its absolute timeout first (`EFAULT`, then `EINVAL`
    /// when it is not valid), on `CLOCK_MONOTONIC` of the caller's time
    /// namespace or, with the flag, `CLOCK_REALTIME`; then the same
    /// address twice is `EINVAL`, and it waits on `uaddr` while it holds
    /// `val` ([`crate::futex::Futexes::register_requeue_pi`]). Moved to the
    /// lock at `uaddr2`, it waits for that as `FUTEX_LOCK_PI` does, and
    /// returns 0 once the lock is its. A timeout is `ETIMEDOUT`; a signal
    /// is `EWOULDBLOCK` once it was moved, and before that runs the call
    /// again, after a handler too (`ERESTARTNOINTR`).
    ///
    /// The requeue takes `val` to wake, the timeout argument's low 32 bits
    /// as the most to move, and `val3` to compare `uaddr` with
    /// ([`crate::futex::Futexes::requeue_pi`]).
    fn futex_requeue_pi(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
        op: u64,
    ) -> Result<u64, Errno> {
        let private = a[1] & 128 != 0;
        let realtime = op & 256 != 0;
        let deadline = if op != 12 && a[3] != 0 {
            let mut b = [0; 16];
            mem.read(GuestAddr(a[3]), &mut b)
                .map_err(|_| Errno::EFAULT)?;
            let seconds = i64::from_le_bytes(b[..8].try_into().map_err(|_| Errno::EINVAL)?);
            let ns = i64::from_le_bytes(b[8..].try_into().map_err(|_| Errno::EINVAL)?);
            if seconds < 0 || !(0..1_000_000_000).contains(&ns) {
                return Err(Errno::EINVAL);
            }
            let value = ktime(seconds, ns);
            Some(if realtime {
                value
            } else {
                crate::namespaces::host_time(self.time_offsets(thread.tid), 1, value)
            })
        } else {
            None
        };
        let prio = self.group.normal_prio(thread.tid);
        let dl_deadline = self.group.absolute_deadline(thread.tid);
        if op == 12 {
            let space = self.pid_space(thread.tid);
            let processes = &self.processes;
            let caller = crate::futex::PiCaller {
                task: thread.tid,
                number: space.number(thread.tid),
                prio,
                deadline: dl_deadline,
                number_of: &|task| space.number(task),
                task_of: &|number| {
                    let task = space.task(number)?;
                    Some((task, processes.live_thread_in(task, mem)?))
                },
            };
            return self.group.futexes.requeue_pi(
                mem,
                (a[0], a[4]),
                private,
                a[2] as u32 as i32,
                a[3] as u32 as i32,
                a[5] as u32,
                &caller,
            );
        }
        if a[0] == a[4] {
            return Err(Errno::EINVAL);
        }
        let waiter = self.group.futexes.register_requeue_pi(
            mem,
            a[0],
            private,
            a[2] as u32,
            a[4],
            (thread.tid, prio, dl_deadline),
        )?;
        let clock = if realtime {
            ClockId::Realtime
        } else {
            ClockId::Monotonic
        };
        match self.futex_sleep(thread, std::slice::from_ref(&waiter), clock, deadline) {
            Ok(_) => {}
            Err(Errno(4)) if waiter.requeued() => return Err(Errno::EAGAIN),
            Err(Errno(4)) => {
                thread.state.restart = Some(202);
                thread.state.seccomp_restart = Some(true);
                return Err(Errno(4));
            }
            Err(error) => return Err(error),
        }
        if waiter.orphaned() {
            let number = self.pid_space(thread.tid).number(thread.tid);
            self.group.futexes.claim_pi(mem, a[4], number, &waiter)?;
        }
        Ok(0)
    }
    /// The wait of FUTEX_WAIT and FUTEX_WAIT_BITSET until `deadline` (on
    /// `clock`), or without one. Interrupted with a deadline, a stop resumes
    /// it through `restart_syscall` with the same deadline, rechecking the
    /// value first, as Linux's `futex_wait_restart` does.
    #[allow(clippy::too_many_arguments)]
    fn futex_wait_until(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        uaddr: u64,
        value: u32,
        private: bool,
        mask: u32,
        clock: ClockId,
        deadline: Option<u64>,
    ) -> Result<u64, Errno> {
        let result = self.futex_wait_on(thread, mem, uaddr, value, private, mask, clock, deadline);
        if result == Err(Errno(4))
            && let Some(deadline) = deadline
        {
            thread.state.restart = Some(219);
            thread.state.restart_block = Some(signals::RestartBlock::Futex {
                uaddr,
                value,
                private,
                mask,
                clock,
                deadline,
            });
        }
        result
    }
    #[allow(clippy::too_many_arguments)]
    fn futex_wait_on(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        uaddr: u64,
        value: u32,
        private: bool,
        mask: u32,
        clock: ClockId,
        deadline: Option<u64>,
    ) -> Result<u64, Errno> {
        let waiter = self.group.futexes.register(
            mem,
            uaddr,
            private,
            value,
            mask,
            self.group.normal_prio(thread.tid),
        )?;
        self.futex_sleep(thread, &[waiter], clock, deadline)
            .map(|_| 0)
    }
    /// `futex_waitv(waiters, nr_futexes, flags, timeout, clockid)`, as
    /// Linux's: no `flags`, from 1 to `FUTEX_WAITV_MAX` (128) waiters and
    /// a list (`EINVAL`), the timeout ([`Self::futex2_deadline`]), then each
    /// 24-byte `struct futex_waitv` ([`futex_words`]). It gives the index of
    /// a word that was woken.
    fn futex_waitv(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        if a[2] != 0 || a[1] == 0 || a[1] > FUTEX_WAITV_MAX || a[0] == 0 {
            return Err(Errno::EINVAL);
        }
        let (clock, deadline) = self.futex2_deadline(thread.tid, mem, a[3], a[4] as i32)?;
        let words = futex_words(mem, a[0], a[1])?;
        let prio = self.group.normal_prio(thread.tid);
        let waiters = self.group.futexes.register_all(mem, &words, prio)?;
        self.futex_sleep(thread, &waiters, clock, deadline)
            .map(|index| index as u64)
    }
    /// futex2's `futex_wait(uaddr, val, mask, flags, timeout, clockid)`, as
    /// Linux's: the flags ([`futex2_flags`]), a value and a mask that fit
    /// in 32 bits (`EINVAL`), the timeout ([`Self::futex2_deadline`]), and
    /// then FUTEX_WAIT_BITSET's wait, whose mask may not be 0.
    fn futex2_wait(
        &mut self,
        thread: &mut Thread,
        mem: &AddressSpace,
        a: [u64; 6],
    ) -> Result<u64, Errno> {
        let (private, numa) = futex2_flags(a[3] as u32)?;
        if a[1] >> 32 != 0 || a[2] >> 32 != 0 {
            return Err(Errno::EINVAL);
        }
        let (clock, deadline) = self.futex2_deadline(thread.tid, mem, a[4], a[5] as i32)?;
        if a[2] == 0 {
            return Err(Errno::EINVAL);
        }
        let word = crate::futex::Word {
            addr: a[0],
            private,
            numa,
            value: a[1] as u32,
            mask: a[2] as u32,
        };
        let prio = self.group.normal_prio(thread.tid);
        let waiters = self.group.futexes.register_all(mem, &[word], prio)?;
        self.futex_sleep(thread, &waiters, clock, deadline)
            .map(|_| 0)
    }
    /// The offsets of thread `tid`'s time namespace.
    fn time_offsets(&self, tid: u32) -> (i64, i64) {
        crate::namespaces::time_offsets(|| self.group.namespaces(tid))
    }
    /// The absolute timeout of futex2's waits, as Linux's
    /// `futex2_setup_timeout`: none without one, else on `CLOCK_REALTIME`
    /// or `CLOCK_MONOTONIC` (`EINVAL`), read (`EFAULT`) and valid
    /// (`EINVAL`), saturating at `KTIME_MAX`. A monotonic time is thread
    /// `tid`'s time namespace's.
    fn futex2_deadline(
        &self,
        tid: u32,
        mem: &AddressSpace,
        timeout: u64,
        clock: i32,
    ) -> Result<(ClockId, Option<u64>), Errno> {
        if timeout == 0 {
            return Ok((ClockId::Monotonic, None));
        }
        let clock = match clock {
            0 => ClockId::Realtime,
            1 => ClockId::Monotonic,
            _ => return Err(Errno::EINVAL),
        };
        let mut b = [0; 16];
        mem.read(GuestAddr(timeout), &mut b)
            .map_err(|_| Errno::EFAULT)?;
        let seconds = i64::from_le_bytes(b[..8].try_into().map_err(|_| Errno::EINVAL)?);
        let ns = i64::from_le_bytes(b[8..].try_into().map_err(|_| Errno::EINVAL)?);
        if seconds < 0 || !(0..1_000_000_000).contains(&ns) {
            return Err(Errno::EINVAL);
        }
        let value = ktime(seconds, ns);
        let id = if clock == ClockId::Monotonic { 1 } else { 0 };
        let value = crate::namespaces::host_time(self.time_offsets(tid), id, value);
        Ok((clock, Some(value)))
    }
    /// Sleeps until one of `waiters`, which share a token, is woken, giving
    /// its index (the last one woken, as Linux's `futex_unqueue_multiple`
    /// finds it), until `deadline` on `clock` (`ETIMEDOUT`), or until a
    /// signal or the group's end (`EINTR`). Every other waiter leaves its
    /// queue.
    fn futex_sleep(
        &mut self,
        thread: &mut Thread,
        waiters: &[Arc<crate::futex::Waiter>],
        clock: ClockId,
        deadline: Option<u64>,
    ) -> Result<usize, Errno> {
        let token = Arc::clone(&waiters[0].token);
        let finish = |futexes: &crate::futex::Futexes, result: u32| {
            for waiter in waiters {
                futexes.finish(waiter, result);
            }
        };
        let mut interrupted = false;
        loop {
            // Each state is read once: a wake between two reads would be
            // taken for the end that only `finish` gives.
            let (mut woken, mut ended) = (None, None);
            for (index, waiter) in waiters.iter().enumerate() {
                match waiter.state.load(Ordering::SeqCst) {
                    0 => {}
                    1 => woken = Some(index),
                    state => {
                        ended.get_or_insert(state);
                    }
                }
            }
            if let Some(index) = woken {
                finish(&self.group.futexes, 3);
                return Ok(index);
            }
            if let Some(state) = ended {
                return Err(Errno(if state == 2 { 110 } else { 4 }));
            }
            self.group.drain_process(&mut thread.state);
            interrupted |= self.inbox.drain(&mut thread.state).interrupted;
            interrupted |= !self.inbox.owns_wake(&self.cancellation)
                && self.cancellation.load(Ordering::SeqCst);
            if let Ok(now) = self.host.clock(ClockId::Monotonic) {
                self.group.expire_timer(&mut thread.state, now);
            }
            let now = match self.host.clock(clock) {
                Ok(now) => now,
                Err(error) => {
                    finish(&self.group.futexes, 3);
                    return Err(error);
                }
            };
            let result = if self.group.status().is_some()
                || signals::next_pending(&thread.state, true).is_some()
                || interrupted
            {
                3
            } else if deadline.is_some_and(|end| now >= end) {
                2
            } else {
                0
            };
            if result != 0 {
                finish(&self.group.futexes, result);
                continue;
            }
            let end = deadline
                .unwrap_or(u64::MAX)
                .min(now.saturating_add(10_000_000));
            let outcome = match crate::waits::on(
                &*self.host,
                &token,
                0,
                Some((clock, end)),
                &self.cancellation,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    finish(&self.group.futexes, 3);
                    return Err(error);
                }
            };
            if outcome == WaitOutcome::Interrupted {
                interrupted |= self.inbox.drain(&mut thread.state).interrupted;
            }
        }
    }
}

/// `FUTEX_ROBUST_UNLOCK`: a wake that first unlocks the word and clears the
/// robust list's pending operation (Linux master).
const ROBUST_UNLOCK: u64 = 512;
/// `FUTEX_ROBUST_LIST32`: that pending operation is 4 bytes.
const ROBUST_LIST32: u64 = 1024;
/// `FUTEX_WAITV_MAX`, the most words one `futex_waitv` waits on.
pub(crate) const FUTEX_WAITV_MAX: u64 = 128;
/// A valid `timespec` as Linux's ktime, which saturates at `KTIME_MAX`.
fn ktime(seconds: i64, ns: i64) -> u64 {
    (seconds as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ns as u64)
        .min(i64::MAX as u64)
}
/// futex2's flags as Linux's `futex2_to_flags` and `futex_flags_valid` take
/// them: only `FUTEX2_SIZE_U32` (the 32-bit words implemented), with
/// `FUTEX2_NUMA`, `FUTEX2_MPOL` (a node from the memory policy, which is
/// always node 0 here) and `FUTEX2_PRIVATE`, else `EINVAL`. It gives
/// whether the word is private and followed by a node word.
pub(crate) fn futex2_flags(flags: u32) -> Result<(bool, bool), Errno> {
    const SIZE_MASK: u32 = 3;
    const SIZE_U32: u32 = 2;
    const NUMA: u32 = 4;
    const MPOL: u32 = 8;
    const PRIVATE: u32 = 128;
    if flags & !(SIZE_MASK | NUMA | MPOL | PRIVATE) != 0 || flags & SIZE_MASK != SIZE_U32 {
        return Err(Errno::EINVAL);
    }
    Ok((flags & PRIVATE != 0, flags & NUMA != 0))
}
/// The `count` words of a `struct futex_waitv` list at `list`, as Linux's
/// `futex_parse_waitv` reads them one after another: each readable
/// (`EFAULT`), with known flags and no `__reserved` ([`futex2_flags`],
/// `EINVAL`) and a value that fits the word (`EINVAL`).
pub(crate) fn futex_words(
    mem: &AddressSpace,
    list: u64,
    count: u64,
) -> Result<Vec<crate::futex::Word>, Errno> {
    (0..count)
        .map(|i| {
            let mut b = [0; 24];
            mem.read(GuestAddr(list.wrapping_add(24 * i)), &mut b)
                .map_err(|_| Errno::EFAULT)?;
            let word = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or_default());
            let (value, addr, flags) = (word(0), word(8), word(16));
            if flags >> 32 != 0 {
                return Err(Errno::EINVAL);
            }
            let (private, numa) = futex2_flags(flags as u32)?;
            if value >> 32 != 0 {
                return Err(Errno::EINVAL);
            }
            Ok(crate::futex::Word {
                addr,
                private,
                numa,
                value: value as u32,
                mask: u32::MAX,
            })
        })
        .collect()
}

/// The thread that looks for the timers that have expired, if it is known,
/// and whether it ran guest code since it last looked, or was only woken in
/// a wait ([`ThreadGroup::expire_due_by`]).
#[derive(Clone, Copy)]
struct Finder {
    tid: Option<u32>,
    ran: bool,
    /// Whether it has run a whole tick since it last slept
    /// ([`crate::CpuAccount::ran_a_tick`]).
    full: bool,
}

/// A thread's sleep on the process's CPU clock ([`ThreadGroup::cpu_sleep`]).
pub(crate) struct CpuSleep<'a>(&'a ThreadGroup);
impl Drop for CpuSleep<'_> {
    fn drop(&mut self) {
        self.0.cpu_sleepers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod exec_thread_tests {
    use super::*;

    /// A thread that gives back one signal leaves the others that wait for
    /// the process, though two timers sent the same standard one.
    #[test]
    fn giving_a_signal_back_keeps_each_timers() {
        let group = ThreadGroup::default();
        let timers = [1, 2].map(|id| signals::PendingSignal {
            timer: Some(signals::TimerSignal {
                id,
                made: 0,
                overrun: 0,
                value: 0,
                seq: 0,
                periodic: false,
            }),
            ..signals::PendingSignal::user(10, signals::SI_TIMER)
        });
        let waiting = || group.process_pending.lock().unwrap();
        waiting().pending.change(|list| list.extend(timers));
        waiting().pending.push(signals::PendingSignal::user(12, 0));
        let mut local = ThreadState::default();
        local.pending.push(signals::PendingSignal::user(12, 0));
        assert_eq!(group.give_back(&mut local, !0), signals::bit(12));
        let numbers: Vec<_> = waiting().pending.iter().map(|s| s.number).collect();
        assert_eq!(numbers, [12, 10, 10]);
        // The first timer's comes back as it has expired twice more, and is
        // still that timer's only one.
        let first = waiting().pending[1].clone();
        waiting().pending.change(|list| {
            list[1].timer.as_mut().unwrap().overrun = 1;
        });
        local.pending = vec![first].into();
        assert_eq!(group.give_back(&mut local, !0), signals::bit(10));
        let timers: Vec<_> = waiting()
            .pending
            .iter()
            .filter_map(|s| s.timer.map(|timer| (timer.id, timer.overrun)))
            .collect();
        assert_eq!(timers, [(1, 2), (2, 0)]);
    }

    /// A signal sent to a process as a thread takes in the one it has is one
    /// with that, and counts no more: the sender, held up at the inbox, looks
    /// at what is pending only once it can queue its own too.
    #[test]
    fn a_signal_sent_as_one_is_taken_in_counts_once() {
        let group = ThreadGroup::default();
        let counts = Arc::new(crate::nproc::Counts::default());
        let user = (1, 1000);
        let owners = Vec::new();
        let task = Arc::new(counts.first(crate::nproc::Place { user, owners }));
        let limit = Arc::new(crate::sigpending::Limit::new(9));
        let inbox = group.inbox_of_process();
        group.register(1, Arc::clone(&inbox));
        inbox.count_in(crate::sigpending::Account::new(
            crate::nproc::Counted::new(&task),
            &limit,
        ));
        // One that ends no process: what a fatal one is one with is asked
        // earlier, with the locks held here in the other order.
        let handled = SignalAction {
            handler: 0x1000,
            ..SignalAction::default()
        };
        group.set_action(10, handled);
        let send = || group.send_process_from(10, 1, 0).unwrap();
        send();
        assert_eq!(counts.signals_of(user), 1);
        std::thread::scope(|scope| {
            let held = group.process_inbox.lock().unwrap();
            let sender = scope.spawn(send);
            // Late or not, it must come out the same.
            std::thread::sleep(std::time::Duration::from_millis(50));
            inbox.drain_process(&mut group.process_pending.lock().unwrap());
            drop(held);
            sender.join().unwrap();
        });
        assert_eq!(counts.signals_of(user), 1);
        assert_eq!(group.process_pending_signals().len(), 1);
    }

    fn group() -> ThreadGroup {
        let group = ThreadGroup::default();
        group.register(1, Arc::default());
        group.register(2, Arc::default());
        group
    }
    #[test]
    fn retires_only_sibling() {
        let group = group();
        group.begin_exec(1).unwrap();
        assert!(!group.retired(1));
        assert!(group.retired(2));
        assert_eq!(group.status(), None);
    }
    #[test]
    fn retirement_wakes_blocked_sibling() {
        let group = group();
        let inbox = group.members.lock().unwrap().get(&2).unwrap().clone();
        group.begin_exec(1).unwrap();
        assert!(inbox.drain(&mut ThreadState::default()).interrupted);
    }
    #[test]
    fn racing_exec_has_one_owner() {
        let group = group();
        group.begin_exec(1).unwrap();
        assert_eq!(group.begin_exec(2), Err(Errno(4)));
    }
    #[test]
    fn late_clone_is_retired() {
        let group = group();
        group.begin_exec(1).unwrap();
        group.register(3, Arc::default());
        assert!(group.retired(3));
    }
    #[test]
    fn single_thread_exec_keeps_process_live() {
        let group = ThreadGroup::default();
        group.register(1, Arc::default());
        group.begin_exec(1).unwrap();
        assert!(!group.retired(1));
        assert_eq!(group.active_threads(), 1);
        assert_eq!(group.status(), None);
    }
    #[test]
    fn nonleader_becomes_leader() {
        let group = group();
        group.begin_exec(2).unwrap();
        group.members.lock().unwrap().remove(&1);
        drop(group.end_exec(2, 1, Arc::default()));
        assert!(!group.retired(1));
        assert_eq!(group.active_threads(), 1);
        assert!(group.members.lock().unwrap().contains_key(&1));
    }
    #[test]
    fn a_timers_sigcont_to_a_thread_that_has_exited_continues_nothing() {
        let group = group();
        group.members.lock().unwrap().remove(&2);
        assert!(group.job_stop());
        let prepares = |sent: &[(i32, Option<u32>)]| {
            let sending = group.sending();
            let mut pending = group.process_pending.lock().unwrap();
            group.timer_prepares(&sending, &mut pending, sent)
        };
        assert!(!prepares(&[]));
        assert!(!prepares(&[(18, Some(2))]));
        // Of two timers, one to a live thread is enough.
        assert!(prepares(&[(18, Some(2)), (18, Some(1))]));
        group.continue_stopped();
        assert!(!group.is_stopped());
        // One that is not stopped is not continued later.
        assert!(!prepares(&[(18, Some(1))]));
    }
    #[test]
    fn subsequent_exec_can_acquire_owner() {
        let group = group();
        group.begin_exec(1).unwrap();
        group.members.lock().unwrap().remove(&2);
        drop(group.end_exec(1, 1, Arc::default()));
        assert_eq!(group.begin_exec(1), Ok(()));
    }
}

#[cfg(test)]
mod fault_count_tests {
    use super::*;
    /// A send from outside that found a thread left in the run just before
    /// the last one went is decided as while the program ran: a SIGKILL is
    /// sent a process that has ended no more.
    #[test]
    fn a_send_that_read_the_run_as_going_is_decided_as_before() {
        let inbox = Arc::new(SignalInbox::default());
        let group = ThreadGroup::default();
        group.set_process_inbox(Arc::clone(&inbox));
        group.register(1, Arc::clone(&inbox));
        group.stop(ExitStatus::Exited(0));
        group.unregister(1);
        // What the next program on the inbox finds.
        let next = || {
            let group = ThreadGroup::default();
            group.set_process_inbox(Arc::clone(&inbox));
            group.register(1, Arc::clone(&inbox));
            let mut state = ThreadState::default();
            state.take_seat(inbox.tif(), state.signal_mask);
            inbox.drain(&mut state);
            group.drain_process(&mut state);
            state.pending.len()
        };
        group.send_as_outside(9, false).unwrap();
        assert_eq!(next(), 0);
        group.send_as_outside(9, true).unwrap();
        assert_eq!(next(), 1);
    }
    use std::sync::atomic::Ordering::SeqCst;

    #[test]
    fn a_process_counts_its_threads_faults_and_its_reaped_childrens() {
        let group = ThreadGroup::default();
        let first = Arc::new(crate::Usage::default());
        first.faults.store(3, SeqCst);
        first.kernel_faults.store(2, SeqCst);
        first.forced_faults.store(1, SeqCst);
        first.major_faults.store(2, SeqCst);
        let second = Arc::new(crate::Usage::default());
        second.forced_faults.store(4, SeqCst);
        group.register_cpu(1, Arc::clone(&first));
        group.register_cpu(2, second);
        let faults = |minor, major| crate::Faults { minor, major };
        // A major fault is not a minor one too.
        assert_eq!(first.minor_faults(), 6);
        assert_eq!(group.process_faults(), faults(10, 2));
        assert_eq!(group.children_faults(), faults(0, 0));
        group.reaped_faults(faults(7, 1));
        group.reaped_faults(faults(5, 0));
        assert_eq!(group.children_faults(), faults(12, 1));
        assert_eq!(group.waited_faults(), faults(22, 3));
    }

    /// Made a deadline task as it starts, a thread is marked as one, whichever
    /// comes first.
    #[test]
    fn a_thread_made_a_deadline_task_as_it_is_listed_is_marked() {
        for round in 0..5_000 {
            let group = ThreadGroup::default();
            let used = Arc::new(crate::Usage::default());
            let ready = std::sync::atomic::AtomicUsize::new(0);
            let meet = || {
                ready.fetch_add(1, SeqCst);
                while ready.load(SeqCst) < 2 {
                    std::hint::spin_loop();
                }
            };
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    meet();
                    group.register_cpu(5, Arc::clone(&used));
                });
                meet();
                group.change_sched(5, |sched| sched.policy = 6);
                group.mark_deadline(5, true);
            });
            assert!(used.deadline.load(SeqCst), "{round}");
        }
    }

    #[test]
    fn a_process_counts_its_threads_switches_and_its_reaped_childrens() {
        let group = ThreadGroup::default();
        let first = Arc::new(crate::Usage::default());
        first.switches.store(3, SeqCst);
        let second = Arc::new(crate::Usage::default());
        second.switches.store(4, SeqCst);
        group.register_cpu(1, first);
        group.register_cpu(2, second);
        assert_eq!(group.process_switches(), 7);
        assert_eq!(group.children_switches(), 0);
        group.reaped_switches(5);
        assert_eq!(group.children_switches(), 5);
        assert_eq!(group.waited_switches(), 12);
    }

    #[test]
    fn a_thread_counts_its_own_faults_and_keeps_when_it_was_made() {
        let group = ThreadGroup::default();
        let first = Arc::new(crate::Usage::default());
        first.faults.store(3, SeqCst);
        let second = Arc::new(crate::Usage::default());
        second.faults.store(4, SeqCst);
        group.register_cpu(1, first);
        group.register_cpu(2, second);
        let minor = |tid| group.thread_faults(tid).minor;
        assert_eq!(minor(1), 3);
        assert_eq!(minor(2), 4);
        assert_eq!(minor(3), 0);
        group.set_started(1, 100);
        group.set_started(2, 200);
        // Noted once, at the clone, not again at the first account.
        group.set_started(2, 300);
        assert_eq!((group.started(1), group.started(2)), (Some(100), Some(200)));
        // Thread 2's `execve` gives it the leader's ID and start, and it
        // keeps its own faults; the process's count keeps the old leader's.
        drop(group.end_exec(2, 1, Arc::default()));
        assert_eq!((group.started(1), group.started(2)), (Some(100), None));
        assert_eq!((minor(1), minor(2)), (4, 0));
        assert_eq!(group.process_faults().minor, 7);
    }

    #[test]
    fn a_rusage_gives_the_faults_as_ru_minflt_and_ru_majflt() {
        let bytes = crate::syscalls::rusage(crate::syscalls::ResourceUsage {
            cpu: crate::CpuTime {
                total: 3_500_000_000,
                system: 1_250_000_000,
            },
            peak: 0,
            faults: crate::Faults {
                minor: 41,
                major: 3,
            },
            switches: 9,
        });
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        // ru_utime and ru_stime, in seconds and microseconds.
        assert_eq!(
            [word(0), word(8), word(16), word(24)],
            [2, 250_000, 1, 250_000]
        );
        assert_eq!(u64::from_le_bytes(bytes[64..72].try_into().unwrap()), 41);
        assert_eq!(u64::from_le_bytes(bytes[72..80].try_into().unwrap()), 3);
        // `ru_nvcsw`, and no involuntary switch (`ru_nivcsw`).
        assert_eq!(u64::from_le_bytes(bytes[128..136].try_into().unwrap()), 9);
        assert_eq!(u64::from_le_bytes(bytes[136..144].try_into().unwrap()), 0);
    }
}
