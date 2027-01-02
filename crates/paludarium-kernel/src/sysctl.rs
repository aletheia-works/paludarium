//! The sysctls paludarium has under `/proc/sys`: the POSIX message queue
//! limits of `/proc/sys/fs/mqueue` (`queues_max`, `msg_max`,
//! `msgsize_max`, `msg_default`, `msgsize_default`), as Linux's
//! `ipc/mq_sysctl.c` has them, and the machine's aio events
//! (`/proc/sys/fs/aio-nr`, mode 0444) and their limit (`aio-max-nr`), as
//! `fs/aio.c` has them: unsigned longs (`proc_doulongvec_minmax`), whose
//! write takes no `-`, and which only root (user ID 0 outside any user
//! namespace) may open to write. The machine's inotify limits
//! (`/proc/sys/fs/inotify`), as `fs/notify/inotify/inotify_user.c` has
//! them, are root's in the same way: `max_user_instances` and
//! `max_user_watches` unsigned longs from 0 to `INT_MAX`, and
//! `max_queued_events` an `int` from 0; so are its fanotify limits
//! (`/proc/sys/fs/fanotify`, `fs/notify/fanotify/fanotify_user.c`):
//! `max_user_groups` and `max_user_marks` unsigned longs from 0 to
//! `INT_MAX`, `max_queued_events` and `watchdog_timeout` `int`s from 0.
//! The machine's `/proc/sys/fs/leases-enable` (1 at first) and
//! `/proc/sys/fs/lease-break-time` (45), as `fs/locks.c` has them, are
//! root's files of mode 0644 that take any `int` (`proc_dointvec`), as the
//! machine's `/proc/sys/kernel` files below are, and so is
//! `/proc/sys/fs/dir-notify-enable` (1 at first), with which `F_NOTIFY` is
//! `EINVAL` while 0, as `fs/notify/dnotify/dnotify.c` has it.
//!
//! `/proc/sys/kernel` has the System V IPC limits of the opener's IPC
//! namespace, as Linux's `ipc/ipc_sysctl.c` has them: `shmmax` and `shmall`
//! unsigned longs, `shmmni` and `msgmni` `int`s from 0 to `IPCMNI`, `msgmax`
//! and `msgmnb` `int`s from 0, and `sem`, four `int`s (`semmsl`, `semmns`,
//! `semopm`, `semmni`) read with tabs between them and written as many as
//! are given, the ones before a bad one kept, and `semmni` back as it was
//! unless it ends from 0 to `IPCMNI` (`ERANGE`, `proc_ipc_sem_dointvec`). Their
//! owners and who may write them are the mqueue files'. So are those of
//! `shm_rmid_forced`, 0 or 1, which removes the orphaned segments no mapping
//! shows once set ([`crate::shm::Segments::set_rmid_forced`]), and
//! `auto_msgmni`, which reads 0 and takes 0 or 1 to no effect. Each
//! `*_next_id` (`shm`, `sem`, `msg`) is the ID the next object of its kind
//! takes, -1 for none, which a write from 0 sets: mode 0444, which
//! `ipc_permissions` makes 0666 for whoever has `CAP_CHECKPOINT_RESTORE` or
//! `CAP_SYS_ADMIN` over the namespace's user namespace. Beside them are the
//! machine's `perf_cpu_time_max_percent`, `perf_event_max_sample_rate`,
//! `perf_event_mlock_kb`, `perf_event_paranoid` and
//! `unprivileged_bpf_disabled` ([`Machine`]), which [`crate::perf`] and
//! [`crate::bpf`] check: root's files of mode 0644, which only root opens to
//! write. `perf_event_mlock_kb` and `perf_event_paranoid` take any `int`
//! (`proc_dointvec`); `perf_cpu_time_max_percent` 0 to 100, and
//! `perf_event_max_sample_rate` 1 or more, refused (`EINVAL`) while
//! `perf_cpu_time_max_percent` is 0 or 100, as Linux's
//! `perf_event_max_sample_rate_handler`;
//! `unprivileged_bpf_disabled` takes 0 to 2 from a writer with
//! `CAP_SYS_ADMIN` (`EPERM` before anything else, so also for an empty write
//! or one past the start), and once 1 it stays (`EPERM`), as Linux's
//! `bpf_unpriv_handler`.
//!
//! `/proc/sys/kernel/yama` has the machine's `ptrace_scope`, as
//! `security/yama/yama_lsm.c` has it: root's, of mode 0644, 1 at first as
//! on Debian, Ubuntu and the CI runners, which [`crate::processes`] and
//! [`crate::ptrace`] check. A write needs `CAP_SYS_PTRACE` (`EPERM`, before
//! anything else, also for an empty write or one past the start), as
//! `yama_dointvec_minmax` asks; it takes 0 to 3, and once 3 it stays
//! (`EINVAL`).
//!
//! `/proc/sys/kernel/keys` has the machine's key sysctls, as
//! `security/keys/sysctl.c` has them ([`crate::keys::Limits`]): root's
//! `int`s of mode 0644 (`proc_dointvec_minmax`), which only root opens to
//! write. `maxkeys` and `maxbytes` (200 and 20000 at first) are the quota
//! of keys and of bytes of each user but root, and `root_maxkeys` and
//! `root_maxbytes` (1000000 and 25000000) root's, each from 1; `gc_delay`
//! (300) is the seconds an expired key stays linked, and
//! `persistent_keyring_expiry` (259200) the seconds a persistent keyring
//! lives after its last use, each from 0; all of them to `INT_MAX`.
//!
//! `/proc/sys/kernel` has the machine's constants ([`Constant`]), root's
//! and of mode 0444: `cap_last_cap` and `ngroups_max`, as
//! `kernel/sysctl.c` has them, and `seccomp/actions_avail`, as
//! `kernel/seccomp.c`; and `kernel/random` the files of
//! `drivers/char/random.c`, of which `urandom_min_reseed_secs` and
//! `write_wakeup_threshold` are of mode 0644 and take a write to no effect.
//!
//! `/proc/sys/fs/nr_open` and `/proc/sys/fs/pipe-max-size` are the
//! machine's `unsigned int`s (`proc_douintvec_minmax`), root's of mode 0644:
//! `nr_open` from 64 to `INT_MAX` cut to a multiple of 64, which bounds
//! RLIMIT_NOFILE and how far a descriptor table grows
//! ([`crate::files::Files`]), and `pipe-max-size` rounded as `fs/pipe.c`'s
//! `round_pipe_size` rounds it, which bounds the pipes of a user without
//! `CAP_SYS_RESOURCE` ([`crate::sockets::PipeEnd::set_size`]).
//! `/proc/sys/fs/pipe-user-pages-soft` (16384 at first) and
//! `pipe-user-pages-hard` (0, no limit) are the machine's `unsigned long`s
//! (`proc_doulongvec_minmax`), root's of mode 0644: how many pages the pipes
//! of a user without `CAP_SYS_RESOURCE` and `CAP_SYS_ADMIN` may hold before
//! its new pipes get 2 pages, and none at all
//! ([`crate::sockets::PipePages`]).
//!
//! `/proc/sys/fs/suid_dumpable` is the machine's `int` from 0 to 2
//! (`proc_dointvec_minmax`), root's of mode 0644, 0 at first: how dumpable
//! a process becomes when its credentials change or it runs a program that
//! it may not read or that sets its IDs ([`crate::processes::Dumpable`]).
//! `/proc/sys/fs/protected_hardlinks` (0 or 1), `protected_fifos` and
//! `protected_regular` (0 to 2) are the machine's `int`s
//! (`proc_dointvec_minmax`), root's of mode 0644, 0 at first, as
//! `fs/namei.c` has them: whether a user may link a file that is not its
//! own ([`crate::permissions::may_link`]), and open with `O_CREAT` one that
//! is there in a sticky directory ([`crate::permissions::may_create_in_sticky`]).
//! `protected_symlinks` (0 or 1), as they are, is whether a user may follow
//! another's symbolic link in one ([`crate::permissions::may_follow_links`]).
//! `/proc/sys/vm/mmap_min_addr` is the machine's `unsigned long`
//! (`proc_doulongvec_minmax`), root's of mode 0644, 65536 at first, below
//! which nothing is mapped without a fixed address, nor with one without
//! `CAP_SYS_RAWIO` ([`paludarium_mmu::MinAddr`]); a write needs
//! `CAP_SYS_RAWIO` (`EPERM`, before anything else), as
//! `mmap_min_addr_handler` asks. `/proc/sys/vm/max_map_count` is the
//! machine's `int` from 0 (`proc_dointvec_minmax`), root's of mode 0644,
//! 65530 at first: how many VMAs every address space may have
//! ([`paludarium_mmu::MaxMapCount`]).
//!
//! `/proc/sys/kernel` also shows the names of the UTS namespace of who
//! reads or writes ([`Uts`]), as `kernel/utsname_sysctl.c` has them: strings
//! (`proc_dostring`), of which only root may write `hostname` and
//! `domainname`; and `pid_max`, of the opener's own PID namespace, as
//! `kernel/pid.c` registers one for each: an `int` from 301 to 4194304
//! (`proc_dointvec_minmax`), of mode 0644, which belongs to the root of the
//! user namespace that owns the PID namespace, and which that root, or
//! whoever has `CAP_SYS_ADMIN` over it, may open to write
//! (`pid_table_root_permissions`), below which the namespace hands out its
//! numbers ([`crate::namespaces::next_number`]). `threads-max` is the
//! machine's `int` from 1 to 2^30 - 1, root's of mode 0644: how many tasks
//! there may be, in every namespace together.
//!
//! `/proc/sys/vm` has `unprivileged_userfaultfd`, the machine's as the perf
//! ones are, 0 or 1 (`proc_dointvec_minmax`), which lets [`crate::userfaultfd`]
//! take the kernel's faults for anyone; `overcommit_memory`, the machine's
//! too, 0 to 2 (`proc_dointvec_minmax`), which says what memory a request
//! may charge ([`crate::processes::Processes::overcommit`]);
//! `overcommit_ratio` (50 at first, any `int`, `proc_dointvec`) and
//! `overcommit_kbytes` (0, `proc_doulongvec_minmax`), the machine's too,
//! which give `/proc/meminfo`'s `CommitLimit` ([`Machine::commit_limit`])
//! and of which a write that goes through, empty or past the start too,
//! sets the other to 0; `user_reserve_kbytes` and `admin_reserve_kbytes`,
//! the machine's `unsigned long`s (`proc_doulongvec_minmax`), root's of
//! mode 0644, 131072 and 8192 at first as `init_user_reserve` and
//! `init_admin_reserve` set them for 4 GiB all free, which strict
//! overcommit keeps from a request ([`Machine::reserves`]); and
//! `drop_caches`, as
//! `fs/drop_caches.c` has it:
//! root's, of mode 0200, which no one opens to read (`EACCES`) and only root
//! to write; a write takes an `int` from 1 to 4, and each that goes through
//! drops as its value says, 2 evicting the evictable fanotify marks of the
//! inodes nothing uses ([`crate::fanotify::Registry::evict`]).
//!
//! `/proc/sys/user` has how many namespaces of each kind a user of the
//! opener's own user namespace may have (`max_user_namespaces` and its
//! like), and how many inotify instances and watches and fanotify groups
//! and marks ([`crate::namespace_counts`]), which in the first user
//! namespace are those of `/proc/sys/fs`. As `kernel/ucount.c` has them,
//! they are unsigned longs from 0 to `INT_MAX` (`proc_doulongvec_minmax`),
//! root's of mode 0644, which whoever has `CAP_SYS_RESOURCE` in that user
//! namespace may open to write and nobody else, root neither.
//!
//! Each file of `/proc/sys/fs/mqueue` is the opener's IPC namespace's
//! ([`crate::mqueue::Limits`]), so a new namespace shows Linux's defaults again. A read gives the value
//! and a newline from the start of the file, nothing from elsewhere; a
//! write at the start sets it as Linux's `proc_dointvec_minmax` reads one
//! `int` (spaces, an optional `-`, digits in base 10, or 16 after `0x` or 8
//! after `0`, then a space, tab or newline or the end), bounded as Linux
//! bounds each (`EINVAL`), and consumes what it read and the spaces after
//! it; a write elsewhere is taken and does nothing, as
//! `sysctl_writes_strict` has it. A file's mode is 0644, and only the root
//! of the user namespace that owns the IPC namespace may open it to write
//! (`mq_permissions`, `EACCES`). A write asks the writer again, as Linux's
//! `proc_sys_call_handler` does (`EPERM`) ([`write`], [`write_as`]). Each
//! file has an inode of its own and a size of 0 ([`stat`]), so, as on
//! Linux, `copy_file_range` never writes one: from another filesystem it is
//! `EXDEV`, and from a sysctl it copies nothing.
use crate::events::{DEFAULT_POLLMASK, ReadinessHub};
use crate::ipc::IPCMNI;
use crate::mqueue::{HARD_MSGMAX, HARD_MSGSIZEMAX, Limits};
use crate::namespace_counts::{Item, Ledger, MOST};
use crate::namespaces::{IpcSpace, Kind as NamespaceKind, Namespace, Seen};
use crate::netconf::Target;
use crate::syscalls::Context;
use crate::users::Ids as Kind;
use paludarium_host::{DirectoryEntry, FileHandle, FileStat};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;

/// Yama's `ptrace_scope` at first (`YAMA_SCOPE_RELATIONAL`), and the
/// highest, which stays once set (`YAMA_SCOPE_NO_ATTACH`).
pub(crate) const YAMA_SCOPE_RELATIONAL: i32 = 1;
pub(crate) const YAMA_SCOPE_NO_ATTACH: i32 = 3;

/// The least of `msg_max` and `msg_default` (`MIN_MSGMAX`), and of
/// `msgsize_max` and `msgsize_default` (`MIN_MSGSIZEMAX`).
const MIN_MSGMAX: i32 = 1;
const MIN_MSGSIZEMAX: i32 = 128;

/// A directory of `/proc/sys` paludarium has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Directory {
    Sys,
    Fs,
    Mqueue,
    Inotify,
    Fanotify,
    Kernel,
    /// `kernel/yama`, which has `ptrace_scope` alone.
    Yama,
    /// `kernel/keys`, of the machine's key sysctls ([`Keys`]).
    Keys,
    /// `kernel/random`, whose files are [`Constant`]s.
    Random,
    /// `kernel/seccomp`, which has `actions_avail` alone.
    Seccomp,
    /// `vm`, which has `drop_caches` alone.
    Vm,
    /// `user`, of the limits of the user namespace of who looks ([`USER`]).
    User,
    /// `net`, and in it `core` ([`crate::net_core`]), `ipv4`, `ipv6`, their
    /// `conf` and a device's directory in each, and IPv6's `icmp`.
    Net,
    Core,
    Ipv4,
    Ipv6,
    Icmp6,
    Conf4,
    Conf6,
    Device4(Target),
    Device6(Target),
    /// `ipv4/neigh`, or `ipv6/neigh` where `true`, and in it `default`'s
    /// directory (`None`) and a device's, by its index
    /// ([`crate::neigh_parms`]).
    Neigh(bool),
    NeighOf(bool, Option<i32>),
}

impl Directory {
    /// Whether it is one of `/proc/sys/net`'s, which belong to the root of
    /// the user namespace that owns the network namespace
    /// (`net_ctl_set_ownership`).
    fn net(self) -> bool {
        matches!(
            self,
            Self::Net
                | Self::Core
                | Self::Ipv4
                | Self::Ipv6
                | Self::Icmp6
                | Self::Conf4
                | Self::Conf6
                | Self::Device4(_)
                | Self::Device6(_)
                | Self::Neigh(_)
                | Self::NeighOf(..)
        )
    }
}

/// A file of `/proc/sys/net`, of the caller's network namespace
/// ([`crate::netconf`]): `ipv4/fib_multipath_hash_seed`, and each family's
/// `fib_multipath_hash_policy` and `fib_multipath_hash_fields`
/// ([`crate::multipath`]), `ipv4/fib_multipath_use_neigh`, `ipv4/ip_forward` (`all`'s forwarding),
/// `ipv4/ip_default_ttl`, `ip_nonlocal_bind` of `ipv4` and of `ipv6`,
/// `ipv4/tcp_notsent_lowat`, `ipv4/tcp_shrink_window`,
/// `ipv6/auto_flowlabels`, ICMP's limits
/// ([`crate::inet::icmp_limit`]: `ipv4/icmp_msgs_burst`,
/// `icmp_msgs_per_sec`, `icmp_ratelimit` and `icmp_ratemask`, and
/// `ipv6/icmp/ratelimit` and `ratemask`),
/// `ipv4/conf/<device>/forwarding` and `rp_filter`, and
/// `ipv6/conf/<device>/accept_dad`, `disable_ipv6`, `forwarding` and
/// `hop_limit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Net {
    IpForward,
    /// `fib_multipath_hash_seed`.
    HashSeed,
    /// `fib_multipath_hash_policy`, IPv6's where `true`.
    HashPolicy(bool),
    /// `fib_multipath_hash_fields`, IPv6's where `true`.
    HashFields(bool),
    /// `fib_multipath_use_neigh`.
    UseNeigh,
    /// `tcp_shrink_window`.
    ShrinkWindow,
    /// IPv6's `auto_flowlabels`.
    AutoFlowlabels,
    /// IPv4's `ip_default_ttl`.
    DefaultTtl,
    /// `ip_nonlocal_bind`, IPv6's where `true`.
    NonlocalBind(bool),
    /// `tcp_notsent_lowat`.
    NotsentLowat,
    /// `icmp_ratelimit`, IPv6's `icmp/ratelimit` where `true`.
    IcmpRatelimit(bool),
    /// IPv4's `icmp_ratemask`.
    IcmpRatemask,
    /// IPv6's `icmp/ratemask`.
    IcmpRatemask6,
    /// IPv4's `icmp_msgs_per_sec`.
    IcmpPerSecond,
    /// IPv4's `icmp_msgs_burst`.
    IcmpBurst,
    Forwarding(Target),
    RpFilter(Target),
    DisableIpv6(Target),
    Forwarding6(Target),
    AcceptDad(Target),
    HopLimit(Target),
    /// A value of a neighbour table's parameters, IPv6's where `true`, of
    /// `default` (`None`) or a device, by its index.
    Neigh(bool, Option<i32>, crate::neigh_parms::Var),
}

/// A file of a device's directory, by name, and what it is for a device.
type DeviceFile = (&'static [u8], fn(Target) -> Net);
/// The files of a device's directory of `ipv4/conf` and `ipv6/conf`, in
/// Linux's order.
const CONF4: [DeviceFile; 2] = [
    (b"forwarding", Net::Forwarding),
    (b"rp_filter", Net::RpFilter),
];
const CONF6: [DeviceFile; 4] = [
    (b"accept_dad", Net::AcceptDad),
    (b"disable_ipv6", Net::DisableIpv6),
    (b"forwarding", Net::Forwarding6),
    (b"hop_limit", Net::HopLimit),
];

/// A file of `/proc/sys/fs/mqueue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Setting {
    MsgDefault,
    MsgMax,
    MsgsizeDefault,
    MsgsizeMax,
    QueuesMax,
}

/// The settings by name, in the order Linux lists them: a directory's
/// entries by name, as its tree keeps them (`namecmp`, which puts a name
/// before a longer one it begins).
const SETTINGS: [(&[u8], Setting); 5] = [
    (b"msg_default", Setting::MsgDefault),
    (b"msg_max", Setting::MsgMax),
    (b"msgsize_default", Setting::MsgsizeDefault),
    (b"msgsize_max", Setting::MsgsizeMax),
    (b"queues_max", Setting::QueuesMax),
];

impl Setting {
    /// Its value among `limits`, and the bounds a write keeps to: none
    /// for `queues_max` (`proc_dointvec`).
    fn of(self, limits: &Limits) -> (&AtomicI32, Option<(i32, i32)>) {
        match self {
            Self::QueuesMax => (&limits.queues_max, None),
            Self::MsgMax => (&limits.msg_max, Some((MIN_MSGMAX, HARD_MSGMAX))),
            Self::MsgsizeMax => (&limits.msgsize_max, Some((MIN_MSGSIZEMAX, HARD_MSGSIZEMAX))),
            Self::MsgDefault => (&limits.msg_default, Some((MIN_MSGMAX, HARD_MSGMAX))),
            Self::MsgsizeDefault => (
                &limits.msgsize_default,
                Some((MIN_MSGSIZEMAX, HARD_MSGSIZEMAX)),
            ),
        }
    }
}

/// A file of `/proc/sys/fs` for aio.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Aio {
    MaxNr,
    Nr,
}

/// The inotify files by name, in the order Linux lists them (by name).
const INOTIFY: [(&[u8], Entry); 3] = [
    (b"max_queued_events", Entry::InotifyEvents),
    (
        b"max_user_instances",
        Entry::FirstUser(Item::InotifyInstance),
    ),
    (b"max_user_watches", Entry::FirstUser(Item::InotifyWatch)),
];

/// A file of `/proc/sys/kernel/keys` ([`crate::keys::Limits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Keys {
    GcDelay,
    Maxbytes,
    Maxkeys,
    PersistentKeyringExpiry,
    RootMaxbytes,
    RootMaxkeys,
}

/// The key files by name, in the order Linux lists them (by name).
const KEYS: [(&[u8], Keys); 6] = [
    (b"gc_delay", Keys::GcDelay),
    (b"maxbytes", Keys::Maxbytes),
    (b"maxkeys", Keys::Maxkeys),
    (b"persistent_keyring_expiry", Keys::PersistentKeyringExpiry),
    (b"root_maxbytes", Keys::RootMaxbytes),
    (b"root_maxkeys", Keys::RootMaxkeys),
];

impl Keys {
    /// Its value in `limits`, and the least it takes: 0 for the times, 1
    /// for the quotas.
    fn of(self, limits: &crate::keys::Limits) -> (&AtomicI32, i32) {
        match self {
            Self::GcDelay => (&limits.gc_delay, 0),
            Self::PersistentKeyringExpiry => (&limits.persistent_keyring_expiry, 0),
            Self::Maxbytes => (&limits.maxbytes, 1),
            Self::Maxkeys => (&limits.maxkeys, 1),
            Self::RootMaxbytes => (&limits.root_maxbytes, 1),
            Self::RootMaxkeys => (&limits.root_maxkeys, 1),
        }
    }
}

/// A file of `/proc/sys/fs/fanotify` whose limit only fanotify has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Fanotify {
    QueuedEvents,
    WatchdogTimeout,
}

/// The fanotify files by name, in the order Linux lists them (by name).
const FANOTIFY: [(&[u8], Entry); 4] = [
    (
        b"max_queued_events",
        Entry::Fanotify(Fanotify::QueuedEvents),
    ),
    (b"max_user_groups", Entry::FirstUser(Item::FanotifyGroup)),
    (b"max_user_marks", Entry::FirstUser(Item::FanotifyMark)),
    (
        b"watchdog_timeout",
        Entry::Fanotify(Fanotify::WatchdogTimeout),
    ),
];

/// A file of `/proc/sys/kernel` that shows a field of the reader's UTS
/// namespace (`uts_kern_table`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Uts {
    Arch,
    Domainname,
    Hostname,
    Osrelease,
    Ostype,
    Version,
}

impl Uts {
    /// Whether it is one `sethostname` or `setdomainname` sets too, of mode
    /// 0644; the others are 0444.
    fn writable(self) -> bool {
        matches!(self, Self::Hostname | Self::Domainname)
    }
    /// The field in `namespace`, up to its first NUL.
    fn value(self, namespace: &Namespace) -> Vec<u8> {
        let mut value = match self {
            Self::Arch => crate::namespaces::MACHINE.to_vec(),
            Self::Osrelease => crate::namespaces::RELEASE.to_vec(),
            Self::Ostype => crate::namespaces::SYSNAME.to_vec(),
            Self::Version => crate::namespaces::VERSION.to_vec(),
            Self::Hostname => namespace.names().host,
            Self::Domainname => namespace.names().domain,
        };
        value.truncate(value.iter().position(|&b| b == 0).unwrap_or(value.len()));
        value
    }
    /// A read of `buf` at `position`, as `_proc_do_string` gives it: what is
    /// left of the string, and a newline if it all fits with one more byte.
    fn read(self, namespace: &Namespace, buf: &mut [u8], position: &mut u64) -> usize {
        read_string(&self.value(namespace), buf, position)
    }
    /// A write of `buf` at `position`, as `proc_do_uts_string` takes it with
    /// `sysctl_writes_strict`: all of it, up to a NUL or newline, into the
    /// name at that offset, 64 bytes at most, and a NUL after it, which
    /// leaves the bytes past that as they were; past the name's end nothing,
    /// the position as it was.
    fn write(self, namespace: &Namespace, buf: &[u8], position: &mut u64) -> usize {
        namespace.change_name(self == Self::Domainname, |name| {
            let mut field = [0; crate::namespaces::NAME_LENGTH + 1];
            field[..name.len()].copy_from_slice(name);
            let length = field.iter().position(|&b| b == 0).unwrap_or(0);
            let Some(start) = usize::try_from(*position).ok().filter(|&at| at <= length) else {
                return buf.len();
            };
            *position += buf.len() as u64;
            let room = crate::namespaces::NAME_LENGTH - start;
            let taken = buf
                .iter()
                .take(room)
                .take_while(|&&b| !matches!(b, 0 | b'\n'))
                .count();
            field[start..start + taken].copy_from_slice(&buf[..taken]);
            field[start + taken] = 0;
            let end = field.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
            *name = field[..end].to_vec();
            buf.len()
        })
    }
}

/// The processes, and the process and thread among them whose system call
/// runs, Linux's `current`.
fn calling(
    processes: &Weak<crate::processes::Processes>,
) -> Result<
    (
        Arc<crate::processes::Processes>,
        Arc<crate::threads::ThreadGroup>,
        u32,
    ),
    Errno,
> {
    const ESRCH: Errno = Errno(3);
    let (pid, tid) = crate::proc::caller();
    let processes = processes.upgrade().ok_or(ESRCH)?;
    let group = processes.group_of(pid).ok_or(ESRCH)?;
    Ok((processes, group, tid))
}

/// The processes and the PID namespace of the thread whose system call
/// runs, which `pid_ns_ctl_handler` takes from `current`
/// (`task_active_pid_ns`) at each read and write.
fn calling_pid_space(
    processes: &Weak<crate::processes::Processes>,
) -> Result<(Arc<crate::processes::Processes>, Arc<Namespace>), Errno> {
    let (processes, group, tid) = calling(processes)?;
    let space = Arc::clone(&group.namespaces(tid).pid);
    Ok((processes, space))
}

/// An open file of `/proc/sys/kernel` that shows a UTS namespace's field.
struct UtsFile {
    file: Uts,
    processes: Weak<crate::processes::Processes>,
    machine: Arc<Machine>,
    hub: Arc<ReadinessHub>,
    /// The change it was open at or last told a poll of, which Linux keeps
    /// in `filp->private_data`, so a `dup` and a child share it.
    seen: AtomicU64,
}

impl UtsFile {
    fn opened(c: &Context<'_>, file: Uts) -> Self {
        let machine = Arc::clone(&c.processes.sysctls);
        Self {
            file,
            processes: Arc::downgrade(c.processes),
            hub: Arc::clone(&c.files.readiness),
            seen: AtomicU64::new(machine.uts_events(file == Uts::Domainname)),
            machine,
        }
    }
    /// The UTS namespace of the thread whose system call runs, which
    /// Linux's `get_uts` takes from `current`.
    fn namespace(&self) -> Result<Arc<Namespace>, Errno> {
        let (_, group, tid) = calling(&self.processes)?;
        Ok(Arc::clone(&group.namespaces(tid).uts))
    }
    fn read(&self, buf: &mut [u8], position: &mut u64) -> Result<usize, Errno> {
        Ok(self.file.read(&*self.namespace()?, buf, position))
    }
    /// [`Uts::write`], which tells of a change whatever it wrote, as
    /// `proc_do_uts_string` does.
    fn write(&self, buf: &[u8], position: &mut u64) -> Result<usize, Errno> {
        let written = self.file.write(&*self.namespace()?, buf, position);
        self.machine
            .uts_changed(self.file == Uts::Domainname, &self.hub);
        Ok(written)
    }
    /// How often what it shows changed: never, but for the two whose table
    /// entry has a `poll`.
    fn changes(&self) -> u64 {
        if self.file.writable() {
            self.machine.uts_events(self.file == Uts::Domainname)
        } else {
            self.seen.load(Ordering::SeqCst)
        }
    }
    /// Has `waiter` hear of what it shows changing: only the two whose
    /// table entry has a `poll` change.
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        if !self.file.writable() {
            return false;
        }
        self.machine.uts_watchers[usize::from(self.file == Uts::Domainname)].add(waiter);
        true
    }
}

/// A file of `/proc/sys/kernel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kernel {
    AutoMsgmni,
    MsgNextId,
    Msgmax,
    Msgmnb,
    Msgmni,
    PerfCpuTimeMaxPercent,
    PerfEventMaxSampleRate,
    PerfEventMlockKb,
    PerfEventParanoid,
    Sem,
    SemNextId,
    /// `kernel.sched_rt_period_us` and `kernel.sched_rt_runtime_us`
    /// (`kernel/sched/rt.c`), the machine's `int`s: the share of each CPU
    /// that real-time and deadline tasks may take ([`Machine::rt_share`]).
    SchedRtPeriodUs,
    SchedRtRuntimeUs,
    ShmNextId,
    ShmRmidForced,
    Shmall,
    Shmmax,
    Shmmni,
    UnprivilegedBpfDisabled,
    /// `kernel.max_lock_depth` (`kernel/locking/rtmutex_api.c`), the
    /// machine's `int`, which the futexes keep
    /// ([`crate::futex::Futexes::max_lock_depth`]).
    MaxLockDepth,
    /// `/proc/sys/fs/leases-enable` and `/proc/sys/fs/lease-break-time`,
    /// the machine's as these are, which Linux's `fs/locks.c` registers
    /// under `fs`.
    LeasesEnable,
    LeaseBreakTime,
    /// `/proc/sys/fs/dir-notify-enable`, the machine's, which Linux's
    /// `fs/notify/dnotify/dnotify.c` registers under `fs`.
    DirNotifyEnable,
    /// `vm.unprivileged_userfaultfd`, the machine's as the perf ones are,
    /// though under `/proc/sys/vm`.
    UnprivilegedUserfaultfd,
    /// `/proc/sys/vm/overcommit_memory` (`mm/util.c`), the machine's `int`:
    /// how the machine would charge memory against overcommit.
    OvercommitMemory,
    /// `/proc/sys/vm/overcommit_ratio` and `overcommit_kbytes`
    /// (`mm/util.c`), the machine's `int` and `unsigned long`: the share of
    /// memory, or the KiB, that the commit limit is ([`Machine::commit_limit`]).
    /// A write to either that goes through sets the other to 0.
    OvercommitRatio,
    OvercommitKbytes,
    /// `/proc/sys/vm/user_reserve_kbytes` and `admin_reserve_kbytes`
    /// (`mm/util.c`), the machine's `unsigned long`s: the KiB that strict
    /// overcommit keeps for the rest of a process's memory and for
    /// whoever has `CAP_SYS_ADMIN` ([`Machine::reserves`]).
    UserReserveKbytes,
    AdminReserveKbytes,
    /// `kernel.yama.ptrace_scope`, the machine's, under
    /// `/proc/sys/kernel/yama`.
    PtraceScope,
    /// `/proc/sys/fs/nr_open` (`fs/file_table.c`) and
    /// `/proc/sys/fs/pipe-max-size` (`fs/pipe.c`), the machine's
    /// `unsigned int`s.
    NrOpen,
    PipeMaxSize,
    /// `/proc/sys/fs/pipe-user-pages-hard` and `pipe-user-pages-soft`
    /// (`fs/pipe.c`), the machine's `unsigned long`s: how many pages a
    /// user's pipes may hold ([`crate::sockets::PipePages`]).
    PipeUserPagesHard,
    PipeUserPagesSoft,
    /// `/proc/sys/fs/suid_dumpable` (`fs/exec.c`), the machine's `int`: how
    /// dumpable a process becomes when its credentials change or its exec
    /// is not of the same IDs ([`crate::processes::Dumpable`]).
    SuidDumpable,
    /// `/proc/sys/fs/protected_hardlinks`, `protected_fifos` and
    /// `protected_regular` (`fs/namei.c`), the machine's `int`s, and
    /// `protected_symlinks`.
    ProtectedHardlinks,
    ProtectedFifos,
    ProtectedRegular,
    ProtectedSymlinks,
    /// `/proc/sys/vm/mmap_min_addr` (`security/min_addr.c`), the machine's
    /// `unsigned long`, which every address space looks at
    /// ([`paludarium_mmu::MinAddr`]).
    MmapMinAddr,
    /// `/proc/sys/vm/max_map_count` (`mm/mmap.c`), the machine's `int`: how
    /// many VMAs every address space may have
    /// ([`paludarium_mmu::MaxMapCount`]).
    MaxMapCount,
    /// `/proc/sys/kernel/threads-max`, the machine's `int`: how many tasks
    /// it may have ([`crate::processes::Processes::charge_task`]).
    ThreadsMax,
}

/// The `/proc/sys/kernel` files by name, in the order Linux lists them (by
/// name).
const KERNEL: [(&[u8], Entry); 31] = [
    (b"arch", Entry::Uts(Uts::Arch)),
    (b"auto_msgmni", Entry::Kernel(Kernel::AutoMsgmni)),
    (b"cap_last_cap", Entry::Constant(Constant::CapLastCap)),
    (b"domainname", Entry::Uts(Uts::Domainname)),
    (b"hostname", Entry::Uts(Uts::Hostname)),
    (b"max_lock_depth", Entry::Kernel(Kernel::MaxLockDepth)),
    (b"msg_next_id", Entry::Kernel(Kernel::MsgNextId)),
    (b"msgmax", Entry::Kernel(Kernel::Msgmax)),
    (b"msgmnb", Entry::Kernel(Kernel::Msgmnb)),
    (b"msgmni", Entry::Kernel(Kernel::Msgmni)),
    (b"ngroups_max", Entry::Constant(Constant::NgroupsMax)),
    (b"ns_last_pid", Entry::NsLastPid),
    (b"osrelease", Entry::Uts(Uts::Osrelease)),
    (b"ostype", Entry::Uts(Uts::Ostype)),
    (
        b"perf_cpu_time_max_percent",
        Entry::Kernel(Kernel::PerfCpuTimeMaxPercent),
    ),
    (
        b"perf_event_max_sample_rate",
        Entry::Kernel(Kernel::PerfEventMaxSampleRate),
    ),
    (
        b"perf_event_mlock_kb",
        Entry::Kernel(Kernel::PerfEventMlockKb),
    ),
    (
        b"perf_event_paranoid",
        Entry::Kernel(Kernel::PerfEventParanoid),
    ),
    (b"pid_max", Entry::PidMax),
    (
        b"sched_rt_period_us",
        Entry::Kernel(Kernel::SchedRtPeriodUs),
    ),
    (
        b"sched_rt_runtime_us",
        Entry::Kernel(Kernel::SchedRtRuntimeUs),
    ),
    (b"sem", Entry::Kernel(Kernel::Sem)),
    (b"sem_next_id", Entry::Kernel(Kernel::SemNextId)),
    (b"shm_next_id", Entry::Kernel(Kernel::ShmNextId)),
    (b"shm_rmid_forced", Entry::Kernel(Kernel::ShmRmidForced)),
    (b"shmall", Entry::Kernel(Kernel::Shmall)),
    (b"shmmax", Entry::Kernel(Kernel::Shmmax)),
    (b"shmmni", Entry::Kernel(Kernel::Shmmni)),
    (b"threads-max", Entry::Kernel(Kernel::ThreadsMax)),
    (
        b"unprivileged_bpf_disabled",
        Entry::Kernel(Kernel::UnprivilegedBpfDisabled),
    ),
    (b"version", Entry::Uts(Uts::Version)),
];

/// A file of `/proc/sys/kernel` that no write changes: the machine's
/// `cap_last_cap` and `ngroups_max` (`kernel/sysctl.c`), seccomp's
/// `actions_avail` (`kernel/seccomp.c`) and the files of `kernel/random`
/// (`drivers/char/random.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Constant {
    CapLastCap,
    NgroupsMax,
    ActionsAvail,
    BootId,
    EntropyAvail,
    Poolsize,
    UrandomMinReseedSecs,
    Uuid,
    WriteWakeupThreshold,
}

/// The `/proc/sys/kernel/random` files by name, in the order Linux lists
/// them (by name).
const RANDOM: [(&[u8], Constant); 6] = [
    (b"boot_id", Constant::BootId),
    (b"entropy_avail", Constant::EntropyAvail),
    (b"poolsize", Constant::Poolsize),
    (b"urandom_min_reseed_secs", Constant::UrandomMinReseedSecs),
    (b"uuid", Constant::Uuid),
    (b"write_wakeup_threshold", Constant::WriteWakeupThreshold),
];

/// The bits of the input pool (`POOL_BITS`), which `poolsize` shows and
/// `entropy_avail` and `write_wakeup_threshold` too: a pool that is ready,
/// as each is once a machine has booted (`POOL_READY_BITS`).
pub(crate) const POOL_BITS: i32 = 256;

/// `fs.nr_open` at first, and the least and most a write may set it to
/// (`sysctl_nr_open`, `sysctl_nr_open_min`, `sysctl_nr_open_max`): 2^20,
/// `BITS_PER_LONG`, and `INT_MAX` cut to a multiple of `BITS_PER_LONG`.
pub(crate) const NR_OPEN: u32 = 1 << 20;
const NR_OPEN_MIN: u32 = 64;
const NR_OPEN_MAX: u32 = i32::MAX as u32 & !63;

/// `fs.pipe-max-size` at first (`pipe_max_size`).
const PIPE_MAX_SIZE: u32 = 1 << 20;

impl Constant {
    /// Whether it is root's of mode 0644, whose write Linux's
    /// `proc_do_rointvec` takes whole and ignores; the others are 0444.
    fn writable(self) -> bool {
        matches!(
            self,
            Self::UrandomMinReseedSecs | Self::WriteWakeupThreshold
        )
    }
    /// The `int` it shows (`proc_dointvec`), or none for a string.
    fn int(self) -> Option<i32> {
        Some(match self {
            Self::CapLastCap => crate::credentials::CAP_LAST_CAP as i32,
            Self::NgroupsMax => crate::credentials::MAX_GROUPS as i32,
            Self::EntropyAvail | Self::Poolsize | Self::WriteWakeupThreshold => POOL_BITS,
            // `CRNG_RESEED_INTERVAL / HZ`.
            Self::UrandomMinReseedSecs => 60,
            Self::ActionsAvail | Self::BootId | Self::Uuid => return None,
        })
    }
    /// The string it shows (`proc_dostring`), made anew for each read as
    /// `proc_do_uuid` makes it: `uuid` a new random UUID each time,
    /// `boot_id` the machine's, drawn at its first read.
    fn string(self, machine: &Machine, host: &dyn paludarium_host::Host) -> Vec<u8> {
        match self {
            Self::ActionsAvail => crate::seccomp::ACTIONS_AVAIL.to_vec(),
            Self::BootId => uuid_string(&machine.boot_id(host)),
            _ => uuid_string(&random_uuid(host)),
        }
    }
}

/// A random UUID, as `generate_random_uuid` makes one: version 4, of the
/// variant RFC 4122 gives.
fn random_uuid(host: &dyn paludarium_host::Host) -> [u8; 16] {
    let mut uuid = [0; 16];
    let _ = host.random_bytes(&mut uuid);
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

/// `uuid` as `%pU` prints it: 32 lowercase hexadecimal digits in groups of
/// 8, 4, 4, 4 and 12 with dashes between them.
fn uuid_string(uuid: &[u8; 16]) -> Vec<u8> {
    let mut out = String::with_capacity(36);
    for (i, byte) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out.into_bytes()
}

impl Kernel {
    /// Whether it is one of the IPC namespace's limits; else it is the
    /// machine's ([`Machine`]).
    fn ipc(self) -> bool {
        !matches!(
            self,
            Self::PerfCpuTimeMaxPercent
                | Self::MaxLockDepth
                | Self::PerfEventMaxSampleRate
                | Self::PerfEventMlockKb
                | Self::PerfEventParanoid
                | Self::UnprivilegedBpfDisabled
                | Self::SchedRtPeriodUs
                | Self::SchedRtRuntimeUs
                | Self::LeasesEnable
                | Self::LeaseBreakTime
                | Self::DirNotifyEnable
                | Self::UnprivilegedUserfaultfd
                | Self::OvercommitMemory
                | Self::OvercommitRatio
                | Self::OvercommitKbytes
                | Self::UserReserveKbytes
                | Self::AdminReserveKbytes
                | Self::PtraceScope
                | Self::NrOpen
                | Self::PipeMaxSize
                | Self::PipeUserPagesHard
                | Self::PipeUserPagesSoft
                | Self::SuidDumpable
                | Self::ProtectedHardlinks
                | Self::ProtectedFifos
                | Self::ProtectedRegular
                | Self::ProtectedSymlinks
                | Self::MmapMinAddr
                | Self::MaxMapCount
                | Self::ThreadsMax
        )
    }
    /// Whether it is one of the IPC namespace's next IDs.
    fn next_id(self) -> bool {
        matches!(self, Self::MsgNextId | Self::SemNextId | Self::ShmNextId)
    }
}

/// `vm.user_reserve_kbytes` and `vm.admin_reserve_kbytes` at first, as
/// `init_user_reserve` and `init_admin_reserve` set them: a 32nd of the free
/// memory, all 4 GiB of it here ([`crate::syscalls::SYSINFO_RAM`]), up to
/// 128 MiB and 8 MiB, in KiB.
const USER_RESERVE_KBYTES: u64 = 128 << 10;
const ADMIN_RESERVE_KBYTES: u64 = 8 << 10;

/// `kernel.threads-max` at first, a task for each 128 KiB of the memory
/// `sysinfo` reports, and the most it takes, as many tasks as a futex word can
/// name.
const THREADS_MAX: i32 = (crate::syscalls::SYSINFO_RAM / (128 << 10)) as i32;
const MOST_THREADS: i32 = 0x3fff_ffff;

/// The machine's `kernel.perf_cpu_time_max_percent`,
/// `kernel.perf_event_max_sample_rate`, `kernel.perf_event_mlock_kb`,
/// `kernel.perf_event_paranoid` and `kernel.unprivileged_bpf_disabled`, one
/// each for the whole emulated machine as Linux's are for the whole kernel,
/// at Linux's defaults at first.
pub(crate) struct Machine {
    perf_cpu_time_max_percent: AtomicI32,
    perf_event_max_sample_rate: AtomicI32,
    perf_event_mlock_kb: AtomicI32,
    perf_event_paranoid: AtomicI32,
    unprivileged_bpf_disabled: AtomicI32,
    /// `kernel.sched_rt_runtime_us` and `kernel.sched_rt_period_us`. Whoever
    /// admits a deadline task holds this until it is one, so that no write
    /// finds the tasks fitting in a share they are about to outgrow.
    rt_share: Mutex<crate::scheduling::RtShare>,
    /// What tasks that left `SCHED_DEADLINE` still take of it, locked with
    /// it held.
    dl_left: Mutex<crate::scheduling::Left>,
    unprivileged_userfaultfd: AtomicI32,
    /// `vm.overcommit_memory`, 0 at first (`OVERCOMMIT_GUESS`).
    overcommit_memory: AtomicI32,
    /// `vm.overcommit_ratio`, 50 at first, and `vm.overcommit_kbytes`, 0.
    overcommit_ratio: AtomicI32,
    overcommit_kbytes: AtomicU64,
    /// `vm.user_reserve_kbytes` and `vm.admin_reserve_kbytes`.
    user_reserve_kbytes: AtomicU64,
    admin_reserve_kbytes: AtomicU64,
    ptrace_scope: AtomicI32,
    drop_caches: AtomicI32,
    leases_enable: AtomicI32,
    lease_break_time: AtomicI32,
    dir_notify_enable: AtomicI32,
    /// `fs.nr_open`, which every descriptor table looks at as it grows
    /// ([`crate::files::Files`]).
    pub(crate) nr_open: Arc<AtomicU32>,
    pipe_max_size: AtomicU32,
    /// `fs.pipe-user-pages-soft` and `fs.pipe-user-pages-hard`, with the
    /// pages each user's pipes hold, which every pipe charges.
    pub(crate) pipe_pages: Arc<crate::sockets::PipePages>,
    /// `fs.suid_dumpable`, 0 at first (`SUID_DUMP_DISABLE`).
    suid_dumpable: AtomicI32,
    /// `fs.protected_hardlinks`, `fs.protected_fifos` and
    /// `fs.protected_regular`, 0 at first.
    protected_hardlinks: AtomicI32,
    protected_fifos: AtomicI32,
    protected_regular: AtomicI32,
    /// `fs.protected_symlinks`, 0 at first, which every process's path
    /// walks look at ([`crate::files::Files`] shares it).
    pub(crate) protected_symlinks: Arc<AtomicI32>,
    /// `vm.mmap_min_addr`, which each address space of the machine shares
    /// ([`paludarium_mmu::AddressSpace::with_min_addr`]).
    pub(crate) mmap_min_addr: paludarium_mmu::MinAddr,
    /// `vm.max_map_count`, which each address space of the machine shares
    /// ([`paludarium_mmu::AddressSpace::with_max_map_count`]).
    pub(crate) max_map_count: paludarium_mmu::MaxMapCount,
    /// `kernel.threads-max`.
    threads_max: AtomicI32,
    /// `kernel.random.boot_id` once drawn (`sysctl_bootid`).
    boot_id: std::sync::OnceLock<[u8; 16]>,
    /// How often `kernel.hostname` and `kernel.domainname` changed, in any
    /// UTS namespace (`hostname_poll`, `domainname_poll`).
    uts_events: [AtomicU64; 2],
    /// Who hears of each one's first change ([`FileHandle::watch_wakes`]).
    uts_watchers: [paludarium_host::WakeWatchers; 2],
}

impl Default for Machine {
    fn default() -> Self {
        Self {
            perf_cpu_time_max_percent: AtomicI32::new(crate::perf::CPU_TIME_MAX_PERCENT),
            perf_event_max_sample_rate: AtomicI32::new(crate::perf::MAX_SAMPLE_RATE),
            perf_event_mlock_kb: AtomicI32::new(crate::perf::MLOCK_KB),
            perf_event_paranoid: AtomicI32::new(crate::perf::PARANOID),
            unprivileged_bpf_disabled: AtomicI32::new(crate::bpf::UNPRIVILEGED_DISABLED),
            rt_share: Mutex::default(),
            dl_left: Mutex::default(),
            unprivileged_userfaultfd: AtomicI32::new(0),
            threads_max: AtomicI32::new(THREADS_MAX),
            overcommit_memory: AtomicI32::new(0),
            overcommit_ratio: AtomicI32::new(50),
            overcommit_kbytes: AtomicU64::new(0),
            user_reserve_kbytes: AtomicU64::new(USER_RESERVE_KBYTES),
            admin_reserve_kbytes: AtomicU64::new(ADMIN_RESERVE_KBYTES),
            ptrace_scope: AtomicI32::new(YAMA_SCOPE_RELATIONAL),
            drop_caches: AtomicI32::new(0),
            leases_enable: AtomicI32::new(1),
            lease_break_time: AtomicI32::new(45),
            dir_notify_enable: AtomicI32::new(1),
            nr_open: Arc::new(AtomicU32::new(NR_OPEN)),
            pipe_max_size: AtomicU32::new(PIPE_MAX_SIZE),
            pipe_pages: Arc::default(),
            suid_dumpable: AtomicI32::new(0),
            protected_hardlinks: AtomicI32::new(0),
            protected_fifos: AtomicI32::new(0),
            protected_regular: AtomicI32::new(0),
            protected_symlinks: Arc::default(),
            mmap_min_addr: Arc::new(AtomicU64::new(paludarium_mmu::MMAP_MIN_ADDR)),
            max_map_count: Arc::new(AtomicI32::new(paludarium_mmu::DEFAULT_MAX_MAP_COUNT)),
            boot_id: std::sync::OnceLock::new(),
            uts_events: Default::default(),
            uts_watchers: Default::default(),
        }
    }
}

impl Machine {
    /// `kernel.random.boot_id`: one random UUID for the machine, drawn at
    /// the first read, as `proc_do_uuid` draws `sysctl_bootid`.
    fn boot_id(&self, host: &dyn paludarium_host::Host) -> [u8; 16] {
        *self.boot_id.get_or_init(|| random_uuid(host))
    }
    /// `vm.drop_caches` as last written (`sysctl_drop_caches`), which a
    /// write past the start of the file drops again.
    fn drop_caches(&self) -> i32 {
        self.drop_caches.load(Ordering::SeqCst)
    }
    /// What `perf_event_open` checks (`sysctl_perf_event_paranoid`).
    pub(crate) fn perf_event_paranoid(&self) -> i32 {
        self.perf_event_paranoid.load(Ordering::SeqCst)
    }
    /// What a ring buffer's `mmap` may lock of a user's, per CPU
    /// (`sysctl_perf_event_mlock`), in KiB.
    pub(crate) fn perf_event_mlock_kb(&self) -> i32 {
        self.perf_event_mlock_kb.load(Ordering::SeqCst)
    }
    /// The highest frequency a sampling event may ask for
    /// (`sysctl_perf_event_sample_rate`).
    pub(crate) fn perf_event_max_sample_rate(&self) -> u64 {
        self.perf_event_max_sample_rate.load(Ordering::SeqCst) as u64
    }
    /// The interrupts of an event in one tick that throttle it
    /// (`max_samples_per_tick`): the sample rate over `HZ`, rounded up.
    pub(crate) fn perf_max_samples_per_tick(&self) -> u64 {
        const HZ: u64 = 1_000_000_000 / crate::threads::TICK_NSEC;
        self.perf_event_max_sample_rate().div_ceil(HZ)
    }
    /// How often the host name, or with `domain` the domain name, changed.
    fn uts_events(&self, domain: bool) -> u64 {
        self.uts_events[usize::from(domain)].load(Ordering::SeqCst)
    }
    /// The host name, or with `domain` the domain name, of a UTS namespace
    /// changed: who waits for its file hears of it (`uts_proc_notify`).
    pub(crate) fn uts_changed(&self, domain: bool, hub: &ReadinessHub) {
        self.uts_events[usize::from(domain)].fetch_add(1, Ordering::SeqCst);
        self.uts_watchers[usize::from(domain)].woke_all();
        hub.changed();
    }
    /// Whether new leases may be taken (`leases_enable`).
    pub(crate) fn leases_enable(&self) -> i32 {
        self.leases_enable.load(Ordering::SeqCst)
    }
    /// The seconds an opener waits for a lease's break (`lease_break_time`).
    pub(crate) fn lease_break_time(&self) -> i32 {
        self.lease_break_time.load(Ordering::SeqCst)
    }
    /// The most descriptors a table may grow to hold, and the highest
    /// RLIMIT_NOFILE hard limit a process may set (`sysctl_nr_open`).
    pub(crate) fn nr_open(&self) -> u32 {
        self.nr_open.load(Ordering::SeqCst)
    }
    /// The most bytes a pipe of a user without `CAP_SYS_RESOURCE` may hold,
    /// a power of two of at least a page (`pipe_max_size`).
    pub(crate) fn pipe_max_size(&self) -> u32 {
        self.pipe_max_size.load(Ordering::SeqCst)
    }
    /// How dumpable a process becomes when its credentials change or its
    /// exec is not of the same IDs (`suid_dumpable`): 0, 1 or 2.
    pub(crate) fn suid_dumpable(&self) -> i32 {
        self.suid_dumpable.load(Ordering::SeqCst)
    }
    /// Whether `link` checks who links what (`sysctl_protected_hardlinks`).
    pub(crate) fn protected_hardlinks(&self) -> bool {
        self.protected_hardlinks.load(Ordering::SeqCst) != 0
    }
    /// How far an `O_CREAT` open of a FIFO and of a regular file in a sticky
    /// directory is checked (`sysctl_protected_fifos` and
    /// `sysctl_protected_regular`): 0, 1 or 2.
    pub(crate) fn protected_creates(&self) -> crate::permissions::Protected {
        crate::permissions::Protected {
            fifos: self.protected_fifos.load(Ordering::SeqCst),
            regular: self.protected_regular.load(Ordering::SeqCst),
        }
    }
    /// Whether `F_NOTIFY` may be used (`dir_notify_enable`).
    pub(crate) fn dir_notify_enable(&self) -> bool {
        self.dir_notify_enable.load(Ordering::SeqCst) != 0
    }
    /// How many tasks the machine may have (`kernel.threads-max`).
    pub(crate) fn threads_max(&self) -> u64 {
        self.threads_max.load(Ordering::SeqCst) as u64
    }
    /// What `bpf` checks (`sysctl_unprivileged_bpf_disabled`).
    pub(crate) fn unprivileged_bpf_disabled(&self) -> i32 {
        self.unprivileged_bpf_disabled.load(Ordering::SeqCst)
    }
    /// Whether `userfaultfd` takes the kernel's faults for anyone
    /// (`sysctl_unprivileged_userfaultfd`), 0 at first.
    pub(crate) fn unprivileged_userfaultfd(&self) -> bool {
        self.unprivileged_userfaultfd.load(Ordering::SeqCst) != 0
    }
    /// Whether overcommit is strict (`OVERCOMMIT_NEVER`, 2), which takes
    /// `MAP_NORESERVE` from a mapping (`do_mmap`).
    pub(crate) fn strict_overcommit(&self) -> bool {
        self.overcommit_memory() == 2
    }
    /// `vm.overcommit_memory`: how memory is charged against overcommit
    /// ([`crate::processes::Processes::overcommit`]).
    pub(crate) fn overcommit_memory(&self) -> i32 {
        self.overcommit_memory.load(Ordering::SeqCst)
    }
    /// The commit limit of a machine of `pages` pages of memory, no swap
    /// and no huge pages, in pages (`vm_commit_limit`): `overcommit_kbytes`
    /// in pages while it is not 0, else `overcommit_ratio` hundredths of
    /// memory. A negative ratio, which the file takes, is a huge unsigned
    /// one, so the product wraps as Linux's `unsigned long` does.
    pub(crate) fn commit_limit(&self, pages: u64) -> u64 {
        match self.overcommit_kbytes.load(Ordering::SeqCst) {
            0 => {
                let ratio = i64::from(self.overcommit_ratio.load(Ordering::SeqCst)) as u64;
                pages.wrapping_mul(ratio) / 100
            }
            // Pages of 4 KiB (`PAGE_SHIFT - 10`).
            kbytes => kbytes >> 2,
        }
    }
    /// `vm.user_reserve_kbytes` and `vm.admin_reserve_kbytes` in pages of
    /// 4 KiB, as `__vm_enough_memory` shifts them.
    pub(crate) fn reserves(&self) -> (u64, u64) {
        (
            self.user_reserve_kbytes.load(Ordering::SeqCst) >> 2,
            self.admin_reserve_kbytes.load(Ordering::SeqCst) >> 2,
        )
    }
    /// `kernel.sched_rt_runtime_us` and `kernel.sched_rt_period_us`.
    pub(crate) fn rt_share(&self) -> MutexGuard<'_, crate::scheduling::RtShare> {
        self.rt_share.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// What the tasks that left `SCHED_DEADLINE` still take.
    pub(crate) fn dl_left(&self) -> MutexGuard<'_, crate::scheduling::Left> {
        self.dl_left.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Yama's `ptrace_scope`: 0 adds nothing to the attach checks, 1 lets
    /// in only an ancestor, a ptracer the target named or one with
    /// `CAP_SYS_PTRACE` in its user namespace, 2 only the last, and 3 no one
    /// (`yama_ptrace_access_check`, `yama_ptrace_traceme`).
    pub(crate) fn ptrace_scope(&self) -> i32 {
        self.ptrace_scope.load(Ordering::SeqCst)
    }
    /// The value behind `user_reserve_kbytes` or `admin_reserve_kbytes`.
    fn reserve_kbytes(&self, file: Kernel) -> &AtomicU64 {
        if file == Kernel::AdminReserveKbytes {
            &self.admin_reserve_kbytes
        } else {
            &self.user_reserve_kbytes
        }
    }
    fn line(&self, file: Kernel) -> Vec<u8> {
        match file {
            Kernel::NrOpen => return format!("{}\n", self.nr_open()).into_bytes(),
            Kernel::PipeMaxSize => return format!("{}\n", self.pipe_max_size()).into_bytes(),
            Kernel::PipeUserPagesHard => {
                return format!("{}\n", self.pipe_pages.limits().1).into_bytes();
            }
            Kernel::PipeUserPagesSoft => {
                return format!("{}\n", self.pipe_pages.limits().0).into_bytes();
            }
            Kernel::MmapMinAddr => {
                return format!("{}\n", self.mmap_min_addr.load(Ordering::SeqCst)).into_bytes();
            }
            Kernel::OvercommitKbytes => {
                let kbytes = self.overcommit_kbytes.load(Ordering::SeqCst);
                return format!("{kbytes}\n").into_bytes();
            }
            Kernel::UserReserveKbytes | Kernel::AdminReserveKbytes => {
                let kbytes = self.reserve_kbytes(file).load(Ordering::SeqCst);
                return format!("{kbytes}\n").into_bytes();
            }
            _ => {}
        }
        line(match file {
            Kernel::SchedRtPeriodUs => self.rt_share().period,
            Kernel::SchedRtRuntimeUs => self.rt_share().runtime,
            Kernel::SuidDumpable => self.suid_dumpable(),
            Kernel::ProtectedHardlinks => self.protected_hardlinks.load(Ordering::SeqCst),
            Kernel::ProtectedFifos => self.protected_fifos.load(Ordering::SeqCst),
            Kernel::ProtectedRegular => self.protected_regular.load(Ordering::SeqCst),
            Kernel::ProtectedSymlinks => self.protected_symlinks.load(Ordering::SeqCst),
            Kernel::PtraceScope => self.ptrace_scope(),
            Kernel::UnprivilegedUserfaultfd => self.unprivileged_userfaultfd.load(Ordering::SeqCst),
            Kernel::OvercommitMemory => self.overcommit_memory.load(Ordering::SeqCst),
            Kernel::OvercommitRatio => self.overcommit_ratio.load(Ordering::SeqCst),
            Kernel::MaxMapCount => self.max_map_count.load(Ordering::SeqCst),
            Kernel::ThreadsMax => self.threads_max.load(Ordering::SeqCst),
            Kernel::PerfCpuTimeMaxPercent => self.perf_cpu_time_max_percent.load(Ordering::SeqCst),
            Kernel::PerfEventMaxSampleRate => {
                self.perf_event_max_sample_rate.load(Ordering::SeqCst)
            }
            Kernel::PerfEventMlockKb => self.perf_event_mlock_kb(),
            Kernel::PerfEventParanoid => self.perf_event_paranoid(),
            Kernel::LeasesEnable => self.leases_enable(),
            Kernel::LeaseBreakTime => self.lease_break_time(),
            Kernel::DirNotifyEnable => self.dir_notify_enable.load(Ordering::SeqCst),
            Kernel::MaxLockDepth => crate::futex::Futexes::machine()
                .max_lock_depth
                .load(Ordering::SeqCst),
            _ => self.unprivileged_bpf_disabled(),
        })
    }
    /// Takes a value written at the start of the file. Its writer has what
    /// the file asks for, which [`SettingFile::write_by`] checked:
    /// `CAP_SYS_PTRACE` for `ptrace_scope`, `CAP_SYS_ADMIN` for
    /// `unprivileged_bpf_disabled`, `CAP_SYS_RAWIO` for `mmap_min_addr`.
    fn write(&self, file: Kernel, buf: &[u8]) -> Result<usize, Errno> {
        // These take any `int` (`proc_dointvec`).
        let max_lock_depth = crate::futex::Futexes::machine().max_lock_depth;
        if let Some(sysctl) = match file {
            Kernel::MaxLockDepth => Some(&*max_lock_depth),
            Kernel::PerfEventMlockKb => Some(&self.perf_event_mlock_kb),
            Kernel::PerfEventParanoid => Some(&self.perf_event_paranoid),
            Kernel::LeasesEnable => Some(&self.leases_enable),
            Kernel::LeaseBreakTime => Some(&self.lease_break_time),
            Kernel::DirNotifyEnable => Some(&self.dir_notify_enable),
            // `overcommit_ratio_handler`, which `Value::touched` follows.
            Kernel::OvercommitRatio => Some(&self.overcommit_ratio),
            _ => None,
        } {
            let (value, consumed) = parse(buf, None)?;
            sysctl.store(value, Ordering::SeqCst);
            return Ok(consumed);
        }
        match file {
            // `proc_douintvec_minmax`.
            Kernel::NrOpen => {
                let (value, consumed) = parse_unsigned(buf)?;
                if !(NR_OPEN_MIN..=NR_OPEN_MAX).contains(&value) {
                    return Err(Errno::EINVAL);
                }
                self.nr_open.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `proc_dointvec_minmax_coredump`: 0 to 2. Linux then only logs
            // that 2 wants an absolute or pipe `core_pattern`, which the
            // emulator's `core` never is (`validate_coredump_safety`).
            Kernel::SuidDumpable => {
                let (value, consumed) = parse(buf, Some((0, 2)))?;
                self.suid_dumpable.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            Kernel::ProtectedHardlinks
            | Kernel::ProtectedFifos
            | Kernel::ProtectedRegular
            | Kernel::ProtectedSymlinks => {
                let (sysctl, most) = match file {
                    Kernel::ProtectedHardlinks => (&self.protected_hardlinks, 1),
                    Kernel::ProtectedSymlinks => (&*self.protected_symlinks, 1),
                    Kernel::ProtectedFifos => (&self.protected_fifos, 2),
                    _ => (&self.protected_regular, 2),
                };
                let (value, consumed) = parse(buf, Some((0, most)))?;
                sysctl.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `mmap_min_addr_handler`: `proc_doulongvec_minmax` with no
            // bounds.
            Kernel::MmapMinAddr => {
                let (negative, value, consumed) = scan(buf)?;
                if negative {
                    return Err(Errno::EINVAL);
                }
                self.mmap_min_addr.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `overcommit_kbytes_handler`: `proc_doulongvec_minmax` with no
            // bounds, which `Value::touched` follows.
            Kernel::OvercommitKbytes => {
                let (negative, value, consumed) = scan(buf)?;
                if negative {
                    return Err(Errno::EINVAL);
                }
                self.overcommit_kbytes.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `proc_doulongvec_minmax` with no bounds.
            Kernel::UserReserveKbytes | Kernel::AdminReserveKbytes => {
                let (negative, value, consumed) = scan(buf)?;
                if negative {
                    return Err(Errno::EINVAL);
                }
                self.reserve_kbytes(file).store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `proc_doulongvec_minmax` with no bounds.
            Kernel::PipeUserPagesHard | Kernel::PipeUserPagesSoft => {
                let (negative, value, consumed) = scan(buf)?;
                if negative {
                    return Err(Errno::EINVAL);
                }
                if file == Kernel::PipeUserPagesHard {
                    self.pipe_pages.set_hard(value);
                } else {
                    self.pipe_pages.set_soft(value);
                }
                return Ok(consumed);
            }
            // `proc_dopipe_max_size`: the value, cut to an `unsigned int`,
            // rounds up to a power of two of at least a page; one past
            // 2^31 rounds to nothing, which is below the least, 1.
            Kernel::PipeMaxSize => {
                let (negative, value, consumed) = scan(buf)?;
                let size = value as u32;
                if negative || size > 1 << 31 {
                    return Err(Errno::EINVAL);
                }
                self.pipe_max_size
                    .store(size.max(4096).next_power_of_two(), Ordering::SeqCst);
                return Ok(consumed);
            }
            _ => {}
        }
        match file {
            // `perf_cpu_time_max_percent_handler`: 0 to 100, where 0 and
            // 100 turn off the lowering of the sample rate that the
            // emulator does not do (`perf_sample_event_took`).
            Kernel::PerfCpuTimeMaxPercent => {
                let (value, consumed) = parse(buf, Some((0, 100)))?;
                self.perf_cpu_time_max_percent
                    .store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `perf_event_max_sample_rate_handler`: refused before it is
            // read while that lowering is off, then 1 or more.
            Kernel::PerfEventMaxSampleRate => {
                if matches!(
                    self.perf_cpu_time_max_percent.load(Ordering::SeqCst),
                    0 | 100
                ) {
                    return Err(Errno::EINVAL);
                }
                let (value, consumed) = parse(buf, Some((1, i32::MAX)))?;
                self.perf_event_max_sample_rate
                    .store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `yama_dointvec_minmax`: 0 to 3, and from 3 only 3, checked
            // and set in one step.
            Kernel::PtraceScope => {
                let (value, consumed) = parse(buf, Some((0, YAMA_SCOPE_NO_ATTACH)))?;
                self.ptrace_scope
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                        (now != YAMA_SCOPE_NO_ATTACH || value == now).then_some(value)
                    })
                    .map_err(|_| Errno::EINVAL)?;
                return Ok(consumed);
            }
            // `proc_dointvec_minmax` from 0 to 1.
            Kernel::UnprivilegedUserfaultfd => {
                let (value, consumed) = parse(buf, Some((0, 1)))?;
                self.unprivileged_userfaultfd.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `overcommit_policy_handler`: `proc_dointvec_minmax` from 0 to
            // 2.
            Kernel::OvercommitMemory => {
                let (value, consumed) = parse(buf, Some((0, 2)))?;
                self.overcommit_memory.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            // `proc_dointvec_minmax` from 0.
            Kernel::MaxMapCount => {
                let (value, consumed) = parse(buf, Some((0, i32::MAX)))?;
                self.max_map_count.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            Kernel::ThreadsMax => {
                let (value, consumed) = parse(buf, Some((1, MOST_THREADS)))?;
                self.threads_max.store(value, Ordering::SeqCst);
                return Ok(consumed);
            }
            _ => {}
        }
        // `bpf_unpriv_handler`.
        let (value, consumed) = parse(buf, Some((0, 2)))?;
        // Once 1, it stays: checked and set in one step, so that writers at
        // once cannot take it from 1.
        self.unprivileged_bpf_disabled
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                (now != 1 || value == 1).then_some(value)
            })
            .map_err(|_| Errno::EPERM)?;
        Ok(consumed)
    }
}

/// What `path` names under `/proc/sys`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Entry {
    Directory(Directory),
    Setting(Setting),
    Aio(Aio),
    /// `/proc/sys/fs/inotify/max_queued_events`.
    InotifyEvents,
    Fanotify(Fanotify),
    Keys(Keys),
    Kernel(Kernel),
    Constant(Constant),
    Uts(Uts),
    Net(Net),
    /// A file of `/proc/sys/net/core`, the machine's.
    Core(crate::net_core::File),
    /// `/proc/sys/vm/drop_caches`.
    DropCaches,
    /// `/proc/sys/kernel/pid_max`, the reader's PID namespace's.
    PidMax,
    /// `/proc/sys/kernel/ns_last_pid`, the last number the reader's PID
    /// namespace handed out in turn.
    NsLastPid,
    /// A file of `/proc/sys/user`, of the reader's user namespace.
    User(Item),
    /// A file of `/proc/sys/fs` for the first user namespace's limit, which
    /// `/proc/sys/user` shows there too.
    FirstUser(Item),
}

/// The files of `/proc/sys/user`: how many namespaces of each kind, and how
/// many inotify and fanotify files and marks, a user of the caller's user
/// namespace may have ([`crate::namespace_counts`]).
const USER: [(&[u8], Item); 12] = [
    (
        b"max_cgroup_namespaces",
        Item::Namespace(NamespaceKind::Cgroup),
    ),
    (b"max_fanotify_groups", Item::FanotifyGroup),
    (b"max_fanotify_marks", Item::FanotifyMark),
    (b"max_inotify_instances", Item::InotifyInstance),
    (b"max_inotify_watches", Item::InotifyWatch),
    (b"max_ipc_namespaces", Item::Namespace(NamespaceKind::Ipc)),
    (b"max_mnt_namespaces", Item::Namespace(NamespaceKind::Mnt)),
    (b"max_net_namespaces", Item::Namespace(NamespaceKind::Net)),
    (b"max_pid_namespaces", Item::Namespace(NamespaceKind::Pid)),
    (b"max_time_namespaces", Item::Namespace(NamespaceKind::Time)),
    (b"max_user_namespaces", Item::Namespace(NamespaceKind::User)),
    (b"max_uts_namespaces", Item::Namespace(NamespaceKind::Uts)),
];
/// The file `name` of `/proc/sys/user`.
fn user_entry(name: &[u8]) -> Option<Entry> {
    USER.iter()
        .find(|(known, _)| *known == name)
        .map(|&(_, item)| Entry::User(item))
}

/// The entry under `/proc/sys/net` that `rest` (the path after it) names,
/// whose devices are `network`'s.
fn net_entry(rest: &[u8], network: &crate::inet::Network) -> Option<Entry> {
    let directory = |d| Some(Entry::Directory(d));
    match rest {
        b"" => return directory(Directory::Net),
        b"/core" => return directory(Directory::Core),
        b"/ipv4" => return directory(Directory::Ipv4),
        b"/ipv6" => return directory(Directory::Ipv6),
        b"/ipv4/conf" => return directory(Directory::Conf4),
        b"/ipv6/conf" => return directory(Directory::Conf6),
        b"/ipv4/fib_multipath_hash_fields" => return Some(Entry::Net(Net::HashFields(false))),
        b"/ipv4/fib_multipath_hash_policy" => return Some(Entry::Net(Net::HashPolicy(false))),
        b"/ipv4/fib_multipath_hash_seed" => return Some(Entry::Net(Net::HashSeed)),
        b"/ipv4/fib_multipath_use_neigh" => return Some(Entry::Net(Net::UseNeigh)),
        b"/ipv6/auto_flowlabels" => return Some(Entry::Net(Net::AutoFlowlabels)),
        b"/ipv6/fib_multipath_hash_fields" => return Some(Entry::Net(Net::HashFields(true))),
        b"/ipv6/fib_multipath_hash_policy" => return Some(Entry::Net(Net::HashPolicy(true))),
        b"/ipv4/ip_default_ttl" => return Some(Entry::Net(Net::DefaultTtl)),
        b"/ipv4/ip_nonlocal_bind" => return Some(Entry::Net(Net::NonlocalBind(false))),
        b"/ipv6/ip_nonlocal_bind" => return Some(Entry::Net(Net::NonlocalBind(true))),
        b"/ipv4/tcp_notsent_lowat" => return Some(Entry::Net(Net::NotsentLowat)),
        b"/ipv4/icmp_msgs_burst" => return Some(Entry::Net(Net::IcmpBurst)),
        b"/ipv4/icmp_msgs_per_sec" => return Some(Entry::Net(Net::IcmpPerSecond)),
        b"/ipv4/icmp_ratelimit" => return Some(Entry::Net(Net::IcmpRatelimit(false))),
        b"/ipv4/icmp_ratemask" => return Some(Entry::Net(Net::IcmpRatemask)),
        b"/ipv6/icmp" => return directory(Directory::Icmp6),
        b"/ipv6/icmp/ratelimit" => return Some(Entry::Net(Net::IcmpRatelimit(true))),
        b"/ipv6/icmp/ratemask" => return Some(Entry::Net(Net::IcmpRatemask6)),
        b"/ipv4/ip_forward" => return Some(Entry::Net(Net::IpForward)),
        b"/ipv4/tcp_shrink_window" => return Some(Entry::Net(Net::ShrinkWindow)),
        b"/ipv4/neigh" => return directory(Directory::Neigh(false)),
        b"/ipv6/neigh" => return directory(Directory::Neigh(true)),
        _ => {}
    }
    if let Some(name) = rest.strip_prefix(b"/core/") {
        return child(Directory::Core, name, Some(network));
    }
    let neigh = if let Some(rest) = rest.strip_prefix(b"/ipv4/neigh/") {
        Some((false, rest))
    } else {
        rest.strip_prefix(b"/ipv6/neigh/").map(|rest| (true, rest))
    };
    if let Some((v6, rest)) = neigh {
        let (name, file) = match rest.iter().position(|&b| b == b'/') {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &b""[..]),
        };
        let directory = child(Directory::Neigh(v6), name, Some(network))?;
        return if file.is_empty() {
            Some(directory)
        } else {
            let Entry::Directory(directory) = directory else {
                return None;
            };
            child(directory, file, Some(network))
        };
    }
    let (v6, rest) = if let Some(rest) = rest.strip_prefix(b"/ipv4/conf/") {
        (false, rest)
    } else {
        (true, rest.strip_prefix(b"/ipv6/conf/")?)
    };
    let (name, file) = match rest.iter().position(|&b| b == b'/') {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    let device = conf_of(Some(network), v6, name)?;
    let Some(file) = file else {
        return directory(if v6 {
            Directory::Device6(device)
        } else {
            Directory::Device4(device)
        });
    };
    let files: &[DeviceFile] = if v6 { &CONF6 } else { &CONF4 };
    files
        .iter()
        .find(|(known, _)| *known == file)
        .map(|&(_, make)| Entry::Net(make(device)))
}

/// The entry `path` names, if it is one of these, for the caller, whose
/// network namespace `/proc/sys/net` shows.
pub(crate) fn entry(c: &Context<'_>, path: &[u8]) -> Option<Entry> {
    lookup(path, c.network().as_deref())
}

/// The entry `path` names, with `/proc/sys/net` that of `network`, which
/// has none without one.
fn lookup(path: &[u8], network: Option<&crate::inet::Network>) -> Option<Entry> {
    if !path.starts_with(b"/proc/sys") {
        return None;
    }
    let path = paludarium_vfs::normalize_path(path).ok()?;
    let rest = path.strip_prefix(b"/proc/sys")?;
    match rest {
        b"" => Some(Entry::Directory(Directory::Sys)),
        b"/fs" => Some(Entry::Directory(Directory::Fs)),
        b"/fs/mqueue" => Some(Entry::Directory(Directory::Mqueue)),
        b"/fs/inotify" => Some(Entry::Directory(Directory::Inotify)),
        b"/fs/fanotify" => Some(Entry::Directory(Directory::Fanotify)),
        b"/fs/aio-max-nr" => Some(Entry::Aio(Aio::MaxNr)),
        b"/fs/aio-nr" => Some(Entry::Aio(Aio::Nr)),
        b"/fs/dir-notify-enable" => Some(Entry::Kernel(Kernel::DirNotifyEnable)),
        b"/fs/lease-break-time" => Some(Entry::Kernel(Kernel::LeaseBreakTime)),
        b"/fs/leases-enable" => Some(Entry::Kernel(Kernel::LeasesEnable)),
        b"/fs/nr_open" => Some(Entry::Kernel(Kernel::NrOpen)),
        b"/fs/pipe-max-size" => Some(Entry::Kernel(Kernel::PipeMaxSize)),
        b"/fs/pipe-user-pages-hard" => Some(Entry::Kernel(Kernel::PipeUserPagesHard)),
        b"/fs/pipe-user-pages-soft" => Some(Entry::Kernel(Kernel::PipeUserPagesSoft)),
        b"/fs/protected_fifos" => Some(Entry::Kernel(Kernel::ProtectedFifos)),
        b"/fs/protected_hardlinks" => Some(Entry::Kernel(Kernel::ProtectedHardlinks)),
        b"/fs/protected_regular" => Some(Entry::Kernel(Kernel::ProtectedRegular)),
        b"/fs/protected_symlinks" => Some(Entry::Kernel(Kernel::ProtectedSymlinks)),
        b"/fs/suid_dumpable" => Some(Entry::Kernel(Kernel::SuidDumpable)),
        b"/kernel" => Some(Entry::Directory(Directory::Kernel)),
        b"/kernel/yama" => Some(Entry::Directory(Directory::Yama)),
        b"/kernel/yama/ptrace_scope" => Some(Entry::Kernel(Kernel::PtraceScope)),
        b"/kernel/keys" => Some(Entry::Directory(Directory::Keys)),
        b"/kernel/random" => Some(Entry::Directory(Directory::Random)),
        b"/kernel/seccomp" => Some(Entry::Directory(Directory::Seccomp)),
        b"/kernel/seccomp/actions_avail" => Some(Entry::Constant(Constant::ActionsAvail)),
        b"/user" => Some(Entry::Directory(Directory::User)),
        b"/vm" => Some(Entry::Directory(Directory::Vm)),
        b"/vm/admin_reserve_kbytes" => Some(Entry::Kernel(Kernel::AdminReserveKbytes)),
        b"/vm/drop_caches" => Some(Entry::DropCaches),
        b"/vm/max_map_count" => Some(Entry::Kernel(Kernel::MaxMapCount)),
        b"/vm/mmap_min_addr" => Some(Entry::Kernel(Kernel::MmapMinAddr)),
        b"/vm/overcommit_kbytes" => Some(Entry::Kernel(Kernel::OvercommitKbytes)),
        b"/vm/overcommit_memory" => Some(Entry::Kernel(Kernel::OvercommitMemory)),
        b"/vm/overcommit_ratio" => Some(Entry::Kernel(Kernel::OvercommitRatio)),
        b"/vm/unprivileged_userfaultfd" => Some(Entry::Kernel(Kernel::UnprivilegedUserfaultfd)),
        b"/vm/user_reserve_kbytes" => Some(Entry::Kernel(Kernel::UserReserveKbytes)),
        _ => {
            if let Some(rest) = rest.strip_prefix(b"/net")
                && (rest.is_empty() || rest.starts_with(b"/"))
            {
                return net_entry(rest, network?);
            }
            if let Some(name) = rest.strip_prefix(b"/user/") {
                return user_entry(name);
            }
            if let Some(name) = rest.strip_prefix(b"/kernel/keys/") {
                return KEYS
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|&(_, file)| Entry::Keys(file));
            }
            if let Some(name) = rest.strip_prefix(b"/kernel/random/") {
                return RANDOM
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|&(_, file)| Entry::Constant(file));
            }
            if let Some(name) = rest.strip_prefix(b"/kernel/") {
                return KERNEL
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|&(_, entry)| entry);
            }
            if let Some(name) = rest.strip_prefix(b"/fs/fanotify/") {
                return FANOTIFY
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|&(_, entry)| entry);
            }
            if let Some(name) = rest.strip_prefix(b"/fs/inotify/") {
                return INOTIFY
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|&(_, entry)| entry);
            }
            let name = rest.strip_prefix(b"/fs/mqueue/")?;
            SETTINGS
                .iter()
                .find(|(known, _)| *known == name)
                .map(|&(_, setting)| Entry::Setting(setting))
        }
    }
}

/// The entries of `directory`, for the caller.
pub(crate) fn entries(c: &Context<'_>, directory: Directory) -> Vec<DirectoryEntry> {
    entries_of(directory, c.network().as_deref())
}

/// Whose settings the directory `name` of `ipv6/conf` where `v6`, else of
/// `ipv4/conf`, shows: a device's that has IPv6, or IPv4.
fn conf_of(network: Option<&crate::inet::Network>, v6: bool, name: &[u8]) -> Option<Target> {
    Some(match name {
        b"all" => Target::All,
        b"default" => Target::Default,
        _ => {
            let devices = network?.devices();
            let device = devices.by_name(name)?;
            if v6 && !crate::netconf::has_ipv6(device) {
                return None;
            }
            Target::Device(device.index)
        }
    })
}

/// The entries of `directory`, a device directory's being `network`'s
/// devices after `all` and `default`, all by name, as Linux's tree of
/// them keeps them; of IPv6's, those that have it.
fn entries_of(directory: Directory, network: Option<&crate::inet::Network>) -> Vec<DirectoryEntry> {
    let mut devices: Vec<Vec<u8>> = vec![b"all".to_vec(), b"default".to_vec()];
    if let Some(network) = network {
        let v6 = directory == Directory::Conf6;
        devices.extend(
            network
                .devices()
                .iter()
                .filter(|d| !v6 || crate::netconf::has_ipv6(d))
                .map(|d| d.name.clone()),
        );
    }
    devices.sort();
    let neighbour_devices: Vec<Vec<u8>>;
    let names: Vec<(&[u8], u8)> = match directory {
        Directory::Sys => vec![
            (b"fs", DT_DIR),
            (b"kernel", DT_DIR),
            (b"net", DT_DIR),
            (b"user", DT_DIR),
            (b"vm", DT_DIR),
        ],
        Directory::User => USER.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Vm => vec![
            (b"admin_reserve_kbytes", DT_REG),
            (b"drop_caches", DT_REG),
            (b"max_map_count", DT_REG),
            (b"mmap_min_addr", DT_REG),
            (b"overcommit_kbytes", DT_REG),
            (b"overcommit_memory", DT_REG),
            (b"overcommit_ratio", DT_REG),
            (b"unprivileged_userfaultfd", DT_REG),
            (b"user_reserve_kbytes", DT_REG),
        ],
        Directory::Net => vec![(b"core", DT_DIR), (b"ipv4", DT_DIR), (b"ipv6", DT_DIR)],
        Directory::Core => crate::net_core::FILES
            .iter()
            .map(|&(name, _)| (name, DT_REG))
            .collect(),
        Directory::Ipv4 => vec![
            (b"conf", DT_DIR),
            (b"fib_multipath_hash_fields", DT_REG),
            (b"fib_multipath_hash_policy", DT_REG),
            (b"fib_multipath_hash_seed", DT_REG),
            (b"fib_multipath_use_neigh", DT_REG),
            (b"icmp_msgs_burst", DT_REG),
            (b"icmp_msgs_per_sec", DT_REG),
            (b"icmp_ratelimit", DT_REG),
            (b"icmp_ratemask", DT_REG),
            (b"ip_default_ttl", DT_REG),
            (b"ip_forward", DT_REG),
            (b"ip_nonlocal_bind", DT_REG),
            (b"neigh", DT_DIR),
            (b"tcp_notsent_lowat", DT_REG),
            (b"tcp_shrink_window", DT_REG),
        ],
        Directory::Ipv6 => vec![
            (b"auto_flowlabels", DT_REG),
            (b"conf", DT_DIR),
            (b"fib_multipath_hash_fields", DT_REG),
            (b"fib_multipath_hash_policy", DT_REG),
            (b"icmp", DT_DIR),
            (b"ip_nonlocal_bind", DT_REG),
            (b"neigh", DT_DIR),
        ],
        Directory::Icmp6 => vec![(b"ratelimit", DT_REG), (b"ratemask", DT_REG)],
        Directory::Conf4 | Directory::Conf6 => devices
            .iter()
            .map(|name| (name.as_slice(), DT_DIR))
            .collect(),
        Directory::Device4(_) => CONF4.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Device6(_) => CONF6.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Neigh(v6) => {
            neighbour_devices = neigh_devices(network, v6);
            neighbour_devices
                .iter()
                .map(|name| (name.as_slice(), DT_DIR))
                .collect()
        }
        Directory::NeighOf(_, whose) => {
            let mut names: Vec<(&[u8], u8)> = crate::neigh_parms::FILES
                .iter()
                .chain(
                    whose
                        .is_none()
                        .then_some(&crate::neigh_parms::TABLE_FILES[..])
                        .into_iter()
                        .flatten(),
                )
                .map(|&(name, _)| (name, DT_REG))
                .collect();
            names.sort_unstable();
            names
        }
        Directory::Fs => vec![
            (b"aio-max-nr", DT_REG),
            (b"aio-nr", DT_REG),
            (b"dir-notify-enable", DT_REG),
            (b"fanotify", DT_DIR),
            (b"inotify", DT_DIR),
            (b"lease-break-time", DT_REG),
            (b"leases-enable", DT_REG),
            (b"mqueue", DT_DIR),
            (b"nr_open", DT_REG),
            (b"pipe-max-size", DT_REG),
            (b"pipe-user-pages-hard", DT_REG),
            (b"pipe-user-pages-soft", DT_REG),
            (b"protected_fifos", DT_REG),
            (b"protected_hardlinks", DT_REG),
            (b"protected_regular", DT_REG),
            (b"protected_symlinks", DT_REG),
            (b"suid_dumpable", DT_REG),
        ],
        Directory::Mqueue => SETTINGS.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Inotify => INOTIFY.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Fanotify => FANOTIFY.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Kernel => {
            let mut names: Vec<(&[u8], u8)> = KERNEL
                .iter()
                .map(|&(name, _)| (name, DT_REG))
                .chain([
                    (&b"keys"[..], DT_DIR),
                    (b"random", DT_DIR),
                    (b"seccomp", DT_DIR),
                    (b"yama", DT_DIR),
                ])
                .collect();
            names.sort_unstable();
            names
        }
        Directory::Yama => vec![(b"ptrace_scope", DT_REG)],
        Directory::Keys => KEYS.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Random => RANDOM.iter().map(|&(name, _)| (name, DT_REG)).collect(),
        Directory::Seccomp => vec![(b"actions_avail", DT_REG)],
    };
    // Each entry's number is the inode its `stat` gives, as Linux's
    // `proc_sys_fill_cache` gives `d_ino`; `..` of `/proc/sys` is `/proc`.
    let dots = [
        (&b"."[..], DT_DIR, Some(Entry::Directory(directory))),
        (b"..", DT_DIR, parent(directory).map(Entry::Directory)),
    ];
    dots.into_iter()
        .chain(
            names
                .into_iter()
                .map(|(name, kind)| (name, kind, child(directory, name, network))),
        )
        .map(|(name, kind, entry)| DirectoryEntry {
            name: name.to_vec(),
            inode: entry.map_or(crate::proc_inodes::ROOT, inode),
            kind,
        })
        .collect()
}

/// The names in `ipv4/neigh`, or `ipv6/neigh` where `v6`, by name:
/// `default` and the devices of `network` of the family, IPv6's those
/// with IPv6 ([`crate::netconf::has_ipv6`]).
fn neigh_devices(network: Option<&crate::inet::Network>, v6: bool) -> Vec<Vec<u8>> {
    let mut names = vec![b"default".to_vec()];
    if let Some(network) = network {
        names.extend(
            network
                .devices()
                .iter()
                .filter(|d| !v6 || crate::netconf::has_ipv6(d))
                .map(|d| d.name.clone()),
        );
    }
    names.sort();
    names
}

/// The directory `directory` is in, none for `/proc/sys`.
fn parent(directory: Directory) -> Option<Directory> {
    Some(match directory {
        Directory::Sys => return None,
        Directory::Fs | Directory::Kernel | Directory::Net | Directory::User | Directory::Vm => {
            Directory::Sys
        }
        Directory::Mqueue | Directory::Inotify | Directory::Fanotify => Directory::Fs,
        Directory::Yama | Directory::Keys | Directory::Random | Directory::Seccomp => {
            Directory::Kernel
        }
        Directory::Core | Directory::Ipv4 | Directory::Ipv6 => Directory::Net,
        Directory::Conf4 => Directory::Ipv4,
        Directory::Conf6 | Directory::Icmp6 => Directory::Ipv6,
        Directory::Device4(_) => Directory::Conf4,
        Directory::Device6(_) => Directory::Conf6,
        Directory::Neigh(false) => Directory::Ipv4,
        Directory::Neigh(true) => Directory::Ipv6,
        Directory::NeighOf(v6, _) => Directory::Neigh(v6),
    })
}

/// The entry `name` in `directory` is, as [`entries_of`] lists it.
fn child(
    directory: Directory,
    name: &[u8],
    network: Option<&crate::inet::Network>,
) -> Option<Entry> {
    let dir = |d| Some(Entry::Directory(d));
    let find = |table: &[(&[u8], Entry)]| {
        table
            .iter()
            .find(|(known, _)| *known == name)
            .map(|&(_, entry)| entry)
    };
    match directory {
        Directory::Sys => match name {
            b"fs" => dir(Directory::Fs),
            b"kernel" => dir(Directory::Kernel),
            b"net" => dir(Directory::Net),
            b"user" => dir(Directory::User),
            b"vm" => dir(Directory::Vm),
            _ => None,
        },
        Directory::User => user_entry(name),
        Directory::Vm => match name {
            b"admin_reserve_kbytes" => Some(Entry::Kernel(Kernel::AdminReserveKbytes)),
            b"drop_caches" => Some(Entry::DropCaches),
            b"max_map_count" => Some(Entry::Kernel(Kernel::MaxMapCount)),
            b"mmap_min_addr" => Some(Entry::Kernel(Kernel::MmapMinAddr)),
            b"overcommit_kbytes" => Some(Entry::Kernel(Kernel::OvercommitKbytes)),
            b"overcommit_memory" => Some(Entry::Kernel(Kernel::OvercommitMemory)),
            b"overcommit_ratio" => Some(Entry::Kernel(Kernel::OvercommitRatio)),
            b"unprivileged_userfaultfd" => Some(Entry::Kernel(Kernel::UnprivilegedUserfaultfd)),
            b"user_reserve_kbytes" => Some(Entry::Kernel(Kernel::UserReserveKbytes)),
            _ => None,
        },
        Directory::Net => match name {
            b"core" => dir(Directory::Core),
            b"ipv4" => dir(Directory::Ipv4),
            b"ipv6" => dir(Directory::Ipv6),
            _ => None,
        },
        Directory::Core => crate::net_core::FILES
            .iter()
            .find(|(known, _)| *known == name)
            .map(|&(_, file)| Entry::Core(file)),
        Directory::Ipv4 => match name {
            b"conf" => dir(Directory::Conf4),
            b"fib_multipath_hash_fields" => Some(Entry::Net(Net::HashFields(false))),
            b"fib_multipath_hash_policy" => Some(Entry::Net(Net::HashPolicy(false))),
            b"fib_multipath_hash_seed" => Some(Entry::Net(Net::HashSeed)),
            b"fib_multipath_use_neigh" => Some(Entry::Net(Net::UseNeigh)),
            b"ip_default_ttl" => Some(Entry::Net(Net::DefaultTtl)),
            b"tcp_notsent_lowat" => Some(Entry::Net(Net::NotsentLowat)),
            b"icmp_msgs_burst" => Some(Entry::Net(Net::IcmpBurst)),
            b"icmp_msgs_per_sec" => Some(Entry::Net(Net::IcmpPerSecond)),
            b"icmp_ratelimit" => Some(Entry::Net(Net::IcmpRatelimit(false))),
            b"icmp_ratemask" => Some(Entry::Net(Net::IcmpRatemask)),
            b"ip_forward" => Some(Entry::Net(Net::IpForward)),
            b"ip_nonlocal_bind" => Some(Entry::Net(Net::NonlocalBind(false))),
            b"neigh" => dir(Directory::Neigh(false)),
            b"tcp_shrink_window" => Some(Entry::Net(Net::ShrinkWindow)),
            _ => None,
        },
        Directory::Ipv6 => match name {
            b"auto_flowlabels" => Some(Entry::Net(Net::AutoFlowlabels)),
            b"conf" => dir(Directory::Conf6),
            b"fib_multipath_hash_fields" => Some(Entry::Net(Net::HashFields(true))),
            b"fib_multipath_hash_policy" => Some(Entry::Net(Net::HashPolicy(true))),
            b"icmp" => dir(Directory::Icmp6),
            b"ip_nonlocal_bind" => Some(Entry::Net(Net::NonlocalBind(true))),
            b"neigh" => dir(Directory::Neigh(true)),
            _ => None,
        },
        Directory::Icmp6 => match name {
            b"ratelimit" => Some(Entry::Net(Net::IcmpRatelimit(true))),
            b"ratemask" => Some(Entry::Net(Net::IcmpRatemask6)),
            _ => None,
        },
        Directory::Conf4 | Directory::Conf6 => {
            let target = conf_of(network, directory == Directory::Conf6, name)?;
            dir(if directory == Directory::Conf4 {
                Directory::Device4(target)
            } else {
                Directory::Device6(target)
            })
        }
        Directory::Device4(target) | Directory::Device6(target) => {
            let files: &[DeviceFile] = if matches!(directory, Directory::Device4(_)) {
                &CONF4
            } else {
                &CONF6
            };
            files
                .iter()
                .find(|(known, _)| *known == name)
                .map(|&(_, make)| Entry::Net(make(target)))
        }
        Directory::Neigh(v6) => {
            if name == b"default" {
                return dir(Directory::NeighOf(v6, None));
            }
            let devices = network?.devices();
            let device = devices.by_name(name)?;
            (!v6 || crate::netconf::has_ipv6(device))
                .then_some(Entry::Directory(Directory::NeighOf(v6, Some(device.index))))
        }
        Directory::NeighOf(v6, whose) => crate::neigh_parms::FILES
            .iter()
            .chain(
                whose
                    .is_none()
                    .then_some(&crate::neigh_parms::TABLE_FILES[..])
                    .into_iter()
                    .flatten(),
            )
            .find(|(known, _)| *known == name)
            .map(|&(_, var)| Entry::Net(Net::Neigh(v6, whose, var))),
        Directory::Fs => match name {
            b"aio-max-nr" => Some(Entry::Aio(Aio::MaxNr)),
            b"aio-nr" => Some(Entry::Aio(Aio::Nr)),
            b"dir-notify-enable" => Some(Entry::Kernel(Kernel::DirNotifyEnable)),
            b"fanotify" => dir(Directory::Fanotify),
            b"inotify" => dir(Directory::Inotify),
            b"lease-break-time" => Some(Entry::Kernel(Kernel::LeaseBreakTime)),
            b"leases-enable" => Some(Entry::Kernel(Kernel::LeasesEnable)),
            b"mqueue" => dir(Directory::Mqueue),
            b"nr_open" => Some(Entry::Kernel(Kernel::NrOpen)),
            b"pipe-max-size" => Some(Entry::Kernel(Kernel::PipeMaxSize)),
            b"pipe-user-pages-hard" => Some(Entry::Kernel(Kernel::PipeUserPagesHard)),
            b"pipe-user-pages-soft" => Some(Entry::Kernel(Kernel::PipeUserPagesSoft)),
            b"protected_fifos" => Some(Entry::Kernel(Kernel::ProtectedFifos)),
            b"protected_hardlinks" => Some(Entry::Kernel(Kernel::ProtectedHardlinks)),
            b"protected_regular" => Some(Entry::Kernel(Kernel::ProtectedRegular)),
            b"protected_symlinks" => Some(Entry::Kernel(Kernel::ProtectedSymlinks)),
            b"suid_dumpable" => Some(Entry::Kernel(Kernel::SuidDumpable)),
            _ => None,
        },
        Directory::Mqueue => find(&SETTINGS.map(|(n, s)| (n, Entry::Setting(s)))),
        Directory::Inotify => find(&INOTIFY),
        Directory::Fanotify => find(&FANOTIFY),
        Directory::Kernel if name == b"yama" => dir(Directory::Yama),
        Directory::Kernel if name == b"keys" => dir(Directory::Keys),
        Directory::Kernel if name == b"random" => dir(Directory::Random),
        Directory::Kernel if name == b"seccomp" => dir(Directory::Seccomp),
        Directory::Kernel => find(&KERNEL),
        Directory::Yama => (name == b"ptrace_scope").then_some(Entry::Kernel(Kernel::PtraceScope)),
        Directory::Keys => find(&KEYS.map(|(n, f)| (n, Entry::Keys(f)))),
        Directory::Random => find(&RANDOM.map(|(n, f)| (n, Entry::Constant(f)))),
        Directory::Seccomp => {
            (name == b"actions_avail").then_some(Entry::Constant(Constant::ActionsAvail))
        }
    }
}

/// The root of the user namespace that owns the caller's IPC namespace,
/// whom the files belong to (`mq_set_ownership`), or root.
fn owner(c: &Context<'_>) -> (u32, u32) {
    let namespaces = c.group.namespaces(c.tid);
    let user = namespaces.ipc.owner();
    (
        user.kernel_of(Kind::User, 0).unwrap_or(0),
        user.kernel_of(Kind::Group, 0).unwrap_or(0),
    )
}

/// Whether `credentials`, those `access` checks with, may use `entry` in each
/// way of `mode` (`proc_sys_permission`): what [`open`] would let them do,
/// whatever the filesystem IDs and the capabilities over files. No one runs a
/// setting or writes a directory (`EACCES`).
pub(crate) fn permission(
    c: &Context<'_>,
    entry: Entry,
    credentials: &crate::credentials::Credentials,
    mode: u64,
) -> Result<(), Errno> {
    match setting(c, entry) {
        None => directory_permission(mode),
        Some((value, writers)) => allows(&value, &writers, credentials, mode),
    }
}

/// Whether what the open file or directory `file` of `/proc/sys` shows is
/// gone, asked in the network or IPC namespace it was opened in, wherever the
/// caller is now: `None` for any other file.
pub(crate) fn opened_gone(file: &dyn FileHandle) -> Option<bool> {
    let file = file.as_any()?;
    if let Some(directory) = file.downcast_ref::<crate::proc::OwnDirectory>() {
        return directory.settings_gone();
    }
    let file = file.downcast_ref::<SettingFile>()?;
    Some(file.value.gone())
}
/// [`permission`] for the open `file`, by the namespaces it was opened in;
/// `None` if it is none of `/proc/sys`. Those of a network device go with it,
/// and those of a network or IPC namespace with that (`ENOENT`).
pub(crate) fn opened_permission(
    file: &Arc<dyn FileHandle>,
    credentials: &crate::credentials::Credentials,
    mode: u64,
) -> Option<Result<(), Errno>> {
    if opened_gone(&**file)? {
        return Some(Err(Errno::ENOENT));
    }
    let Some(file) = file.as_any()?.downcast_ref::<SettingFile>() else {
        return Some(directory_permission(mode));
    };
    Some(allows(&file.value, &file.writers, credentials, mode))
}
/// `proc_sys_permission` of a directory, whose mode is 0555 for root too.
fn directory_permission(mode: u64) -> Result<(), Errno> {
    if mode & 2 != 0 {
        return Err(Errno::EACCES);
    }
    Ok(())
}

fn allows(
    value: &Value,
    writers: &Writers,
    credentials: &crate::credentials::Credentials,
    mode: u64,
) -> Result<(), Errno> {
    let (run, write, read) = (mode & 1 != 0, mode & 2 != 0, mode & 4 != 0);
    if run
        || read && matches!(value, Value::DropCaches(..))
        || write && !writers.may_open(credentials)?
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// The limit on `item` of the caller's user namespace, or of the `first`.
fn user_value(c: &Context<'_>, item: Item, first: bool) -> Value {
    Value::User(
        Arc::clone(&c.group.namespaces(c.tid).ledger),
        Arc::clone(if first {
            crate::users::first()
        } else {
            &c.process.credentials.user.0
        }),
        item,
    )
}

/// The caller's own PID namespace, whose `kernel.pid_max` it sees, as
/// Linux's `pid_table_root_lookup` takes `task_active_pid_ns`.
fn pid_space(c: &Context<'_>) -> Arc<Namespace> {
    Arc::clone(&c.group.namespaces(c.tid).pid)
}

/// The root of the user namespace that owns the caller's PID namespace,
/// whom `kernel.pid_max` belongs to (`pid_table_root_set_ownership`).
fn pid_owner(c: &Context<'_>) -> (u32, u32) {
    let space = pid_space(c);
    let user = space.owner();
    (
        user.kernel_of(Kind::User, 0).unwrap_or(0),
        user.kernel_of(Kind::Group, 0).unwrap_or(0),
    )
}

/// The root of the user namespace that owns the caller's network
/// namespace, whom what is in `/proc/sys/net` belongs to
/// (`net_ctl_set_ownership`); the directory itself is the first root's.
fn net_owner(c: &Context<'_>) -> (u32, u32) {
    let namespaces = c.group.namespaces(c.tid);
    let user = namespaces.net.owner();
    (
        user.kernel_of(Kind::User, 0).unwrap_or(0),
        user.kernel_of(Kind::Group, 0).unwrap_or(0),
    )
}

/// Whether the caller's network namespace is the first, the machine's own.
fn first_network(c: &Context<'_>) -> bool {
    c.network()
        .is_some_and(|network| network.cookie() == crate::namespaces::NET_NS_INIT_ID)
}

/// The caller's IPC namespace, which an open setting does not keep.
fn ipc(c: &Context<'_>) -> Seen<IpcSpace> {
    Seen::new(&c.group.namespaces(c.tid).ipc.space)
}

/// The value of a `/proc/sys/kernel` file of `ipc`, as a line: `sem`'s
/// four with tabs between them.
fn kernel_line(ipc: &IpcSpace, file: Kernel) -> Vec<u8> {
    match file {
        Kernel::Shmmax => format!("{}\n", ipc.shm.with_limits(|limits| limits.max)).into_bytes(),
        Kernel::Shmall => format!("{}\n", ipc.shm.with_limits(|limits| limits.all)).into_bytes(),
        Kernel::Shmmni => line(ipc.shm.with_limits(|limits| limits.mni)),
        Kernel::Msgmax => line(ipc.msg.with_limits(|limits| limits.max)),
        Kernel::Msgmnb => line(ipc.msg.with_limits(|limits| limits.mnb)),
        Kernel::Msgmni => line(ipc.msg.with_limits(|limits| limits.mni)),
        Kernel::Sem => {
            let [msl, mns, opm, mni] = ipc.sem.with_limits(|limits| limits.0);
            format!("{msl}\t{mns}\t{opm}\t{mni}\n").into_bytes()
        }
        Kernel::AutoMsgmni => line(0),
        Kernel::ShmRmidForced => line(ipc.shm.with_limits(|limits| limits.rmid_forced)),
        Kernel::ShmNextId => line(ipc.shm.with_ids(|ids| ids.next_id())),
        Kernel::SemNextId => line(ipc.sem.with_ids(|ids| ids.next_id())),
        Kernel::MsgNextId => line(ipc.msg.with_ids(|ids| ids.next_id())),
        // The machine's ([`Machine`]), which are not the namespace's.
        Kernel::PerfCpuTimeMaxPercent
        | Kernel::MaxLockDepth
        | Kernel::PerfEventMaxSampleRate
        | Kernel::PerfEventMlockKb
        | Kernel::PerfEventParanoid
        | Kernel::UnprivilegedBpfDisabled
        | Kernel::SchedRtPeriodUs
        | Kernel::SchedRtRuntimeUs
        | Kernel::LeasesEnable
        | Kernel::LeaseBreakTime
        | Kernel::DirNotifyEnable
        | Kernel::UnprivilegedUserfaultfd
        | Kernel::OvercommitMemory
        | Kernel::OvercommitRatio
        | Kernel::OvercommitKbytes
        | Kernel::UserReserveKbytes
        | Kernel::AdminReserveKbytes
        | Kernel::PtraceScope
        | Kernel::NrOpen
        | Kernel::PipeMaxSize
        | Kernel::PipeUserPagesHard
        | Kernel::PipeUserPagesSoft
        | Kernel::SuidDumpable
        | Kernel::ProtectedHardlinks
        | Kernel::ProtectedFifos
        | Kernel::ProtectedRegular
        | Kernel::ProtectedSymlinks
        | Kernel::MmapMinAddr
        | Kernel::MaxMapCount
        | Kernel::ThreadsMax => Vec::new(),
    }
}

/// Takes the value of a `/proc/sys/kernel` file of `ipc` written at the
/// start of the file: the bytes taken.
fn kernel_write(ipc: &IpcSpace, file: Kernel, buf: &[u8]) -> Result<usize, Errno> {
    let mni = Some((0, IPCMNI as i32));
    let int = Some((0, i32::MAX));
    match file {
        // `proc_doulongvec_minmax`, with no bounds.
        Kernel::Shmmax | Kernel::Shmall => {
            let (negative, value, consumed) = scan(buf)?;
            if negative {
                return Err(Errno::EINVAL);
            }
            ipc.shm.with_limits(|limits| {
                if file == Kernel::Shmmax {
                    limits.max = value;
                } else {
                    limits.all = value;
                }
            });
            Ok(consumed)
        }
        // `proc_ipc_auto_msgmni`: 0 or 1, to no effect.
        Kernel::AutoMsgmni => Ok(parse(buf, Some((0, 1)))?.1),
        // `proc_ipc_dointvec_minmax_orphans`.
        Kernel::ShmRmidForced => {
            let (value, consumed) = parse(buf, Some((0, 1)))?;
            ipc.shm.set_rmid_forced(value);
            Ok(consumed)
        }
        Kernel::ShmNextId | Kernel::SemNextId | Kernel::MsgNextId => {
            let (value, consumed) = parse(buf, int)?;
            let set = |ids: &mut crate::ipc::Ids| ids.set_next_id(value);
            match file {
                Kernel::ShmNextId => ipc.shm.with_ids(set),
                Kernel::SemNextId => ipc.sem.with_ids(set),
                _ => ipc.msg.with_ids(set),
            }
            Ok(consumed)
        }
        Kernel::Shmmni => {
            let (value, consumed) = parse(buf, mni)?;
            ipc.shm.with_limits(|limits| limits.mni = value);
            Ok(consumed)
        }
        Kernel::Msgmax | Kernel::Msgmnb | Kernel::Msgmni => {
            let (value, consumed) = parse(buf, if file == Kernel::Msgmni { mni } else { int })?;
            ipc.msg.with_limits(|limits| match file {
                Kernel::Msgmax => limits.max = value,
                Kernel::Msgmnb => limits.mnb = value,
                _ => limits.mni = value,
            });
            Ok(consumed)
        }
        // `proc_ipc_sem_dointvec`: a bad value sets none of them; a
        // `semmni` out of its bounds goes back, the other three set
        // (`ERANGE`, `sem_check_semmni`).
        Kernel::Sem => ipc.sem.with_limits(|limits| {
            let semmni = limits.0[3];
            let consumed = parse_ints(buf, &mut limits.0)?;
            if (0..=IPCMNI as i32).contains(&limits.0[3]) {
                Ok(consumed)
            } else {
                limits.0[3] = semmni;
                Err(Errno::ERANGE)
            }
        }),
        Kernel::PerfCpuTimeMaxPercent
        | Kernel::MaxLockDepth
        | Kernel::PerfEventMaxSampleRate
        | Kernel::PerfEventMlockKb
        | Kernel::PerfEventParanoid
        | Kernel::UnprivilegedBpfDisabled
        | Kernel::SchedRtPeriodUs
        | Kernel::SchedRtRuntimeUs
        | Kernel::LeasesEnable
        | Kernel::LeaseBreakTime
        | Kernel::DirNotifyEnable
        | Kernel::UnprivilegedUserfaultfd
        | Kernel::OvercommitMemory
        | Kernel::OvercommitRatio
        | Kernel::OvercommitKbytes
        | Kernel::UserReserveKbytes
        | Kernel::AdminReserveKbytes
        | Kernel::PtraceScope
        | Kernel::NrOpen
        | Kernel::PipeMaxSize
        | Kernel::PipeUserPagesHard
        | Kernel::PipeUserPagesSoft
        | Kernel::SuidDumpable
        | Kernel::ProtectedHardlinks
        | Kernel::ProtectedFifos
        | Kernel::ProtectedRegular
        | Kernel::ProtectedSymlinks
        | Kernel::MmapMinAddr
        | Kernel::MaxMapCount
        | Kernel::ThreadsMax => Err(Errno::EINVAL),
    }
}

/// The value of an aio file, as a line.
fn aio_line(limits: &crate::aio::Limits, aio: Aio) -> Vec<u8> {
    let value = match aio {
        Aio::MaxNr => limits.max(),
        Aio::Nr => limits.nr(),
    };
    format!("{value}\n").into_bytes()
}

/// The value of a key file, as a line.
fn keys_line(limits: &crate::keys::Limits, file: Keys) -> Vec<u8> {
    line(file.of(limits).0.load(Ordering::SeqCst))
}

/// The value of a fanotify file, as a line.
fn fanotify_line(limits: &crate::fanotify::Limits, file: Fanotify) -> Vec<u8> {
    match file {
        Fanotify::QueuedEvents => line(limits.events.load(Ordering::SeqCst)),
        Fanotify::WatchdogTimeout => line(limits.watchdog.load(Ordering::SeqCst)),
    }
}

/// The status of `entry`, as Linux's `proc_sys_make_inode` gives it: an
/// inode of its own ([`inode`]), and for a file a size of 0, whatever its
/// value's length, so that `copy_file_range` from it copies nothing. A
/// file of a namespace is the calling thread's namespace's, as Linux looks
/// the name up in the tables of who walks (`current`),
/// not of who mounted `/proc`.
pub(crate) fn stat(c: &Context<'_>, entry: Entry) -> FileStat {
    let mut stat = shown(c, entry);
    stat.inode = inode(entry);
    if stat.mode & 0o170_000 == 0o100_000 {
        stat.size = 0;
    } else {
        // `proc_sys_make_inode` sets none but an empty directory's.
        stat.links = 1;
    }
    stat
}

/// An inode number for `entry`, the same at each `stat` and another for
/// each entry: Linux numbers each sysctl's inode as it makes it
/// (`get_next_ino`), so only that it is its own is compared, and that of
/// each proc file system.
pub(crate) fn inode(entry: Entry) -> u64 {
    crate::proc_inodes::sysctl(entry)
}

/// The status of `entry`: a directory anyone may read and search, a
/// regular file of mode 0644, its owner's root's, or an aio file, root's,
/// 0644 or for `aio-nr` 0444.
fn shown(c: &Context<'_>, entry: Entry) -> FileStat {
    match entry {
        // `/proc/sys/net` itself is of no network namespace.
        Entry::Directory(directory) if directory.net() && !matches!(directory, Directory::Net) => {
            let (uid, gid) = net_owner(c);
            FileStat {
                uid,
                gid,
                ..crate::proc::directory_stat()
            }
        }
        Entry::Directory(_) => crate::proc::directory_stat(),
        Entry::Net(file) => {
            let (uid, gid) = net_owner(c);
            FileStat {
                mode: 0o100_644,
                uid,
                gid,
                ..crate::proc::stat(
                    c.network()
                        .map_or(0, |network| net_line(&network, file).len()),
                )
            }
        }
        // Outside the first network namespace no one writes them
        // (`netns_core_table_dup`).
        Entry::Core(_) => {
            let (uid, gid) = net_owner(c);
            FileStat {
                mode: if first_network(c) {
                    0o100_644
                } else {
                    0o100_444
                },
                uid,
                gid,
                ..crate::proc::stat(0)
            }
        }
        Entry::Aio(aio) => FileStat {
            mode: if aio == Aio::Nr { 0o100_444 } else { 0o100_644 },
            ..crate::proc::stat(aio_line(&c.processes.aio, aio).len())
        },
        Entry::InotifyEvents => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(
                Value::Inotify(Arc::clone(&c.files.caches.notify))
                    .line()
                    .map_or(0, |line| line.len()),
            )
        },
        Entry::Fanotify(file) => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(fanotify_line(&c.files.caches.notify.fan.limits, file).len())
        },
        Entry::Keys(file) => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(keys_line(c.processes.keys.limits(), file).len())
        },
        // Mode 0666, root's: `pid_ns_ctl_handler` asks the writer itself.
        Entry::NsLastPid => FileStat {
            mode: 0o100_666,
            ..crate::proc::stat(line(c.processes.last_pid(&pid_space(c)) as i32).len())
        },
        Entry::PidMax => {
            let (uid, gid) = pid_owner(c);
            FileStat {
                mode: 0o100_644,
                uid,
                gid,
                ..crate::proc::stat(line(pid_space(c).pid_max() as i32).len())
            }
        }
        // Root's of mode 0644, whoever may write it ([`Writers::UserAdmin`]).
        Entry::User(item) | Entry::FirstUser(item) => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(
                user_value(c, item, matches!(entry, Entry::FirstUser(_)))
                    .line()
                    .map_or(0, |line| line.len()),
            )
        },
        // Mode 0200: root may only write it.
        Entry::DropCaches => FileStat {
            mode: 0o100_200,
            ..crate::proc::stat(0)
        },
        Entry::Uts(file) => FileStat {
            mode: if file.writable() {
                0o100_644
            } else {
                0o100_444
            },
            ..crate::proc::stat(0)
        },
        Entry::Constant(file) => FileStat {
            mode: if file.writable() {
                0o100_644
            } else {
                0o100_444
            },
            ..crate::proc::stat(0)
        },
        Entry::Kernel(file) if !file.ipc() => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(c.processes.sysctls.line(file).len())
        },
        Entry::Kernel(file) => {
            let (uid, gid) = owner(c);
            FileStat {
                mode: if file.next_id() { 0o100_444 } else { 0o100_644 },
                uid,
                gid,
                ..crate::proc::stat(kernel_line(&c.group.namespaces(c.tid).ipc.space, file).len())
            }
        }
        Entry::Setting(setting) => {
            let (uid, gid) = owner(c);
            let namespaces = c.group.namespaces(c.tid);
            let (value, _) = setting.of(namespaces.ipc.space.mq.limits());
            FileStat {
                mode: 0o100_644,
                uid,
                gid,
                ..crate::proc::stat(line(value.load(Ordering::SeqCst)).len())
            }
        }
    }
}

/// A read of a string `value` into `buf` at `position`, as
/// `_proc_do_string` gives it: what is left of the string, and a newline if
/// it all fits with one more byte; nothing from past the newline.
fn read_string(value: &[u8], buf: &mut [u8], position: &mut u64) -> usize {
    let Some(rest) = usize::try_from(*position)
        .ok()
        .and_then(|at| value.get(at..))
    else {
        return 0;
    };
    let mut count = rest.len().min(buf.len());
    buf[..count].copy_from_slice(&rest[..count]);
    if let Some(end) = buf.get_mut(count) {
        *end = b'\n';
        count += 1;
    }
    *position += count as u64;
    count
}

fn line(value: i32) -> Vec<u8> {
    format!("{value}\n").into_bytes()
}

/// The line a file of `/proc/sys/net` of `network` shows.
fn net_line(network: &crate::inet::Network, file: Net) -> Vec<u8> {
    if let Net::Neigh(v6, whose, var) = file {
        let devices = network.devices();
        let table = if v6 { &devices.neigh6 } else { &devices.neigh4 };
        let parms = match whose {
            None => None,
            Some(index) => match devices.by_index(index) {
                Some(device) => Some(if v6 { &device.neigh6 } else { &device.neigh4 }),
                // A device gone: what Linux's file of it would no longer
                // show.
                None => return Vec::new(),
            },
        };
        return crate::neigh_parms::line(table, parms, var, v6);
    }
    if file == Net::IcmpRatemask6 {
        let mask = network
            .icmp_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ratemask6;
        return bitmap_line(&mask);
    }
    if let Some(value) = icmp_value(network, file) {
        return line(value);
    }
    let addresses = network.addresses();
    let policy = |v6| {
        if v6 {
            addresses.multipath6
        } else {
            addresses.multipath4
        }
    };
    let value = match file {
        Net::HashSeed => addresses.multipath_seed.user,
        Net::HashPolicy(v6) => u32::from(policy(v6).policy),
        Net::HashFields(v6) => policy(v6).fields,
        Net::UseNeigh => u32::from(addresses.use_neigh4),
        Net::ShrinkWindow => u32::from(addresses.shrink_window.load(Ordering::SeqCst)),
        Net::AutoFlowlabels => u32::from(addresses.auto_flowlabels6),
        Net::DefaultTtl => u32::from(addresses.default_ttl4),
        Net::NonlocalBind(v6) => u32::from(addresses.nonlocal_bind[usize::from(v6)]),
        Net::NotsentLowat => addresses.notsent_lowat.load(Ordering::SeqCst),
        _ => {
            drop(addresses);
            return line(net_value(network, file));
        }
    };
    format!("{value}\n").into_bytes()
}

/// What one of ICMP's limits of `network` is, where `file` is one.
fn icmp_value(network: &crate::inet::Network, file: Net) -> Option<i32> {
    let limits = network
        .icmp_limits
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Some(match file {
        Net::IcmpRatelimit(false) => limits.ratelimit4,
        Net::IcmpRatelimit(true) => limits.ratelimit6,
        Net::IcmpRatemask => limits.ratemask4,
        Net::IcmpPerSecond => limits.per_second,
        Net::IcmpBurst => limits.burst,
        _ => return None,
    })
}

/// The line of a bitmap's bits (`proc_do_large_bitmap`): its runs of set
/// bits, each as its first and, where longer than one, `-` and its last,
/// between commas.
fn bitmap_line(mask: &[u64; 4]) -> Vec<u8> {
    let set = |bit: usize| mask[bit / 64] & (1 << (bit % 64)) != 0;
    let mut runs = Vec::new();
    let mut bit = 0;
    while bit < 256 {
        if !set(bit) {
            bit += 1;
            continue;
        }
        let first = bit;
        while bit + 1 < 256 && set(bit + 1) {
            bit += 1;
        }
        runs.push(if first == bit {
            format!("{first}")
        } else {
            format!("{first}-{bit}")
        });
        bit += 1;
    }
    format!("{}\n", runs.join(",")).into_bytes()
}

/// What a file of `/proc/sys/net` of `network`, of an `int`, shows: 0 for a
/// device it no longer has.
fn net_value(network: &crate::inet::Network, file: Net) -> i32 {
    let target = match file {
        Net::IpForward
        | Net::HashSeed
        | Net::HashPolicy(_)
        | Net::HashFields(_)
        | Net::UseNeigh
        | Net::ShrinkWindow
        | Net::AutoFlowlabels
        | Net::DefaultTtl
        | Net::NonlocalBind(_)
        | Net::NotsentLowat
        | Net::IcmpRatelimit(_)
        | Net::IcmpRatemask
        | Net::IcmpRatemask6
        | Net::IcmpPerSecond
        | Net::IcmpBurst
        | Net::Neigh(..) => Target::All,
        Net::Forwarding(target)
        | Net::RpFilter(target)
        | Net::DisableIpv6(target)
        | Net::Forwarding6(target)
        | Net::AcceptDad(target)
        | Net::HopLimit(target) => target,
    };
    let Some((conf4, conf6)) = crate::netconf::get(&network.devices(), target) else {
        return 0;
    };
    match file {
        Net::HashSeed
        | Net::HashPolicy(_)
        | Net::HashFields(_)
        | Net::UseNeigh
        | Net::ShrinkWindow
        | Net::AutoFlowlabels
        | Net::DefaultTtl
        | Net::NonlocalBind(_)
        | Net::NotsentLowat
        | Net::Neigh(..) => 0,
        Net::IcmpRatelimit(_)
        | Net::IcmpRatemask
        | Net::IcmpRatemask6
        | Net::IcmpPerSecond
        | Net::IcmpBurst => icmp_value(network, file).unwrap_or(0),
        Net::IpForward | Net::Forwarding(_) => conf4.forwarding,
        Net::RpFilter(_) => conf4.rp_filter,
        Net::DisableIpv6(_) => conf6.disable_ipv6,
        Net::Forwarding6(_) => conf6.forwarding,
        Net::AcceptDad(_) => conf6.accept_dad,
        Net::HopLimit(_) => conf6.hop_limit,
    }
}

/// Opens `entry` with `flags`: a directory only to read (`EISDIR`), a
/// setting to write only by the root of the namespace's owner (`EACCES`),
/// as `mq_permissions` lets the owner's root have the owner's bits and
/// everyone else the others', and so a `/proc/sys/kernel` IPC limit
/// (`ipc_permissions`); the machine's `perf_event_mlock_kb`,
/// `perf_event_paranoid` and `unprivileged_bpf_disabled` to write only by
/// root (`EACCES`), as
/// `test_perm` gives the root user ID the owner's bits.
pub(crate) fn open(
    c: &Context<'_>,
    entry: Entry,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let Some((value, writers)) = setting(c, entry) else {
        if crate::files::opens_to_write(flags) {
            return Err(Errno::EISDIR);
        }
        let directory = crate::proc::OwnDirectory::opened(flags, stat(c, entry));
        return Ok(Arc::new(directory.of_settings(directory_gone(c, entry))));
    };
    // Mode 0200: `test_perm` gives root the owner's bits, which do not let
    // it read, and everyone else none.
    if matches!(entry, Entry::DropCaches) && flags & 3 != 1 {
        return Err(Errno::EACCES);
    }
    let credentials = &c.process.credentials;
    if crate::files::opens_to_write(flags) && !writers.may_open(credentials)? {
        return Err(Errno::EACCES);
    }
    Ok(Arc::new(SettingFile {
        position_lock: Mutex::default(),
        status: crate::files::StatusFlags::opened(flags),
        value,
        writers,
        stat: stat(c, entry),
        position: Mutex::new(0),
        flags,
    }))
}

/// What the setting `entry` holds for the caller and who may write it;
/// `None` for a directory. The lookup gives no file of `/proc/sys/net` to a
/// caller without a network, so none comes here.
fn setting(c: &Context<'_>, entry: Entry) -> Option<(Value, Writers)> {
    Some(match entry {
        Entry::Directory(_) => return None,
        Entry::Setting(setting) => (Value::Mqueue(ipc(c), setting), Writers::Owner(ipc(c))),
        // The machine's: root's, which only root may open to write.
        Entry::Kernel(file @ (Kernel::SchedRtPeriodUs | Kernel::SchedRtRuntimeUs)) => (
            Value::RtShare(Arc::downgrade(c.processes), Arc::clone(c.shared_host), file),
            Writers::Root,
        ),
        Entry::Kernel(file) if !file.ipc() => (
            Value::Machine(Arc::clone(&c.processes.sysctls), file),
            Writers::Root,
        ),
        // Root's; `test_perm` as for an aio file.
        Entry::Constant(file) => (
            Value::Constant(
                file,
                Arc::clone(&c.processes.sysctls),
                Arc::clone(c.shared_host),
            ),
            if file.writable() {
                Writers::Root
            } else {
                Writers::None
            },
        ),
        // Root's, whose fields are the namespace's of who reads or writes
        // them; `test_perm` as for an aio file.
        Entry::Uts(file) => (
            Value::Uts(UtsFile::opened(c, file)),
            if file.writable() {
                Writers::Root
            } else {
                Writers::None
            },
        ),
        Entry::DropCaches => (
            Value::DropCaches(
                Arc::clone(&c.processes.sysctls),
                Arc::clone(&c.files.caches),
            ),
            Writers::Root,
        ),
        Entry::Kernel(file) if file.next_id() => {
            (Value::Kernel(ipc(c), file), Writers::Restorer(ipc(c)))
        }
        Entry::Kernel(file) => (Value::Kernel(ipc(c), file), Writers::Owner(ipc(c))),
        // `pid_table_root_permissions`: the namespace's root, or whoever has
        // `CAP_SYS_ADMIN` over it, has the owner's bits.
        Entry::PidMax => (Value::PidMax(pid_space(c)), Writers::PidAdmin(pid_space(c))),
        // `pid_ns_ctl_handler`: anyone may open it to write, and a write
        // asks for `checkpoint_restore_ns_capable` over the namespace.
        Entry::NsLastPid => (
            Value::NsLastPid(Arc::downgrade(c.processes)),
            Writers::PidRestorer(Arc::downgrade(c.processes)),
        ),
        Entry::User(item) => (
            user_value(c, item, false),
            Writers::UserAdmin(Arc::clone(&c.process.credentials.user.0)),
        ),
        Entry::FirstUser(item) => (user_value(c, item, true), Writers::Root),
        Entry::InotifyEvents => (
            Value::Inotify(Arc::clone(&c.files.caches.notify)),
            Writers::Root,
        ),
        // `net_ctl_permissions`: whoever has `CAP_NET_ADMIN` over the
        // namespace has the owner's bits, and so has root (`test_perm`).
        Entry::Net(file) => (
            Value::Net(OpenNet {
                file,
                network: Arc::downgrade(&c.network()?),
                host: Arc::clone(c.shared_host),
                hub: Arc::clone(&c.files.readiness),
            }),
            Writers::NetAdmin(Seen::new(&c.group.namespaces(c.tid).net.owner_shared())),
        ),
        // As the namespace's own, but one of the machine's, which no one
        // writes from another namespace than the first.
        Entry::Core(file) => (
            Value::Core(
                Arc::clone(&c.files.readiness),
                file,
                Arc::downgrade(&c.network()?),
            ),
            if first_network(c) {
                Writers::NetAdmin(Seen::new(&c.group.namespaces(c.tid).net.owner_shared()))
            } else {
                Writers::None
            },
        ),
        Entry::Fanotify(file) => (
            Value::Fanotify(Arc::clone(&c.files.caches.notify.fan), file),
            Writers::Root,
        ),
        // The machine's: root's, which only root may open to write.
        Entry::Keys(file) => (
            Value::Keys(Arc::clone(c.processes.keys.limits()), file),
            Writers::Root,
        ),
        // `test_perm`: root has the owner's bits, everyone else the others'.
        Entry::Aio(aio) => (
            Value::Aio(Arc::clone(&c.processes.aio), aio),
            if aio == Aio::Nr {
                Writers::None
            } else {
                Writers::Root
            },
        ),
    })
}

/// Who may write an open sysctl file, which Linux's `sysctl_perm` asks at
/// the open (`EACCES`) and again at each write (`proc_sys_call_handler`,
/// `EPERM`).
enum Writers {
    /// No one (`aio-nr`).
    None,
    /// Root: user ID 0 outside any user namespace (`test_perm`).
    Root,
    /// The root of the user namespace that owns this IPC namespace, as it is
    /// mapped at each call: root while it is not (`mq_permissions`,
    /// `ipc_permissions`).
    Owner(Seen<IpcSpace>),
    /// Whoever has `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN` over the user
    /// namespace that owns this IPC namespace (`ipc_permissions` for the
    /// `*_next_id` files).
    Restorer(Seen<IpcSpace>),
    /// Root, or whoever has `CAP_NET_ADMIN` over this user namespace, which
    /// owns the network namespace (`net_ctl_permissions`).
    NetAdmin(Seen<Namespace>),
    /// The root of the user namespace that owns this PID namespace, or
    /// whoever has `CAP_SYS_ADMIN` over it (`pid_table_root_permissions`).
    PidAdmin(Arc<Namespace>),
    /// Whoever has `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN` over the user
    /// namespace that owns their own PID namespace (`pid_ns_ctl_handler`),
    /// asked at the write, not at the open.
    PidRestorer(Weak<crate::processes::Processes>),
    /// Whoever has `CAP_SYS_RESOURCE` in this user namespace, and not root
    /// without it: the files of `/proc/sys/user` are mode 0666 to them and
    /// 0444 to everyone else.
    UserAdmin(Arc<Namespace>),
}

/// `checkpoint_restore_ns_capable` over the user namespace `owner`.
fn may_restore(credentials: &crate::credentials::Credentials, owner: &Namespace) -> bool {
    credentials.capable_in(crate::credentials::CAP_CHECKPOINT_RESTORE, owner)
        || credentials.capable_in(crate::credentials::CAP_SYS_ADMIN, owner)
}

impl Writers {
    /// Whether `credentials` may write it: `ENOENT` once the namespace that
    /// says so is gone, which may end while the call runs.
    fn allow(&self, credentials: &crate::credentials::Credentials) -> Result<bool, Errno> {
        Ok(match self {
            Self::None => false,
            Self::Root => credentials.euid == 0,
            Self::Owner(space) => {
                let space = space.now()?;
                credentials.euid == space.owner().kernel_of(Kind::User, 0).unwrap_or(0)
            }
            Self::Restorer(space) => may_restore(credentials, space.now()?.owner()),
            Self::PidRestorer(processes) => calling_pid_space(processes)
                .is_ok_and(|(_, space)| may_restore(credentials, space.owner())),
            Self::UserAdmin(user) => {
                credentials.capable_in(crate::credentials::CAP_SYS_RESOURCE, user)
            }
            Self::NetAdmin(owner) => {
                const CAP_NET_ADMIN: u64 = 1 << 12;
                credentials.euid == 0 || credentials.capable_in(CAP_NET_ADMIN, &*owner.now()?)
            }
            Self::PidAdmin(pid) => {
                let owner = pid.owner();
                credentials.capable_in(crate::credentials::CAP_SYS_ADMIN, owner)
                    || owner
                        .kernel_of(Kind::User, 0)
                        .is_some_and(|root| credentials.euid == root)
            }
        })
    }
    /// Whether `credentials` may open the file to write.
    fn may_open(&self, credentials: &crate::credentials::Credentials) -> Result<bool, Errno> {
        Ok(matches!(self, Self::PidRestorer(_)) || self.allow(credentials)?)
    }
    /// Whether `credentials` have `CAP_NET_ADMIN` over the network
    /// namespace, which IPv4's `forwarding` asks of its writer
    /// (`devinet_sysctl_forward`); never for another file.
    fn net_admin(&self, credentials: &crate::credentials::Credentials) -> bool {
        const CAP_NET_ADMIN: u64 = 1 << 12;
        match self {
            Self::NetAdmin(owner) => owner
                .now()
                .is_ok_and(|owner| credentials.capable_in(CAP_NET_ADMIN, &owner)),
            _ => false,
        }
    }
}

/// A write of an open sysctl file by the calling thread, whom Linux's
/// `proc_sys_call_handler` checks again (`EPERM`): one the open let write
/// may since have lost the right, and `unprivileged_bpf_disabled` asks for
/// `CAP_SYS_ADMIN` of the writer, not the opener.
pub(crate) fn write(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    buf: &[u8],
) -> Option<Result<u64, Errno>> {
    Some(write_as(file, buf, &c.process.credentials)?.map(|n| n as u64))
}

/// A write of an open sysctl file by `writer`, checked again as [`write`]
/// checks the calling thread; a positioned write (`pwrite64`, `pwritev`,
/// `splice`) comes this way, at the position it moved the file to.
pub(crate) fn write_as(
    file: &Arc<dyn FileHandle>,
    buf: &[u8],
    writer: &crate::credentials::Credentials,
) -> Option<Result<usize, Errno>> {
    let setting = file.as_any()?.downcast_ref::<SettingFile>()?;
    Some(setting.write_by(buf, writer))
}

/// What an open sysctl file shows.
enum Value {
    /// Of the IPC namespace of who opened it, which it does not keep.
    Mqueue(Seen<IpcSpace>, Setting),
    Aio(Arc<crate::aio::Limits>, Aio),
    /// The machine's `fs.inotify.max_queued_events`.
    Inotify(Arc<crate::inotify::Notifier>),
    Fanotify(Arc<crate::fanotify::Registry>, Fanotify),
    /// The machine's key sysctls.
    Keys(Arc<crate::keys::Limits>, Keys),
    /// An IPC namespace's, which an open file of it does not keep.
    Kernel(Seen<IpcSpace>, Kernel),
    /// The machine's.
    Machine(Arc<Machine>, Kernel),
    /// The UTS namespace's of the thread whose call it is.
    Uts(UtsFile),
    /// One no write changes, with the machine whose `boot_id` it may show
    /// and the host that draws a UUID.
    Constant(Constant, Arc<Machine>, Arc<dyn paludarium_host::Host>),
    Net(OpenNet),
    /// The machine's buffer limits, which every socket looks at, in the
    /// files of a network namespace, which an open one does not keep.
    Core(
        Arc<ReadinessHub>,
        crate::net_core::File,
        Weak<crate::inet::Network>,
    ),
    /// The machine's `vm.drop_caches`, which drops from its caches.
    DropCaches(Arc<Machine>, Arc<crate::page_cache::PageCaches>),
    /// The `kernel.pid_max` of the PID namespace of who opened it.
    PidMax(Arc<Namespace>),
    /// The last number the PID namespace of the thread whose call it is
    /// handed out in turn (`kernel.ns_last_pid`), which the processes keep
    /// for the first ([`calling_pid_space`]).
    NsLastPid(Weak<crate::processes::Processes>),
    /// The machine's `kernel.sched_rt_period_us` or
    /// `kernel.sched_rt_runtime_us`, with the processes, whose deadline
    /// tasks a write must leave room for, and how many CPUs they have.
    RtShare(
        Weak<crate::processes::Processes>,
        Arc<dyn paludarium_host::Host>,
        Kernel,
    ),
    /// How many of an item each user of a user namespace may have: that of
    /// who opened it, or the first.
    User(Arc<Ledger>, Arc<Namespace>, Item),
}

/// What tells whether the directory `entry` that the caller opens is gone:
/// one in `/proc/sys/net`, which is itself of none, with its network
/// namespace, which it does not keep, and one of a device with the device.
fn directory_gone(c: &Context<'_>, entry: Entry) -> crate::proc::LiveGone {
    let (network, device) = match entry {
        Entry::Directory(directory) if directory.net() && !matches!(directory, Directory::Net) => {
            let device = match directory {
                Directory::Device4(Target::Device(index))
                | Directory::Device6(Target::Device(index))
                | Directory::NeighOf(_, Some(index)) => Some(index),
                _ => None,
            };
            (c.network().map(|network| Arc::downgrade(&network)), device)
        }
        _ => (None, None),
    };
    Arc::new(move || {
        let Some(network) = &network else {
            return false;
        };
        let Some(network) = network.upgrade() else {
            return true;
        };
        device.is_some_and(|index| network.devices().by_index(index).is_none())
    })
}

/// A file of `/proc/sys/net` as opened: of the opener's network namespace,
/// which it does not keep.
struct OpenNet {
    file: Net,
    network: Weak<crate::inet::Network>,
    host: Arc<dyn paludarium_host::Host>,
    hub: Arc<ReadinessHub>,
}
impl OpenNet {
    /// The file for one call, or `ENOENT` once its network namespace or
    /// device is gone.
    fn file(&self) -> Result<NetFile, Errno> {
        let file = NetFile {
            file: self.file,
            network: self.network.upgrade().ok_or(Errno::ENOENT)?,
            host: Arc::clone(&self.host),
            hub: Arc::clone(&self.hub),
        };
        if file.gone() {
            return Err(Errno::ENOENT);
        }
        Ok(file)
    }
}

/// The same for a call: the devices of the network namespace have the
/// settings and follow them.
struct NetFile {
    file: Net,
    network: Arc<crate::inet::Network>,
    host: Arc<dyn paludarium_host::Host>,
    hub: Arc<ReadinessHub>,
}

impl NetFile {
    /// Whether it is a setting of a device that is no longer there.
    fn gone(&self) -> bool {
        let index = match self.file {
            Net::Forwarding(Target::Device(index))
            | Net::RpFilter(Target::Device(index))
            | Net::DisableIpv6(Target::Device(index))
            | Net::Forwarding6(Target::Device(index))
            | Net::AcceptDad(Target::Device(index))
            | Net::HopLimit(Target::Device(index))
            | Net::Neigh(_, Some(index), _) => index,
            _ => return false,
        };
        self.network.devices().by_index(index).is_none()
    }
    /// What a write of `buf` at `position` to one of ICMP's limits sets, as
    /// `parse` reads it: none past the start (`proc_first_pos_non_zero_ignore`).
    fn icmp_parsed(
        &self,
        buf: &[u8],
        position: u64,
        parse: impl Fn(&[u8]) -> Result<(i32, usize), Errno>,
    ) -> Result<Option<(i32, usize)>, Errno> {
        if position != 0 {
            return Ok(None);
        }
        parse(buf).map(Some)
    }
    fn icmp_limits(&self) -> std::sync::MutexGuard<'_, crate::inet::icmp_limit::Limits> {
        self.network
            .icmp_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// A write of `buf` at `position` by a writer with `CAP_NET_ADMIN`
    /// over the namespace (`net_admin`) or without, as each handler takes
    /// it: what the write returns.
    /// - IPv4's `forwarding` (`devinet_sysctl_forward`) is `EPERM` without
    ///   `CAP_NET_ADMIN`, then takes an `int` as `proc_dointvec` does.
    /// - `fib_multipath_hash_seed` (`proc_fib_multipath_hash_seed`) takes
    ///   an unsigned `int` as Linux master's `proc_douintvec_minmax`
    ///   does ([`parse_unsigned`]), which returns the bytes it read and
    ///   moves the file past them (since its b96b5c6708ea; 7.0's took the
    ///   rest too and left the file where it was); so do
    ///   `fib_multipath_hash_policy` (0 to 3, `proc_dou8vec_minmax`) and
    ///   `fib_multipath_hash_fields` (1 to 0xfff), and
    ///   `fib_multipath_use_neigh` and `tcp_shrink_window` (0 or 1,
    ///   `proc_dou8vec_minmax`), and
    ///   IPv6's `auto_flowlabels` (0 to 3, `proc_dou8vec_minmax`), and
    ///   IPv4's `ip_default_ttl` (1 to 255, `proc_dou8vec_minmax`), `EINVAL`
    ///   out of range, and `tcp_notsent_lowat` (`proc_douintvec`, any).
    /// - `rp_filter` (`devinet_conf_proc`) takes one so, and marks the
    ///   device as set whatever comes of it.
    /// - IPv6's (`addrconf_sysctl_disable`, `addrconf_sysctl_forward`) take
    ///   one so too, as Linux master's handlers do (7.0's left a bad value
    ///   unreported, and had `forwarding` of `all` or a device return 1);
    ///   `hop_limit` (`proc_dointvec_minmax`) only from 1 to 255 (`EINVAL`).
    fn take(&self, buf: &[u8], position: &mut u64, net_admin: bool) -> Result<usize, Errno> {
        // `proc_first_pos_non_zero_ignore`: past the start, a write is
        // taken whole and sets nothing.
        let parsed = if *position != 0 {
            Err(true)
        } else {
            parse(buf, None).map_err(|_| false)
        };
        let advance = |position: &mut u64, by: usize| {
            *position += by as u64;
            Ok(by)
        };
        match self.file {
            Net::HashSeed => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (seed, taken) = parse_unsigned(buf)?;
                self.network.addresses().multipath_seed.user = seed;
                advance(position, taken)
            }
            // `proc_dou8vec_minmax` of 0 to 3, `proc_douintvec_minmax` of 1
            // to `FIB_MULTIPATH_HASH_FIELD_ALL_MASK`: as the seed, and
            // `EINVAL` out of the range.
            Net::HashPolicy(v6) | Net::HashFields(v6) => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                let mut addresses = self.network.addresses();
                let policy = if v6 {
                    &mut addresses.multipath6
                } else {
                    &mut addresses.multipath4
                };
                if matches!(self.file, Net::HashPolicy(_)) {
                    policy.policy = u8::try_from(value)
                        .ok()
                        .filter(|p| *p <= 3)
                        .ok_or(Errno::EINVAL)?;
                } else if (1..=crate::multipath::FIELDS_ALL).contains(&value) {
                    policy.fields = value;
                } else {
                    return Err(Errno::EINVAL);
                }
                advance(position, taken)
            }
            Net::UseNeigh => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                if value > 1 {
                    return Err(Errno::EINVAL);
                }
                self.network.addresses().use_neigh4 = value == 1;
                advance(position, taken)
            }
            Net::ShrinkWindow => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                if value > 1 {
                    return Err(Errno::EINVAL);
                }
                let shrink = &self.network.addresses().shrink_window;
                shrink.store(value == 1, Ordering::SeqCst);
                advance(position, taken)
            }
            Net::AutoFlowlabels => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                let value = u8::try_from(value)
                    .ok()
                    .filter(|value| *value <= 3)
                    .ok_or(Errno::EINVAL)?;
                self.network.addresses().auto_flowlabels6 = value;
                advance(position, taken)
            }
            // `proc_douintvec`: any unsigned `int`, as the seed.
            Net::NotsentLowat => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                self.network
                    .addresses()
                    .notsent_lowat
                    .store(value, Ordering::SeqCst);
                // A connection's poll looks at it.
                self.hub.all_changed();
                advance(position, taken)
            }
            // `proc_dou8vec_minmax` with no bounds: 0 to 255.
            Net::NonlocalBind(v6) => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                let value = u8::try_from(value).map_err(|_| Errno::EINVAL)?;
                self.network.addresses().nonlocal_bind[usize::from(v6)] = value;
                advance(position, taken)
            }
            // `proc_dou8vec_minmax`, 1 to 255.
            Net::DefaultTtl => {
                if *position != 0 {
                    return advance(position, buf.len());
                }
                let (value, taken) = parse_unsigned(buf)?;
                let value = u8::try_from(value)
                    .ok()
                    .filter(|value| *value >= 1)
                    .ok_or(Errno::EINVAL)?;
                self.network.addresses().default_ttl4 = value;
                advance(position, taken)
            }
            // `proc_dointvec_ms_jiffies` (`icmp_ratelimit`), `proc_dointvec`
            // (`icmp_ratemask`) and `proc_dointvec_minmax` of 0 or more (the
            // rest); past the start, nothing is set.
            Net::IcmpRatelimit(v6) => {
                let (value, taken) = match self.icmp_parsed(buf, *position, |buf| parse(buf, None))
                {
                    Ok(Some(parsed)) => parsed,
                    Ok(None) => return advance(position, buf.len()),
                    Err(error) => return Err(error),
                };
                let mut limits = self.icmp_limits();
                if v6 {
                    limits.ratelimit6 = value;
                } else {
                    limits.ratelimit4 = value;
                }
                advance(position, taken)
            }
            // `proc_do_large_bitmap`: past the start, what it names is
            // added.
            Net::IcmpRatemask6 => {
                if buf.is_empty() {
                    return Ok(0);
                }
                let (named, taken) = parse_bitmap(buf)?;
                let mut limits = self.icmp_limits();
                for (word, named) in limits.ratemask6.iter_mut().zip(named) {
                    if *position == 0 {
                        *word = named;
                    } else {
                        *word |= named;
                    }
                }
                advance(position, taken)
            }
            Net::IcmpRatemask | Net::IcmpPerSecond | Net::IcmpBurst => {
                let least = if self.file == Net::IcmpRatemask {
                    i32::MIN
                } else {
                    0
                };
                let parse = |buf: &[u8]| parse(buf, Some((least, i32::MAX)));
                let (value, taken) = match self.icmp_parsed(buf, *position, parse) {
                    Ok(Some(parsed)) => parsed,
                    Ok(None) => return advance(position, buf.len()),
                    Err(error) => return Err(error),
                };
                let mut limits = self.icmp_limits();
                match self.file {
                    Net::IcmpRatemask => limits.ratemask4 = value,
                    Net::IcmpPerSecond => limits.per_second = value,
                    _ => limits.burst = value,
                }
                advance(position, taken)
            }
            // Each as its handler takes it ([`crate::neigh_parms`]); past
            // the start, nothing is set, but the value is marked as set all
            // the same.
            Net::Neigh(v6, whose, var) => {
                let taken = match parsed {
                    Ok((value, consumed)) => crate::neigh_parms::converted(
                        var,
                        v6,
                        value < 0,
                        u64::from(value.unsigned_abs()),
                    )
                    .map(|value| (Some(value), consumed)),
                    Err(true) => Ok((None, buf.len())),
                    Err(false) => Err(Errno::EINVAL),
                };
                let value = taken.as_ref().ok().and_then(|&(value, _)| value);
                // IPv6's handler sets the reachable time anew only for a
                // device's (`ndisc_ifinfo_sysctl_change`).
                let reset = taken.is_ok() && (!v6 || whose.is_some());
                if !self
                    .network
                    .devices()
                    .set_neigh(v6, whose, var, value, reset)
                {
                    return Err(Errno::ENOENT);
                }
                let (_, consumed) = taken?;
                // A device's retransmission or base reachable time of IPv6
                // tells `RTNLGRP_IPV6_IFINFO` of it (`inet6_ifinfo_notify`):
                // the loopback's, as no other device's IPv6 link message is
                // made here.
                if v6 && whose == Some(crate::netdev::LOOPBACK_INDEX) && var.ifinfo() {
                    crate::netlink::ifinfo6(&self.network);
                }
                advance(position, consumed)
            }
            // `proc_dointvec_minmax`, 1 to 255; past the start, the value
            // as it was.
            Net::HopLimit(target) => {
                let (value, taken) = match parsed {
                    Ok((value, consumed)) => (value, consumed),
                    Err(true) => (net_value(&self.network, self.file), buf.len()),
                    Err(false) => return Err(Errno::EINVAL),
                };
                if !(1..=255).contains(&value) {
                    return Err(Errno::EINVAL);
                }
                crate::netconf::set_hop_limit(&mut self.network.devices(), target, value);
                advance(position, taken)
            }
            Net::IpForward | Net::Forwarding(_) => {
                if !net_admin {
                    return Err(Errno::EPERM);
                }
                let target = match self.file {
                    Net::Forwarding(target) => target,
                    _ => Target::All,
                };
                match parsed {
                    Ok((value, consumed)) => {
                        let told = crate::netconf::set_forwarding(
                            &mut self.network.devices(),
                            target,
                            value,
                        );
                        crate::netlink::devconf::tell(&self.network, told);
                        advance(position, consumed)
                    }
                    Err(true) => advance(position, buf.len()),
                    Err(false) => Err(Errno::EINVAL),
                }
            }
            Net::RpFilter(target) => {
                let told = crate::netconf::set_rp_filter(
                    &mut self.network.devices(),
                    target,
                    parsed.ok().map(|(value, _)| value),
                );
                crate::netlink::devconf::tell(&self.network, told);
                match parsed {
                    Ok((_, consumed)) => advance(position, consumed),
                    Err(true) => advance(position, buf.len()),
                    Err(false) => Err(Errno::EINVAL),
                }
            }
            Net::DisableIpv6(target) | Net::Forwarding6(target) | Net::AcceptDad(target) => {
                // `proc_dointvec`'s error first, as Linux master's handlers
                // (and the CI kernel's) return it; past the start, the value
                // as it was.
                let (value, taken) = match parsed {
                    Ok((value, consumed)) => (value, consumed),
                    Err(true) => (net_value(&self.network, self.file), buf.len()),
                    Err(false) => return Err(Errno::EINVAL),
                };
                if let Net::AcceptDad(_) = self.file {
                    crate::netconf::set_accept_dad(&mut self.network.devices(), target, value);
                } else if let Net::Forwarding6(_) = self.file {
                    let told =
                        crate::netconf::set_forwarding6(&mut self.network.devices(), target, value);
                    // Each device that turns joins or leaves the
                    // all-routers groups and its subnet-router anycast
                    // addresses, told of before its netconf
                    // (`dev_forward_change`).
                    let now = self
                        .host
                        .clock(paludarium_host::ClockId::Monotonic)
                        .unwrap_or(0);
                    let mut events = Vec::new();
                    for t in &told {
                        if let crate::netconf::Told::Ipv6(index, _, conf) = t
                            && *index > 0
                        {
                            events.extend(self.network.forward6(*index, conf.forwarding != 0, now));
                        }
                    }
                    crate::netlink::tell_events(&self.network, events, now);
                    crate::netlink::devconf::tell(&self.network, told);
                    crate::netlink::tell_groups(&self.network);
                } else {
                    let changed = crate::netconf::set_disable_ipv6(
                        &mut self.network.devices(),
                        target,
                        value,
                    );
                    let now = self
                        .host
                        .clock(paludarium_host::ClockId::Monotonic)
                        .unwrap_or(0);
                    for (index, change) in changed {
                        if index == crate::netdev::LOOPBACK_INDEX {
                            crate::netlink::set_ipv6(
                                &self.network,
                                change == crate::netconf::Change::On,
                                now,
                            );
                        } else {
                            // A veth end's, as `dev_disable_change` calls
                            // `addrconf_notify` with `NETDEV_DOWN` or
                            // `NETDEV_UP`.
                            crate::netlink::set_ipv6_on(
                                &self.network,
                                index,
                                change == crate::netconf::Change::On,
                                now,
                            );
                        }
                        // The groups it left or joined with that.
                        crate::netlink::tell_groups(&self.network);
                    }
                }
                advance(position, taken)
            }
        }
    }
}

impl Value {
    /// Whether the network or IPC namespace it is of, or its device, is gone.
    fn gone(&self) -> bool {
        match self {
            Self::Net(net) => net.file().is_err(),
            Self::Core(_, _, network) => network.strong_count() == 0,
            Self::Mqueue(ipc, _) | Self::Kernel(ipc, _) => ipc.gone(),
            _ => false,
        }
    }
    fn line(&self) -> Result<Vec<u8>, Errno> {
        Ok(match self {
            Self::Mqueue(ipc, setting) => {
                let ipc = ipc.now()?;
                line(setting.of(ipc.mq.limits()).0.load(Ordering::SeqCst))
            }
            Self::Aio(limits, aio) => aio_line(limits, *aio),
            Self::Inotify(notifier) => line(notifier.limits.events.load(Ordering::SeqCst)),
            Self::Fanotify(registry, file) => fanotify_line(&registry.limits, *file),
            Self::Keys(limits, file) => keys_line(limits, *file),
            Self::Kernel(ipc, file) => kernel_line(&*ipc.now()?, *file),
            Self::Machine(machine, file) => machine.line(*file),
            Self::RtShare(processes, host, file) => {
                let processes = processes.upgrade().ok_or(Errno(3))?;
                let line = processes.sysctls.line(*file);
                let _share = processes.sysctls.rt_share();
                processes.recount_deadline(&**host);
                line
            }
            Self::Net(net) => net_line(&net.file()?.network, net.file),
            Self::Core(hub, file, _) => line(hub.buffers.get(*file)),
            Self::DropCaches(machine, _) => line(machine.drop_caches()),
            Self::PidMax(pid) => line(pid.pid_max() as i32),
            Self::NsLastPid(processes) => {
                let (processes, pid) = calling_pid_space(processes)?;
                line(processes.last_pid(&pid) as i32)
            }
            Self::User(ledger, user, item) => {
                // At most [`MOST`].
                line(ledger.limit(user, *item).load(Ordering::SeqCst) as i32)
            }
            Self::Constant(file, machine, host) => file
                .int()
                .map_or_else(|| file.string(machine, host.as_ref()), line),
            // A string, read by [`Uts::read`].
            Self::Uts(_) => Vec::new(),
        })
    }
    /// What follows a write that went through, one past the start too:
    /// - A set `kernel.shm_rmid_forced` removes the orphans no mapping
    ///   shows, as Linux master's `proc_ipc_dointvec_minmax_orphans` does
    ///   (7.0's did so after a read too).
    /// - `vm.drop_caches` drops as its value says (the one last written,
    ///   for a write past the start), as `drop_caches_sysctl_handler` does
    ///   after `proc_dointvec_minmax`: 2 frees the inodes nothing uses
    ///   (`drop_slab`), whose evictable fanotify marks go
    ///   ([`crate::fanotify::Registry::evict`]). 1 drops the page cache, of
    ///   which nothing here shows; 4 only quiets the kernel log's line,
    ///   which there is none of here.
    /// - `vm.overcommit_ratio` sets `vm.overcommit_kbytes` to 0, and the
    ///   other way around.
    fn touched(&self) {
        match self {
            Self::Kernel(ipc, Kernel::ShmRmidForced) => {
                if let Ok(ipc) = ipc.now() {
                    ipc.shm.remove_orphans();
                }
            }
            // `overcommit_ratio_handler` and `overcommit_kbytes_handler`:
            // once `proc_dointvec` or `proc_doulongvec_minmax` returns 0,
            // the other is 0, also after an empty write or one past the
            // start, which change nothing else.
            Self::Machine(machine, Kernel::OvercommitRatio) => {
                machine.overcommit_kbytes.store(0, Ordering::SeqCst);
            }
            Self::Machine(machine, Kernel::OvercommitKbytes) => {
                machine.overcommit_ratio.store(0, Ordering::SeqCst);
            }
            Self::DropCaches(machine, caches) if machine.drop_caches() & 2 != 0 => {
                let notify = &caches.notify;
                notify
                    .fan
                    .evict(&|key| caches.held(key) || notify.watches_file(key));
            }
            _ => {}
        }
    }
    /// Takes the value written at the start of the file: the bytes taken.
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        match self {
            Self::Mqueue(ipc, setting) => {
                let ipc = ipc.now()?;
                let (value, bounds) = setting.of(ipc.mq.limits());
                let (parsed, consumed) = parse(buf, bounds)?;
                value.store(parsed, Ordering::SeqCst);
                Ok(consumed)
            }
            Self::Kernel(ipc, file) => kernel_write(&*ipc.now()?, *file, buf),
            Self::Machine(machine, file) => machine.write(*file, buf),
            // `proc_dointvec_minmax` from 0 or 1 to `INT_MAX`.
            Self::Keys(limits, file) => {
                let (value, least) = file.of(limits);
                let (written, consumed) = parse(buf, Some((least, i32::MAX)))?;
                value.store(written, Ordering::SeqCst);
                Ok(consumed)
            }
            // `proc_dointvec_minmax` from the least buffer to `INT_MAX`.
            Self::Core(hub, file, _) => {
                let (value, least) = hub.buffers.of(*file);
                let (written, consumed) = parse(buf, Some((least, i32::MAX)))?;
                value.store(written, Ordering::SeqCst);
                Ok(consumed)
            }
            // `proc_dointvec_minmax` from 1 to 4.
            Self::DropCaches(machine, _) => {
                let (value, consumed) = parse(buf, Some((1, 4)))?;
                machine.drop_caches.store(value, Ordering::SeqCst);
                Ok(consumed)
            }
            // `proc_dointvec_minmax` from `pid_max_min` to `PID_MAX_LIMIT`.
            Self::PidMax(pid) => {
                let bounds = (
                    crate::namespaces::PID_MAX_MIN as i32,
                    crate::namespaces::PID_MAX as i32,
                );
                let (value, consumed) = parse(buf, Some(bounds))?;
                pid.set_pid_max(value as u32);
                Ok(consumed)
            }
            // `proc_dointvec_minmax` from 0 to the namespace's own `pid_max`,
            // then `idr_set_cursor` after the number written.
            Self::NsLastPid(processes) => {
                let (processes, pid) = calling_pid_space(processes)?;
                let (value, consumed) = parse(buf, Some((0, pid.pid_max() as i32)))?;
                processes.set_last_pid(&pid, value as u32);
                Ok(consumed)
            }
            // `sched_rt_handler`: the share the write leaves is checked as a
            // whole, and refused leaves both files as they were.
            Self::RtShare(processes, host, file) => {
                let processes = processes.upgrade().ok_or(Errno(3))?;
                let mut share = processes.sysctls.rt_share();
                let taken = processes.deadline_taken(&**host, None);
                // A write that is refused recounts too.
                processes.recount_deadline(&**host);
                let (value, consumed) = parse(buf, None)?;
                let mut new = *share;
                if *file == Kernel::SchedRtRuntimeUs {
                    new.runtime = value;
                } else {
                    new.period = value;
                }
                new.check(crate::cpus::online_count(&**host), taken)?;
                *share = new;
                Ok(consumed)
            }
            Self::User(ledger, user, item) => {
                let (value, consumed) = scan_to_most(buf)?;
                ledger.limit(user, *item).store(value, Ordering::SeqCst);
                Ok(consumed)
            }
            // Taken whole by [`NetFile::take`], [`Uts::write`] and
            // [`SettingFile::take`].
            Self::Net(_) | Self::Uts(_) | Self::Constant(..) => Err(Errno::EINVAL),
            Self::Aio(limits, _) => {
                let (negative, value, consumed) = scan(buf)?;
                if negative {
                    return Err(Errno::EINVAL);
                }
                limits.set_max(value);
                Ok(consumed)
            }
            Self::Inotify(notifier) => {
                let (value, consumed) = parse(buf, Some((0, i32::MAX)))?;
                notifier.limits.events.store(value, Ordering::SeqCst);
                Ok(consumed)
            }
            Self::Fanotify(registry, file) => {
                let limits = &registry.limits;
                let limit = match file {
                    Fanotify::QueuedEvents => &limits.events,
                    Fanotify::WatchdogTimeout => &limits.watchdog,
                };
                let (value, consumed) = parse(buf, Some((0, i32::MAX)))?;
                limit.store(value, Ordering::SeqCst);
                Ok(consumed)
            }
        }
    }
}

/// A poll looked at `file` and found its generation at `generation`
/// ([`FileHandle::readiness`]): if it is a file of `/proc/sys` whose name
/// changed, the poll told of that, and the next one does not again.
pub(crate) fn polled(file: &dyn FileHandle, generation: u64) {
    if let Some(setting) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<SettingFile>())
        && let Value::Uts(uts) = &setting.value
    {
        uts.seen.store(generation - 1, Ordering::SeqCst);
    }
}

/// Whether `file` is a file of `/proc/sys` whose poll adds no waiter: its
/// table entry has no `poll`.
pub(crate) fn never_wakes(file: &dyn FileHandle) -> bool {
    file.as_any()
        .and_then(|any| any.downcast_ref::<SettingFile>())
        .is_some_and(|setting| !matches!(&setting.value, Value::Uts(uts) if uts.file.writable()))
}

/// Whether `file` is an open file of `/proc/sys`, whose size of 0 does not
/// bound what a read gives ([`stat`]).
pub(crate) fn is_file(file: &dyn std::any::Any) -> bool {
    file.is::<SettingFile>()
}

/// An open file of `/proc/sys`.
struct SettingFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    value: Value,
    /// Who may write it, asked again of each writer.
    writers: Writers,
    /// Its status at the open, of the opener's namespaces ([`stat`]), as the
    /// inode Linux found then is.
    stat: FileStat,
    position: Mutex<u64>,
    flags: u32,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}

impl SettingFile {
    fn position(&self) -> MutexGuard<'_, u64> {
        self.position.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// A write by `writer`, checked again as Linux's `proc_sys_call_handler`
    /// does (`EPERM`).
    fn write_by(
        &self,
        buf: &[u8],
        writer: &crate::credentials::Credentials,
    ) -> Result<usize, Errno> {
        if !paludarium_host::fs::lets_write(self.flags) {
            return Err(Errno::EBADF);
        }
        if self.value.gone() {
            return Err(Errno::ENOENT);
        }
        if !self.writers.allow(writer)? {
            return Err(Errno::EPERM);
        }
        // `yama_dointvec_minmax`, `bpf_unpriv_handler` and
        // `mmap_min_addr_handler` ask before the value's handler looks at
        // what is written or where.
        let may = match self.value {
            Value::Machine(_, Kernel::PtraceScope) => {
                writer.capable(crate::credentials::CAP_SYS_PTRACE)
            }
            Value::Machine(_, Kernel::MmapMinAddr) => writer.may_map_low(),
            Value::Machine(_, Kernel::UnprivilegedBpfDisabled) => {
                writer.capable(crate::credentials::CAP_SYS_ADMIN)
            }
            _ => true,
        };
        if !may {
            return Err(Errno::EPERM);
        }
        let written = self.take(buf, self.writers.net_admin(writer));
        if written.is_ok() {
            self.value.touched();
        }
        written
    }
    fn take(&self, buf: &[u8], net_admin: bool) -> Result<usize, Errno> {
        let mut position = self.position();
        if let Value::Uts(uts) = &self.value {
            return uts.write(buf, &mut position);
        }
        // `sched_rt_handler` checks the share after a write that sets
        // nothing too.
        if let Value::RtShare(processes, host, _) = &self.value
            && (buf.is_empty() || *position != 0)
        {
            let processes = processes.upgrade().ok_or(Errno(3))?;
            let share = processes.sysctls.rt_share();
            let taken = processes.deadline_taken(&**host, None);
            processes.recount_deadline(&**host);
            share.check(crate::cpus::online_count(&**host), taken)?;
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if let Value::Net(net) = &self.value {
            return net.file()?.take(buf, &mut position, net_admin);
        }
        // `proc_do_rointvec`: all of it, wherever it is, and nothing moves.
        if let Value::Constant(..) = &self.value {
            return Ok(buf.len());
        }
        // `sysctl_writes_strict`: a write past the start is taken whole and
        // changes nothing.
        if *position != 0 {
            *position += buf.len() as u64;
            return Ok(buf.len());
        }
        let consumed = self.value.write(buf)?;
        *position += consumed as u64;
        Ok(consumed)
    }
}

impl FileHandle for SettingFile {
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    /// `proc_sys_poll`: always ready (`DEFAULT_POLLMASK`), but for a host or
    /// domain name that changed since this file was open or a poll last
    /// told of it ([`polled`]). The changes are the wake-ups' generation.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let Value::Uts(uts) = &self.value else {
            return Ok((DEFAULT_POLLMASK, 1, 1));
        };
        let changes = uts.changes();
        let mask = if changes == uts.seen.load(Ordering::SeqCst) {
            DEFAULT_POLLMASK
        } else {
            crate::events::CHANGED_POLLMASK
        };
        Ok((mask, changes + 1, changes + 1))
    }
    /// A change of the host or domain name wakes both ways
    /// (`proc_sys_poll_notify`); another file never wakes.
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        match &self.value {
            Value::Uts(uts) => uts.watch_wakes(waiter),
            _ => false,
        }
    }
    /// The value and a newline, as much as fits, from the start; nothing
    /// from anywhere else (`__do_proc_dointvec`). A string is read from
    /// where the file is ([`Uts::read`]).
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if !paludarium_host::fs::lets_read(self.flags) {
            return Err(Errno::EBADF);
        }
        // Also where there is nothing to read.
        if self.value.gone() {
            return Err(Errno::ENOENT);
        }
        let mut position = self.position();
        if let Value::Uts(uts) = &self.value {
            return uts.read(buf, &mut position);
        }
        if let Value::Constant(file, machine, host) = &self.value
            && file.int().is_none()
        {
            let value = file.string(machine, host.as_ref());
            return Ok(read_string(&value, buf, &mut position));
        }
        if *position != 0 || buf.is_empty() {
            return Ok(0);
        }
        let line = self.value.line()?;
        let count = buf.len().min(line.len());
        buf[..count].copy_from_slice(&line[..count]);
        *position += count as u64;
        Ok(count)
    }
    /// Refused: a write is checked against its writer, whom [`write`] and
    /// [`write_as`] name. No system call comes this way.
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EPERM)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// `default_llseek`, whose end is the size of 0 a sysctl reports
    /// ([`crate::seq::empty_file_seek`]).
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position();
        let anywhere = i64::MAX.unsigned_abs();
        *position = crate::seq::empty_file_seek(*position, (offset, whence), anywhere)?;
        Ok(*position)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.stat)
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Ok(())
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.flags)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// `isspace`, which `proc_skip_spaces` skips.
fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// One number written to a sysctl, as Linux's `proc_get_long` reads it:
/// whether it is negative, its magnitude, and the bytes taken, the spaces
/// after it too. `EINVAL` for no value, one not followed by a space, tab,
/// newline or the end, one of 21 characters or more, or one past 64 bits.
fn scan(buf: &[u8]) -> Result<(bool, u64, usize), Errno> {
    let buf = &buf[..buf.len().min(4095)];
    let mut at = buf.iter().take_while(|&&b| space(b)).count();
    if at == buf.len() {
        return Err(Errno::EINVAL);
    }
    // `proc_get_long` looks at no more than 21 characters.
    let window = &buf[at..buf.len().min(at + 21)];
    let negative = window[0] == b'-';
    let digits = &window[usize::from(negative)..];
    if !digits.first().is_some_and(u8::is_ascii_digit) {
        return Err(Errno::EINVAL);
    }
    let (value, used) = strtoul(digits).ok_or(Errno::EINVAL)?;
    let length = usize::from(negative) + used;
    if length == 21 {
        return Err(Errno::EINVAL);
    }
    at += length;
    if buf
        .get(at)
        .is_some_and(|&b| !matches!(b, b' ' | b'\t' | b'\n'))
    {
        return Err(Errno::EINVAL);
    }
    at += buf[at..].iter().take_while(|&&b| space(b)).count();
    Ok((negative, value, at))
}

/// One `unsigned long` from 0 to `INT_MAX` written to a sysctl, as Linux's
/// `proc_doulongvec_minmax` takes it ([`scan`], `EINVAL` outside them), and
/// the bytes taken.
fn scan_to_most(buf: &[u8]) -> Result<(u64, usize), Errno> {
    let (negative, value, consumed) = scan(buf)?;
    if negative || value > MOST {
        return Err(Errno::EINVAL);
    }
    Ok((value, consumed))
}

/// One `int` written to a sysctl, as Linux's `__do_proc_dointvec` with
/// `proc_get_long` reads it ([`scan`]), and `do_proc_dointvec_minmax_conv`
/// bounds it: the value and the bytes taken. `EINVAL` as [`scan`] gives
/// it, and for one an `int` cannot hold or one out of `bounds`.
fn parse(buf: &[u8], bounds: Option<(i32, i32)>) -> Result<(i32, usize), Errno> {
    let (negative, value, consumed) = scan(buf)?;
    let value = if negative {
        if value > i32::MAX as u64 + 1 {
            return Err(Errno::EINVAL);
        }
        (value as i64).wrapping_neg() as i32
    } else {
        i32::try_from(value).map_err(|_| Errno::EINVAL)?
    };
    if let Some((least, most)) = bounds
        && !(least..=most).contains(&value)
    {
        return Err(Errno::EINVAL);
    }
    Ok((value, consumed))
}

/// The bits of a bitmap of 256 written to a sysctl, as Linux's
/// `proc_do_large_bitmap` reads them: past any newlines, numbers or ranges
/// of two (`a-b`), each followed by one character, a comma or newline (or
/// `-` within a range), and any newlines after it; each number as
/// `strtoul` of base 0 takes it, with no spaces or sign. The bits and the
/// bytes taken: of a write past a page less one byte, only so much that
/// ends where a number does. `EINVAL` for anything else, a bit past 255,
/// or a range that runs backwards.
fn parse_bitmap(buf: &[u8]) -> Result<([u64; 4], usize), Errno> {
    let most = buf.len().min(4095);
    let cut = buf.len() > most;
    let text = &buf[..most];
    let mut at = text.iter().take_while(|&&b| b == b'\n').count();
    let mut bits = [0u64; 4];
    // A number at `at` and the character after it, which must be one of
    // `ends` where there is one (`proc_get_long`).
    let number = |at: usize, ends: &[u8]| -> Result<(u64, usize, Option<u8>), Errno> {
        let window = &text[at..text.len().min(at + 21)];
        if window.is_empty() || window[0] == b'-' {
            // None left, or a sign, which no bit takes.
            return Err(Errno::EINVAL);
        }
        if !window[0].is_ascii_digit() {
            return Err(Errno::EINVAL);
        }
        let (value, used) = strtoul(window).ok_or(Errno::EINVAL)?;
        if used == 21 {
            return Err(Errno::EINVAL);
        }
        let after = text.get(at + used).copied();
        if after.is_some_and(|b| !ends.contains(&b)) {
            return Err(Errno::EINVAL);
        }
        Ok((value, at + used, after))
    };
    while at < text.len() {
        let start = at;
        // Of a write cut short, what ends too near the cut is left for
        // the next.
        let parsed = number(at, b"-,\n");
        let left = text.len() - parsed.as_ref().map_or(at, |p| p.1);
        if cut && left <= 1 {
            at = start;
            break;
        }
        let (first, next, mut after) = parsed?;
        at = next;
        if first >= 256 {
            return Err(Errno::EINVAL);
        }
        let mut last = first;
        if after.is_some() {
            at += 1;
        }
        if after == Some(b'-') {
            let parsed = number(at, b",\n\0");
            if cut && parsed.as_ref().map_or(at, |p| p.1) == text.len() {
                at = start;
                break;
            }
            let (value, next, end) = parsed?;
            at = next;
            if value >= 256 || value < first {
                return Err(Errno::EINVAL);
            }
            last = value;
            after = end;
            if after.is_some() {
                at += 1;
            }
        }
        for bit in first..=last {
            bits[(bit / 64) as usize] |= 1 << (bit % 64);
        }
        at += text[at..].iter().take_while(|&&b| b == b'\n').count();
    }
    Ok((bits, at))
}

/// One `unsigned int` written to a sysctl, as Linux's `proc_douintvec_conv`
/// reads it ([`scan`]): the value and the bytes taken. `EINVAL` as [`scan`]
/// gives it, for a negative one and for one an `unsigned int` cannot hold.
fn parse_unsigned(buf: &[u8]) -> Result<(u32, usize), Errno> {
    match scan(buf)? {
        (false, value, consumed) => {
            Ok((u32::try_from(value).map_err(|_| Errno::EINVAL)?, consumed))
        }
        (true, ..) => Err(Errno::EINVAL),
    }
}

/// The `int`s of a vector written to a sysctl, as Linux's
/// `proc_dointvec` reads them into `values`: each as [`parse`] reads one,
/// until the end or the last of `values`. A bad one is `EINVAL`, and none
/// at all is too; `values` then stay as they were, also those before the
/// bad one, as master sets a vector only once it is read (since its
/// 242bac52294e; 7.0 set each as it read it). The bytes taken, the spaces
/// after the last one too.
fn parse_ints(buf: &[u8], values: &mut [i32]) -> Result<usize, Errno> {
    let buf = &buf[..buf.len().min(4095)];
    let mut at = 0;
    let mut read = Vec::with_capacity(values.len());
    while read.len() < values.len() {
        at += buf[at..].iter().take_while(|&&b| space(b)).count();
        if at == buf.len() {
            break;
        }
        let (parsed, consumed) = parse(&buf[at..], None)?;
        read.push(parsed);
        at += consumed;
    }
    if read.is_empty() {
        return Err(Errno::EINVAL);
    }
    values[..read.len()].copy_from_slice(&read);
    Ok(at)
}

/// `strtoul` with base 0 on digits that start with a digit: 16 after `0x`
/// followed by a hexadecimal digit, 8 after another `0`, else 10. The value
/// and the characters it took; none when it overflows.
fn strtoul(digits: &[u8]) -> Option<(u64, usize)> {
    let (radix, start) = match digits {
        [b'0', b'x' | b'X', next, ..] if next.is_ascii_hexdigit() => (16, 2),
        [b'0', ..] => (8, 0),
        _ => (10, 0),
    };
    let mut value: u64 = 0;
    let mut at = start;
    while let Some(digit) = digits.get(at).and_then(|&b| char::from(b).to_digit(radix)) {
        value = value
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(digit))?;
        at += 1;
    }
    Some((value, at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_entry_has_an_inode_of_its_own_which_its_listing_gives() {
        let mut all = vec![];
        for directory in [
            Directory::Sys,
            Directory::Fs,
            Directory::Mqueue,
            Directory::Inotify,
            Directory::Fanotify,
            Directory::Kernel,
            Directory::Yama,
            Directory::Keys,
            Directory::Random,
            Directory::Seccomp,
            Directory::Net,
            Directory::Core,
            Directory::Ipv4,
            Directory::Ipv6,
            Directory::Icmp6,
            Directory::Conf4,
            Directory::Conf6,
            Directory::Device4(Target::All),
            Directory::Device4(Target::Default),
            Directory::Device6(Target::All),
            Directory::Device6(Target::Default),
        ] {
            all.push(Entry::Directory(directory));
            let listed = entries_of(directory, None);
            assert_eq!(listed[0].inode, inode(Entry::Directory(directory)));
            for named in &listed[2..] {
                let entry = child(directory, &named.name, None).unwrap();
                assert_eq!(named.inode, inode(entry), "{entry:?}");
                if !matches!(entry, Entry::Directory(_)) {
                    all.push(entry);
                }
            }
        }
        let mut inodes: Vec<u64> = all.iter().map(|&entry| inode(entry)).collect();
        inodes.sort_unstable();
        inodes.dedup();
        assert_eq!(inodes.len(), all.len());
        assert!(
            inodes
                .iter()
                .all(|&n| n >= 0x1_0000 && n <= u32::MAX as u64)
        );
    }

    #[test]
    fn paths_name_the_directories_and_settings() {
        assert_eq!(
            lookup(b"/proc/sys", None),
            Some(Entry::Directory(Directory::Sys))
        );
        assert_eq!(
            lookup(b"/proc/sys/", None),
            Some(Entry::Directory(Directory::Sys))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs", None),
            Some(Entry::Directory(Directory::Fs))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/mqueue/", None),
            Some(Entry::Directory(Directory::Mqueue))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/mqueue/msg_max", None),
            Some(Entry::Setting(Setting::MsgMax))
        );
        assert_eq!(lookup(b"/proc/sys/fs/mqueue/other", None), None);
        assert_eq!(
            lookup(b"/proc/sys/fs/aio-max-nr", None),
            Some(Entry::Aio(Aio::MaxNr))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/aio-nr", None),
            Some(Entry::Aio(Aio::Nr))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/dir-notify-enable", None),
            Some(Entry::Kernel(Kernel::DirNotifyEnable))
        );
        assert_eq!(entries_of(Directory::Fs, None).len(), 19);
        assert_eq!(
            lookup(b"/proc/sys/fs/suid_dumpable", None),
            Some(Entry::Kernel(Kernel::SuidDumpable))
        );
        for (path, file) in [
            (
                &b"/proc/sys/fs/protected_hardlinks"[..],
                Kernel::ProtectedHardlinks,
            ),
            (b"/proc/sys/fs/protected_fifos", Kernel::ProtectedFifos),
            (b"/proc/sys/fs/protected_regular", Kernel::ProtectedRegular),
            (
                b"/proc/sys/fs/protected_symlinks",
                Kernel::ProtectedSymlinks,
            ),
        ] {
            assert_eq!(lookup(path, None), Some(Entry::Kernel(file)));
        }
        assert_eq!(
            lookup(b"/proc/sys/vm/mmap_min_addr", None),
            Some(Entry::Kernel(Kernel::MmapMinAddr))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/nr_open", None),
            Some(Entry::Kernel(Kernel::NrOpen))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/pipe-max-size", None),
            Some(Entry::Kernel(Kernel::PipeMaxSize))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/inotify", None),
            Some(Entry::Directory(Directory::Inotify))
        );
        assert_eq!(
            lookup(b"/proc/sys/fs/inotify/max_user_watches", None),
            Some(Entry::FirstUser(Item::InotifyWatch))
        );
        assert_eq!(lookup(b"/proc/sys/fs/inotify/other", None), None);
        assert_eq!(entries_of(Directory::Inotify, None).len(), 5);
        assert_eq!(entries_of(Directory::Fanotify, None).len(), 6);
        assert_eq!(
            lookup(b"/proc/sys/fs/fanotify/max_user_marks", None),
            Some(Entry::FirstUser(Item::FanotifyMark))
        );
        assert_eq!(lookup(b"/proc/sys/fs/fanotify/other", None), None);
        assert_eq!(
            lookup(b"/proc/sys/kernel", None),
            Some(Entry::Directory(Directory::Kernel))
        );
        assert_eq!(
            lookup(b"/proc/sys/kernel/sem", None),
            Some(Entry::Kernel(Kernel::Sem))
        );
        assert_eq!(lookup(b"/proc/sys/kernel/other", None), None);
        assert_eq!(entries_of(Directory::Sys, None).len(), 7);
        assert_eq!(entries_of(Directory::User, None).len(), 14);
        assert_eq!(
            lookup(b"/proc/sys/user/max_mnt_namespaces", None),
            Some(Entry::User(Item::Namespace(NamespaceKind::Mnt)))
        );
        assert_eq!(lookup(b"/proc/sys/user/max_other", None), None);
        assert_eq!(
            lookup(b"/proc/sys/vm/drop_caches", None),
            Some(Entry::DropCaches)
        );
        assert_eq!(entries_of(Directory::Vm, None).len(), 11);
        assert_eq!(
            lookup(b"/proc/sys/vm/user_reserve_kbytes", None),
            Some(Entry::Kernel(Kernel::UserReserveKbytes))
        );
        assert_eq!(
            lookup(b"/proc/sys/vm/admin_reserve_kbytes", None),
            Some(Entry::Kernel(Kernel::AdminReserveKbytes))
        );
        assert_eq!(
            lookup(b"/proc/sys/vm/overcommit_memory", None),
            Some(Entry::Kernel(Kernel::OvercommitMemory))
        );
        assert_eq!(
            lookup(b"/proc/sys/vm/max_map_count", None),
            Some(Entry::Kernel(Kernel::MaxMapCount))
        );
        assert_eq!(entries_of(Directory::Kernel, None).len(), 37);
        assert_eq!(
            lookup(b"/proc/sys/kernel/keys", None),
            Some(Entry::Directory(Directory::Keys))
        );
        assert_eq!(
            lookup(b"/proc/sys/kernel/keys/root_maxbytes", None),
            Some(Entry::Keys(Keys::RootMaxbytes))
        );
        assert_eq!(entries_of(Directory::Keys, None).len(), 8);
        assert_eq!(
            lookup(b"/proc/sys/kernel/pid_max", None),
            Some(Entry::PidMax)
        );
        assert_eq!(
            lookup(b"/proc/sys/kernel/ns_last_pid", None),
            Some(Entry::NsLastPid)
        );
        assert_eq!(
            lookup(b"/proc/sys/kernel/random/uuid", None),
            Some(Entry::Constant(Constant::Uuid))
        );
        assert_eq!(lookup(b"/proc/sys/kernel/random/other", None), None);
        assert_eq!(
            lookup(b"/proc/sys/kernel/seccomp/actions_avail", None),
            Some(Entry::Constant(Constant::ActionsAvail))
        );
        assert_eq!(lookup(b"/proc/sys/kernel/seccomp/other", None), None);
        assert_eq!(entries_of(Directory::Random, None).len(), 8);
        assert_eq!(lookup(b"/proc/system", None), None);
        assert_eq!(entries_of(Directory::Mqueue, None).len(), 7);
    }

    /// Linux lists a directory's entries by name, its directories among its
    /// files.
    #[test]
    fn kernel_lists_its_files_and_directories_by_name() {
        let names: Vec<Vec<u8>> = entries_of(Directory::Kernel, None)
            .into_iter()
            .skip(2)
            .map(|e| e.name)
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        let at = |name: &[u8]| names.iter().position(|n| n == name).unwrap();
        assert!(at(b"perf_event_paranoid") < at(b"random"));
        assert!(at(b"random") < at(b"seccomp") && at(b"seccomp") < at(b"sem"));
    }

    /// A host whose random bytes are a new count at each call, so that
    /// draws that should differ do.
    struct Counting(std::sync::atomic::AtomicU8);
    impl paludarium_host::Host for Counting {
        fn read_stdin(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
            Ok(buf.len())
        }
        fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
            Ok(buf.len())
        }
        fn random_bytes(&self, buf: &mut [u8]) -> Result<(), paludarium_types::Error> {
            buf.fill(self.0.fetch_add(1, Ordering::SeqCst));
            Ok(())
        }
    }

    /// `uuid` is drawn anew at each read, `boot_id` once for the machine,
    /// as `proc_do_uuid` draws them; the differential harness's host gives
    /// the same bytes at each draw, so only here do they differ.
    #[test]
    fn uuid_is_new_at_each_read_and_boot_id_stays() {
        let host = Counting(std::sync::atomic::AtomicU8::new(1));
        let machine = Machine::default();
        let uuid = |host: &Counting| Constant::Uuid.string(&machine, host);
        let boot = Constant::BootId.string(&machine, &host);
        let (one, two) = (uuid(&host), uuid(&host));
        assert_ne!(one, two);
        assert_ne!(one, boot);
        assert_eq!(Constant::BootId.string(&machine, &host), boot);
        assert_eq!(&boot[..], b"01010101-0101-4101-8101-010101010101");
    }

    #[test]
    fn a_uuid_reads_as_percent_pu_prints_it() {
        let uuid: [u8; 16] = std::array::from_fn(|i| (i * 17) as u8);
        assert_eq!(uuid_string(&uuid), b"00112233-4455-6677-8899-aabbccddeeff");
    }

    #[test]
    fn a_uts_name_is_read_and_written_as_linux_does() {
        let namespaces = crate::namespaces::Namespaces::default();
        let uts = &namespaces.uts;
        let read = |file: Uts, len: usize, mut at: u64| {
            let mut buf = vec![b'.'; len];
            let count = file.read(uts, &mut buf, &mut at);
            (buf[..count].to_vec(), at)
        };
        let write = |file: Uts, text: &[u8], mut at: u64| (file.write(uts, text, &mut at), at);
        assert_eq!(read(Uts::Ostype, 99, 0), (b"Linux\n".to_vec(), 6));
        // The newline only with room for it, and from the end of the name.
        assert_eq!(read(Uts::Ostype, 5, 0), (b"Linux".to_vec(), 5));
        assert_eq!(read(Uts::Ostype, 5, 5), (b"\n".to_vec(), 6));
        assert_eq!(read(Uts::Ostype, 5, 3), (b"ux\n".to_vec(), 6));
        assert_eq!(read(Uts::Ostype, 5, 6), (vec![], 6));
        assert_eq!(read(Uts::Ostype, 0, 0), (vec![], 0));
        assert_eq!(read(Uts::Hostname, 99, 0).0, b"paludarium\n");
        assert_eq!(read(Uts::Domainname, 99, 0).0, b"(none)\n");
        // A write ends at a newline, takes all it was given, and leaves the
        // bytes past the NUL.
        assert_eq!(write(Uts::Hostname, b"abc\ndef", 0), (7, 7));
        assert_eq!(read(Uts::Hostname, 99, 0).0, b"abc\n");
        assert_eq!(uts.names().host, b"abc\0darium");
        assert_eq!(write(Uts::Hostname, b"xy\0z", 3), (4, 7));
        assert_eq!(read(Uts::Hostname, 99, 0).0, b"abcxy\n");
        // Past the end, nothing, and the position stays.
        assert_eq!(write(Uts::Hostname, b"no", 6), (2, 6));
        assert_eq!(read(Uts::Hostname, 99, 0).0, b"abcxy\n");
        // 64 bytes at most, taken whole.
        assert_eq!(write(Uts::Domainname, &[b'd'; 100], 0), (100, 100));
        let mut full = vec![b'd'; 64];
        assert_eq!(uts.names().domain, full);
        assert_eq!(write(Uts::Domainname, b"e", 64), (1, 65));
        full.push(b'\n');
        assert_eq!(read(Uts::Domainname, 99, 0).0, full);
        assert_eq!(write(Uts::Domainname, b"\n", 0), (1, 1));
        assert_eq!(read(Uts::Domainname, 99, 0).0, b"\n");
    }

    #[test]
    fn net_paths_name_their_directories_and_files() {
        let network = crate::inet::Network::isolated(crate::users::first());
        let named = |path: &[u8]| lookup(path, Some(&network));
        assert_eq!(
            named(b"/proc/sys/net"),
            Some(Entry::Directory(Directory::Net))
        );
        assert_eq!(lookup(b"/proc/sys/net", None), None);
        assert_eq!(named(b"/proc/sys/network"), None);
        assert_eq!(
            named(b"/proc/sys/net/ipv4/"),
            Some(Entry::Directory(Directory::Ipv4))
        );
        assert_eq!(
            named(b"/proc/sys/net/ipv4/ip_forward"),
            Some(Entry::Net(Net::IpForward))
        );
        let lo = Target::Device(crate::netdev::LOOPBACK_INDEX);
        assert_eq!(
            named(b"/proc/sys/net/ipv6/conf/lo"),
            Some(Entry::Directory(Directory::Device6(lo)))
        );
        assert_eq!(
            named(b"/proc/sys/net/ipv6/conf/all/disable_ipv6"),
            Some(Entry::Net(Net::DisableIpv6(Target::All)))
        );
        assert_eq!(
            named(b"/proc/sys/net/ipv4/conf/default/rp_filter"),
            Some(Entry::Net(Net::RpFilter(Target::Default)))
        );
        assert_eq!(named(b"/proc/sys/net/ipv4/conf/eth0/rp_filter"), None);
        assert_eq!(named(b"/proc/sys/net/ipv6/conf/lo/rp_filter"), None);
        assert_eq!(named(b"/proc/sys/net/ipv6/ip_forward"), None);
        let names = |d| -> Vec<Vec<u8>> {
            entries_of(d, Some(&network))
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        assert_eq!(
            names(Directory::Conf4),
            [&b"."[..], b"..", b"all", b"default", b"lo"]
        );
        assert_eq!(
            names(Directory::Device6(lo)),
            [
                &b"."[..],
                b"..",
                b"accept_dad",
                b"disable_ipv6",
                b"forwarding",
                b"hop_limit"
            ]
        );
    }

    #[test]
    fn neighbour_parameters_are_named_read_and_set_as_linux_s_handlers() {
        use crate::neigh_parms::Var;
        let network = Arc::new(crate::inet::Network::isolated(crate::users::first()));
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let lo = Some(crate::netdev::LOOPBACK_INDEX);
        let named = |path: &[u8]| lookup(path, Some(&network));
        assert_eq!(
            named(b"/proc/sys/net/ipv4/neigh"),
            Some(Entry::Directory(Directory::Neigh(false)))
        );
        assert_eq!(
            named(b"/proc/sys/net/ipv6/neigh/lo"),
            Some(Entry::Directory(Directory::NeighOf(true, lo)))
        );
        assert_eq!(
            named(b"/proc/sys/net/ipv6/neigh/default/gc_thresh3"),
            Some(Entry::Net(Net::Neigh(true, None, Var::GcThresh3)))
        );
        assert_eq!(named(b"/proc/sys/net/ipv4/neigh/lo/gc_thresh3"), None);
        assert_eq!(named(b"/proc/sys/net/ipv4/neigh/eth0"), None);
        let names = |d| -> Vec<Vec<u8>> {
            entries_of(d, Some(&network))
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        assert_eq!(
            names(Directory::Neigh(false)),
            [&b"."[..], b"..", b"default", b"lo"]
        );
        assert_eq!(names(Directory::NeighOf(false, None)).len(), 2 + 21);
        assert_eq!(names(Directory::NeighOf(true, lo)).len(), 2 + 17);
        assert_eq!(names(Directory::Ipv4)[14], b"neigh");
        let write = |file, text: &[u8], position: u64| {
            let file = NetFile {
                file,
                network: Arc::clone(&network),
                host: Arc::clone(&host),
                hub: Arc::default(),
            };
            file.take(text, &mut { position }, false)
        };
        let read = |file| String::from_utf8(net_line(&network, file)).unwrap();
        let file = |v6, whose, var| Net::Neigh(v6, whose, var);
        // Each in its unit: IPv4's `retrans_time` in hundredths, IPv6's in
        // ticks.
        assert_eq!(read(file(false, None, Var::RetransTime)), "100\n");
        assert_eq!(read(file(true, None, Var::RetransTime)), "1000\n");
        assert_eq!(write(file(false, None, Var::RetransTime), b"50", 0), Ok(2));
        assert_eq!(read(file(false, None, Var::RetransTimeMs)), "500\n");
        assert_eq!(read(file(false, lo, Var::RetransTimeMs)), "500\n");
        assert_eq!(
            write(file(false, None, Var::McastProbes), b"-1", 0),
            Err(Errno::EINVAL)
        );
        // A failed write marks lo's own all the same, so default's no
        // longer reaches it; a past the start write too.
        assert_eq!(
            write(file(false, lo, Var::AppProbes), b"x", 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(write(file(false, lo, Var::UcastProbes), b"8", 1), Ok(1));
        assert_eq!(write(file(false, None, Var::AppProbes), b"4", 0), Ok(1));
        assert_eq!(write(file(false, None, Var::UcastProbes), b"9", 0), Ok(1));
        assert_eq!(write(file(false, None, Var::ProxyQlen), b"9", 0), Ok(1));
        assert_eq!(read(file(false, lo, Var::AppProbes)), "0\n");
        assert_eq!(read(file(false, lo, Var::UcastProbes)), "3\n");
        assert_eq!(read(file(false, lo, Var::ProxyQlen)), "9\n");
        // The table's own.
        assert_eq!(write(file(true, None, Var::GcInterval), b"-45", 0), Ok(3));
        assert_eq!(read(file(true, None, Var::GcInterval)), "-45\n");
        let devices = network.devices();
        assert_eq!(devices.neigh6.gc_interval, -45_000);
        assert_eq!(devices.neigh4.gc_interval, 30_000);
    }

    #[test]
    fn icmp_limits_are_the_namespace_s_and_take_what_their_handlers_take() {
        let network = Arc::new(crate::inet::Network::isolated(crate::users::first()));
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let write = |file, text: &[u8], position: u64| {
            let file = NetFile {
                file,
                network: Arc::clone(&network),
                host: Arc::clone(&host),
                hub: Arc::default(),
            };
            file.take(text, &mut { position }, false)
        };
        let read = |file| String::from_utf8(net_line(&network, file)).unwrap();
        let v4 = Net::IcmpRatelimit(false);
        let v6 = Net::IcmpRatelimit(true);
        assert_eq!(read(v4), "1000\n");
        assert_eq!(read(v6), "100\n");
        assert_eq!(read(Net::IcmpRatemask), "6168\n");
        assert_eq!(read(Net::IcmpPerSecond), "10000\n");
        assert_eq!(read(Net::IcmpBurst), "10000\n");
        // Milliseconds as the ticks of a kernel of 1000 a second: any `int`,
        // read back as it was written, as in master; 7.0 cut the magnitude
        // to 32 bits (afdf35cfae0d) and showed a negative one as an unsigned
        // word (e955f14fa846): not compared with the CI's kernel.
        assert_eq!(write(v4, b"250\n", 0), Ok(4));
        assert_eq!(read(v4), "250\n");
        assert_eq!(read(v6), "100\n");
        assert_eq!(write(v6, b"1", 0), Ok(1));
        assert_eq!(read(v6), "1\n");
        for bad in [&b"2147483648"[..], b"-2147483649", b"4294967297", b"x", b""] {
            assert_eq!(write(v4, bad, 0), Err(Errno::EINVAL), "{bad:?}");
        }
        assert_eq!(write(v4, b"-2147483648", 0), Ok(11));
        assert_eq!(read(v4), "-2147483648\n");
        assert_eq!(write(v4, b"-5", 0), Ok(2));
        assert_eq!(read(v4), "-5\n");
        // Past the start, nothing is set.
        assert_eq!(write(v4, b"7", 1), Ok(1));
        assert_eq!(read(v4), "-5\n");
        // The mask takes any `int`, the rate and burst 0 or more.
        assert_eq!(write(Net::IcmpRatemask, b"-1", 0), Ok(2));
        assert_eq!(read(Net::IcmpRatemask), "-1\n");
        for file in [Net::IcmpPerSecond, Net::IcmpBurst] {
            assert_eq!(write(file, b"-1", 0), Err(Errno::EINVAL));
            assert_eq!(write(file, b"0 ", 0), Ok(2));
            assert_eq!(read(file), "0\n");
        }
        // IPv6's mask: runs of bits, read and written as Linux lists them.
        let mask = Net::IcmpRatemask6;
        assert_eq!(read(mask), "0-1,3-127\n");
        assert_eq!(write(mask, b"1-3,5\n", 0), Ok(6));
        assert_eq!(read(mask), "1-3,5\n");
        // Past the start, what it names is added.
        assert_eq!(write(mask, b"0x10", 6), Ok(4));
        assert_eq!(read(mask), "1-3,5,16\n");
        for bad in [&b"256"[..], b"3-1", b"1 ", b"-1", b"1-", b"x", b"2,,3"] {
            assert_eq!(write(mask, bad, 0), Err(Errno::EINVAL), "{bad:?}");
        }
        assert_eq!(read(mask), "1-3,5,16\n");
        assert_eq!(write(mask, b"\n\n0-255\n", 0), Ok(8));
        assert_eq!(read(mask), "0-255\n");
        assert_eq!(write(mask, b"\n", 0), Ok(1));
        assert_eq!(read(mask), "\n");
        // Of a write past a page less one byte, as much as ends where a
        // number does.
        let mut long = b"1,".repeat(2047);
        long.extend_from_slice(b"200,7");
        assert_eq!(write(mask, &long, 0), Ok(4094));
        assert_eq!(read(mask), "1\n");
        let other = crate::inet::Network::isolated(crate::users::first());
        assert_eq!(net_line(&other, Net::IcmpBurst), b"10000\n");
        assert_eq!(
            lookup(b"/proc/sys/net/ipv6/icmp/ratelimit", Some(&network)),
            Some(Entry::Net(v6))
        );
    }

    #[test]
    fn ip_default_ttl_and_hop_limit_take_1_to_255_each_where_it_is_kept() {
        let network = Arc::new(crate::inet::Network::isolated(crate::users::first()));
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let write = |file, text: &[u8]| {
            let file = NetFile {
                file,
                network: Arc::clone(&network),
                host: Arc::clone(&host),
                hub: Arc::default(),
            };
            file.take(text, &mut 0, false)
        };
        let read = |file| String::from_utf8(net_line(&network, file)).unwrap();
        // `proc_dou8vec_minmax` from 1 to 255, the namespace's own.
        assert_eq!(read(Net::DefaultTtl), "64\n");
        for bad in [&b"0"[..], b"256", b"-1", b"x"] {
            assert_eq!(write(Net::DefaultTtl, bad), Err(Errno::EINVAL), "{bad:?}");
        }
        assert_eq!(write(Net::DefaultTtl, b"100\n"), Ok(4));
        assert_eq!(read(Net::DefaultTtl), "100\n");
        let other = crate::inet::Network::isolated(crate::users::first());
        assert_eq!(net_line(&other, Net::DefaultTtl), b"64\n");
        // `proc_dointvec_minmax` from 1 to 255, each device's, `all`'s and
        // `default`'s apart: a write to `all` changes no device's.
        let lo = Target::Device(crate::netdev::LOOPBACK_INDEX);
        for target in [Target::All, Target::Default, lo] {
            assert_eq!(read(Net::HopLimit(target)), "64\n");
        }
        for bad in [&b"0"[..], b"256", b"-1", b"x"] {
            assert_eq!(write(Net::HopLimit(lo), bad), Err(Errno::EINVAL), "{bad:?}");
        }
        assert_eq!(write(Net::HopLimit(lo), b"77"), Ok(2));
        assert_eq!(write(Net::HopLimit(Target::All), b"55\n"), Ok(3));
        assert_eq!(write(Net::HopLimit(Target::Default), b"44"), Ok(2));
        assert_eq!(read(Net::HopLimit(lo)), "77\n");
        assert_eq!(read(Net::HopLimit(Target::All)), "55\n");
        assert_eq!(read(Net::HopLimit(Target::Default)), "44\n");
        // A device made now takes `default`'s, as `ipv6_add_dev` copies it.
        let default6 = network.devices().default6;
        let va = crate::netdev::Device::veth(
            1000,
            b"va".to_vec(),
            [2, 0, 0, 0, 0, 0xa],
            1500,
            (crate::netdev::Conf4::default(), default6),
        );
        network.devices().add(va, true);
        assert_eq!(read(Net::HopLimit(Target::Device(1000))), "44\n");
    }

    /// Linux master's `proc_vec` returns the bytes an unsigned `int` took
    /// and moves the file past them, so a second write at once sets nothing;
    /// 7.0 took the whole write and left the file at its start
    /// (b96b5c6708ea): not compared with the CI's kernel.
    #[test]
    fn an_unsigned_int_takes_what_it_reads_and_moves_the_file() {
        let network = Arc::new(crate::inet::Network::isolated(crate::users::first()));
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        for file in [
            Net::HashSeed,
            Net::HashPolicy(false),
            Net::HashPolicy(true),
            Net::HashFields(false),
            Net::HashFields(true),
            Net::UseNeigh,
            Net::ShrinkWindow,
            Net::AutoFlowlabels,
            Net::DefaultTtl,
            Net::NonlocalBind(false),
            Net::NonlocalBind(true),
            Net::NotsentLowat,
        ] {
            let net = NetFile {
                file,
                network: Arc::clone(&network),
                host: Arc::clone(&host),
                hub: Arc::default(),
            };
            let read = || String::from_utf8(net_line(&network, file)).unwrap();
            let mut position = 0;
            assert_eq!(net.take(b"1 x", &mut position, false), Ok(2), "{file:?}");
            assert_eq!((position, read()), (2, "1\n".to_owned()), "{file:?}");
            assert_eq!(net.take(b"x 2", &mut position, false), Ok(3), "{file:?}");
            assert_eq!((position, read()), (5, "1\n".to_owned()), "{file:?}");
            // A bad one moves nothing.
            position = 0;
            assert_eq!(
                net.take(b"1x", &mut position, false),
                Err(Errno::EINVAL),
                "{file:?}"
            );
            assert_eq!(position, 0, "{file:?}");
        }
    }

    #[test]
    fn nr_open_and_pipe_max_size_take_what_linux_s_handlers_take() {
        let machine = Machine::default();
        let read = |file| String::from_utf8(machine.line(file)).unwrap();
        assert_eq!(read(Kernel::NrOpen), "1048576\n");
        assert_eq!(read(Kernel::PipeMaxSize), "1048576\n");
        // `proc_douintvec_minmax` from `BITS_PER_LONG` to `INT_MAX` cut to
        // a multiple of it; what is out of them is `EINVAL`.
        assert_eq!(machine.write(Kernel::NrOpen, b"64\n"), Ok(3));
        assert_eq!(machine.nr_open(), 64);
        assert_eq!(machine.write(Kernel::NrOpen, b"2147483584 9"), Ok(11));
        assert_eq!(machine.nr_open(), 2_147_483_584);
        for bad in [&b"63"[..], b"2147483585", b"-1", b"4294967296", b"x"] {
            assert_eq!(
                machine.write(Kernel::NrOpen, bad),
                Err(Errno::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(machine.nr_open(), 2_147_483_584);
        // `proc_dopipe_max_size`: rounded up to a power of two of at least
        // a page, after the value is cut to an `unsigned int`.
        for (written, size) in [
            (&b"0"[..], 4096),
            (b"4097", 8192),
            (b"2147483648", 1 << 31),
            (b"4294971392", 4096),
        ] {
            assert_eq!(
                machine.write(Kernel::PipeMaxSize, written),
                Ok(written.len())
            );
            assert_eq!(machine.pipe_max_size(), size, "{written:?}");
        }
        assert_eq!(read(Kernel::PipeMaxSize), "4096\n");
        for bad in [&b"2147483649"[..], b"-4096", b"4294967295"] {
            assert_eq!(
                machine.write(Kernel::PipeMaxSize, bad),
                Err(Errno::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(machine.pipe_max_size(), 4096);
        // `fs.pipe-user-pages-soft` and `-hard`: any `unsigned long`
        // (`proc_doulongvec_minmax`), 16384 and 0 at first.
        assert_eq!(read(Kernel::PipeUserPagesSoft), "16384\n");
        assert_eq!(read(Kernel::PipeUserPagesHard), "0\n");
        assert_eq!(machine.write(Kernel::PipeUserPagesSoft, b"5\n"), Ok(2));
        assert_eq!(
            machine.write(Kernel::PipeUserPagesHard, b"18446744073709551615"),
            Ok(20)
        );
        assert_eq!(machine.pipe_pages.limits(), (5, u64::MAX));
        for bad in [&b"-1"[..], b"x", b"18446744073709551616"] {
            assert_eq!(
                machine.write(Kernel::PipeUserPagesSoft, bad),
                Err(Errno::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(read(Kernel::PipeUserPagesSoft), "5\n");
        // `vm.max_map_count`: `DEFAULT_MAX_MAP_COUNT` at first, then any
        // `int` from 0 (`proc_dointvec_minmax`).
        assert_eq!(read(Kernel::MaxMapCount), "65530\n");
        assert_eq!(machine.write(Kernel::MaxMapCount, b"0\n"), Ok(2));
        assert_eq!(read(Kernel::MaxMapCount), "0\n");
        assert_eq!(machine.write(Kernel::MaxMapCount, b"2147483647"), Ok(10));
        for bad in [&b"-1"[..], b"x", b"2147483648"] {
            assert_eq!(
                machine.write(Kernel::MaxMapCount, bad),
                Err(Errno::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(read(Kernel::MaxMapCount), "2147483647\n");
        assert_eq!(machine.max_map_count.load(Ordering::SeqCst), i32::MAX);
        // `kernel.threads-max`: a 128 KiB part of the memory for each task,
        // then what Linux 7.4 took and refused.
        let first = crate::syscalls::SYSINFO_RAM / (128 << 10);
        assert_eq!(read(Kernel::ThreadsMax), format!("{first}\n"));
        for (text, now) in [
            (&b"1"[..], "1\n"),
            (b"1073741823", "1073741823\n"),
            (b"0x200", "512\n"),
            (b"0700", "448\n"),
            (b" 500", "500\n"),
        ] {
            let taken = machine.write(Kernel::ThreadsMax, text);
            assert_eq!(taken, Ok(text.len()), "{text:?}");
            assert_eq!(read(Kernel::ThreadsMax), now);
        }
        for bad in [
            &b"0"[..],
            b"-1",
            b"1073741824",
            b"4294967396",
            b"abc",
            b"500x",
            b"+600",
        ] {
            assert_eq!(
                machine.write(Kernel::ThreadsMax, bad),
                Err(Errno::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(read(Kernel::ThreadsMax), "500\n");
        // `vm.user_reserve_kbytes` and `vm.admin_reserve_kbytes`: any
        // `unsigned long` (`proc_doulongvec_minmax`), 128 MiB and 8 MiB in
        // KiB at first, read as pages.
        assert_eq!(read(Kernel::UserReserveKbytes), "131072\n");
        assert_eq!(read(Kernel::AdminReserveKbytes), "8192\n");
        assert_eq!(machine.reserves(), (32768, 2048));
        assert_eq!(machine.write(Kernel::UserReserveKbytes, b"7\n"), Ok(2));
        assert_eq!(
            machine.write(Kernel::AdminReserveKbytes, b"18446744073709551615"),
            Ok(20)
        );
        assert_eq!(machine.reserves(), (1, u64::MAX >> 2));
        for bad in [&b"-1"[..], b"x", b"18446744073709551616"] {
            assert_eq!(
                machine.write(Kernel::UserReserveKbytes, bad),
                Err(Errno::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(read(Kernel::UserReserveKbytes), "7\n");
        assert_eq!(read(Kernel::AdminReserveKbytes), "18446744073709551615\n");
    }

    #[test]
    fn writes_read_one_int_as_linux_does() {
        let any = None;
        assert_eq!(parse(b"20\n", any), Ok((20, 3)));
        assert_eq!(parse(b"  7  \n", any), Ok((7, 6)));
        assert_eq!(parse(b"5 6\n", any), Ok((5, 2)));
        assert_eq!(parse(b"0x10", any), Ok((16, 4)));
        assert_eq!(parse(b"010", any), Ok((8, 3)));
        assert_eq!(parse(b"0", any), Ok((0, 1)));
        assert_eq!(parse(b"-5", any), Ok((-5, 2)));
        assert_eq!(parse(b"-2147483648", any), Ok((i32::MIN, 11)));
        for bad in [
            &b""[..],
            b" \n",
            b"abc",
            b"-",
            b"- 1",
            b"5x",
            b"09",
            b"0x",
            b"2147483648",
            b"-2147483649",
            b"99999999999999999999999",
            b"000000000000000000001",
            b"5\0",
        ] {
            assert_eq!(parse(bad, any), Err(Errno::EINVAL), "{bad:?}");
        }
        let bounded = Some((1, 65536));
        assert_eq!(parse(b"65536", bounded), Ok((65536, 5)));
        assert_eq!(parse(b"0", bounded), Err(Errno::EINVAL));
        assert_eq!(parse(b"65537", bounded), Err(Errno::EINVAL));
        // An unsigned long takes all 64 bits, and a sign is seen.
        assert_eq!(scan(b"18446744073709551615\n"), Ok((false, u64::MAX, 21)));
        assert_eq!(scan(b"-1"), Ok((true, 1, 2)));
        assert_eq!(scan(b"18446744073709551616"), Err(Errno::EINVAL));
    }

    #[test]
    fn a_vector_takes_the_ints_given_and_none_with_a_bad_one() {
        let mut values = [1, 2, 3, 4];
        assert_eq!(parse_ints(b"10\t20\t5\t3\n", &mut values), Ok(10));
        assert_eq!(values, [10, 20, 5, 3]);
        assert_eq!(parse_ints(b"  6  7  ", &mut values), Ok(8));
        assert_eq!(values, [6, 7, 5, 3]);
        // Past the last value the rest is not taken.
        assert_eq!(parse_ints(b"11 22 33 1 99", &mut values), Ok(11));
        assert_eq!(values, [11, 22, 33, 1]);
        // Linux master sets none of them, where 7.0 set those before the
        // bad one (242bac52294e): not compared with the CI's kernel.
        for bad in [&b"8 9 x"[..], b"8 9 2147483648", b"8 9 10 1x"] {
            assert_eq!(parse_ints(bad, &mut values), Err(Errno::EINVAL));
            assert_eq!(values, [11, 22, 33, 1], "{bad:?}");
        }
        assert_eq!(parse_ints(b"-1", &mut values), Ok(2));
        assert_eq!(values[0], -1);
        for none in [&b""[..], b" \n"] {
            assert_eq!(parse_ints(none, &mut values), Err(Errno::EINVAL));
        }
    }
}
