//! System-call handlers of the core emulator (plus `mprotect`, which the Rust
//! hello world calls natively).
//!
//! Every handler validates its arguments and reads or writes guest memory
//! only through the MMU; bad pointers give `-EFAULT`.

use std::collections::BTreeMap;

use paludarium_cpu::CpuState;
use paludarium_host::{ClockId, FileHandle, Host, WaitOutcome};
use paludarium_mmu::{AddressSpace, Backing, Fit, MappingKind, Placement, Prot, Remap};
use paludarium_types::{Errno, GuestAddr, USER_ADDRESS_LIMIT};

use crate::signals::SleepClock;
use crate::{AltStack, SS_DISABLE, SignalAction, ThreadState, credentials, signals};

/// Linux x86-64 system-call numbers used by the core emulator.
pub mod nr {
    pub const GETITIMER: u64 = 36;
    pub const ALARM: u64 = 37;
    pub const SETITIMER: u64 = 38;
    pub const RT_SIGRETURN: u64 = 15;
    pub const GETPID: u64 = 39;
    pub const KILL: u64 = 62;
    pub const GETTID: u64 = 186;
    pub const TKILL: u64 = 200;
    pub const TGKILL: u64 = 234;
    pub const WRITE: u64 = 1;
    pub const POLL: u64 = 7;
    pub const RESTART_SYSCALL: u64 = 219;
    pub const SELECT: u64 = 23;
    pub const PSELECT6: u64 = 270;
    pub const PPOLL: u64 = 271;
    pub const NANOSLEEP: u64 = 35;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const GETTIMEOFDAY: u64 = 96;
    pub const ADJTIMEX: u64 = 159;
    pub const SETTIMEOFDAY: u64 = 164;
    pub const CLOCK_SETTIME: u64 = 227;
    pub const CLOCK_ADJTIME: u64 = 305;
    pub const ACCT: u64 = 163;
    pub const IOPL: u64 = 172;
    pub const IOPERM: u64 = 173;
    pub const TIME: u64 = 201;
    pub const CLOCK_NANOSLEEP: u64 = 230;
    pub const MMAP: u64 = 9;
    pub const MPROTECT: u64 = 10;
    pub const PKEY_MPROTECT: u64 = 329;
    pub const PKEY_ALLOC: u64 = 330;
    pub const PKEY_FREE: u64 = 331;
    pub const MODIFY_LDT: u64 = 154;
    pub const MSEAL: u64 = 462;
    pub const SET_MEMPOLICY_HOME_NODE: u64 = 450;
    pub const MAP_SHADOW_STACK: u64 = 453;
    pub const MUNMAP: u64 = 11;
    pub const BRK: u64 = 12;
    pub const RT_SIGACTION: u64 = 13;
    pub const RT_SIGPROCMASK: u64 = 14;
    pub const IOCTL: u64 = 16;
    pub const SOCKET: u64 = 41;
    pub const EXIT: u64 = 60;
    pub const SIGALTSTACK: u64 = 131;
    pub const ARCH_PRCTL: u64 = 158;
    pub const SET_TID_ADDRESS: u64 = 218;
    pub const EXIT_GROUP: u64 = 231;
    pub const MREMAP: u64 = 25;
    pub const GETRUSAGE: u64 = 98;
    pub const TIMES: u64 = 100;
    pub const CLOCK_GETRES: u64 = 229;
    pub const MSYNC: u64 = 26;
    pub const MADVISE: u64 = 28;
    pub const MINCORE: u64 = 27;
    pub const MLOCK: u64 = 149;
    pub const MUNLOCK: u64 = 150;
    pub const MLOCKALL: u64 = 151;
    pub const MUNLOCKALL: u64 = 152;
    pub const MLOCK2: u64 = 325;
    pub const SET_ROBUST_LIST: u64 = 273;
    pub const GET_ROBUST_LIST: u64 = 274;
    pub const UNAME: u64 = 63;
    pub const SETHOSTNAME: u64 = 170;
    pub const SETDOMAINNAME: u64 = 171;
    pub const GETUID: u64 = 102;
    pub const SETUID: u64 = 105;
    pub const SETGID: u64 = 106;
    pub const SETREUID: u64 = 113;
    pub const SETREGID: u64 = 114;
    pub const SETGROUPS: u64 = 116;
    pub const CAPGET: u64 = 125;
    pub const CAPSET: u64 = 126;
    pub const SETRESUID: u64 = 117;
    pub const GETRESUID: u64 = 118;
    pub const SETRESGID: u64 = 119;
    pub const GETRESGID: u64 = 120;
    pub const SETFSUID: u64 = 122;
    pub const SETFSGID: u64 = 123;
    pub const GETGID: u64 = 104;
    pub const GETEUID: u64 = 107;
    pub const GETEGID: u64 = 108;
    pub const SCHED_SETAFFINITY: u64 = 203;
    pub const MBIND: u64 = 237;
    pub const SET_MEMPOLICY: u64 = 238;
    pub const GET_MEMPOLICY: u64 = 239;
    pub const SCHED_GETAFFINITY: u64 = 204;
    pub const GETCPU: u64 = 309;
    pub const PERSONALITY: u64 = 135;
    pub const SCHED_GETPARAM: u64 = 143;
    pub const SCHED_GETSCHEDULER: u64 = 145;
    pub const SCHED_GET_PRIORITY_MAX: u64 = 146;
    pub const SCHED_GET_PRIORITY_MIN: u64 = 147;
    pub const SCHED_RR_GET_INTERVAL: u64 = 148;
    pub const MEMBARRIER: u64 = 324;
    pub const SCHED_GETATTR: u64 = 315;
    pub const SCHED_YIELD: u64 = 24;
    pub const SYSINFO: u64 = 99;
    pub const GETGROUPS: u64 = 115;
    pub const TIMER_CREATE: u64 = 222;
    pub const TIMER_SETTIME: u64 = 223;
    pub const TIMER_GETTIME: u64 = 224;
    pub const TIMER_GETOVERRUN: u64 = 225;
    pub const TIMER_DELETE: u64 = 226;
    pub const RT_SIGTIMEDWAIT: u64 = 128;
    pub const PAUSE: u64 = 34;
    pub const RT_SIGSUSPEND: u64 = 130;
    pub const RT_SIGPENDING: u64 = 127;
    pub const TIMERFD_CREATE: u64 = 283;
    pub const TIMERFD_SETTIME: u64 = 286;
    pub const TIMERFD_GETTIME: u64 = 287;
}

pub(crate) struct Context<'a> {
    /// The system call's number, from the low 32 bits of `rax`: handlers
    /// that serve several numbers read it here, never from the register.
    pub number: u64,
    pub files: &'a mut crate::files::Files,
    pub host: &'a dyn Host,
    /// The same host, for files that keep it (a timerfd reads its clock).
    pub shared_host: &'a std::sync::Arc<dyn Host>,
    pub process: &'a mut ThreadState,
    /// The calling thread's ID.
    pub tid: u32,
    pub cpu: &'a mut CpuState,
    pub mem: &'a AddressSpace,
    pub cancellation: &'a std::sync::atomic::AtomicBool,
    pub inbox: &'a std::sync::Arc<crate::SignalInbox>,
    pub group: &'a crate::ThreadGroup,
    pub processes: &'a std::sync::Arc<crate::processes::Processes>,
}

impl Context<'_> {
    /// Checks that `len` bytes at `at` can be read, or with `write` written,
    /// before the system call copies them, `EFAULT` for any that cannot,
    /// which the call gives as its own: Linux's copy would have faulted
    /// there, so the fault counts in `page-faults` as the copy's would
    /// (`do_user_addr_fault`), where a check of a range alone counts none.
    pub(crate) fn copy_checked(&self, at: u64, len: usize, write: bool) -> Result<(), Errno> {
        let at = GuestAddr(at);
        if write {
            self.mem.check_write_as_copy(at, len)
        } else {
            self.mem.check_read_as_copy(at, len)
        }
        .map_err(|_| Errno::EFAULT)
    }
}

pub(crate) enum Outcome {
    Return(u64),
    Exit(i32),
    Restored,
    /// `rt_sigreturn` restored a context whose return faults on its SS.
    RestoredFault(paludarium_cpu::segments::SegmentFault),
    BadFrame,
}

type Handler = fn(&mut Context<'_>, [u64; 6]) -> Outcome;

/// The explicit dispatch table. Numbers missing from it get `-ENOSYS`.
pub struct SyscallTable {
    handlers: BTreeMap<u64, Handler>,
}

impl SyscallTable {
    /// The core table.
    #[must_use]
    pub fn u1() -> Self {
        let entries: [(u64, Handler); 94] = [
            (nr::GETITIMER, sys_getitimer),
            (nr::ALARM, sys_alarm),
            (nr::SETITIMER, sys_setitimer),
            (nr::RT_SIGRETURN, sys_rt_sigreturn),
            (nr::GETPID, sys_getpid),
            (nr::GETTID, sys_getpid),
            (nr::TKILL, sys_tkill),
            (nr::TGKILL, sys_tgkill),
            (nr::CLOCK_GETTIME, sys_clock_gettime),
            (nr::GETTIMEOFDAY, sys_gettimeofday),
            (nr::SETTIMEOFDAY, sys_settimeofday),
            (nr::CLOCK_SETTIME, sys_clock_settime),
            (nr::ADJTIMEX, sys_adjtimex),
            (nr::CLOCK_ADJTIME, sys_clock_adjtime),
            (nr::ACCT, sys_acct),
            (nr::IOPL, sys_iopl),
            (nr::IOPERM, sys_ioperm),
            (nr::TIME, sys_time),
            (nr::NANOSLEEP, sys_nanosleep),
            (nr::CLOCK_NANOSLEEP, sys_clock_nanosleep),
            (nr::WRITE, sys_write),
            (nr::POLL, sys_poll),
            (nr::RESTART_SYSCALL, sys_restart_syscall),
            (nr::PPOLL, sys_ppoll),
            (nr::SELECT, sys_select),
            (nr::PSELECT6, sys_pselect6),
            (nr::MMAP, sys_mmap),
            (nr::MPROTECT, sys_mprotect),
            (nr::PKEY_MPROTECT, sys_pkey_mprotect),
            (nr::PKEY_ALLOC, sys_pkey_alloc),
            (nr::PKEY_FREE, sys_pkey_free),
            (nr::MODIFY_LDT, sys_modify_ldt),
            (nr::MUNMAP, sys_munmap),
            (nr::MSEAL, sys_mseal),
            (nr::BRK, sys_brk),
            (nr::RT_SIGACTION, sys_rt_sigaction),
            (nr::RT_SIGPROCMASK, sys_rt_sigprocmask),
            (nr::IOCTL, sys_ioctl),
            (nr::EXIT, sys_exit),
            (nr::SIGALTSTACK, sys_sigaltstack),
            (nr::ARCH_PRCTL, sys_arch_prctl),
            (nr::SET_TID_ADDRESS, sys_set_tid_address),
            (nr::EXIT_GROUP, sys_exit_group),
            (nr::MREMAP, sys_mremap),
            (nr::MSYNC, sys_msync),
            (nr::MADVISE, sys_madvise),
            (nr::MINCORE, sys_mincore),
            (nr::MLOCK, sys_mlock),
            (nr::MUNLOCK, sys_munlock),
            (nr::MLOCK2, sys_mlock2),
            (nr::MLOCKALL, sys_mlockall),
            (nr::MUNLOCKALL, sys_munlockall),
            (nr::SET_ROBUST_LIST, sys_set_robust_list),
            (nr::UNAME, sys_uname),
            (nr::SETHOSTNAME, sys_sethostname),
            (nr::SETDOMAINNAME, sys_setdomainname),
            (nr::GETUID, credentials::sys_getuid),
            (nr::GETGID, credentials::sys_getgid),
            (nr::GETEUID, credentials::sys_geteuid),
            (nr::GETEGID, credentials::sys_getegid),
            (nr::SCHED_SETAFFINITY, sys_sched_setaffinity),
            (nr::SCHED_GETAFFINITY, sys_sched_getaffinity),
            (nr::GETCPU, sys_getcpu),
            (nr::PERSONALITY, sys_personality),
            (nr::SCHED_GETPARAM, sys_sched_getparam),
            (nr::SCHED_GETSCHEDULER, sys_sched_getscheduler),
            (nr::SCHED_GET_PRIORITY_MAX, sys_sched_get_priority),
            (nr::SCHED_GET_PRIORITY_MIN, sys_sched_get_priority),
            (nr::SCHED_RR_GET_INTERVAL, sys_sched_rr_get_interval),
            (nr::MEMBARRIER, sys_membarrier),
            (nr::SCHED_GETATTR, sys_sched_getattr),
            (nr::MBIND, crate::mempolicy::sys_mbind),
            (nr::SET_MEMPOLICY, crate::mempolicy::sys_set_mempolicy),
            (nr::GET_MEMPOLICY, crate::mempolicy::sys_get_mempolicy),
            (
                nr::SET_MEMPOLICY_HOME_NODE,
                crate::mempolicy::sys_set_mempolicy_home_node,
            ),
            (nr::MAP_SHADOW_STACK, sys_map_shadow_stack),
            (nr::SCHED_YIELD, sys_sched_yield),
            (nr::SYSINFO, sys_sysinfo),
            (nr::GETRUSAGE, sys_getrusage),
            (nr::TIMES, sys_times),
            (nr::CLOCK_GETRES, sys_clock_getres),
            (nr::GETGROUPS, credentials::sys_getgroups),
            (nr::TIMER_CREATE, sys_timer_create),
            (nr::TIMER_SETTIME, sys_timer_settime),
            (nr::TIMER_GETTIME, sys_timer_gettime),
            (nr::TIMER_GETOVERRUN, sys_timer_getoverrun),
            (nr::TIMER_DELETE, sys_timer_delete),
            (nr::RT_SIGTIMEDWAIT, sys_rt_sigtimedwait),
            (nr::PAUSE, sys_pause),
            (nr::RT_SIGSUSPEND, sys_rt_sigsuspend),
            (nr::RT_SIGPENDING, sys_rt_sigpending),
            (nr::TIMERFD_CREATE, crate::timerfd::sys_timerfd_create),
            (nr::TIMERFD_SETTIME, crate::timerfd::sys_timerfd_settime),
            (nr::TIMERFD_GETTIME, crate::timerfd::sys_timerfd_gettime),
        ];
        let mut handlers: BTreeMap<u64, Handler> = entries.into_iter().collect();
        for number in crate::files::NUMBERS {
            handlers.insert(*number, crate::files::dispatch);
        }
        let ids: [(u64, Handler); 13] = [
            (nr::SETUID, credentials::sys_setuid),
            (nr::SETGID, credentials::sys_setgid),
            (nr::SETREUID, credentials::sys_setreuid),
            (nr::SETREGID, credentials::sys_setregid),
            (nr::SETGROUPS, credentials::sys_setgroups),
            (nr::CAPGET, credentials::sys_capget),
            (nr::CAPSET, credentials::sys_capset),
            (nr::SETRESUID, credentials::sys_setresuid),
            (nr::GETRESUID, credentials::sys_getresuid),
            (nr::SETRESGID, credentials::sys_setresgid),
            (nr::GETRESGID, credentials::sys_getresgid),
            (nr::SETFSUID, credentials::sys_setfsuid),
            (nr::SETFSGID, credentials::sys_setfsgid),
        ];
        handlers.extend(ids);
        handlers.insert(290, crate::events::dispatch);
        handlers.insert(284, crate::events::sys_eventfd);
        handlers.insert(216, sys_remap_file_pages);
        handlers.insert(153, crate::pty::sys_vhangup);
        handlers.insert(282, crate::signalfd::sys_signalfd);
        handlers.insert(289, crate::signalfd::sys_signalfd4);
        handlers.insert(253, crate::inotify::sys_inotify_init);
        handlers.insert(300, crate::fanotify::sys_fanotify_init);
        handlers.insert(298, crate::perf::sys_perf_event_open);
        handlers.insert(321, crate::bpf::sys_bpf);
        handlers.insert(301, crate::fanotify::sys_fanotify_mark);
        handlers.insert(323, crate::userfaultfd::sys_userfaultfd);
        handlers.insert(254, crate::inotify::sys_inotify_add_watch);
        handlers.insert(255, crate::inotify::sys_inotify_rm_watch);
        handlers.insert(294, crate::inotify::sys_inotify_init1);
        // Tokio's current Linux std uses GRND_INSECURE to seed its scheduler;
        // the Host random boundary supplies secure bytes without OS passthrough.
        handlers.insert(318, sys_getrandom);
        handlers.insert(29, crate::shm::sys_shmget);
        handlers.insert(30, crate::shm::sys_shmat);
        handlers.insert(31, crate::shm::sys_shmctl);
        handlers.insert(67, crate::shm::sys_shmdt);
        handlers.insert(64, crate::sem::sys_semget);
        handlers.insert(65, crate::sem::sys_semop);
        handlers.insert(66, crate::sem::sys_semctl);
        handlers.insert(220, crate::sem::sys_semtimedop);
        handlers.insert(68, crate::msg::sys_msgget);
        handlers.insert(69, crate::msg::sys_msgsnd);
        handlers.insert(70, crate::msg::sys_msgrcv);
        handlers.insert(71, crate::msg::sys_msgctl);
        handlers.insert(240, crate::mqueue::sys_mq_open);
        handlers.insert(241, crate::mqueue::sys_mq_unlink);
        handlers.insert(242, crate::mqueue::sys_mq_timedsend);
        handlers.insert(243, crate::mqueue::sys_mq_timedreceive);
        handlers.insert(244, crate::mqueue::sys_mq_notify);
        handlers.insert(245, crate::mqueue::sys_mq_getsetattr);
        handlers.insert(334, crate::rseq::sys_rseq);
        handlers.insert(317, crate::seccomp::sys_seccomp);
        handlers.insert(206, crate::aio::sys_setup);
        handlers.insert(207, crate::aio::sys_destroy);
        handlers.insert(208, crate::aio::sys_getevents);
        handlers.insert(209, crate::aio::sys_submit);
        handlers.insert(210, crate::aio::sys_cancel);
        handlers.insert(333, crate::aio::sys_pgetevents);
        handlers.insert(425, crate::io_uring::sys_setup);
        handlers.insert(426, crate::io_uring::sys_enter);
        handlers.insert(427, crate::io_uring::sys_register);
        handlers.insert(444, |c, a| {
            Outcome::Return(
                crate::landlock::sys_create_ruleset(c, a).unwrap_or_else(Errno::to_syscall_return),
            )
        });
        handlers.insert(445, |c, a| {
            Outcome::Return(
                crate::landlock::sys_add_rule(c, a).unwrap_or_else(Errno::to_syscall_return),
            )
        });
        handlers.insert(446, |c, a| {
            Outcome::Return(
                crate::landlock::sys_restrict_self(c, a).unwrap_or_else(Errno::to_syscall_return),
            )
        });
        handlers.insert(103, crate::syslog::sys_syslog);
        handlers.insert(165, crate::mounts::sys_mount);
        handlers.insert(166, crate::mounts::sys_umount2);
        handlers.insert(155, crate::mounts::sys_pivot_root);
        handlers.insert(428, crate::mounts::sys_open_tree);
        handlers.insert(429, crate::mounts::sys_move_mount);
        handlers.insert(430, crate::mounts::sys_fsopen);
        handlers.insert(431, crate::mounts::sys_fsconfig);
        handlers.insert(432, crate::mounts::sys_fsmount);
        handlers.insert(433, crate::mounts::sys_fspick);
        handlers.insert(442, crate::mounts::sys_mount_setattr);
        handlers.insert(457, crate::mounts::sys_statmount);
        handlers.insert(458, crate::mounts::sys_listmount);
        handlers.insert(470, crate::nsfs::sys_listns);
        handlers.insert(467, crate::mounts::sys_open_tree_attr);
        handlers.insert(167, crate::admin::sys_swapon);
        handlers.insert(168, crate::admin::sys_swapoff);
        handlers.insert(175, crate::admin::sys_init_module);
        handlers.insert(176, crate::admin::sys_delete_module);
        handlers.insert(179, crate::admin::sys_quotactl);
        handlers.insert(246, crate::admin::sys_kexec_load);
        handlers.insert(313, crate::admin::sys_finit_module);
        handlers.insert(320, crate::admin::sys_kexec_file_load);
        handlers.insert(443, crate::admin::sys_quotactl_fd);
        handlers.insert(248, crate::keys::sys_add_key);
        handlers.insert(249, crate::keys::sys_request_key);
        handlers.insert(250, crate::keys::sys_keyctl);
        handlers.insert(139, crate::filesystems::sys_sysfs);
        handlers.insert(335, sys_uretprobe);
        handlers.insert(336, sys_uprobe);
        handlers.insert(459, crate::lsm::sys_lsm_get_self_attr);
        handlers.insert(460, crate::lsm::sys_lsm_set_self_attr);
        handlers.insert(461, crate::lsm::sys_lsm_list_modules);
        for number in [213, 233, 232, 281, 291, 441] {
            handlers.insert(number, crate::epoll::dispatch);
        }
        for number in [
            41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 288, 299, 307,
        ] {
            handlers.insert(number, crate::sockets::dispatch);
        }
        SyscallTable { handlers }
    }

    pub(crate) fn get(&self, number: u64) -> Option<Handler> {
        self.handlers.get(&number).copied()
    }

    /// Whether `number` is implemented.
    #[must_use]
    pub fn contains(&self, number: u64) -> bool {
        self.handlers.contains_key(&number)
    }

    /// The implemented numbers in ascending order.
    pub fn numbers(&self) -> impl Iterator<Item = u64> + '_ {
        self.handlers.keys().copied()
    }
}

pub(crate) fn ok(value: u64) -> Outcome {
    Outcome::Return(value)
}

fn sys_getrandom(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = (|| {
        // GRND_INSECURE with GRND_RANDOM asks for two things at once.
        if a[2] & !7 != 0 || a[2] & 6 == 6 {
            return Err(Errno::EINVAL);
        }
        let len = usize::try_from(a[1].min(0x7fff_f000)).map_err(|_| Errno::EINVAL)?;
        // `import_ubuf`, then `get_random_bytes_user`, which copies up to
        // the first page that faults and gives what it copied (EFAULT for
        // none).
        crate::sockets::access_ok(a[0], len)?;
        let mut bytes = [0u8; 256];
        let mut done = 0;
        while done < len {
            let count = bytes.len().min(len - done);
            c.host
                .random_bytes(&mut bytes[..count])
                .map_err(|_| Errno::EIO)?;
            let wrote = c.copy_out(a[0] + done as u64, &bytes[..count]);
            done += wrote;
            if wrote < count {
                break;
            }
        }
        if done == 0 && len != 0 {
            return Err(Errno::EFAULT);
        }
        Ok(done as u64)
    })();
    Outcome::Return(result.unwrap_or_else(Errno::to_syscall_return))
}

pub(crate) fn err(e: Errno) -> Outcome {
    Outcome::Return(e.to_syscall_return())
}

/// The clock a `clock_nanosleep` sleeps on or a `timer_create` timer runs
/// on, as Linux's `k_clock`s give them: TAI and REALTIME_ALARM on the
/// real-time clock (TAI's offset is 0), BOOTTIME and BOOTTIME_ALARM on the
/// boot-time one, which counts the time the host was suspended; an alarm
/// clock also needs CAP_WAKE_ALARM ([`may_use_alarm`]). MONOTONIC_RAW and
/// the coarse clocks can only be read (`EOPNOTSUPP`), as can the thread's
/// CPU clock for a sleep (`thread`), and the auxiliary clocks
/// ([`CLOCK_AUX`]) have neither sleeps nor timers. Unknown clocks are `EINVAL`;
/// [`posix_timer_clock`] adds the CPU clocks for timers, and
/// [`sys_clock_nanosleep`] the process's and, by number, other tasks'
/// ([`cpu_sleep`]) for a sleep.
fn timer_clock(id: u64, thread: Errno) -> Result<ClockId, Errno> {
    match id as u32 as i32 {
        0 | 8 | 11 => Ok(ClockId::Realtime),
        1 => Ok(ClockId::Monotonic),
        7 | 9 => Ok(ClockId::Boottime),
        3 => Err(thread),
        4..=6 | CLOCK_AUX..=CLOCK_AUX_LAST => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::EINVAL),
    }
}
/// `CLOCK_AUX` to `CLOCK_AUX_LAST`, the eight auxiliary clocks of Linux
/// built with `CONFIG_POSIX_AUX_CLOCKS`, as the CI runners' kernel is. Each
/// is off until root turns it on through
/// `/sys/kernel/time/aux_clocks/<n>/aux_clock_enable` ([`crate::sysfs`]),
/// and gives `ENODEV` to be read, set ([`sys_clock_settime`]) or adjusted
/// ([`aux_adjtime`]) while it is off, once the request is checked. On, it
/// is the machine's ([`crate::aux_clocks`]). They have a resolution of
/// 1 ns.
const CLOCK_AUX: i32 = 16;
/// The last auxiliary clock ([`CLOCK_AUX`]).
const CLOCK_AUX_LAST: i32 = 23;
/// Whether `id` is an alarm clock, `CLOCK_REALTIME_ALARM` or
/// `CLOCK_BOOTTIME_ALARM`.
fn is_alarm(id: u64) -> bool {
    matches!(id as u32 as i32, 8 | 9)
}
/// Whether the caller may sleep or set a timer on an alarm clock, which
/// can wake the machine: CAP_WAKE_ALARM, as Linux's `alarm_timer_create`
/// and `alarm_timer_nsleep` ask (`EPERM`). Linux gives `EOPNOTSUPP` first
/// with no RTC that can wake it; the CI runners have one (`rtc_cmos`), and
/// so does the machine here.
pub(crate) fn may_use_alarm(c: &Context<'_>) -> Result<(), Errno> {
    if c.process
        .credentials
        .capable(crate::credentials::CAP_WAKE_ALARM)
    {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}
fn read_timespec(mem: &AddressSpace, addr: u64) -> Result<u64, Errno> {
    let words = read_words::<2>(mem, addr)?;
    let sec = words[0] as i64;
    let nsec = words[1] as i64;
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(Errno::EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64)
        .min(i64::MAX as u64))
}
/// Writes a `timespec` of `nanos` as `put_timespec64` does, with one
/// `copy_to_user`: the part before the page that faults, then `EFAULT`.
fn write_timespec(mem: &AddressSpace, addr: u64, nanos: u64) -> Result<(), Errno> {
    write_words(mem, addr, &[nanos / 1_000_000_000, nanos % 1_000_000_000])
}
/// What a `clockid_t` reads: a host clock, the time of its latest tick, or
/// the CPU time of this process or thread or of another. MONOTONIC_RAW
/// reads the monotonic clock, BOOTTIME and BOOTTIME_ALARM the boot-time
/// one, and REALTIME_ALARM and TAI (with a TAI offset of 0, as Linux has
/// until NTP sets one) the real-time one.
enum GuestClock {
    Host(ClockId),
    /// `CLOCK_REALTIME_COARSE` and `CLOCK_MONOTONIC_COARSE`: the time Linux's
    /// timekeeping took at the latest tick, which the vDSO and `time()`
    /// give without reading the clock source. The tick is Linux's
    /// `TICK_NSEC`, the host's ([`scheduler_slice`]).
    Coarse(ClockId),
    ProcessCpu,
    ThreadCpu,
    /// Another process's CPU time, its threads' together.
    OtherProcessCpu(std::sync::Arc<crate::ThreadGroup>),
    /// The CPU time of another thread of this process.
    OtherThreadCpu(u32),
    /// An auxiliary clock ([`CLOCK_AUX`]), by its number from 0.
    Aux(usize),
}
/// The clock `id`, a `clockid_t` (an `int`, as Linux's system calls take
/// it), for `clock_gettime` (`gettime`) or another call.
fn guest_clock(c: &Context<'_>, id: u64, gettime: bool) -> Result<GuestClock, Errno> {
    Ok(match id as u32 as i32 {
        0 | 8 | 11 => GuestClock::Host(ClockId::Realtime),
        1 | 4 => GuestClock::Host(ClockId::Monotonic),
        7 | 9 => GuestClock::Host(ClockId::Boottime),
        5 => GuestClock::Coarse(ClockId::Realtime),
        6 => GuestClock::Coarse(ClockId::Monotonic),
        2 => GuestClock::ProcessCpu,
        3 => GuestClock::ThreadCpu,
        id @ CLOCK_AUX..=CLOCK_AUX_LAST => GuestClock::Aux((id - CLOCK_AUX) as usize),
        id if id < 0 => cpu_clock(c, id, gettime)?,
        _ => return Err(Errno::EINVAL),
    })
}
/// Linux's `CPUCLOCK_WHICH` of a CPU clock that is `CPUCLOCK_SCHED`, the
/// time a task has run, which `clock_getres` gives to the nanosecond.
const CPUCLOCK_SCHED: i32 = 2;
/// A negative `clockid_t`, as Linux's `pid_for_clock` takes it apart: the
/// task's number in the caller's PID namespace (`~id >> 3`, 0 for the
/// caller), a thread's clock (bit 2) or a process's, and which time (the
/// low two bits: `CPUCLOCK_PROF`, `CPUCLOCK_VIRT` or `CPUCLOCK_SCHED`, all
/// the same time here, which counts it all as user time). `EINVAL` for a
/// dynamic clock (`CLOCKFD`, 3: no file here is one), the fourth kind,
/// no such task, a thread of another process, or a task that is not a
/// process, except the caller's own thread as a process clock for
/// `clock_gettime`.
fn cpu_clock(c: &Context<'_>, id: i32, gettime: bool) -> Result<GuestClock, Errno> {
    if id & 3 == 3 {
        return Err(Errno::EINVAL);
    }
    let thread = id & 4 != 0;
    let number = !(id >> 3) as u32;
    if number == 0 {
        return Ok(if thread {
            GuestClock::ThreadCpu
        } else {
            GuestClock::ProcessCpu
        });
    }
    let tid = c.pid_space().task(number).ok_or(Errno::EINVAL)?;
    if thread {
        return match tid {
            tid if tid == c.tid => Ok(GuestClock::ThreadCpu),
            tid if c.group.has_member(tid) => Ok(GuestClock::OtherThreadCpu(tid)),
            _ => Err(Errno::EINVAL),
        };
    }
    if tid == c.process.pid || gettime && tid == c.tid {
        return Ok(GuestClock::ProcessCpu);
    }
    c.processes
        .view(tid)
        .map(|view| GuestClock::OtherProcessCpu(view.group))
        .ok_or(Errno::EINVAL)
}
fn read_clock(c: &mut Context<'_>, clock: GuestClock) -> Result<u64, Errno> {
    match clock {
        GuestClock::Host(id) => c.host.clock(id),
        // The ticks fall on whole multiples of the tick on the monotonic
        // clock, and the real-time clock takes its time at the same instant,
        // as Linux's timekeeping updates both at each tick.
        GuestClock::Coarse(id) => {
            let tick = scheduler_slice(c.host).tick;
            let mono = c.host.clock(ClockId::Monotonic)?;
            let since = mono % tick;
            match id {
                ClockId::Realtime => c.host.clock(id).map(|now| now.saturating_sub(since)),
                // Only the monotonic clock has a coarse form besides.
                ClockId::Monotonic | ClockId::Boottime => Ok(mono - since),
            }
        }
        GuestClock::ProcessCpu => {
            crate::account_cpu(c.host, c.group, c.process, c.tid);
            Ok(c.group.process_cpu())
        }
        GuestClock::ThreadCpu => Ok(crate::account_cpu(c.host, c.group, c.process, c.tid)),
        GuestClock::OtherProcessCpu(group) => Ok(group.process_cpu()),
        // A thread that has exited since is no task (`EINVAL`).
        GuestClock::OtherThreadCpu(tid) => c.group.thread_cpu(tid).ok_or(Errno::EINVAL),
        GuestClock::Aux(n) => c
            .processes
            .aux_clocks
            .now(n, c.host.clock(ClockId::Monotonic)?),
    }
}
/// The offset the calling thread's time namespace adds to clock `id`, a
/// `clockid_t`: its monotonic one to `CLOCK_MONOTONIC`, `_RAW` and
/// `_COARSE`, its boot-time one to `CLOCK_BOOTTIME` and `_ALARM`, and none
/// to any other clock, as Linux's `timens_add_monotonic` and
/// `timens_add_boottime` (`CLOCK_REALTIME` is the system's).
fn time_offset(c: &Context<'_>, id: u64) -> i64 {
    crate::namespaces::clock_offset(time_offsets(c), id as u32 as i32)
}
/// The offsets of the calling thread's time namespace.
pub(crate) fn time_offsets(c: &Context<'_>) -> (i64, i64) {
    crate::namespaces::time_offsets(|| c.group.namespaces(c.tid))
}
/// The boot-time offset of the calling thread's time namespace, which
/// `/proc/uptime`, `sysinfo` and the start times of `/proc/<pid>/stat` add.
pub(crate) fn boottime_offset(c: &Context<'_>) -> i64 {
    time_offset(c, 7)
}
fn sys_clock_gettime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let offset = time_offset(c, a[0]);
    let result = guest_clock(c, a[0], true)
        .and_then(|clock| read_clock(c, clock))
        .and_then(|value| write_timespec(c.mem, a[1], value.saturating_add_signed(offset)));
    match result {
        Ok(()) => ok(0),
        Err(e) => err(e),
    }
}
/// `gettimeofday(tv, tz)`: the real time clock in microseconds, and a time zone
/// of UTC, as nothing sets another; either may be null.
fn sys_gettimeofday(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = read_clock(c, GuestClock::Host(ClockId::Realtime)).and_then(|now| {
        // Each field of the timeval is a `put_user` of its own, which a
        // field that runs into an unmapped page does not write at all; the
        // timezone is one `copy_to_user`.
        if a[0] != 0 {
            let seconds = now / 1_000_000_000;
            let micros = now % 1_000_000_000 / 1000;
            for (at, value) in [(a[0], seconds), (a[0].wrapping_add(8), micros)] {
                c.mem
                    .write(GuestAddr(at), &value.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)?;
            }
        }
        if a[1] != 0 {
            copy_whole(c.mem, a[1], &[0; 8])?;
        }
        Ok(())
    });
    match result {
        Ok(()) => ok(0),
        Err(e) => err(e),
    }
}
/// The latest seconds `settimeofday` and `clock_settime` take, as Linux's
/// `TIME_SETTOD_SEC_MAX`: 30 years short of `KTIME_SEC_MAX`.
const TIME_SETTOD_SEC_MAX: u64 = i64::MAX as u64 / 1_000_000_000 - 30 * 365 * 24 * 3600;

/// Checks a time to set the real-time clock to, as Linux's
/// `do_sys_settimeofday64`: `EINVAL` for one it does not take, and else
/// `EPERM`. The session never sets the time, as a container whose
/// capabilities leave out `CAP_SYS_TIME` cannot, whatever the caller's
/// capabilities.
fn set_time_of_day(time: Option<(u64, u64)>) -> Errno {
    match time {
        Some((seconds, nanos))
            if (seconds as i64) < 0 || nanos >= 1_000_000_000 || seconds >= TIME_SETTOD_SEC_MAX =>
        {
            Errno::EINVAL
        }
        _ => Errno::EPERM,
    }
}

/// `settimeofday(tv, tz)`, in Linux's order: the time is read and its
/// microseconds checked, then the time zone read, then the time checked
/// ([`set_time_of_day`]); the time zone is not looked at. 1,000,000
/// microseconds is refused at once, as Linux master has since
/// ce4abda5e126 (2026-06); earlier kernels read the time zone first.
fn sys_settimeofday(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let time = if a[0] == 0 {
            None
        } else {
            let [seconds, micros] = read_words::<2>(c.mem, a[0])?;
            if micros >= 1_000_000 {
                return Err(Errno::EINVAL);
            }
            Some((seconds, micros * 1000))
        };
        if a[1] != 0 {
            read_words::<1>(c.mem, a[1])?;
        }
        Err(set_time_of_day(time))
    })())
}

/// `clock_settime(clock, tp)`: only `CLOCK_REALTIME` can be set, as on
/// Linux, and the time is then checked as `settimeofday`'s. A CPU clock
/// (a negative ID) reads the time too, then gives `EINVAL` when it names
/// no task ([`cpu_clock`]) and else `EPERM`, as no CPU clock can be set;
/// a dynamic clock (`CLOCKFD`) reads it and gives `EINVAL`, as no file
/// here is one. An auxiliary clock ([`CLOCK_AUX`]) reads it, checks it as
/// `settimeofday`'s (`EINVAL`), wants `CAP_SYS_TIME` (`EPERM`), and then
/// is set unless it is off (`ENODEV`), as Linux looks at the clock last. The other clocks give
/// `EINVAL` before the time is read.
fn sys_clock_settime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let id = a[0] as u32 as i32;
        if id < 0 {
            read_words::<2>(c.mem, a[1])?;
            return Err(cpu_clock(c, id, false).map_or_else(|e| e, |_| Errno::EPERM));
        }
        if (CLOCK_AUX..=CLOCK_AUX_LAST).contains(&id) {
            let [seconds, nanos] = read_words::<2>(c.mem, a[1])?;
            if set_time_of_day(Some((seconds, nanos))) == Errno::EINVAL {
                return Err(Errno::EINVAL);
            }
            if !may_set_time(c) {
                return Err(Errno::EPERM);
            }
            let ns = seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
            let raw = c.host.clock(ClockId::Monotonic)?;
            c.processes
                .aux_clocks
                .set((id - CLOCK_AUX) as usize, raw, ns)?;
            return Ok(0);
        }
        if id != 0 {
            return Err(Errno::EINVAL);
        }
        let [seconds, nanos] = read_words::<2>(c.mem, a[1])?;
        Err(set_time_of_day(Some((seconds, nanos))))
    })())
}

/// The size of Linux's `struct __kernel_timex`.
const TIMEX_SIZE: usize = 208;

/// Reads the real-time clock's NTP state into `timex`, as Linux's
/// `do_adjtimex`, after checking its `modes` as `timekeeping_validate_timex`
/// does: only reads are taken (no mode, or `ADJ_OFFSET_SS_READ`), and the
/// others give `EPERM` ([`set_time_of_day`]). Where the host tells its own
/// ([`Host::ntp_state`]), the state is the host's, as the real-time clock
/// is the host's. Elsewhere it is the one Linux starts with, as nothing
/// disciplines the clock: unsynchronised (`STA_UNSYNC`, so the result is
/// `TIME_ERROR`), with the errors at `NTP_PHASE_LIMIT`, no offset or
/// frequency correction, a time constant of 2, a tick of `USER_TICK_USEC`,
/// no PPS and no TAI offset. The time is the real-time clock's, in
/// nanoseconds under `STA_NANO` and in microseconds otherwise.
fn read_timex(c: &Context<'_>, timex: &mut [u8; TIMEX_SIZE]) -> Result<u64, Errno> {
    const ADJ_OFFSET_SINGLESHOT: u32 = 0x0001;
    const ADJ_FREQUENCY: u32 = 0x0002;
    const ADJ_SETOFFSET: u32 = 0x0100;
    const ADJ_OFFSET_READONLY: u32 = 0x2000;
    const ADJ_ADJTIME: u32 = 0x8000;
    // Linux's PPM_SCALE: 1000 << (NTP_SCALE_SHIFT - SHIFT_USEC).
    const PPM_SCALE: i64 = 1000 << 16;
    const STA_UNSYNC: i32 = 0x0040;
    const STA_NANO: i32 = 0x2000;
    const TIME_ERROR: i32 = 5;
    let word = |at: usize| i64::from_le_bytes(timex[at..at + 8].try_into().unwrap_or_default());
    let modes = u32::from_le_bytes(timex[..4].try_into().unwrap_or_default());
    if modes & ADJ_ADJTIME != 0 {
        if modes & ADJ_OFFSET_SINGLESHOT == 0 {
            return Err(Errno::EINVAL);
        }
        if modes & ADJ_OFFSET_READONLY == 0 {
            return Err(Errno::EPERM);
        }
    } else if modes != 0 {
        return Err(Errno::EPERM);
    }
    if modes & ADJ_SETOFFSET != 0 {
        return Err(Errno::EPERM);
    }
    let freq = word(16);
    if modes & ADJ_FREQUENCY != 0 && !(i64::MIN / PPM_SCALE..=i64::MAX / PPM_SCALE).contains(&freq)
    {
        return Err(Errno::EINVAL);
    }
    let state = c.host.ntp_state().unwrap_or(paludarium_host::NtpState {
        result: TIME_ERROR,
        maxerror: 16_000_000, // NTP_PHASE_LIMIT
        esterror: 16_000_000,
        status: STA_UNSYNC,
        constant: 2,
        precision: 1,
        tolerance: 32_768_000, // MAXFREQ_SCALED / PPM_SCALE
        tick: 10_000,          // USER_TICK_USEC
        ..paludarium_host::NtpState::default()
    });
    let now = c.host.clock(ClockId::Realtime)?;
    let fraction = now % 1_000_000_000;
    let fraction = if state.status & STA_NANO != 0 {
        fraction
    } else {
        fraction / 1000
    };
    let mut put = |at: usize, value: i64| timex[at..at + 8].copy_from_slice(&value.to_le_bytes());
    let longs: [(usize, i64); 17] = [
        (8, state.offset),
        (16, state.freq),
        (24, state.maxerror),
        (32, state.esterror),
        (48, state.constant),
        (56, state.precision),
        (64, state.tolerance),
        (72, (now / 1_000_000_000) as i64),
        (80, fraction as i64),
        (88, state.tick),
        (96, state.ppsfreq),
        (104, state.jitter),
        (120, state.stabil),
        (128, state.jitcnt),
        (136, state.calcnt),
        (144, state.errcnt),
        (152, state.stbcnt),
    ];
    for (at, value) in longs {
        put(at, value);
    }
    timex[40..44].copy_from_slice(&state.status.to_le_bytes());
    timex[112..116].copy_from_slice(&state.shift.to_le_bytes());
    timex[160..164].copy_from_slice(&state.tai.to_le_bytes());
    Ok(u64::from(state.result.cast_unsigned()))
}

/// `adjtimex(buf)` ([`read_timex`]). As Linux's, it writes the structure
/// back whatever the result, so a buffer it cannot write gives `EFAULT`.
fn sys_adjtimex(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let mut timex = [0u8; TIMEX_SIZE];
        c.mem
            .read(GuestAddr(a[0]), &mut timex)
            .map_err(|_| Errno::EFAULT)?;
        let result = read_timex(c, &mut timex);
        copy_whole(c.mem, a[0], &timex)?;
        result
    })())
}

/// `clock_adjtime(clock, buf)`: the structure is read first, then the
/// clock looked at. `CLOCK_REALTIME` is [`read_timex`], written back
/// unless it fails; the other clocks Linux knows give `EOPNOTSUPP`, as do
/// the CPU clocks of other processes and threads, and a clock file
/// descriptor (none is a PTP clock here, and Linux's `get_clock_desc` gives
/// `EINVAL` for a closed one too) and unknown clocks `EINVAL`. An
/// auxiliary clock is checked ([`aux_adjtime`]), then adjusted and written
/// back unless it is off (`ENODEV`).
fn sys_clock_adjtime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let mut timex = [0u8; TIMEX_SIZE];
        c.mem
            .read(GuestAddr(a[1]), &mut timex)
            .map_err(|_| Errno::EFAULT)?;
        match a[0] as u32 as i32 {
            0 => {}
            // CLOCKFD.
            id if id < 0 && id & 7 == 3 => return Err(Errno::EINVAL),
            id if id < 0 => return Err(Errno::EOPNOTSUPP),
            1..=9 | 11 => return Err(Errno::EOPNOTSUPP),
            id @ CLOCK_AUX..=CLOCK_AUX_LAST => {
                aux_adjtime(&timex, may_set_time(c))?;
                let raw = c.host.clock(ClockId::Monotonic)?;
                let result =
                    c.processes
                        .aux_clocks
                        .adjust((id - CLOCK_AUX) as usize, raw, &mut timex)?;
                copy_whole(c.mem, a[1], &timex)?;
                return Ok(result);
            }
            _ => return Err(Errno::EINVAL),
        }
        let result = read_timex(c, &mut timex)?;
        copy_whole(c.mem, a[1], &timex)?;
        Ok(result)
    })())
}

/// Whether the caller has `CAP_SYS_TIME`, which an auxiliary clock's
/// setting asks for before it finds the clock off ([`CLOCK_AUX`]).
fn may_set_time(c: &Context<'_>) -> bool {
    c.process
        .credentials
        .capable(crate::credentials::CAP_SYS_TIME)
}

/// The checks of `clock_adjtime` of an auxiliary clock ([`CLOCK_AUX`]),
/// as Linux makes them for such a clock before it looks for the clock
/// ([`crate::aux_clocks::AuxClocks::adjust`]). A change wants `CAP_SYS_TIME` (`may`, else `EPERM`); `ADJ_ADJTIME` asks
/// for `ADJ_OFFSET_SINGLESHOT` (`EINVAL`), and only `ADJ_OFFSET_SS_READ` is
/// a read. Then a tick more than 10% off 10,000 microseconds, an offset to
/// set whose part of a second is negative or a second or more, a frequency
/// past range, a leap second, a TAI offset or PPS are `EINVAL`: an
/// auxiliary clock has none of the last three.
fn aux_adjtime(timex: &[u8; TIMEX_SIZE], may: bool) -> Result<(), Errno> {
    const ADJ_OFFSET_SINGLESHOT: u32 = 0x0001;
    const ADJ_FREQUENCY: u32 = 0x0002;
    const ADJ_STATUS: u32 = 0x0010;
    const ADJ_TAI: u32 = 0x0080;
    const ADJ_SETOFFSET: u32 = 0x0100;
    const ADJ_NANO: u32 = 0x2000;
    const ADJ_OFFSET_READONLY: u32 = 0x2000;
    const ADJ_TICK: u32 = 0x4000;
    const ADJ_ADJTIME: u32 = 0x8000;
    // STA_PPSFREQ, STA_PPSTIME, STA_INS and STA_DEL.
    const STA_REFUSED: i32 = 0x0002 | 0x0004 | 0x0010 | 0x0020;
    const PPM_SCALE: i64 = 1000 << 16;
    let word = |at: usize| i64::from_le_bytes(timex[at..at + 8].try_into().unwrap_or_default());
    let modes = u32::from_le_bytes(timex[..4].try_into().unwrap_or_default());
    let status = i32::from_le_bytes(timex[40..44].try_into().unwrap_or_default());
    if modes & ADJ_ADJTIME != 0 {
        if modes & ADJ_OFFSET_SINGLESHOT == 0 {
            return Err(Errno::EINVAL);
        }
        if modes & ADJ_OFFSET_READONLY == 0 && !may {
            return Err(Errno::EPERM);
        }
    } else {
        if modes != 0 && !may {
            return Err(Errno::EPERM);
        }
        // USER_HZ is 100.
        if modes & ADJ_TICK != 0 && !(9_000..=11_000).contains(&word(88)) {
            return Err(Errno::EINVAL);
        }
    }
    if modes & ADJ_SETOFFSET != 0 {
        if !may {
            return Err(Errno::EPERM);
        }
        let second = if modes & ADJ_NANO != 0 {
            1_000_000_000
        } else {
            1_000_000
        };
        if !(0..second).contains(&word(80)) {
            return Err(Errno::EINVAL);
        }
    }
    let refused = (modes & ADJ_FREQUENCY != 0
        && !(i64::MIN / PPM_SCALE..=i64::MAX / PPM_SCALE).contains(&word(16)))
        || (modes & ADJ_STATUS != 0 && status & STA_REFUSED != 0)
        || modes & ADJ_TAI != 0;
    if refused { Err(Errno::EINVAL) } else { Ok(()) }
}

/// `iopl(level)`: a level past 3 gives `EINVAL`, and the thread's own, 0,
/// succeeds with nothing to change. A higher one gives `EPERM`, with or
/// without CAP_SYS_RAWIO, as a kernel locked down against port access
/// (`LOCKDOWN_IOPORT`) refuses it: the host's ports cannot be given to the
/// guest. Only the low 32 bits of the level count, as Linux's `unsigned
/// int`.
fn sys_iopl(_: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    match a[0] as u32 {
        0 => ok(0),
        1..=3 => err(Errno::EPERM),
        _ => err(Errno::EINVAL),
    }
}

/// `ioperm(from, num, turn_on)`: a range that is empty, wraps or goes past
/// port 65,535 gives `EINVAL`; then turning ports on gives `EPERM`, as
/// [`sys_iopl`]'s higher level, and turning them off succeeds, as there is
/// no bitmap to clear. `turn_on` is Linux's `int`, its low 32 bits.
fn sys_ioperm(_: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    const IO_BITMAP_BITS: u64 = 65_536;
    let end = a[0].wrapping_add(a[1]);
    if end <= a[0] || end > IO_BITMAP_BITS {
        err(Errno::EINVAL)
    } else if a[2] as u32 != 0 {
        err(Errno::EPERM)
    } else {
        ok(0)
    }
}

/// `acct(name)`: CAP_SYS_PACCT first (`EPERM`), as Linux. With it, a null
/// name turns accounting off, which is never on, and a file gives `EPERM`
/// still: no accounting records are written, so none is opened.
fn sys_acct(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    if c.process.credentials.may_account() && a[0] == 0 {
        ok(0)
    } else {
        err(Errno::EPERM)
    }
}

/// `time(t)`: the seconds of the real time clock as of the latest tick, as
/// Linux's `ktime_get_real_seconds` gives the timekeeper's `xtime_sec`
/// (`CLOCK_REALTIME_COARSE`'s), also at `t` if it is not null.
fn sys_time(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = read_clock(c, GuestClock::Coarse(ClockId::Realtime)).and_then(|now| {
        let seconds = now / 1_000_000_000;
        if a[0] != 0 {
            c.mem
                .write(GuestAddr(a[0]), &seconds.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
        }
        Ok(seconds)
    });
    match result {
        Ok(seconds) => ok(seconds),
        Err(e) => err(e),
    }
}
/// `clock_getres`: 1 ns for every clock, as Linux's high-resolution timers
/// give, except the coarse ones, which move by the host's tick
/// ([`scheduler_slice`]), and the CPU clocks Linux counts by ticks
/// (`CPUCLOCK_PROF`, `CPUCLOCK_VIRT`), a tick; a `CPUCLOCK_SCHED` one, as
/// `CLOCK_PROCESS_CPUTIME_ID` and `CLOCK_THREAD_CPUTIME_ID`, 1 ns.
/// A CPU clock of another task must name a process, or a thread of the
/// caller's ([`cpu_clock`]).
fn sys_clock_getres(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = guest_clock(c, a[0], false).and_then(|clock| {
        if a[1] == 0 {
            return Ok(());
        }
        // A CPU clock that counts by ticks (CPUCLOCK_PROF, CPUCLOCK_VIRT)
        // gives a tick, as Linux's `posix_cpu_clock_getres` does.
        let id = a[0] as u32 as i32;
        let resolution = if matches!(clock, GuestClock::Coarse(_)) {
            scheduler_slice(c.host).tick
        } else if id < 0 && id & 3 != CPUCLOCK_SCHED {
            crate::threads::TICK_NSEC
        } else {
            1
        };
        write_timespec(c.mem, a[1], resolution)
    });
    match result {
        Ok(()) => ok(0),
        Err(e) => err(e),
    }
}
/// A sleep on `clock` for the request at `req`, or, `absolute`, until it:
/// an absolute time on clock `id` is the caller's time namespace's
/// ([`crate::namespaces::host_time`]).
fn sleep(
    c: &mut Context<'_>,
    clock: SleepClock,
    (id, absolute): (i32, bool),
    req: u64,
    rem: u64,
) -> Outcome {
    let request = match read_timespec(c.mem, req) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let now = match sleep_clock_now(c, clock) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let deadline = if absolute {
        crate::namespaces::host_time(time_offsets(c), id, request)
    } else {
        now.saturating_add(request).min(i64::MAX as u64)
    };
    sleep_until(c, clock, absolute, deadline, rem, Some(now))
}

/// The time of the clock a sleep counts on; the process's CPU time takes
/// in the caller's first. Another task's CPU time is `ESRCH` once the task
/// has gone (a process once it is reaped, a thread once it has exited).
fn sleep_clock_now(c: &mut Context<'_>, clock: SleepClock) -> Result<u64, Errno> {
    match clock {
        SleepClock::Host(id) => c.host.clock(id),
        SleepClock::ProcessCpu => {
            crate::account_cpu(c.host, c.group, c.process, c.tid);
            Ok(c.group.process_cpu())
        }
        SleepClock::Process(task) if c.processes.refers(task) => {
            c.processes.process_cpu(task.id).ok_or(Errno(3))
        }
        SleepClock::Thread(task) if c.processes.refers(task) => {
            c.group.thread_cpu(task.id).ok_or(Errno(3))
        }
        SleepClock::Process(_) | SleepClock::Thread(_) => Err(Errno(3)),
    }
}

/// Sleeps on `clock` until `deadline`. A signal ends it with EINTR, writing
/// the time left to `rem` for a relative sleep; a stop then resumes it, as
/// Linux does: a relative sleep through `restart_syscall` with the same
/// deadline, an absolute one by running the call again.
///
/// On a CPU clock the threads whose time it counts account their CPU time
/// at each checkpoint while the sleep lasts, and the sleep looks at the
/// total every tick ([`scheduler_slice`]), as Linux's tick checks the timer
/// its `do_cpu_nanosleep` arms. A signal that comes once the deadline has
/// passed ends the sleep with 0, as Linux finds its timer fired. Another
/// task that goes leaves the sleep waiting until a signal, which ends it
/// as it ends any, but with the whole request as the time left: Linux's
/// `posix_cpu_timer_set` finds no task and gives back nothing, so
/// `do_cpu_nanosleep` copies out what it was asked. A restart then finds
/// no task (`EINVAL`), as `posix_cpu_nsleep_restart` does.
fn sleep_until(
    c: &mut Context<'_>,
    clock: SleepClock,
    absolute: bool,
    deadline: u64,
    rem: u64,
    mut start: Option<u64>,
) -> Outcome {
    let group = c.group;
    let target = match clock {
        SleepClock::Process(task) if c.processes.refers(task) => {
            c.processes.view(task.id).map(|view| view.group)
        }
        _ => None,
    };
    let _sleeping = match clock {
        SleepClock::ProcessCpu | SleepClock::Thread(_) => Some(group.cpu_sleep()),
        _ => None,
    };
    let _target_sleeping = target.as_deref().map(crate::ThreadGroup::cpu_sleep);
    let _until = group.sleeping(c.inbox);
    // A process signal sent after this count can set the wake the drain
    // below clears, even one the drain before the wait takes in: a later
    // count tells that wake from an interruption once the wait ends. The
    // drain's interruption ends the sleep before it waits.
    let mut notices = group.process_notices();
    let mut entry_interrupted = c.inbox.drain(c.process).interrupted;
    // `start` is the clock's time as the sleep began (none for a restart),
    // for the time left once its task has gone.
    loop {
        let timer_generation = c.group.timer_generation();
        // A task that has gone never reaches the deadline; one gone before
        // a restart is no clock at all.
        let clock_now = match sleep_clock_now(c, clock) {
            Ok(t) => t,
            Err(_) if clock.is_cpu() && start.is_some() => 0,
            Err(_) if clock.is_cpu() => return err(Errno::EINVAL),
            Err(e) => return err(e),
        };
        start.get_or_insert(clock_now);
        // Linux fires a CPU timer set to a time that has passed at once.
        if clock.is_cpu() && clock_now >= deadline {
            return ok(0);
        }
        let mono_now = match c.host.clock(ClockId::Monotonic) {
            Ok(t) => t,
            Err(e) => return err(e),
        };
        // Expiring the timers also takes in the process's signals, which
        // clears the wake the wait watches: a signal already taken in ends
        // the sleep before it starts, as Linux's do_nanosleep finds it
        // pending when it schedules.
        c.group.expire_timer(c.process, mono_now);
        let result = if entry_interrupted || ends_sleep(c.process) || c.group.status().is_some() {
            Ok(WaitOutcome::Interrupted)
        } else {
            match clock {
                SleepClock::Host(id) => {
                    let timer_deadline = signals::next_deadline(c.process)
                        .and_then(|d| clock_now.checked_add(d.saturating_sub(mono_now)));
                    let next = timer_deadline.map_or(deadline, |t| deadline.min(t));
                    crate::waits::until(c.host, id, next, c.cancellation)
                }
                SleepClock::ProcessCpu | SleepClock::Process(_) | SleepClock::Thread(_) => {
                    let tick = mono_now.saturating_add(scheduler_slice(c.host).tick);
                    let next = signals::next_deadline(c.process).map_or(tick, |t| tick.min(t));
                    // A wait the tick ends is complete, and the deadline is
                    // checked below.
                    crate::waits::until(c.host, ClockId::Monotonic, next, c.cancellation)
                }
            }
        };
        // A signal sent to the process wakes every thread; one that ends no
        // sleep (an ignored one) is no interruption, even when a drain
        // before the wait took it in.
        let counted = c.group.process_notices();
        let received = c.inbox.drain(c.process);
        let sent = c.group.drain_process(c.process) | (counted != notices);
        notices = counted;
        let interrupted = received.interrupted
            || std::mem::take(&mut entry_interrupted)
            || (!c.inbox.owns_wake(c.cancellation)
                && c.cancellation.load(std::sync::atomic::Ordering::SeqCst));
        if let Ok(now) = c.host.clock(ClockId::Monotonic) {
            c.group.expire_timer(c.process, now);
        }
        let pending = ends_sleep(c.process);
        match result {
            Ok(_)
                if !pending
                    && c.group.status().is_none()
                    && !interrupted
                    && (received.timer_changed
                        || c.group.timer_generation() != timer_generation) =>
            {
                continue;
            }
            Ok(WaitOutcome::Interrupted)
                if (received.signals || sent)
                    && !pending
                    && !interrupted
                    && c.group.status().is_none() =>
            {
                continue;
            }
            Ok(WaitOutcome::Complete) if !pending && !interrupted && c.group.status().is_none() => {
                // A CPU clock whose task has gone never gets there.
                let reached = match sleep_clock_now(c, clock) {
                    Ok(now) => now >= deadline,
                    Err(_) => !clock.is_cpu(),
                };
                if !reached {
                    continue;
                }
                return ok(0);
            }
            Ok(WaitOutcome::Complete) | Ok(WaitOutcome::Interrupted) => {
                let now = match sleep_clock_now(c, clock) {
                    Ok(now) => now,
                    // The task has gone: the whole request is left.
                    Err(_) if clock.is_cpu() => start.unwrap_or(deadline),
                    Err(_) => deadline,
                };
                if clock.is_cpu() && now >= deadline {
                    return ok(0);
                }
                if !absolute
                    && rem != 0
                    && let Err(e) = write_timespec(c.mem, rem, deadline.saturating_sub(now))
                {
                    return err(e);
                }
                if absolute {
                    // ERESTARTNOHAND: the same call, with the same deadline.
                    c.process.restart = Some(nr::CLOCK_NANOSLEEP);
                } else {
                    c.process.restart = Some(nr::RESTART_SYSCALL);
                    c.process.restart_block = Some(signals::RestartBlock::Sleep {
                        clock,
                        deadline,
                        rem,
                    });
                }
                return err(Errno(4));
            }
            Err(e) => return err(e),
        }
    }
}
/// Whether a signal pending for the thread ends a sleep: one it does not
/// block and does not ignore, by its action or by default.
fn ends_sleep(process: &ThreadState) -> bool {
    process.pending.iter().any(|s| {
        process.signal_mask & (1u64 << (s.number - 1)) == 0
            && !signals::ignores(
                process
                    .signal_actions
                    .get(&s.number)
                    .map_or(0, |a| a.handler),
                s.number,
                false,
            )
    })
}
/// Linux's `KTIME_MAX`, where its times stop.
const KTIME_MAX: u64 = i64::MAX as u64;
/// A `struct timeval` as nanoseconds: `EINVAL` where Linux's `timeval_valid`
/// refuses it, and `KTIME_MAX` for one past it, as `ktime_set` clamps.
fn read_timeval(sec: u64, usec: u64) -> Result<u64, Errno> {
    if (sec as i64) < 0 || usec >= 1_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(if sec >= KTIME_MAX / 1_000_000_000 {
        KTIME_MAX
    } else {
        sec * 1_000_000_000 + usec * 1000
    })
}
/// `ITIMER_REAL`, the interval timer of the process's real time.
const ITIMER_REAL: i32 = 0;
/// `ITIMER_VIRTUAL` and `ITIMER_PROF`, of its CPU time (user time, and user
/// and system time, which are the same here).
const ITIMER_VIRTUAL: i32 = 1;
const ITIMER_PROF: i32 = 2;

/// `struct itimerval` words for an interval and the time left, the
/// microseconds cut down as Linux's `put_itimerval` does.
fn itimerval(interval: u64, remaining: u64) -> [u64; 4] {
    [
        interval / 1_000_000_000,
        interval % 1_000_000_000 / 1000,
        remaining / 1_000_000_000,
        remaining % 1_000_000_000 / 1000,
    ]
}

/// A CPU-time interval timer's interval and time left as `struct
/// itimerval` words. The time left is taken as signed, as Linux's
/// `ns_to_timespec64` takes it: one set past `KTIME_MAX` shows negative
/// seconds, and nanoseconds since then.
fn cpu_itimerval(interval: u64, remaining: u64) -> [u64; 4] {
    let [interval_sec, interval_usec, ..] = itimerval(interval, 0);
    let remaining = remaining as i64;
    let (sec, nsec) = if remaining >= 0 {
        (remaining / 1_000_000_000, remaining % 1_000_000_000)
    } else {
        let before = -(remaining + 1);
        (
            -(before / 1_000_000_000) - 1,
            999_999_999 - before % 1_000_000_000,
        )
    };
    [
        interval_sec,
        interval_usec,
        sec as u64,
        (nsec / 1000) as u64,
    ]
}

/// The CPU-time interval timer `which` names, as of the caller's CPU time
/// now, replaced by `new` (a value and an interval) when there is one.
fn swap_cpu_timer(c: &mut Context<'_>, which: i32, new: Option<(u64, u64)>) -> [u64; 4] {
    crate::account_cpu(c.host, c.group, c.process, c.tid);
    let index = usize::from(which == ITIMER_PROF);
    let (interval, remaining) = c.group.swap_cpu_timer(index, new);
    cpu_itimerval(interval, remaining)
}

/// The process's interval timer as of now, once what is due has expired,
/// replaced by `new` when there is one; what it was, as the interval and the
/// time left (Linux's `itimer_get_remtime`).
fn swap_real_timer(c: &mut Context<'_>, new: Option<(u64, u64)>) -> Result<(u64, u64), Errno> {
    let now = c.host.clock(ClockId::Monotonic)?;
    let timer = new.map(|(interval, value)| {
        // A disarmed timer keeps no interval, and an expiry is no later
        // than KTIME_MAX, as Linux's `ktime_add_safe` makes it.
        match value {
            0 => signals::RealTimer::default(),
            value => signals::RealTimer {
                deadline: Some(now.saturating_add(value).min(KTIME_MAX)),
                interval,
            },
        }
    });
    let old = c.group.swap_timer(c.process, now, timer);
    Ok((
        old.interval,
        // An armed timer whose time is up has 1 µs left, as Linux's
        // `itimer_get_remtime`; less than 1 µs left is cut down to 0 later.
        old.deadline
            .map_or(0, |deadline| match deadline.saturating_sub(now) {
                0 => 1000,
                left => left,
            }),
    ))
}

/// `getitimer(which, value)`, as Linux's: `EINVAL` for a timer that is none
/// of the three, then `EFAULT` for `value`.
fn sys_getitimer(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let words = match a[0] as i32 {
            ITIMER_REAL => {
                let (interval, remaining) = swap_real_timer(c, None)?;
                itimerval(interval, remaining)
            }
            which @ (ITIMER_VIRTUAL | ITIMER_PROF) => swap_cpu_timer(c, which, None),
            _ => return Err(Errno::EINVAL),
        };
        write_words(c.mem, a[1], &words)?;
        Ok(0)
    })())
}

/// `setitimer(which, new, old)`, in Linux's order: read the new value
/// (`EFAULT`; none disarms), check its times, then the timer (`EINVAL`),
/// set it, and only then write the old value out (`EFAULT`, the timer being
/// set already).
fn sys_setitimer(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let words = if a[1] == 0 {
            [0; 4]
        } else {
            read_words::<4>(c.mem, a[1])?
        };
        let interval = read_timeval(words[0], words[1])?;
        let value = read_timeval(words[2], words[3])?;
        let old = match a[0] as i32 {
            ITIMER_REAL => {
                let (old_interval, remaining) = swap_real_timer(c, Some((interval, value)))?;
                itimerval(old_interval, remaining)
            }
            which @ (ITIMER_VIRTUAL | ITIMER_PROF) => {
                swap_cpu_timer(c, which, Some((value, interval)))
            }
            _ => return Err(Errno::EINVAL),
        };
        if a[2] != 0 {
            write_words(c.mem, a[2], &old)?;
        }
        Ok(0)
    })())
}

/// `alarm(seconds)`: Linux's `alarm_setitimer`, which sets the real-time
/// timer to `seconds` with no interval (0 disarms it) and returns the
/// seconds that were left, rounded to the nearest and at least 1 while the
/// timer was armed.
fn sys_alarm(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let seconds = a[0] as u32;
        let (_, remaining) = swap_real_timer(c, Some((0, u64::from(seconds) * 1_000_000_000)))?;
        let (whole, nanos) = (remaining / 1_000_000_000, remaining % 1_000_000_000);
        Ok(if (whole == 0 && nanos != 0) || nanos >= 500_000_000 {
            whole + 1
        } else {
            whole
        })
    })())
}
const SIGEV_SIGNAL: u32 = 0;
const SIGEV_NONE: u32 = 1;
const SIGEV_THREAD: u32 = 2;
const SIGEV_THREAD_ID: u32 = 4;
const TIMER_ABSTIME: u64 = 1;

pub(crate) fn outcome(result: Result<u64, Errno>) -> Outcome {
    Outcome::Return(result.unwrap_or_else(Errno::to_syscall_return))
}

/// The clock of a `timer_create` timer: those of [`timer_clock`], and the
/// CPU-time clocks of the calling process and of its threads, by number
/// too ([`cpu_clock`], Linux's `posix_cpu_timer_create`). A dynamic clock
/// has no timers (`EOPNOTSUPP`). A timer on another process's CPU time is
/// expired by that process's checkpoints
/// ([`crate::ThreadGroup::watch_cpu`]).
fn posix_timer_clock(c: &Context<'_>, id: u64) -> Result<crate::timers::TimerClock, Errno> {
    use crate::timers::TimerClock;
    match id as u32 as i32 {
        2 => Ok(TimerClock::Process),
        3 => Ok(TimerClock::Thread(c.tid)),
        // A dynamic clock has no timers (`EOPNOTSUPP`).
        id if id < 0 && id & 7 == 3 => Err(Errno::EOPNOTSUPP),
        id if id < 0 => match cpu_clock(c, id, false)? {
            GuestClock::ProcessCpu => Ok(TimerClock::Process),
            GuestClock::ThreadCpu => Ok(TimerClock::Thread(c.tid)),
            GuestClock::OtherThreadCpu(tid) => Ok(TimerClock::Thread(tid)),
            // cpu_clock found the process by this number.
            GuestClock::OtherProcessCpu(_) => c
                .pid_space()
                .task(!(id >> 3) as u32)
                .map(|pid| TimerClock::OtherProcess(c.processes.task_ref(pid)))
                .ok_or(Errno::EINVAL),
            _ => Err(Errno::EINVAL),
        },
        _ => timer_clock(id, Errno::EINVAL).map(|clock| match clock {
            ClockId::Realtime => TimerClock::Realtime,
            ClockId::Monotonic => TimerClock::Monotonic,
            ClockId::Boottime => TimerClock::Boottime,
        }),
    }
}

/// `timer_create(clock, sevp, timerid)`, on the clocks
/// [`posix_timer_clock`] gives, notified by a signal to the
/// process or (SIGEV_THREAD_ID) to one of its threads, or not at all. The
/// kernel treats SIGEV_THREAD, which the C library implements itself, as
/// SIGEV_SIGNAL. Linux copies the whole 64-byte struct sigevent before it
/// looks at the clock.
fn sys_timer_create(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        if a[1] != 0 {
            c.copy_checked(a[1], 64, false)?;
        }
        // The task of another task's CPU clock is looked for by the
        // clock's own check (`posix_cpu_timer_create`), after the ID is
        // out; every other clock is known or not first.
        let id_value = a[0] as u32 as i32;
        let clock = match posix_timer_clock(c, a[0]) {
            Err(e) if !(id_value < 0 && id_value & 7 != 3) => return Err(e),
            clock => clock,
        };
        // What `/proc/<pid>/timers` shows: the signal and notification as
        // given (SIGALRM and SIGEV_SIGNAL without a sigevent), and the clock,
        // which Linux's timer_create keeps as given but for
        // CLOCK_PROCESS_CPUTIME_ID and CLOCK_THREAD_CPUTIME_ID: those become
        // the calling process's and thread's own CPU clocks (CPUCLOCK_SCHED
        // with PID 0), -6 and -2.
        let mut shown = crate::timers::Shown {
            signal: 14,
            notify: SIGEV_SIGNAL,
            clock: match id_value {
                2 => -6,
                3 => -2,
                clock => clock,
            },
        };
        // It counts as a queued signal from here on, even one that sends
        // none, and one that proves bad below.
        let task = c.processes.counted(c.process);
        let share = match task {
            Some(task) => c.group.count_timer(&task)?,
            None => crate::sigpending::Share::Unasked,
        };
        // With PR_TIMER_CREATE_RESTORE_IDS, the ID the caller wrote where
        // the ID goes, read once the clock is known.
        let requested = if c
            .group
            .with_timers(c.process, |timers| timers.restore_ids())
        {
            let mut bytes = [0; 4];
            c.mem
                .read(GuestAddr(a[2]), &mut bytes)
                .map_err(|_| Errno::EFAULT)?;
            Some(i32::try_from(u32::from_le_bytes(bytes)).map_err(|_| Errno::EINVAL)?)
        } else {
            None
        };
        // The sigevent was checked readable in whole at the start
        // (`copy_checked`, Linux's copy in the system call before
        // `do_timer_create`); whether it is good is known only once the
        // timer has its ID, which a bad one uses up.
        let event = if a[1] == 0 {
            Ok((Some(14), None, None)) // SIGALRM, with the timer ID as its value
        } else {
            let [value, word, tid] = read_words::<3>(c.mem, a[1])?;
            let (number, notify) = (word as u32 as i32, (word >> 32) as u32);
            (shown.signal, shown.notify) = (number, notify);
            // good_sigevent: the thread must be in this thread group, then the
            // signal must be valid.
            (notify == SIGEV_THREAD_ID)
                .then(|| u32::try_from(tid as u32 as i32).ok())
                .map(|number| {
                    // `find_vpid`: as the caller's PID namespace numbers it.
                    number
                        .and_then(|number| c.pid_space().task(number))
                        .filter(|&tid| c.group.has_member(tid))
                        .ok_or(Errno::EINVAL)
                })
                .transpose()
                .and_then(|thread| match notify {
                    SIGEV_SIGNAL | SIGEV_THREAD | SIGEV_THREAD_ID if (1..=64).contains(&number) => {
                        Ok((Some(number), Some(value), thread))
                    }
                    SIGEV_NONE => Ok((None, Some(value), None)),
                    _ => Err(Errno::EINVAL),
                })
        };
        let (signal, value, thread) = event.unwrap_or_default();
        let id = c.group.with_timers(c.process, |timers| {
            timers.add(
                crate::timers::PosixTimer {
                    clock: clock.unwrap_or_default(),
                    signal,
                    thread: thread.map(|tid| c.processes.task_ref(tid)),
                    shown,
                    ..Default::default()
                },
                requested,
                share,
            )
        })?;
        if let Err(e) = event {
            c.group.with_timers(c.process, |timers| timers.delete(id))?;
            return Err(e);
        }
        c.group.with_timers(c.process, |timers| {
            if let Ok(timer) = timers.get_mut(id) {
                timer.value = value.unwrap_or(id as u32 as u64);
            }
        });
        // The ID is written out before the clock's own check, and a timer
        // that fails either has used its ID up, as Linux's
        // `do_timer_create` has.
        let created = copy_whole(c.mem, a[2], &id.to_le_bytes()).and_then(|()| {
            if is_alarm(a[0]) {
                may_use_alarm(c)
            } else {
                clock.map(|_| ())
            }
        });
        if let Err(e) = created {
            c.group.with_timers(c.process, |timers| timers.delete(id))?;
            return Err(e);
        }
        Ok(0)
    })())
}

/// `struct timespec` as nanoseconds, rejecting what Linux rejects.
pub(crate) fn timespec_ns(seconds: u64, nanos: u64) -> Result<u64, Errno> {
    if (seconds as i64) < 0 || nanos >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(nanos))
        .ok_or(Errno::EINVAL)
}

/// `struct itimerspec` words for an interval and the time left.
fn itimerspec(interval: u64, remaining: u64) -> [u64; 4] {
    [
        interval / 1_000_000_000,
        interval % 1_000_000_000,
        remaining / 1_000_000_000,
        remaining % 1_000_000_000,
    ]
}

/// What `timer_gettime` reports: the interval and the time to the next expiry.
fn timer_state(timer: &mut crate::timers::PosixTimer, now: u64) -> [u64; 4] {
    // A `SIGEV_NONE` timer kept on the realtime clock, which nothing
    // expires, is moved on by its interval as it is read, and once a
    // one-shot one has come it shows none left, as Linux's
    // `common_timer_get` does; one that sends a signal shows 1 ns while its
    // signal is to come.
    if timer.wall
        && timer.signal.is_none()
        && let Some(expires) = timer.deadline.filter(|&d| now >= d)
    {
        if timer.interval == 0 {
            return itimerspec(0, 0);
        }
        let n = (now - expires) / timer.interval + 1;
        timer.deadline = n
            .checked_mul(timer.interval)
            .and_then(|delta| expires.checked_add(delta));
    }
    let remaining = timer.deadline.map_or(0, |d| d.saturating_sub(now).max(1));
    itimerspec(timer.interval, remaining)
}

/// A CPU-time timer's interval and time left at `now`, as Linux's
/// `__posix_cpu_timer_get`: an expiry that has come shows 1 ns left while
/// its signal is to come, and none for `SIGEV_NONE`, whose interval timer,
/// never armed, is moved on past `now` here instead (`bump_cpu_timer`).
fn cpu_timer_left(timer: &mut crate::timers::PosixTimer, now: u64) -> u64 {
    let Some(expires) = timer.deadline else {
        return 0;
    };
    let expires = match timer.interval {
        interval if interval != 0 && timer.signal.is_none() && now >= expires => {
            let n = (now - expires) / interval + 1;
            let next = n
                .checked_mul(interval)
                .and_then(|delta| expires.checked_add(delta))
                .unwrap_or(u64::MAX);
            timer.deadline = Some(next);
            next
        }
        _ => expires,
    };
    if now < expires {
        expires - now
    } else {
        u64::from(timer.signal.is_some())
    }
}

/// `struct timespec` as Linux's `timespec64_to_ktime` takes it to
/// nanoseconds, clamped to `KTIME_MAX`.
fn timespec_ktime(seconds: u64, nanos: u64) -> Result<u64, Errno> {
    const KTIME_SEC_MAX: u64 = i64::MAX as u64 / 1_000_000_000;
    if (seconds as i64) < 0 || nanos >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(if seconds >= KTIME_SEC_MAX {
        i64::MAX as u64
    } else {
        seconds * 1_000_000_000 + nanos
    })
}

fn timer_id(value: u64) -> i32 {
    value as u32 as i32
}

/// The time of a POSIX timer's clock ([`crate::ThreadGroup::timer_clock_now`]),
/// another process's CPU time too: `ESRCH` once that process is reaped, as
/// Linux's `timer_lock_sighand` finds no task.
fn timer_clock_now(
    c: &Context<'_>,
    clock: crate::timers::TimerClock,
    mono: u64,
) -> Result<u64, Errno> {
    match clock {
        crate::timers::TimerClock::OtherProcess(task) => c
            .processes
            .refers(task)
            .then(|| c.processes.view(task.id))
            .flatten()
            .map(|view| view.group.process_cpu())
            .ok_or(Errno(3)),
        clock => c.group.timer_clock_now(clock, mono),
    }
}
/// The clock of timer `id`, which a CPU-time timer's time is sampled on
/// before the timers are locked.
fn timer_clock_of(c: &Context<'_>, id: i32) -> Result<crate::timers::TimerClock, Errno> {
    c.group
        .timers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(id)
        .map(|timer| timer.clock)
}

/// `timer_settime` on a CPU-time clock, as Linux's `posix_cpu_timer_set`:
/// the value is taken in the clock's time, relative to `now` unless
/// TIMER_ABSTIME is given, and the old value is what
/// `__posix_cpu_timer_get` gives, with the interval the timer had. An
/// expiry that has already come sends the signal at the next checkpoint.
fn set_cpu_timer(
    timer: &mut crate::timers::PosixTimer,
    flags: u64,
    [i_sec, i_nsec, v_sec, v_nsec]: [u64; 4],
    now: u64,
) -> Result<[u64; 4], Errno> {
    let (interval, value) = (
        timespec_ktime(i_sec, i_nsec)?,
        timespec_ktime(v_sec, v_nsec)?,
    );
    let old = itimerspec(timer.interval, cpu_timer_left(timer, now));
    timer.deadline = (value != 0).then(|| {
        if flags & TIMER_ABSTIME != 0 {
            value
        } else {
            value.saturating_add(now)
        }
    });
    timer.interval = if value == 0 { 0 } else { interval };
    timer.overrun = 0;
    timer.aside = None;
    timer.seq = timer.seq.wrapping_add(1);
    Ok(old)
}

/// `timer_settime(id, flags, new, old)`, in Linux's order: read and check the
/// new value, find the timer, set it, then write the old value out. As
/// Linux's `common_timer_set`, it looks at no flag but `TIMER_ABSTIME`, takes
/// the value and the interval up to `KTIME_MAX`, and a relative expiry past
/// it stops there (`ktime_add_safe`). A relative `CLOCK_REALTIME` timer's
/// expiry is kept on the monotonic clock, as Linux's `__hrtimer_setup`
/// keeps every relative realtime hrtimer; an absolute one on a
/// realtime-family clock, and a relative one on `CLOCK_REALTIME_ALARM` or
/// `CLOCK_TAI`, on the realtime clock, which a set moves them with; and a
/// boot-time clock's on the boot-time clock. An absolute expiry is on the
/// caller's time namespace's clock.
fn sys_timer_settime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        if a[2] == 0 {
            return Err(Errno::EINVAL);
        }
        let new = read_words::<4>(c.mem, a[2])?;
        let [i_sec, i_nsec, v_sec, v_nsec] = new;
        let interval = timespec_ktime(i_sec, i_nsec)?;
        let value = timespec_ktime(v_sec, v_nsec)?;
        let mono = c.host.clock(ClockId::Monotonic)?;
        let real = c.host.clock(ClockId::Realtime)?;
        let boot = c.host.clock(ClockId::Boottime)?;
        let clock = timer_clock_of(c, timer_id(a[0]))?;
        if clock.is_cpu() {
            crate::account_cpu(c.host, c.group, c.process, c.tid);
            let now = timer_clock_now(c, clock, mono)?;
            let old = c.group.with_timers(c.process, |timers| {
                set_cpu_timer(timers.get_mut(timer_id(a[0]))?, a[1], new, now)
            })?;
            // Another process's checkpoints expire a timer on its CPU time.
            if let crate::timers::TimerClock::OtherProcess(task) = clock
                && value != 0
                && c.processes.refers(task)
                && let (Some(target), Some(own)) =
                    (c.processes.view(task.id), c.processes.view(c.process.pid))
            {
                target.group.watch_cpu(task, &own.group);
            }
            if a[3] != 0 {
                write_words(c.mem, a[3], &old)?;
            }
            return Ok(0);
        }
        let offsets = time_offsets(c);
        c.group.note_suspended(mono, boot);
        let base_of = |clock| match clock {
            crate::timers::TimerClock::Boottime => boot,
            _ => mono,
        };
        let mut wall = false;
        let old = c.group.with_timers(c.process, |timers| {
            let timer = timers.get_mut(timer_id(a[0]))?;
            let old = timer_state(
                timer,
                if timer.wall {
                    real
                } else {
                    base_of(timer.clock)
                },
            );
            timer.wall = timer.clock == crate::timers::TimerClock::Realtime
                && (a[1] & TIMER_ABSTIME != 0 || timer.shown.clock != 0);
            // The clock the deadline is kept on, and the one an absolute
            // expiry is given on.
            let (base, now) = match timer.clock {
                _ if timer.wall => (real, real),
                crate::timers::TimerClock::Realtime => (mono, real),
                clock => (base_of(clock), base_of(clock)),
            };
            timer.deadline = (value != 0).then(|| {
                let delay = if a[1] & TIMER_ABSTIME != 0 {
                    crate::namespaces::host_time(offsets, timer.shown.clock, value)
                        .saturating_sub(now)
                } else {
                    value.min((i64::MAX as u64).saturating_sub(base))
                };
                base.saturating_add(delay)
            });
            timer.interval = if value == 0 { 0 } else { interval };
            timer.overrun = 0;
            // A signal kept aside from before is not sent any more, and one
            // still pending is dropped as it is taken, as Linux's delivery
            // drops one of an earlier setting.
            timer.aside = None;
            timer.seq = timer.seq.wrapping_add(1);
            wall = timer.wall && value != 0 && timer.signal.is_some();
            Ok::<_, Errno>(old)
        })?;
        if let Some(view) = c.processes.view(c.process.pid) {
            if clock == crate::timers::TimerClock::Boottime && value != 0 {
                view.group.watch_clocks(c.shared_host);
            }
            if wall {
                view.group.arm_wall(c.shared_host, (mono, real));
            }
        }
        if a[3] != 0 {
            write_words(c.mem, a[3], &old)?;
        }
        Ok(0)
    })())
}

fn sys_timer_gettime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let mono = c.host.clock(ClockId::Monotonic)?;
        let clock = timer_clock_of(c, timer_id(a[0]))?;
        // A CPU-time timer shows nothing once it is disarmed, or once the
        // thread whose clock it is has gone (Linux's `posix_cpu_timer_get`).
        let now = if clock.is_cpu() {
            crate::account_cpu(c.host, c.group, c.process, c.tid);
            timer_clock_now(c, clock, mono).ok()
        } else if clock == crate::timers::TimerClock::Boottime {
            let boot = c.host.clock(ClockId::Boottime)?;
            c.group.note_suspended(mono, boot);
            Some(boot)
        } else {
            Some(mono)
        };
        // A timer kept on the realtime clock counts its time left on it.
        let real = match clock {
            crate::timers::TimerClock::Realtime => c.host.clock(ClockId::Realtime)?,
            _ => 0,
        };
        let state = c.group.with_timers(c.process, |timers| {
            timers.get_mut(timer_id(a[0])).map(|t| match now {
                Some(_) if t.wall => timer_state(t, real),
                Some(now) if !clock.is_cpu() => timer_state(t, now),
                Some(now) if t.deadline.is_some() => {
                    let left = cpu_timer_left(t, now);
                    itimerspec(t.interval, left)
                }
                _ => [0; 4],
            })
        })?;
        write_words(c.mem, a[1], &state)?;
        Ok(0)
    })())
}

fn sys_timer_getoverrun(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(c.group.with_timers(c.process, |timers| {
        timers
            .get_mut(timer_id(a[0]))
            .map(|t| t.overrun as u32 as u64)
    }))
}

fn sys_timer_delete(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(
        c.group
            .with_timers(c.process, |timers| timers.delete(timer_id(a[0])))
            .map(|()| 0),
    )
}

/// `pause()`: waits until a signal is delivered, then gives EINTR (once the
/// handler has run). Ignored and blocked signals do not end it.
fn sys_pause(c: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    outcome(wait_for_signal(c))
}

/// `rt_sigsuspend(mask, sigsetsize)`: waits as `pause` with `mask` in place of
/// the signal mask (SIGKILL and SIGSTOP stay unblocked). The original mask
/// comes back after the handler, which runs with `mask`, as on Linux.
fn sys_rt_sigsuspend(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        if a[1] != SIGSET_SIZE {
            return Err(Errno::EINVAL);
        }
        let mask = c.mem.read_u64(GuestAddr(a[0])).map_err(|_| Errno::EFAULT)?;
        let old_mask = c.process.signal_mask;
        c.process.signal_mask = mask & !unblockable();
        // Sends from now see the mask (`set_current_blocked`).
        c.group.settle_mask(c.process);
        c.process.wait_own_mask = Some((c.process.signal_mask, old_mask));
        let result = wait_for_signal(c);
        // The checkpoint installs the signal's frame (saving the original
        // mask) and then restores it, also when no handler runs.
        c.process.wait_restore_mask = Some(old_mask);
        result
    })())
}

/// Waits until a signal can be delivered, the process exits, or the wait is
/// cancelled; the result is always EINTR.
pub(crate) fn wait_for_signal(c: &mut Context<'_>) -> Result<u64, Errno> {
    loop {
        let ticket = c.files.readiness.token.value();
        crate::events::wait(c, ticket, None)?;
    }
}

/// The signals a thread waits for while it lives, which it does not block
/// meanwhile (`real_blocked`); then it looks again (`recalc_sigpending`).
struct Waited(Option<std::sync::Arc<crate::targets::Tif>>);
impl Waited {
    fn new(process: &ThreadState, set: u64) -> Self {
        let tif = process.seat.tif().cloned();
        if let Some(tif) = &tif {
            tif.wait_for(set);
        }
        Self(tif)
    }
}
impl Drop for Waited {
    fn drop(&mut self) {
        if let Some(tif) = &self.0 {
            tif.wait_for(0);
            tif.set_look();
        }
    }
}

/// `rt_sigtimedwait(set, info, timeout, sigsetsize)`: takes the lowest
/// pending signal in `set`, blocked or not, and returns its number; EAGAIN
/// once `timeout` passes, EINTR when another signal can be delivered.
fn sys_rt_sigtimedwait(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        if a[3] != 8 {
            return Err(Errno::EINVAL);
        }
        // SIGKILL and SIGSTOP cannot be waited for.
        let set = c.mem.read_u64(GuestAddr(a[0])).map_err(|_| Errno::EFAULT)? & !(1 << 8 | 1 << 18);
        let timeout = if a[2] == 0 {
            None
        } else {
            let [seconds, nanos] = read_words::<2>(c.mem, a[2])?;
            Some(timespec_ns(seconds, nanos)?)
        };
        let start = c.host.clock(ClockId::Monotonic)?;
        let deadline = timeout.map(|t| start.saturating_add(t));
        // Those it waits for it blocks no more, and it looks at the process's
        // once, then as one of them chooses it.
        let _waited = Waited::new(c.process, set);
        let mut looks = true;
        c.process.looked = false;
        loop {
            let now = c.host.clock(ClockId::Monotonic)?;
            c.group.expire_due(now);
            looks |= c.process.seat.looks();
            c.group.drain_process(c.process);
            c.group.expire_timer(c.process, now);
            // After the timers, so a SIGEV_THREAD_ID signal to this thread is seen.
            c.inbox.drain(c.process);
            // A drain that took the look took in only what the mask lets
            // through: one of the set it chose this thread for is left here.
            looks |= std::mem::take(&mut c.process.looked);
            // The thread's own queue first, then the process's shared one.
            let found = c.group.take_own(c.process, set).or_else(|| {
                std::mem::take(&mut looks)
                    .then(|| c.group.take_process_signal(set))
                    .flatten()
            });
            if let Some(signal) = found {
                if a[1] != 0 {
                    // copy_siginfo_to_user: one copy_to_user, then the
                    // expansion cleared, up to the page that faults.
                    copy_whole(c.mem, a[1], &signals::siginfo(c.process, &signal))?;
                }
                return Ok(signal.number as u64);
            }
            if c.group.status().is_some()
                || signals::next_pending(c.process, true).is_some()
                || (!c.inbox.owns_wake(c.cancellation)
                    && c.cancellation.load(std::sync::atomic::Ordering::SeqCst))
            {
                return Err(Errno(4)); // EINTR
            }
            if deadline.is_some_and(|d| now >= d) {
                return Err(Errno::EAGAIN);
            }
            let end = deadline
                .unwrap_or(u64::MAX)
                .min(now.saturating_add(10_000_000))
                .min(signals::next_deadline(c.process).unwrap_or(u64::MAX));
            crate::waits::until(&*c.host, ClockId::Monotonic, end, c.cancellation)?;
        }
    })())
}

fn sys_nanosleep(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    sleep(
        c,
        SleepClock::Host(ClockId::Monotonic),
        (1, false),
        a[0],
        a[1],
    )
}
/// A sleep on a CPU clock named by a negative ID, as Linux's
/// `posix_cpu_nsleep` checks it: the request is read first, then the
/// caller's own thread's clock is refused (`EINVAL`), then the clock's
/// task is looked for ([`cpu_clock`], `EINVAL`). Then it sleeps until that
/// clock reaches its time, as `CLOCK_PROCESS_CPUTIME_ID` does
/// ([`sleep_until`]): on the caller's process's clock, another process's,
/// or another thread's of its process.
fn cpu_sleep(c: &mut Context<'_>, id: i32, a: [u64; 6]) -> Outcome {
    if let Err(e) = read_timespec(c.mem, a[2]) {
        return err(e);
    }
    let clock = match cpu_clock(c, id, false) {
        Ok(GuestClock::ProcessCpu) => SleepClock::ProcessCpu,
        Ok(GuestClock::OtherThreadCpu(tid)) => SleepClock::Thread(c.processes.task_ref(tid)),
        // cpu_clock found the process by this number.
        Ok(GuestClock::OtherProcessCpu(_)) => match c.pid_space().task(!(id >> 3) as u32) {
            Some(pid) => SleepClock::Process(c.processes.task_ref(pid)),
            None => return err(Errno::EINVAL),
        },
        _ => return err(Errno::EINVAL),
    };
    sleep(c, clock, (a[0] as u32 as i32, a[1] & 1 != 0), a[2], a[3])
}
/// `clock_nanosleep(clock, flags, request, remain)`: on the clocks
/// [`timer_clock`] gives, looking at no flag but `TIMER_ABSTIME` (an alarm
/// clock refuses the others), on the process's CPU clock, and on the CPU
/// clocks of tasks by number ([`cpu_sleep`]). A dynamic clock cannot sleep
/// (`EOPNOTSUPP`), and neither can `CLOCK_THREAD_CPUTIME_ID`.
fn sys_clock_nanosleep(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    // A dynamic clock cannot sleep (`EOPNOTSUPP`).
    let id_value = a[0] as u32 as i32;
    if id_value < 0 && id_value & 7 == 3 {
        return err(Errno::EOPNOTSUPP);
    }
    if id_value < 0 {
        return cpu_sleep(c, id_value, a);
    }
    let clock = match id_value {
        2 => SleepClock::ProcessCpu,
        // A relative sleep on CLOCK_REALTIME runs on the monotonic clock,
        // which a set of the realtime clock does not move, as Linux's
        // `__hrtimer_setup` turns every relative realtime hrtimer into a
        // monotonic one; CLOCK_REALTIME_ALARM and CLOCK_TAI keep theirs.
        0 if a[1] & 1 == 0 => SleepClock::Host(ClockId::Monotonic),
        id => match timer_clock(u64::from(id as u32), Errno::EOPNOTSUPP) {
            Ok(id) => SleepClock::Host(id),
            Err(e) => return err(e),
        },
    };
    // An alarm clock reads the request first, as the system call does,
    // then refuses any flag but TIMER_ABSTIME (`alarm_timer_nsleep`).
    if is_alarm(a[0]) {
        let checked = read_timespec(c.mem, a[2]).and_then(|_| {
            if a[1] as u32 & !1 != 0 {
                return Err(Errno::EINVAL);
            }
            may_use_alarm(c)
        });
        if let Err(e) = checked {
            return err(e);
        }
    }
    sleep(c, clock, (a[0] as u32 as i32, a[1] & 1 != 0), a[2], a[3])
}
fn sys_rt_sigreturn(c: &mut Context<'_>, _a: [u64; 6]) -> Outcome {
    match signals::restore(c.process, c.cpu, c.mem) {
        Ok(None) => Outcome::Restored,
        Ok(Some(fault)) => Outcome::RestoredFault(fault),
        Err(()) => Outcome::BadFrame,
    }
}
/// Writes `bytes` to `at` as Linux's `copy_to_user` copies them: a page at
/// a time, up to the first page that cannot be written, giving how many
/// bytes it wrote. Each page's part is written whole or not at all.
pub(crate) fn copy_out(mem: &AddressSpace, at: u64, bytes: &[u8]) -> usize {
    const PAGE: u64 = 4096;
    let mut done = 0;
    while done < bytes.len() {
        let Some(here) = at.checked_add(done as u64) else {
            break;
        };
        let step = ((PAGE - here % PAGE) as usize).min(bytes.len() - done);
        if mem
            .write(GuestAddr(here), &bytes[done..done + step])
            .is_err()
        {
            break;
        }
        done += step;
    }
    done
}

impl Context<'_> {
    /// [`copy_out`] to the caller's memory.
    pub(crate) fn copy_out(&self, at: u64, bytes: &[u8]) -> usize {
        copy_out(self.mem, at, bytes)
    }
    /// The PID namespace of the calling thread, which numbers the tasks it
    /// names and sees.
    pub(crate) fn pid_space(&self) -> std::sync::Arc<crate::namespaces::Namespace> {
        self.group.namespaces(self.tid).pid.clone()
    }
    /// The network the caller's sockets are made in: its network
    /// namespace's own, or for the first one the session's, if it has one.
    pub(crate) fn network(&self) -> Option<std::sync::Arc<crate::inet::Network>> {
        let namespaces = self.group.namespaces(self.tid);
        namespaces
            .net
            .sockets
            .network
            .get()
            .cloned()
            .or_else(|| self.files.network.clone())
    }
    /// The names a unix socket the caller makes binds abstract names among:
    /// its network namespace's, for the first one the session's. A socket
    /// file is found by its inode in every namespace, as in Linux.
    pub(crate) fn unix_names(&self) -> std::sync::Arc<crate::unix::Names> {
        let namespaces = self.group.namespaces(self.tid);
        let sockets = &namespaces.net.sockets;
        if sockets.network.get().is_none() {
            return std::sync::Arc::clone(&self.files.unix);
        }
        std::sync::Arc::clone(
            sockets
                .unix
                .get_or_init(|| std::sync::Arc::new(self.files.unix.nested())),
        )
    }
    /// The task the caller names by `number`, or nobody.
    pub(crate) fn named(&self, number: u32) -> u32 {
        self.pid_space()
            .task(number)
            .unwrap_or(crate::processes::NOBODY)
    }
}
/// `getpid`, and `gettid` of a process's only thread, as the caller's PID
/// namespace numbers it.
fn sys_getpid(c: &mut Context<'_>, _a: [u64; 6]) -> Outcome {
    ok(u64::from(c.pid_space().number(c.process.pid)))
}
fn send_signal(c: &mut Context<'_>, target: u64, signal: signals::PendingSignal) -> Outcome {
    let number = signal.number;
    if !(0..=64).contains(&number) {
        return err(Errno::EINVAL);
    }
    let own = c.pid_space().number(c.process.pid);
    if target != u64::from(own) {
        return err(Errno(3));
    }
    // The init of a nested PID namespace drops what it has no handler for.
    if number == 0
        || c.group
            .drops_as_init(number, false, crate::targets::Sent::Thread(c.tid))
    {
        return ok(0);
    }
    let signal = signals::PendingSignal {
        sender: Some(own),
        ..signal
    };
    signals::queue(c.process, signal);
    ok(0)
}
fn sys_tkill(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    send_signal(
        c,
        a[0],
        signals::PendingSignal::thread(i32::try_from(a[1]).unwrap_or(-1), -6),
    )
}
fn sys_tgkill(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    if a[0] != u64::from(c.pid_space().number(c.process.pid)) {
        return err(Errno(3));
    }
    send_signal(
        c,
        a[1],
        signals::PendingSignal::thread(i32::try_from(a[2]).unwrap_or(-1), -6),
    )
}

/// Linux caps one read/write at this many bytes.
const MAX_RW_COUNT: u64 = 0x7fff_f000;
pub(crate) const WRITE_CHUNK: usize = 64 * 1024;

fn sys_write(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    if !c.files.uses_original_stdio(a[0]) {
        return crate::files::dispatch(c, a);
    }
    let outcome = write_stdio(c, a);
    // Counted as any write is ([`crate::files::dispatch`]).
    if let Outcome::Return(ret) = outcome {
        crate::io_accounting::account(c, 1, a, ret);
    }
    outcome
}
/// `write` to the host's stdout or stderr. With no reader left there, it
/// raises `SIGPIPE`, and is `EPIPE` unless a part was written first, as a
/// write to a pipe.
fn write_stdio(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (fd, buf, count) = (a[0], a[1], a[2].min(MAX_RW_COUNT));
    // Only stdout and stderr are connected in the core emulator.
    let write: fn(&dyn Host, &[u8]) -> Result<usize, Errno> = match fd {
        1 => |h, b| h.write_stdout(b),
        2 => |h, b| h.write_stderr(b),
        _ => return err(Errno::EBADF),
    };
    let shared = c.files.shared_description(fd);
    // The one file throughout, whatever another thread makes of `fd` while
    // this waits.
    let file = match c.files.descriptor(fd) {
        Ok(d) => d.file,
        Err(e) => return err(e),
    };
    // A regular file behind the stream keeps its position whole through
    // the write's pieces, as [`crate::files::dispatch`] does for other files.
    let _position = shared
        .as_deref()
        .and_then(|file| file.position_lock())
        .map(|lock| {
            lock.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
    // The whole range, before the count is cut, and the position, as for any
    // other file.
    if let Err(e) = crate::files::verified_write(c, &file, buf, a[2]) {
        return err(e);
    }
    // With O_NONBLOCK, no room on the host is EAGAIN (an empty write still
    // writes nothing, as Linux's pipe_write).
    if count > 0
        && crate::files::standard(&file).is_some_and(crate::files::StandardFile::would_block)
    {
        return err(Errno::EAGAIN);
    }
    let mut done: u64 = 0;
    let mut chunk = vec![0u8; WRITE_CHUNK.min(usize::try_from(count).unwrap_or(WRITE_CHUNK))];
    while done < count {
        let n = (count - done).min(chunk.len() as u64);
        let n = usize::try_from(n).unwrap_or(0);
        let addr = GuestAddr(buf.wrapping_add(done));
        if c.mem.read(addr, &mut chunk[..n]).is_err() {
            if done > 0 {
                return ok(done);
            }
            let asked = crate::files::unsought(&file, a[2]);
            return err(asked.err().unwrap_or(Errno::EFAULT));
        }
        match write(c.host, &chunk[..n]) {
            Ok(w) => {
                done += w as u64;
                // A short host write ends this guest write, including Ok(0).
                if w < n {
                    return ok(done);
                }
            }
            Err(e) => {
                // A host stream with no reader left raises SIGPIPE, also
                // after a part, as a pipe's write does
                // ([`crate::files::dispatch`]); the guest sees it as one.
                if e == Errno::EPIPE {
                    signals::broken_pipe(c);
                }
                return if done == 0 {
                    err(crate::files::write_error(&file, a[2], e))
                } else {
                    ok(done)
                };
            }
        }
    }
    ok(done)
}

const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;
const POLLPRI: u16 = 0x2;
/// The count of a poll's descriptors, an `unsigned int`: no more than the
/// `RLIMIT_NOFILE` soft limit (`EINVAL`).
fn poll_count(c: &Context<'_>, nfds: u64) -> Result<u64, Errno> {
    let nfds = nfds & 0xffff_ffff;
    if nfds > c.group.nofile() {
        return Err(Errno::EINVAL);
    }
    Ok(nfds)
}

/// `poll(fds, nfds, timeout)`: waits until a descriptor is ready, the
/// timeout in milliseconds passes (a negative one never does, 0 polls once)
/// or a signal arrives (`EINTR`), as `epoll_wait` does.
fn sys_poll(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (fds, nfds, timeout) = (a[0], a[1], a[2] as i32);
    let nfds = match poll_count(c, nfds) {
        Ok(nfds) => nfds,
        Err(e) => return err(e),
    };
    let result = (|| {
        let deadline = if timeout < 0 {
            None
        } else {
            Some(
                c.host
                    .clock(ClockId::Monotonic)?
                    .saturating_add(timeout as u64 * 1_000_000),
            )
        };
        poll_until(c, fds, nfds, deadline)
    })();
    outcome(result)
}

/// poll's wait. Interrupted with a timeout, a stop resumes it through
/// `restart_syscall` with the same deadline, as Linux's `do_restart_poll`.
fn poll_until(
    c: &mut Context<'_>,
    fds: u64,
    nfds: u64,
    deadline: Option<u64>,
) -> Result<u64, Errno> {
    let result = poll_array(c, fds, nfds, deadline);
    if result == Err(Errno(4))
        && let Some(deadline) = deadline
    {
        c.process.restart = Some(nr::RESTART_SYSCALL);
        c.process.restart_block = Some(signals::RestartBlock::Poll {
            fds,
            nfds,
            deadline,
        });
    }
    result
}

/// `restart_syscall()`: resumes the wait a stop interrupted, with the deadline
/// it had. Without one (a handler ran, or the guest called it) it gives
/// EINTR, as Linux's `do_no_restart_syscall`.
fn sys_restart_syscall(c: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    match c.process.restart_block.take() {
        Some(signals::RestartBlock::Sleep {
            clock,
            deadline,
            rem,
        }) => sleep_until(c, clock, false, deadline, rem, None),
        Some(signals::RestartBlock::Poll {
            fds,
            nfds,
            deadline,
        }) => outcome(poll_until(c, fds, nfds, Some(deadline))),
        // A futex wait resumes in the thread code, which takes the block first.
        Some(signals::RestartBlock::Futex { .. }) | None => err(Errno(4)),
    }
}

/// Runs `check` until it finds something ready or `deadline` passes, waiting
/// for readiness changes in between; EINTR when a signal can be delivered and
/// nothing is ready then.
///
/// When some file it waits for has keyed wake-ups (`keys`, [`Watched`]), a
/// change looks at them all again only if it woke one of them: a keyed file
/// whose generation moved for what it waits for, as Linux's `pollwake`
/// filters a wake-up by its key, or another that is now ready. Without a
/// keyed file, every change makes it look. That decides only whether it
/// sleeps on: before the call ends, for a file, its time, a signal or a
/// tracer, it looks at all of them as they are (`do_poll`). Only as its
/// process or its thread ends is there no look ([`crate::events::Ended`]).
///
/// `check` is given what that decision found of the files it polled, to take
/// as its own poll of them: some files tell of an event only once. It is told
/// too whether to write what it finds where nothing is ready: at the first
/// look, and at one that ends the call.
///
/// Once a descriptor names another file than at the first look, or none, every
/// change makes it look too.
///
/// `keys` fills the list it is given, and tells whether a keyed file is in
/// it. With one, the call keeps that list while it sleeps, and makes the room
/// for the next as it first goes to sleep; without one it keeps none. Only up
/// to then is `ENOMEM` the call's answer: a list that needs more room later,
/// as its entries changed meanwhile, and gets none makes the call look at all
/// of them at every change.
fn wait_ready(
    c: &mut Context<'_>,
    deadline: Option<u64>,
    mut check: impl FnMut(&mut Context<'_>, &[Watched], bool) -> Result<u64, Errno>,
    mut keys: impl FnMut(&mut Context<'_>, &mut Vec<Watched>) -> Result<bool, Errno>,
) -> Result<u64, Errno> {
    let [mut before, mut now] = [Vec::new(), Vec::new()];
    // Whether its keys decide that it sleeps on: `before` holds what it went
    // to sleep with.
    let mut keyed = false;
    let mut first = true;
    let mut slept = crate::waits::Slept::default()
        .looks_again(true)
        .looks_when_interrupted();
    loop {
        // Sample the ticket and the generations before inspecting readiness,
        // so no change is lost.
        let ticket = c.files.readiness.token.value();
        crate::signalfd::waiting(c);
        let looked_first = first;
        let look = crate::made_events::Holding::part();
        now.clear();
        if first {
            keyed = keys(c, &mut now)?;
        } else if keyed {
            keyed = keys(c, &mut now).unwrap_or(false) && same_files(&before, &now);
        }
        let compared = keyed && !first;
        let quiet = compared
            && !before
                .iter()
                .zip(&mut now)
                .any(|(before, now)| ended(c, before, now));
        let past = |c: &Context<'_>| {
            deadline.is_some_and(|end| c.host.clock(ClockId::Monotonic).is_ok_and(|now| now >= end))
        };
        // Once a signal came or its time is out it looks at all of them a
        // last time, as `do_poll` and `do_select` do before they give up.
        let last = slept.ended() || (!first && past(c));
        if !quiet || last {
            #[cfg(test)]
            LOOKS.set(LOOKS.get() + 1);
            let looked: &[_] = if compared && !quiet { &now } else { &[] };
            let ready = check(c, looked, first || last)?;
            if ready != 0 {
                return Ok(ready);
            }
            slept.nothing(c)?;
            if last || (first && past(c)) {
                return Ok(0);
            }
            if std::mem::take(&mut first) && keyed {
                make_room(&mut before, now.len())?;
            }
            if keyed {
                std::mem::swap(&mut before, &mut now);
            } else {
                [before, now] = [Vec::new(), Vec::new()];
            }
        }
        // The wait is on the files of the first look.
        look.end(looked_first);
        slept.wait(c, ticket, deadline)?;
    }
}

/// A file a wait waits for.
#[derive(Clone, Copy)]
struct Watched {
    fd: i32,
    events: u16,
    /// What a poll of the file found since `key` was taken, or
    /// [`UNPOLLED`].
    found: u16,
    /// Of a file with wake-ups that pass such a wait by, which file it is, by
    /// its address, and its generations ([`wake_key`]).
    key: Option<(usize, (u64, u64))>,
}

/// Which file it is, while it is there.
fn address(file: &std::sync::Arc<dyn FileHandle>) -> usize {
    std::sync::Arc::as_ptr(file).cast::<()>().addr()
}

/// No poll finds every event there is.
const UNPOLLED: u16 = u16::MAX;

/// Whether the descriptors of `now` name the files they named in `before`, as
/// far as those have a key.
fn same_files(before: &[Watched], now: &[Watched]) -> bool {
    let named = |w: &Watched| w.key.map(|(file, _)| file);
    before.len() == now.len() && before.iter().map(named).eq(now.iter().map(named))
}

/// Whether a wait that slept since `before` may have ended for this file: a
/// keyed one that woke it, or another that is ready, which `now` then says.
fn ended(c: &Context<'_>, before: &Watched, now: &mut Watched) -> bool {
    if let (Some((_, before)), Some((_, key))) = (before.key, now.key) {
        return woke(u32::from(now.events), before, key);
    }
    now.found = revents(c, now.fd, now.events);
    now.found != 0
}

/// What descriptor `fd` has of `events`: as `looked`, which goes along with
/// the wait's descriptors, found it already, or else as a poll finds it now.
fn take_or_poll(
    c: &Context<'_>,
    looked: &mut std::slice::Iter<'_, Watched>,
    fd: i32,
    events: u16,
) -> u16 {
    match looked.next() {
        Some(w) if w.found != UNPOLLED => w.found,
        _ => revents(c, fd, events),
    }
}

/// The events that wake a wait for input, and for output.
pub(crate) const INPUT_KEYS: u32 = 0x1 | 0x2 | 0x40 | 0x80;
pub(crate) const OUTPUT_KEYS: u32 = 0x4 | 0x100 | 0x200;

/// Whether some wake-ups of a file may pass by a wait for `events` though it
/// is ready after them: for `POLLPRI` or `POLLRDNORM` without `POLLIN`, or
/// `POLLWRNORM` without `POLLOUT`, as a file shows either together and may
/// wake for the latter alone.
pub(crate) fn passed_by(events: u32) -> bool {
    events & (0x2 | 0x40) != 0 && events & 0x1 == 0 || events & 0x100 != 0 && events & 0x4 == 0
}

/// The input and output generations of `file` for a wait for `events` if its
/// wake-ups are keyed ([`FileHandle::keyed_wakeups`]), or if the file tells
/// which of them such a wait hears ([`FileHandle::wakes_heard`]).
pub(crate) fn wake_key(file: &std::sync::Arc<dyn FileHandle>, events: u32) -> Option<(u64, u64)> {
    if !file.keyed_wakeups() {
        return if passed_by(events) {
            file.wakes_heard(events).map(|heard| (heard, heard))
        } else {
            None
        };
    }
    file.readiness()
        .ok()
        .map(|(_, input, output)| (input, output))
}

/// Whether a file with keyed wake-ups woke a wait for `events` between the
/// generations `before` and `now`. A wake-up for `POLLERR` or `POLLHUP`,
/// which every wait takes, moves both generations; a wait for neither
/// direction counts any move, and looks to see whether it was one.
pub(crate) fn woke(events: u32, before: (u64, u64), now: (u64, u64)) -> bool {
    if events & (INPUT_KEYS | OUTPUT_KEYS) == 0 {
        return before != now;
    }
    (before.0 != now.0 && events & INPUT_KEYS != 0)
        || (before.1 != now.1 && events & OUTPUT_KEYS != 0)
}

#[cfg(test)]
thread_local! {
    /// The entries [`make_room`] still finds new room for, as on a host whose
    /// memory ends there.
    pub(crate) static ROOM_WATCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    /// How often [`wait_ready`] looked at all the files.
    pub(crate) static LOOKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Makes room for `more` in `list`: `ENOMEM` where the host has none.
fn make_room<T>(list: &mut Vec<T>, more: usize) -> Result<(), Errno> {
    let more = room_asked(list, list.capacity(), more);
    list.try_reserve(more).map_err(|_| Errno::ENOMEM)
}

/// [`make_room`] for a list that never holds more than `most`: where `more`
/// do not fit yet it grows to twice its room, or to what they need, and never
/// past `most`.
fn make_room_within<T>(list: &mut Vec<T>, more: usize, most: usize) -> Result<(), Errno> {
    if more <= list.capacity() - list.len() {
        return Ok(());
    }
    let grown = most.min((2 * list.capacity()).max(list.len() + more));
    let more = room_asked(list, list.capacity(), grown.saturating_sub(list.len()));
    list.try_reserve_exact(more).map_err(|_| Errno::ENOMEM)
}

/// `more`, which is asked of the host for `list`; in a test more than any
/// host has once [`ROOM_WATCHED`] is used up, so that the same line fails.
fn room_asked<T>(list: &[T], capacity: usize, more: usize) -> usize {
    #[cfg(test)]
    {
        let new = (list.len() + more).saturating_sub(capacity);
        match ROOM_WATCHED.get().checked_sub(new) {
            Some(left) => ROOM_WATCHED.set(left),
            None => return usize::MAX,
        }
    }
    #[cfg(not(test))]
    let _ = (list, capacity);
    more
}

/// An entry of a `poll`'s array, and what the last look found of it.
#[derive(Clone, Default)]
struct PollFd {
    fd: i32,
    events: u16,
    revents: std::cell::Cell<u16>,
}

impl PollFd {
    fn read(c: &Context<'_>, at: GuestAddr) -> Result<Self, Errno> {
        let word = c.mem.read_u64(at).map_err(|_| Errno::EFAULT)?;
        Ok(Self {
            fd: word as i32,
            events: (word >> 32) as u16,
            ..Self::default()
        })
    }
}

/// The entries a `poll` keeps room for without asking the host.
const FEW_ENTRIES: usize = 8;
/// How many more it then makes room for at a time.
const ENTRIES_AT_ONCE: usize = 512;
/// What each entry of so many counts for against the memory limit: its place
/// in the array, twice as the array is moved to grow, and in the two lists of
/// [`wait_ready`].
const ENTRY_BYTES: usize = 2 * (size_of::<PollFd>() + size_of::<Watched>());

/// The most that a `poll` keeps and still counts past a full memory limit:
/// what a connection holds past one, so that the program which waits for its
/// connections with a `poll` reads them and gives their memory back.
const COUNTED_PAST: usize = 16 << 10;

/// Waits for the `nfds` entries of the array at `fds`. They are read once, so
/// what another thread writes there meanwhile changes nothing (`do_sys_poll`).
/// What each has is written as the call ends, as Linux does, and at the first
/// look too. No look between writes, as another call may use the array by then.
/// Room for a part of them is asked for only once those before it are read: an
/// array that cannot be read from its start is `EFAULT`, whatever room there is.
fn poll_array(
    c: &mut Context<'_>,
    fds: u64,
    nfds: u64,
    deadline: Option<u64>,
) -> Result<u64, Errno> {
    let count = nfds as usize;
    let (mut few, mut many) = (<[PollFd; FEW_ENTRIES]>::default(), Vec::new());
    let entry_at = |n: usize| GuestAddr(fds.wrapping_add(n as u64 * 8));
    for (n, entry) in few.iter_mut().enumerate().take(count) {
        *entry = PollFd::read(c, entry_at(n))?;
    }
    // What so many keep counts until the call returns; a few count nothing.
    let mut held = crate::socket_memory::HeldBytes::default();
    let entries = if count <= FEW_ENTRIES {
        &few[..count]
    } else {
        // One that keeps little counts past a full limit, as a connection's
        // first bytes do, whose reader it may be.
        let past = count * ENTRY_BYTES <= COUNTED_PAST;
        held = if past {
            c.files.readiness.hold_past(count * ENTRY_BYTES)
        } else {
            let bytes = FEW_ENTRIES * ENTRY_BYTES;
            c.files.readiness.hold(bytes).ok_or(Errno::ENOMEM)?
        };
        make_room_within(&mut many, FEW_ENTRIES, count)?;
        many.extend(few);
        while many.len() < count {
            let more = (count - many.len()).min(ENTRIES_AT_ONCE);
            if !past && !held.grow(more * ENTRY_BYTES) {
                return Err(Errno::ENOMEM);
            }
            make_room_within(&mut many, more, count)?;
            for n in many.len()..many.len() + more {
                many.push(PollFd::read(c, entry_at(n))?);
            }
        }
        &many[..]
    };
    let result = wait_ready(
        c,
        deadline,
        |c, looked, writes| {
            let mut looked = looked.iter();
            let mut ready = 0;
            for entry in entries {
                let revents = if entry.fd < 0 {
                    0
                } else {
                    take_or_poll(c, &mut looked, entry.fd, entry.events)
                };
                entry.revents.set(revents);
                ready += u64::from(revents != 0);
            }
            if writes || ready != 0 {
                for (n, entry) in entries.iter().enumerate() {
                    c.mem
                        .write(
                            entry_at(n).wrapping_add(6),
                            &entry.revents.get().to_le_bytes(),
                        )
                        .map_err(|_| Errno::EFAULT)?;
                }
            }
            Ok(ready)
        },
        |c, keys| poll_keys(c, entries, keys),
    );
    drop(held);
    result
}

/// Fills `keys` with what a `poll` of `entries` waits for ([`wait_ready`]).
fn poll_keys(c: &Context<'_>, entries: &[PollFd], keys: &mut Vec<Watched>) -> Result<bool, Errno> {
    // All at once, so that the list has no more room than it needs: that of
    // the entries it takes, which is what the other list of `wait_ready` has.
    if keys.capacity() < entries.len() {
        make_room(keys, entries.iter().filter(|entry| entry.fd >= 0).count())?;
    }
    for entry in entries.iter().filter(|entry| entry.fd >= 0) {
        keys.push(watched(c, entry.fd, entry.events));
    }
    Ok(keys.iter().any(|w| w.key.is_some()))
}

/// What a wait for `events` of `fd` keeps of it while it sleeps.
fn watched(c: &Context<'_>, fd: i32, events: u16) -> Watched {
    Watched {
        events,
        fd,
        key: file_key(c, fd, u32::from(events)),
        found: UNPOLLED,
    }
}

/// Which file `fd` names and its generations for a wait for `events`
/// ([`wake_key`]), if it is open and has any.
fn file_key(c: &Context<'_>, fd: i32, events: u32) -> Option<(usize, (u64, u64))> {
    if (0..3).contains(&fd) && c.files.uses_original_stdio(fd as u64) {
        return None;
    }
    let d = c.files.descriptor(fd as u64).ok()?;
    if d.file.flags() & O_PATH != 0 {
        return None;
    }
    wake_key(&d.file, events).map(|generations| (address(&d.file), generations))
}

/// The length of a `struct timespec` timeout at `at` (`None` without one),
/// as Linux's `poll_select_set_timeout` takes it: a negative part is EINVAL,
/// and a time past what nanoseconds hold saturates. With `micros` it is a
/// `struct timeval`, whose whole seconds of microseconds carry into its
/// seconds, as `kern_select` does.
fn timeout_delay(c: &Context<'_>, at: u64, micros: bool) -> Result<Option<u64>, Errno> {
    if at == 0 {
        return Ok(None);
    }
    let [seconds, fraction] = read_words::<2>(c.mem, at)?;
    if (seconds as i64) < 0 || (fraction as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    let (seconds, nanos) = if micros {
        (
            seconds
                .checked_add(fraction / 1_000_000)
                .filter(|&s| (s as i64) >= 0)
                .ok_or(Errno::EINVAL)?,
            fraction % 1_000_000 * 1000,
        )
    } else if fraction >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    } else {
        (seconds, fraction)
    };
    Ok(Some(
        seconds.saturating_mul(1_000_000_000).saturating_add(nanos),
    ))
}

/// A wait's deadline: `delay` after `start`.
fn deadline_after(start: u64, delay: Option<u64>) -> Option<u64> {
    delay.map(|delay| start.saturating_add(delay))
}

/// Writes the time left until `deadline` back to the timeout at `at`, as
/// Linux does for ppoll, select and pselect6 unless the timeout was zero; a
/// stopped call then restarts with what is left. A timeout that cannot be
/// written keeps the result but, as Linux's `poll_select_finish` does, the
/// call is not restarted then: it gives EINTR.
fn write_back_timeout(c: &mut Context<'_>, at: u64, delay: Option<u64>, start: u64, micros: bool) {
    let Some(deadline) = deadline_after(start, delay.filter(|&delay| delay != 0)) else {
        return;
    };
    let left = c
        .host
        .clock(ClockId::Monotonic)
        .map_or(0, |now| deadline.saturating_sub(now));
    let fraction = if micros {
        left % 1_000_000_000 / 1000
    } else {
        left % 1_000_000_000
    };
    if write_words(c.mem, at, &[left / 1_000_000_000, fraction]).is_err() {
        c.process.restart = None;
    }
}

/// Puts a call's temporary signal mask in place, and on return takes it away
/// as epoll_pwait does: after the handler when a signal interrupted it.
fn with_wait_mask(
    c: &mut Context<'_>,
    mask: Option<u64>,
    call: impl FnOnce(&mut Context<'_>) -> Result<u64, Errno>,
) -> Result<u64, Errno> {
    let old_mask = c.process.signal_mask;
    if let Some(mask) = mask {
        c.process.signal_mask = mask & !unblockable();
        // Sends from now see the mask (`set_current_blocked`).
        c.group.settle_mask(c.process);
        c.process.wait_own_mask = Some((c.process.signal_mask, old_mask));
    }
    let result = call(c);
    if mask.is_some() {
        if result == Err(Errno(4)) && signals::next_pending(c.process, true).is_some() {
            c.process.wait_restore_mask = Some(old_mask);
        } else {
            c.process.signal_mask = old_mask;
            // Before what is left of the time is written, which can wait.
            c.group.settle_mask(c.process);
        }
    }
    result
}

/// A signal mask argument: `None` for a null pointer, EINVAL unless the size
/// is a sigset_t's, EFAULT when it cannot be read.
fn read_sigmask(c: &Context<'_>, at: u64, size: u64) -> Result<Option<u64>, Errno> {
    if at == 0 {
        return Ok(None);
    }
    if size != SIGSET_SIZE {
        return Err(Errno::EINVAL);
    }
    c.mem
        .read_u64(GuestAddr(at))
        .map(Some)
        .map_err(|_| Errno::EFAULT)
}

/// `ppoll(fds, nfds, timeout, sigmask, sigsetsize)`: poll with a `timespec`
/// timeout, which is written back with the time left, and a temporary mask.
fn sys_ppoll(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let delay = timeout_delay(c, a[2], false)?;
        let mask = read_sigmask(c, a[3], a[4])?;
        let start = c.host.clock(ClockId::Monotonic)?;
        let deadline = deadline_after(start, delay);
        let result = poll_count(c, a[1])
            .and_then(|nfds| with_wait_mask(c, mask, |c| poll_array(c, a[0], nfds, deadline)));
        write_back_timeout(c, a[2], delay, start, false);
        result
    })())
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)` with a `timeval`.
fn sys_select(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        let delay = timeout_delay(c, a[4], true)?;
        let start = c.host.clock(ClockId::Monotonic)?;
        let result = select(c, a[0], [a[1], a[2], a[3]], deadline_after(start, delay));
        write_back_timeout(c, a[4], delay, start, true);
        result
    })())
}

/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sig)`: select with
/// a `timespec` and `sig` pointing to `{ const sigset_t *ss; size_t len; }`.
fn sys_pselect6(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome((|| {
        // Linux reads the {ss, len} pair before anything else.
        let [ss, len] = if a[5] == 0 {
            [0, 0]
        } else {
            read_words::<2>(c.mem, a[5])?
        };
        let delay = timeout_delay(c, a[4], false)?;
        let mask = read_sigmask(c, ss, len)?;
        let start = c.host.clock(ClockId::Monotonic)?;
        let deadline = deadline_after(start, delay);
        let result = with_wait_mask(c, mask, |c| select(c, a[0], [a[1], a[2], a[3]], deadline));
        write_back_timeout(c, a[4], delay, start, false);
        result
    })())
}

/// The descriptors select looks at: `nfds` is cut to FD_SETSIZE (Linux cuts
/// it to the descriptor table's size, which grows past 1024 only on demand).
const FD_SETSIZE: u64 = 1024;

/// The work of select and pselect6: read the three sets, fail with EBADF for
/// a set bit of a closed descriptor, wait until one is ready, and write the
/// sets back holding only the ready ones; returns how many bits are set.
fn select(
    c: &mut Context<'_>,
    nfds: u64,
    sets: [u64; 3],
    deadline: Option<u64>,
) -> Result<u64, Errno> {
    if (nfds as i32) < 0 {
        return Err(Errno::EINVAL);
    }
    let n = u64::from(nfds as u32).min(FD_SETSIZE);
    let words = n.div_ceil(64) as usize;
    let mut wanted = [vec![0u64; words], vec![0u64; words], vec![0u64; words]];
    for (set, at) in wanted.iter_mut().zip(sets) {
        if at == 0 {
            continue;
        }
        for (index, word) in set.iter_mut().enumerate() {
            *word = c
                .mem
                .read_u64(GuestAddr(at.wrapping_add(index as u64 * 8)))
                .map_err(|_| Errno::EFAULT)?;
        }
        if !n.is_multiple_of(64)
            && let Some(last) = set.last_mut()
        {
            *last &= (1u64 << (n % 64)) - 1;
        }
    }
    // This look keeps none of the files.
    let look = crate::made_events::Holding::part();
    for fd in 0..n {
        let bit = 1u64 << (fd % 64);
        if wanted.iter().any(|set| set[(fd / 64) as usize] & bit != 0)
            && !c.files.uses_original_stdio(fd)
            && c.files.descriptor(fd).is_err()
        {
            return Err(Errno::EBADF);
        }
    }
    drop(look);
    let mut found = [vec![0u64; words], vec![0u64; words], vec![0u64; words]];
    let keys = |c: &mut Context<'_>, keys: &mut Vec<Watched>| {
        for fd in 0..n {
            let (word, bit) = ((fd / 64) as usize, 1u64 << (fd % 64));
            let events = [POLLIN, POLLOUT, POLLPRI]
                .into_iter()
                .enumerate()
                .filter(|&(kind, _)| wanted[kind][word] & bit != 0)
                .fold(0, |events, (_, event)| events | event);
            if events != 0 {
                make_room(keys, 1)?;
                keys.push(watched(c, fd as i32, events));
            }
        }
        Ok(keys.iter().any(|w| w.key.is_some()))
    };
    let count = wait_ready(
        c,
        deadline,
        |c, looked, _| {
            let (mut count, mut looked) = (0, looked.iter());
            for fd in 0..n {
                let (word, bit) = ((fd / 64) as usize, 1u64 << (fd % 64));
                if wanted.iter().all(|set| set[word] & bit == 0) {
                    continue;
                }
                // Only a descriptor in the write set asks whether it takes a
                // write, which a full datagram socket notes (`polled_full`).
                let events = [POLLIN, POLLOUT, POLLPRI]
                    .into_iter()
                    .enumerate()
                    .filter(|&(kind, _)| wanted[kind][word] & bit != 0)
                    .fold(0, |events, (_, event)| events | event);
                let mask = take_or_poll(c, &mut looked, fd as i32, events);
                // `POLLIN_SET`, `POLLOUT_SET` and `POLLEX_SET`.
                for (kind, ready) in [
                    POLLIN | 0x18 | POLLNVAL,
                    POLLOUT | 0x8 | POLLNVAL,
                    POLLPRI | POLLNVAL,
                ]
                .into_iter()
                .enumerate()
                {
                    if wanted[kind][word] & bit != 0 && mask & ready != 0 {
                        found[kind][word] |= bit;
                        count += 1;
                    }
                }
            }
            Ok(count)
        },
        keys,
    )?;
    for (set, at) in found.iter().zip(sets) {
        if at != 0 {
            write_words(c.mem, at, set)?;
        }
    }
    Ok(count)
}

/// The poll events of descriptor `fd` among `events` (with POLLERR and
/// POLLHUP always), POLLNVAL for one that is not open or is open
/// with `O_PATH`, 0 for a negative fd.
/// Asking for POLLOUT of a full datagram socket notes it (`polled_full`).
/// It polls the file ([`crate::events::poll_file`]).
fn revents(c: &Context<'_>, fd: i32, events: u16) -> u16 {
    match fd {
        fd if fd < 0 => 0,
        // The host's standard input is readable with bytes to read, and at
        // its end readable and hung up, as a pipe or terminal whose other
        // side is gone; where the host cannot tell, always readable. Its
        // output streams always take a write.
        0 if c.files.uses_original_stdio(0) => match c.host.stdin_state() {
            Some(paludarium_host::StdinState::Waiting) => 0,
            Some(paludarium_host::StdinState::Ended) => (events & POLLIN) | POLLHUP,
            _ => events & POLLIN,
        },
        1 | 2 if c.files.uses_original_stdio(fd as u64) => events & POLLOUT,
        _ => match c.files.descriptor(fd as u64) {
            // `poll` and `select` take it as Linux's `fdget` does, which
            // refuses it, though `select` finds it open.
            Ok(d) if d.file.flags() & O_PATH != 0 => POLLNVAL,
            Ok(d) => match crate::events::poll_file(&*d.file) {
                Ok((mask, _, _)) => {
                    if events & POLLOUT != 0 && mask as u16 & POLLOUT == 0 {
                        crate::sockets::polled_full(&d.file);
                    }
                    (mask as u16) & (events | 0x18)
                }
                // A file with no poll.
                Err(_) => crate::events::DEFAULT_POLLMASK as u16 & events,
            },
            Err(_) => POLLNVAL,
        },
    }
}

const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
/// `MAP_SHARED` whose other flags must all be known (`EOPNOTSUPP`).
const MAP_SHARED_VALIDATE: u64 = 0x03;
/// Anonymous memory whose pages Linux may drop under memory pressure.
const MAP_DROPPABLE: u64 = 0x08;
/// The bits of a mapping's type, of which one value is taken.
const MAP_TYPE: u64 = 0x0f;
const MAP_HUGETLB: u64 = 0x4_0000;
/// A mapping whose writes are durable once they fault (`VM_SYNC`), which
/// only a file of DAX keeps.
const MAP_SYNC: u64 = 0x8_0000;
/// The flags `MAP_SHARED_VALIDATE` takes of any file here (Linux's
/// `LEGACY_MAP_MASK`): those of before it, with `MAP_UNINITIALIZED`,
/// `MAP_ABOVE4G` and the huge page sizes of 2 MiB and 1 GiB. Not
/// `MAP_FIXED_NOREPLACE`, nor `MAP_SYNC`, which a file system of
/// `FOP_MMAP_SYNC` adds ([`maps_sync`]).
const LEGACY_MAP_MASK: u64 = MAP_SHARED
    | MAP_PRIVATE
    | MAP_FIXED
    | MAP_ANONYMOUS
    | 0x800 // MAP_DENYWRITE
    | 0x1000 // MAP_EXECUTABLE
    | 0x400_0000 // MAP_UNINITIALIZED
    | MAP_GROWSDOWN
    | MAP_LOCKED
    | MAP_NORESERVE
    | MAP_POPULATE
    | MAP_NONBLOCK
    | MAP_STACK
    | MAP_HUGETLB
    | MAP_32BIT
    | 0x80 // MAP_ABOVE4G
    | 21 << 26 // MAP_HUGE_2MB
    | 30 << 26; // MAP_HUGE_1GB
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MAP_LOCKED: u64 = 0x2000;
const MAP_POPULATE: u64 = 0x8000;
const MAP_NONBLOCK: u64 = 0x10000;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_STACK: u64 = 0x2_0000;
const MAP_GROWSDOWN: u64 = 0x100;
const MAP_32BIT: u64 = 0x40;

/// Whether a mapping of `len` bytes at `addr` is refused for lying below
/// the machine's `vm.mmap_min_addr` (`cap_mmap_addr`): one that fits in
/// what a program may map, without CAP_SYS_RAWIO in the first user
/// namespace.
pub(crate) fn below_min(c: &Context<'_>, addr: u64, len: u64) -> bool {
    let fits = len
        .checked_next_multiple_of(4096)
        .and_then(|len| addr.checked_add(len))
        .is_some_and(|end| end <= USER_ADDRESS_LIMIT - 4096);
    addr < c.mem.min_addr() && fits && !c.process.credentials.may_map_low()
}

/// Where a hint below the machine's `vm.mmap_min_addr` goes: that, rounded
/// up to a page as `round_hint_to_min` rounds it (`PAGE_ALIGN`, which wraps
/// past the top).
pub(crate) fn hint_floor(c: &Context<'_>) -> u64 {
    c.mem.min_addr().wrapping_add(4095) & !4095
}

/// How a new mapping of `len` bytes with `flags` is locked, by `MAP_LOCKED`
/// or `mlockall`'s `MCL_FUTURE`: it needs `can_do_mlock` (`EPERM`, for
/// `MAP_LOCKED`) and room under `RLIMIT_MEMLOCK` (`mlock_future_ok`,
/// `EAGAIN`).
fn new_lock(c: &Context<'_>, flags: u64, len: u64) -> Result<Option<paludarium_mmu::Lock>, Errno> {
    let future = c.mem.future_lock();
    let lock = match (flags & MAP_LOCKED != 0, future) {
        (true, Some(paludarium_mmu::Lock::OnFault)) => Some(paludarium_mmu::Lock::OnFault),
        (true, _) => Some(paludarium_mmu::Lock::Populated),
        (false, future) => future,
    };
    if flags & MAP_LOCKED != 0 && !can_do_mlock(c) {
        return Err(Errno::EPERM);
    }
    if lock.is_some() && !lock_fits(c, len.div_ceil(4096)) {
        return Err(Errno::EAGAIN);
    }
    Ok(lock)
}

fn sys_mmap(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (addr, len, prot, flags, fd, offset) = (a[0], a[1], a[2], a[3], a[4] as i32, a[5]);
    // What else it holds is not looked at (`calc_vm_prot_bits`).
    let Some(prot) = Prot::from_bits(prot & 7) else {
        return err(Errno::EINVAL);
    };
    if offset & 4095 != 0 {
        return err(Errno::EINVAL);
    }
    let descriptor = if flags & MAP_ANONYMOUS == 0 {
        match u64::try_from(fd).map_or(Err(Errno::EBADF), |fd| c.files.descriptor(fd)) {
            Ok(d) if d.file.flags() & O_PATH == 0 => Some(d),
            _ => return err(Errno::EBADF),
        }
    } else {
        None
    };
    // A file on a mount that runs nothing (`path_noexec`): READ_IMPLIES_EXEC
    // adds no PROT_EXEC to its mapping, which may never run.
    // A BPF map's anonymous inode is on a file system that runs nothing.
    let noexec = descriptor.as_ref().is_some_and(|d| {
        if crate::bpf::is_map(d.file.as_ref()) {
            return true;
        }
        let at = d.file.guest_path_hint().unwrap_or_else(|| d.path.clone());
        crate::files::runs_nothing(
            c.files,
            d.file.as_ref(),
            &paludarium_vfs::Route::from_root(at),
        )
    });
    let prot = if noexec {
        prot
    } else {
        read_implies_exec(c.process, prot)
    };
    let file = descriptor.as_ref().map(|d| d.file.clone());
    // Huge pages are anonymous or a hugetlbfs file's, whose length is
    // whole huge pages whatever the flags say: another file is refused
    // with the flag (`ksys_mmap_pgoff`).
    let huge_file = file.as_ref().is_some_and(|file| {
        file.as_any()
            .and_then(|any| any.downcast_ref::<crate::memfd::Memfd>())
            .is_some_and(crate::memfd::Memfd::is_huge)
    });
    let huge = if huge_file {
        match crate::hugetlb::length(len, 0) {
            Ok(len) => Some(len),
            Err(e) => return err(e),
        }
    } else if flags & MAP_HUGETLB == 0 {
        None
    } else if file.is_some() {
        return err(Errno::EINVAL);
    } else {
        match crate::hugetlb::length(len, flags) {
            Ok(len) => Some(len),
            Err(e) => return err(e),
        }
    };
    // A file maps shared, shared with its flags validated, or private;
    // anonymous memory shared, private or droppable (`do_mmap`).
    // /dev/zero is a file there. Anonymous huge pages are a hugetlbfs
    // file's, whose type `hugetlb::mmap` checks where `do_mmap` checks a
    // file's.
    let kinds: &[u64] = if file.is_some() {
        &[MAP_SHARED, MAP_SHARED_VALIDATE, MAP_PRIVATE]
    } else {
        &[MAP_SHARED, MAP_PRIVATE, MAP_DROPPABLE]
    };
    let unknown_kind = (huge.is_none() || huge_file) && !kinds.contains(&(flags & MAP_TYPE));
    if len == 0 || huge_file && unknown_kind {
        return err(Errno::EINVAL);
    }
    // `do_mmap` makes no mapping in a space of more VMAs than
    // `vm.max_map_count`, before it places one or asks its file.
    if c.mem.too_many_maps() {
        return err(Errno::ENOMEM);
    }
    let droppable = flags & MAP_TYPE == MAP_DROPPABLE;
    // `MAP_SHARED_VALIDATE` refuses a flag it does not know; `MAP_SHARED`
    // drops it.
    let unknown = flags & MAP_TYPE == MAP_SHARED_VALIDATE && flags & !LEGACY_MAP_MASK != 0;
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    if let Some(len) = huge {
        let request = crate::hugetlb::Request {
            addr,
            len,
            prot,
            shared: flags & MAP_SHARED != 0,
            offset,
            fixed,
            noreplace: flags & MAP_FIXED_NOREPLACE != 0,
            low: flags & MAP_32BIT != 0,
            grows_down: flags & MAP_GROWSDOWN != 0,
            no_reserve: flags & MAP_NORESERVE != 0,
            stack: flags & MAP_STACK != 0,
            refused_type: match flags & MAP_TYPE {
                // A memfd's type is checked with its file (`check_mappable`).
                _ if huge_file => None,
                MAP_SHARED | MAP_PRIVATE => None,
                MAP_SHARED_VALIDATE if unknown => Some(Errno::EOPNOTSUPP),
                MAP_SHARED_VALIDATE => None,
                _ => Some(Errno::EINVAL),
            },
            file: file.clone().filter(|_| huge_file),
            opener: descriptor.as_ref().and_then(|d| d.opener.clone()),
        };
        return crate::hugetlb::mmap(c, &request, |c| {
            new_lock(c, flags, len)?;
            match &request.file {
                Some(file) => check_mappable(file.as_ref(), prot, flags, offset, len, noexec),
                None => Ok(()),
            }
        });
    }
    // A ring of io_uring maps its own pages. It is asked for them before
    // the mapping is placed, with the address asked for, which Linux rounds
    // down to its page unless it is fixed (`round_hint_to_min`).
    let asked = if fixed { addr } else { addr & !4095 };
    let region = match descriptor
        .as_ref()
        .and_then(|d| crate::io_uring::region(d, asked, offset))
        .transpose()
    {
        Ok(region) => region,
        Err(e) => return err(e),
    };
    // A fixed mapping below `mmap_min_addr`, in what a program may map,
    // needs CAP_SYS_RAWIO (`security_mmap_addr`), before its file is asked.
    if fixed && addr & 4095 == 0 && below_min(c, addr, len) {
        return err(Errno::EPERM);
    }
    let event = file
        .as_ref()
        .is_some_and(|f| f.as_any().is_some_and(|v| v.is::<crate::perf::EventFile>()));
    // A mapping of /dev/zero is anonymous memory (shared with MAP_SHARED),
    // as Linux's mmap_zero makes it. Open only for reading, its shared
    // mapping is neither `VM_SHARED` nor `VM_MAYWRITE`, as `do_mmap` makes
    // any file's; it is shmem's all the same, as in Linux master
    // (d3ed3a4095), where 7.0 maps anonymous memory.
    let zero = file.as_ref().is_some_and(|f| is_zero_device(f.as_ref()));
    let zero_writes = if file.as_ref().is_some_and(|f| f.flags() & 3 != 2) {
        paludarium_mmu::SharedWrites::ReadOnly
    } else {
        paludarium_mmu::SharedWrites::Allowed
    };
    let file = file.filter(|f| !is_zero_device(f.as_ref()));
    let kind = if file.is_some() {
        MappingKind::File
    } else {
        MappingKind::Anonymous
    };
    let at = GuestAddr(addr);
    let placement = if fixed {
        if at.page_offset() != 0 {
            return err(Errno::EINVAL);
        }
        if flags & MAP_FIXED_NOREPLACE == 0 {
            Placement::Replacing(at)
        } else {
            Placement::Exactly(at)
        }
    } else {
        // Linux rounds a non-fixed hint down to its page boundary, and one
        // below `mmap_min_addr` up to that (`round_hint_to_min`).
        let hint = addr & !4095;
        let hint = if hint != 0 && hint < c.mem.min_addr() {
            hint_floor(c)
        } else {
            hint
        };
        let hint = (hint != 0).then_some(GuestAddr(hint));
        // A file of a tmpfs mount with `huge=` goes at the 2 MiB boundary
        // its offset agrees with (`shmem_get_unmapped_area`).
        const HUGE: u64 = 2 << 20;
        let private = flags & MAP_SHARED == 0;
        let placement = match &file {
            Some(file) if file.huge_placement() => Placement::Aligned {
                hint,
                size: HUGE,
                offset: offset & (HUGE - 1),
            },
            // Private anonymous memory of whole 2 MiB with no hint, and a
            // private mapping of /dev/zero, go where transparent huge
            // pages fit them (`thp_get_unmapped_area_vmflags`,
            // `get_unmapped_area_zero`).
            None if private && zero => Placement::Thp { hint, offset },
            None if private
                && hint.is_none()
                && len.wrapping_add(4095) & !4095 & (HUGE - 1) == 0 =>
            {
                Placement::Thp { hint, offset: 0 }
            }
            _ => Placement::Near(hint),
        };
        // `MAP_32BIT` looks in the first 2 GiB instead (`find_start_end`).
        match placement {
            _ if flags & MAP_32BIT == 0 => placement,
            Placement::Aligned { size, offset, .. } => Placement::Low {
                hint,
                fit: Fit::Aligned { size, offset },
            },
            Placement::Thp { offset, .. } => Placement::Low {
                hint,
                fit: Fit::Thp { offset },
            },
            _ => Placement::Low {
                hint,
                fit: Fit::Near,
            },
        }
    };
    // Where it goes is found first (`get_unmapped_area`): no room is
    // `ENOMEM`, and a fixed range outside user space too; a range in use
    // is `EEXIST` with `MAP_FIXED_NOREPLACE`. Then what it may lock, and
    // then its file, as `do_mmap` checks them.
    if let Err(e) = c.mem.place(placement, len) {
        return err(e);
    }
    let lock = match new_lock(c, flags, len) {
        Ok(lock) => lock,
        Err(e) => return err(e),
    };
    // None of the types, which `do_mmap` finds once it has looked whether the
    // file's mapping ends within the largest file.
    if unknown_kind {
        let ends = match &descriptor {
            Some(d) => check_mappable(d.file.as_ref(), prot, flags, offset, len, noexec),
            None => Ok(()),
        };
        return err(match ends {
            Err(Errno::EOVERFLOW) => Errno::EOVERFLOW,
            _ => Errno::EINVAL,
        });
    }
    // The file as it was opened: /dev/zero, which maps anonymous memory,
    // has its checks too.
    if let Some(d) = &descriptor
        && !event
        && region.is_none()
        && let Err(e) = check_mappable(d.file.as_ref(), prot, flags, offset, len, noexec)
    {
        return err(e);
    }
    // A ring and an event, which `check_mappable` does not see, refuse such
    // a flag too.
    if (event || region.is_some()) && unknown {
        return err(Errno::EOPNOTSUPP);
    }
    // Only private anonymous memory grows down (a file's is refused in
    // `check_mappable`). Droppable memory is neither locked nor of huge
    // pages either.
    if flags & (MAP_GROWSDOWN | MAP_SHARED) == MAP_GROWSDOWN | MAP_SHARED
        || droppable && flags & (MAP_GROWSDOWN | MAP_LOCKED | MAP_HUGETLB) != 0
    {
        return err(Errno::EINVAL);
    }
    if let Some(region) = &region {
        let shared = flags & MAP_SHARED != 0;
        // A private one that may write is charged, as any is
        // (`accountable_mapping`).
        let charge = (!shared
            && prot.contains(Prot::WRITE)
            && !(flags & MAP_NORESERVE != 0 && !c.processes.sysctls.strict_overcommit()))
        .then(|| paludarium_mmu::Charge::Private(overcommit(c)));
        return match crate::io_uring::mmap(c, region, placement, len, prot, (shared, charge)) {
            Ok(at) => {
                // `perf_event_mmap` of the new VMA.
                crate::perf::mapped(c, at);
                ok(at)
            }
            Err(e) => err(e),
        };
    }
    // An event's ring buffer maps its own pages (`perf_mmap`).
    if let Some(file) = &file
        && event
        && let Some(result) = crate::perf::mmap(
            c,
            (file, descriptor.as_ref().and_then(|d| d.opener.clone())),
            placement,
            len,
            prot,
            flags & MAP_SHARED != 0,
            offset,
        )
    {
        return match result {
            Ok(at) => {
                // `perf_event_mmap` of the new VMA.
                crate::perf::mapped(c, at);
                ok(at)
            }
            Err(e) => err(e),
        };
    }
    // A fixed mapping unmaps what it replaces, which tells the
    // `userfaultfd`s that registered some of it (`UFFD_EVENT_UNMAP`).
    let mut events = crate::userfaultfd::Events::default();
    if let Placement::Replacing(at) = placement
        && let Some(end) = len
            .checked_next_multiple_of(4096)
            .and_then(|len| at.0.checked_add(len))
    {
        crate::userfaultfd::unmap(&c.mem.view(), at.0, end, &mut events);
    }
    // MAP_NORESERVE counts unless overcommit is strict
    // (`vm.overcommit_memory` 2, `do_mmap`).
    let no_reserve = flags & MAP_NORESERVE != 0 && !c.processes.sysctls.strict_overcommit();
    // What the mapping charges against overcommit: private memory that may
    // be written (`accountable_mapping`), and shared anonymous memory as
    // its file is made (`shmem_zero_setup`), for as long as the file
    // lives, but neither with
    // MAP_NORESERVE, nor droppable memory, which has `VM_NORESERVE` too.
    let shared = flags & MAP_SHARED != 0;
    let charge = if no_reserve || droppable {
        None
    } else if !shared && prot.contains(Prot::WRITE) {
        Some(paludarium_mmu::Charge::Private(overcommit(c)))
    } else if shared && file.is_none() {
        Some(paludarium_mmu::Charge::Shared {
            overcommit: overcommit(c),
            charges: c.processes.shmem_charges.clone(),
        })
    } else {
        None
    };
    // What the mapping shows is made first, outside the address space's
    // lock, as it may read the file. The mapping and what it shows then go
    // in under one hold of the lock, so that no other thread sees the
    // mapping without it, or maps the range in between.
    let result = match (&file, &descriptor) {
        // A BPF map's mapping shows its values (`bpf_map_mmap`).
        (Some(file), Some(d)) if crate::bpf::is_map(file.as_ref()) => crate::bpf::mmap(
            c,
            (file, d.opener.clone()),
            placement,
            len,
            prot,
            flags & MAP_SHARED != 0,
            offset,
        ),
        (Some(file), Some(d)) if flags & MAP_SHARED != 0 => {
            // The mapping shows the file's page cache.
            shared_file(c, d, file, len, offset, prot, |pages, writes| {
                c.mem.map_backed(
                    placement,
                    len,
                    prot,
                    kind,
                    Backing::Shared {
                        pages,
                        offset,
                        writes,
                    },
                )
            })
        }
        // A private mapping shows the file's page cache until it writes a
        // page, which copies it.
        (Some(file), Some(d)) => file_cache(c, d, file).and_then(|cache| {
            c.mem.map_charged(
                placement,
                len,
                prot,
                kind,
                Backing::Cache {
                    pages: &cache.map_private(file, crate::files::mapped(c, d)),
                    offset,
                },
                charge,
            )
        }),
        // The kernel makes its file with the caller's credentials
        // (`shmem_zero_setup`), whose keyrings the mapping keeps.
        _ if shared => c.mem.map_charged(
            placement,
            len,
            prot,
            kind,
            Backing::SharedAnonymous(zero_writes, Some(&crate::shared_memory::owner(c))),
            charge,
        ),
        _ => c
            .mem
            .map_charged(placement, len, prot, kind, Backing::None, charge),
    };
    match result {
        Ok(a) => {
            let end = a.0.saturating_add(len.next_multiple_of(4096));
            if noexec {
                c.mem.set_no_exec(a, end - a.0);
            }
            // Shared anonymous memory is a file of its own.
            if shared
                && file.is_none()
                && let Some(memory) = c.mem.view().shared_pages(a.0)
            {
                let inode = memory.id();
                crate::shared_memory::made(c, &memory, b"/dev/zero", inode, end - a.0);
            }
            if flags & MAP_LOCKED != 0
                && let Some(lock) = lock
            {
                c.mem.lock_new(a, end, lock);
            }
            if no_reserve || flags & MAP_STACK != 0 {
                c.mem.flag_new(a, end, no_reserve, flags & MAP_STACK != 0);
            }
            if flags & MAP_GROWSDOWN != 0 {
                c.mem.grow_new_down(a, end);
            }
            if droppable {
                c.mem.drop_new(a, end);
            }
            // A new VMA is soft-dirty, and so is the one it merged with
            // (`__mmap_complete`).
            c.mem.mapped(a, end);
            // `perf_event_mmap` of it.
            crate::perf::mapped(c, a.0);
            // Linux brings the pages in with MAP_POPULATE (without
            // MAP_NONBLOCK) or a lock (`do_mmap`'s `populate`,
            // `mm_populate`): a writable private mapping's by writing them,
            // so each becomes a copy of its own and the mapping gets an
            // anon_vma (a core then writes it whole), any other's by
            // reading them.
            if flags & (MAP_POPULATE | MAP_NONBLOCK) == MAP_POPULATE || lock.is_some() {
                populate_range_in(c.mem, a.0, end);
            }
            // A new VMA has no memory policy.
            c.group.numa().forget(a.0, len);
            events.deliver(c);
            ok(a.0)
        }
        Err(e) => err(e),
    }
}

/// `remap_file_pages(start, size, prot, pgoff, flags)`, as Linux's, which
/// makes it a `MAP_SHARED | MAP_FIXED` `mmap` of the VMA's own file: `prot`
/// must be 0, `start` and `size` are taken down to whole pages and may not
/// wrap or be empty, nor may `pgoff` with the pages (`EINVAL`), and `flags`
/// is not looked at. What the range must be is
/// [`paludarium_mmu::AddressSpace::remap_shared_pages`]'s; then the file
/// must reach `pgoff`'s pages, which `mmap`'s `file_mmap_ok` limits to
/// `MAX_LFS_FILESIZE` (`EOVERFLOW`).
fn sys_remap_file_pages(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (start, size, prot, pgoff) = (a[0] & !4095, a[1] & !4095, a[2], a[3]);
    if prot != 0
        || start.checked_add(size).is_none_or(|end| end <= start)
        || pgoff.checked_add(size >> 12).is_none()
    {
        return err(Errno::EINVAL);
    }
    let reach = (i64::MAX as u64).saturating_sub(size) >> 12;
    let offset = if pgoff <= reach {
        Ok(pgoff << 12)
    } else {
        Err(Errno::EOVERFLOW)
    };
    match c.mem.remap_shared_pages(GuestAddr(start), size, offset) {
        Ok(()) => {
            // A new VMA has no memory policy.
            c.group.numa().forget(start, size);
            // `perf_event_mmap` of it, as `do_mmap` makes it.
            crate::perf::mapped(c, start);
            ok(0)
        }
        Err(e) => err(e),
    }
}

const O_PATH: u32 = 0o10000000;

/// The `mmap` checks of a file, in Linux's order: after its size, a flag
/// `MAP_SHARED_VALIDATE` does not know is `EOPNOTSUPP`; a shared mapping that
/// writes needs a file open for reading and writing, any mapping one open
/// for reading, and a memfd sealed against writes refuses a shared mapping
/// that writes (seal_check_write).
fn check_mappable(
    file: &dyn FileHandle,
    prot: Prot,
    flags: u64,
    offset: u64,
    len: u64,
    noexec: bool,
) -> Result<(), Errno> {
    let regular = file.stat()?.mode & 0o170000 == 0o100000;
    // A regular file's mapping must end within the largest file size.
    if regular && i64::MAX as u64 - len.min(i64::MAX as u64) < offset {
        return Err(Errno::EOVERFLOW);
    }
    let sync = regular && maps_sync(file);
    let known = LEGACY_MAP_MASK | if sync { MAP_SYNC } else { 0 };
    if flags & MAP_TYPE == MAP_SHARED_VALIDATE && flags & !known != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let access = file.flags() & 3;
    let shared_write = flags & MAP_SHARED != 0 && prot.contains(Prot::WRITE);
    if shared_write && access != 2 || !file.opened_to_read() {
        return Err(Errno::EACCES);
    }
    // Nor does an append-only file open for writing map shared, whatever
    // the protection.
    if flags & MAP_SHARED != 0
        && access == 2
        && file
            .stat()
            .is_ok_and(|stat| crate::files::attributes::append_only(&stat))
    {
        return Err(Errno::EACCES);
    }
    // A file on a `noexec` mount maps for no execution (`EPERM`).
    if noexec && prot.contains(Prot::EXEC) {
        return Err(Errno::EPERM);
    }
    // Neither a file that is not regular nor one that /proc generates can
    // be read at an offset, which a mapping needs.
    // A BPF map's file maps by its own `mmap` ([`crate::bpf::mmap`]).
    let readable =
        regular && !crate::proc::unmappable(file) && file.read_at(0, &mut []) != Err(Errno::ENODEV);
    if !readable && !is_zero_device(file) && !crate::bpf::is_map(file) {
        return Err(Errno::ENODEV);
    }
    // A file's mapping never grows down (`do_mmap`), /dev/zero's included.
    if flags & MAP_GROWSDOWN != 0 {
        return Err(Errno::EINVAL);
    }
    if shared_write && write_sealed(file) {
        return Err(Errno::EPERM);
    }
    // A secret file maps shared only (secretmem_mmap_prepare).
    if flags & MAP_SHARED == 0
        && file
            .as_any()
            .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
            .is_some_and(crate::memfd::Memfd::is_secret)
    {
        return Err(Errno::EINVAL);
    }
    // Last, the file system's own `mmap_prepare` refuses `VM_SYNC`, which
    // `MAP_SYNC` gives any type, of a file that is not DAX's.
    if sync && flags & MAP_SYNC != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}
/// Whether the regular `file`'s file system takes `MAP_SYNC` for
/// `MAP_SHARED_VALIDATE` (`FOP_MMAP_SYNC`): ext4 and xfs, whose
/// `daxdev_mapping_supported` then refuses it for a file not of DAX, which
/// none is here. A host file system Linux has no number for is taken as
/// ext4, as for the other flags of a file system.
fn maps_sync(file: &dyn FileHandle) -> bool {
    const EXT4_SUPER_MAGIC: u64 = 0xef53;
    const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
    matches!(
        file.file_system(),
        Some(0 | EXT4_SUPER_MAGIC | XFS_SUPER_MAGIC)
    )
}
/// Whether `file` is a memfd sealed against writes, whose shared mappings
/// may not write.
fn write_sealed(file: &dyn FileHandle) -> bool {
    file.as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
        .is_some_and(|m| {
            m.seals() & (crate::memfd::F_SEAL_WRITE | crate::memfd::F_SEAL_FUTURE_WRITE) != 0
        })
}
/// Makes the new mapping `[at, at+len)` show the page cache of the file `d`
/// holds from `offset`, as a Linux `MAP_SHARED` mapping of a file. It may
/// become writable when the file is open for writing and not sealed
/// against it (Linux's `VM_MAYWRITE`).
/// Makes the pages of a `MAP_SHARED` mapping of `file` and gives them to
/// `map`, which maps them, while the seals of a memfd stay as they are.
fn shared_file(
    c: &Context<'_>,
    d: &crate::files::Descriptor,
    file: &std::sync::Arc<dyn FileHandle>,
    len: u64,
    offset: u64,
    prot: Prot,
    map: impl FnOnce(
        &paludarium_mmu::SharedPages,
        paludarium_mmu::SharedWrites,
    ) -> Result<GuestAddr, Errno>,
) -> Result<GuestAddr, Errno> {
    let len = GuestAddr(len).page_align_up().ok_or(Errno::ENOMEM)?.0;
    // A memfd's seals stay as they are until the mapping counts among the
    // writable ones; one added since `check_mappable` refuses it now.
    let memfd = file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>());
    let _sealing = memfd.map(crate::memfd::Memfd::lock_seals);
    if prot.contains(Prot::WRITE) && write_sealed(file.as_ref()) {
        return Err(Errno::EPERM);
    }
    let writes = match (file.flags() & 3 == 2, write_sealed(file.as_ref())) {
        (false, _) => paludarium_mmu::SharedWrites::ReadOnly,
        (true, true) => paludarium_mmu::SharedWrites::Sealed,
        (true, false) => paludarium_mmu::SharedWrites::Allowed,
    };
    let may_write = writes == paludarium_mmu::SharedWrites::Allowed;
    let cache = file_cache(c, d, file)?;
    let pages = cache.map(
        &crate::memfd::pages_source(file),
        crate::files::mapped(c, d),
        offset,
        len,
        may_write,
        crate::memfd::secret_charge(file),
    )?;
    map(&pages, writes)
}
/// The page cache of the file `d` holds, which keeps its size.
fn file_cache(
    c: &Context<'_>,
    d: &crate::files::Descriptor,
    file: &std::sync::Arc<dyn FileHandle>,
) -> Result<std::sync::Arc<crate::page_cache::FileCache>, Errno> {
    let stat = file.stat()?;
    let meter = c.mem.memory_meter();
    // Shared memory's file has its bytes in the memory.
    if let Some(memfd) = file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
        && let Some(memory) = memfd.memory()
    {
        let caches = &c.files.caches;
        return Ok(caches.cache_in(memfd.key(), meter, stat.size, Some(memory)));
    }
    let key = (crate::files::descriptor_device(c, d), stat.inode);
    Ok(c.files.caches.cache(key, meter, stat.size))
}
/// Whether a mapping of a `memfd_secret` file meets `[start, end)`: Linux's
/// `get_user_pages` refuses its pages (`check_vma_flags`), and its file has
/// no `fsync`.
fn maps_secret(mem: &AddressSpace, start: u64, end: u64) -> bool {
    mem.shared_fragments()
        .iter()
        .any(|f| f.secret && f.start < end && start < f.end)
}
fn is_zero_device(file: &dyn FileHandle) -> bool {
    file.as_any()
        .and_then(|v| v.downcast_ref::<crate::devices::Device>())
        .is_some_and(|d| d.kind() == crate::devices::Kind::Zero)
}

const MADV_DONTNEED: u64 = 4;
const MADV_REMOVE: u64 = 9;
const MADV_GUARD_INSTALL: u64 = 102;
const MADV_GUARD_REMOVE: u64 = 103;
const MADV_FREE: u64 = 8;
const MADV_POPULATE_READ: u64 = 22;
const MADV_POPULATE_WRITE: u64 = 23;
const MADV_DONTNEED_LOCKED: u64 = 24;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_COLLAPSE: u64 = 25;
const MADV_HWPOISON: u64 = 100;
const MADV_SOFT_OFFLINE: u64 = 101;

/// `mincore(addr, length, vec)`, as Linux's: each byte of `vec` says whether
/// its page is in memory, up to the first page that is not mapped, which is
/// `ENOMEM` after the bytes before it are written.
fn sys_mincore(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (addr, length, vec) = (a[0], a[1], a[2]);
    if addr & 4095 != 0 {
        return err(Errno::EINVAL);
    }
    if addr
        .checked_add(length)
        .is_none_or(|end| end > USER_ADDRESS_LIMIT)
    {
        return err(Errno::ENOMEM);
    }
    let pages = length.div_ceil(4096);
    if vec
        .checked_add(pages)
        .is_none_or(|end| end > USER_ADDRESS_LIMIT)
    {
        return err(Errno::EFAULT);
    }
    let mut done = 0;
    while done < pages {
        let mut piece = Vec::with_capacity(4096);
        let mut mapped = true;
        while mapped && piece.len() < 4096 && done + (piece.len() as u64) < pages {
            let page = addr + (done + piece.len() as u64) * 4096;
            match c.mem.resident(GuestAddr(page)) {
                Some(resident) => piece.push(u8::from(resident)),
                None => mapped = false,
            }
        }
        // Each chunk is one copy_to_user, up to the page that faults.
        if copy_whole(c.mem, vec + done, &piece).is_err() {
            return err(Errno::EFAULT);
        }
        if !mapped {
            return err(Errno::ENOMEM);
        }
        done += piece.len() as u64;
    }
    ok(0)
}

const MLOCK_ONFAULT: u32 = 1;
const MCL_CURRENT: u32 = 1;
const MCL_FUTURE: u32 = 2;
const MCL_ONFAULT: u32 = 4;

/// The capability that locks memory past RLIMIT_MEMLOCK.
const CAP_IPC_LOCK: u64 = 1 << 14;
const RLIMIT_MEMLOCK: usize = 8;

/// The caller's RLIMIT_MEMLOCK soft limit in pages, and whether it may
/// lock past it (`CAP_IPC_LOCK`).
fn lock_limit(c: &Context<'_>) -> (u64, bool) {
    let limit = c.processes.soft_limit(c.process.pid, RLIMIT_MEMLOCK) >> 12;
    (limit, c.process.credentials.capable(CAP_IPC_LOCK))
}

/// Whether the caller may lock memory at all (`can_do_mlock`): a
/// RLIMIT_MEMLOCK above 0, or `CAP_IPC_LOCK`.
fn can_do_mlock(c: &Context<'_>) -> bool {
    c.processes.soft_limit(c.process.pid, RLIMIT_MEMLOCK) != 0
        || c.process.credentials.capable(CAP_IPC_LOCK)
}

/// Whether `pages` more pages may be locked (`mlock_future_ok`): within
/// RLIMIT_MEMLOCK with what is locked, or with `CAP_IPC_LOCK`.
pub(crate) fn lock_fits(c: &Context<'_>, pages: u64) -> bool {
    let (limit, capable) = lock_limit(c);
    capable || pages.saturating_add(c.mem.locked_pages()) <= limit
}

/// `mlock`, `mlock2` and `munlock` of the pages `[addr, addr+len)`
/// touches, as Linux's `do_mlock` and `apply_vma_lock_flags`: a lock needs
/// `can_do_mlock` (`EPERM`) and room under RLIMIT_MEMLOCK for the pages
/// not locked yet (`ENOMEM`), unless the caller has `CAP_IPC_LOCK`. The
/// VMAs from `addr` take the new state up to a hole (`ENOMEM`). A lock that
/// is not `MLOCK_ONFAULT` then brings each page in (`__mm_populate`), a
/// writable private one by writing it ([`writes_in`]), and a
/// page that cannot be (no access, a guard page, past the end of its file)
/// gives `ENOMEM`, the VMAs locked.
fn lock_range(c: &Context<'_>, addr: u64, len: u64, lock: Option<paludarium_mmu::Lock>) -> Outcome {
    if lock.is_some() && !can_do_mlock(c) {
        return err(Errno::EPERM);
    }
    // Rounded as Linux's PAGE_ALIGN is, so a huge length may wrap to none.
    let length = len.wrapping_add(addr & 4095).wrapping_add(4095) & !4095;
    let start = addr & !4095;
    let Some(end) = start.checked_add(length) else {
        return err(Errno::EINVAL);
    };
    if length == 0 {
        return ok(0);
    }
    if lock.is_some() {
        let (limit, capable) = lock_limit(c);
        let mut locked = (length >> 12).saturating_add(c.mem.locked_pages());
        if locked > limit && !capable {
            locked -= c.mem.locked_pages_in(GuestAddr(start), end);
        }
        if locked > limit && !capable {
            return err(Errno::ENOMEM);
        }
    }
    if let Err(e) = c.mem.lock(GuestAddr(start), end, lock) {
        return err(e);
    }
    // Linux's `__mm_populate` fails to fault a page of a `memfd_secret`
    // file in (`EFAULT`, which `mlock` gives as `ENOMEM`), as GUP refuses
    // secret memory; `mlock_fixup` leaves its VMA unlocked.
    if lock == Some(paludarium_mmu::Lock::Populated) && maps_secret(c.mem, start, end) {
        return err(Errno::ENOMEM);
    }
    if lock == Some(paludarium_mmu::Lock::Populated) {
        let mut mappings: Vec<_> = c
            .mem
            .mappings()
            .filter(|m| m.start.0 < end && m.end() > start)
            .collect();
        mappings.sort_by_key(|m| m.start.0);
        const VM_PFNMAP: u64 = 1 << 10;
        const VM_IO: u64 = 1 << 14;
        let view = c.mem.view();
        for m in mappings {
            // Linux's `__mm_populate` passes a `VM_IO` or `VM_PFNMAP` VMA,
            // such as `[vvar_vclock]`, over before it asks whether the VMA is
            // accessible.
            if view
                .vma_from(m.start.0.max(start))
                .is_some_and(|vma| vma.flags & (VM_IO | VM_PFNMAP) != 0)
            {
                continue;
            }
            if m.prot == Prot::NONE {
                return err(Errno::ENOMEM);
            }
            let write = writes_in(c.mem, &m);
            let mut page = m.start.0.max(start);
            if write {
                mark_written_for(c.mem, page);
            }
            while page < m.end().min(end) {
                let faulted = if write {
                    write_in(c.mem, page).is_err()
                } else {
                    read_in(c.mem, page).is_err()
                };
                if faulted {
                    return err(Errno::ENOMEM);
                }
                page += 4096;
            }
        }
    }
    ok(0)
}

/// `mlock(addr, len)`.
fn sys_mlock(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    lock_range(c, a[0], a[1], Some(paludarium_mmu::Lock::Populated))
}

/// `munlock(addr, len)`.
fn sys_munlock(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    lock_range(c, a[0], a[1], None)
}

/// `mlock2(addr, len, flags)`: `MLOCK_ONFAULT` brings no page in, except
/// in a mapping of a `memfd_secret` file, which Linux's `mlock_fixup`
/// leaves without `VM_LOCKONFAULT`, so that `__mm_populate` still tries
/// to fault its pages in and fails (`ENOMEM`), as for `mlock`.
fn sys_mlock2(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let flags = a[2] as u32;
    if flags & !MLOCK_ONFAULT != 0 {
        return err(Errno::EINVAL);
    }
    let lock = if flags & MLOCK_ONFAULT != 0 {
        paludarium_mmu::Lock::OnFault
    } else {
        paludarium_mmu::Lock::Populated
    };
    let locked = lock_range(c, a[0], a[1], Some(lock));
    if matches!(locked, Outcome::Return(0)) && flags & MLOCK_ONFAULT != 0 {
        let start = a[0] & !4095;
        let length = a[1].wrapping_add(a[0] & 4095).wrapping_add(4095) & !4095;
        if maps_secret(c.mem, start, start.wrapping_add(length)) {
            return err(Errno::ENOMEM);
        }
    }
    locked
}

/// `mlockall(flags)`, as Linux's: the flags (`EINVAL`), `can_do_mlock`
/// (`EPERM`), then with `MCL_CURRENT` room for every mapped page under
/// RLIMIT_MEMLOCK (`ENOMEM`) unless the caller has `CAP_IPC_LOCK`. Every
/// mapping is locked with `MCL_CURRENT`, and every new one with
/// `MCL_FUTURE`; without `MCL_CURRENT` the mappings are left as they are.
fn sys_mlockall(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let flags = a[0] as u32;
    if flags == 0 || flags == MCL_ONFAULT || flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0
    {
        return err(Errno::EINVAL);
    }
    if !can_do_mlock(c) {
        return err(Errno::EPERM);
    }
    let lock = if flags & MCL_ONFAULT != 0 {
        paludarium_mmu::Lock::OnFault
    } else {
        paludarium_mmu::Lock::Populated
    };
    if flags & MCL_CURRENT != 0 {
        let (limit, capable) = lock_limit(c);
        let total: u64 = c.mem.mappings().map(|m| m.length >> 12).sum();
        if total > limit && !capable {
            return err(Errno::ENOMEM);
        }
    }
    c.mem.lock_all(
        (flags & MCL_CURRENT != 0).then_some(Some(lock)),
        (flags & MCL_FUTURE != 0).then_some(lock),
    );
    // `mm_populate(0, TASK_SIZE)`.
    if flags & MCL_CURRENT != 0 {
        populate_range_in(c.mem, 0, u64::MAX);
    }
    ok(0)
}

/// `munlockall()`: no mapping stays locked, and new ones are not.
fn sys_munlockall(c: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    c.mem.lock_all(Some(None), None);
    ok(0)
}

/// `set_robust_list(head, length)`: the list Linux walks when the thread ends.
fn sys_set_robust_list(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    if a[1] != crate::futex::ROBUST_LIST_HEAD {
        return err(Errno::EINVAL);
    }
    c.group.set_robust_list(c.tid, a[0]);
    ok(0)
}

fn sys_madvise(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    match madvise(c, a) {
        Ok(v) => ok(v),
        Err(e) => err(e),
    }
}

/// A part `[from, to)` of a discard: its check, or the drop of its pages
/// ([`advise`]).
pub(crate) type Part<'a> = dyn FnMut(u64, u64) -> Result<(), Errno> + 'a;

/// What a discard of `[start, end)` goes through, with the check and the
/// drop of each of its parts ([`crate::userfaultfd::remove`]).
pub(crate) type Removing<'a> =
    dyn FnMut(u64, u64, &mut Part<'_>, &mut Part<'_>) -> Result<(), Errno> + 'a;

/// A discard that tells no `userfaultfd`: the drop of the whole range.
#[cfg(test)]
pub(crate) fn untold(
    start: u64,
    end: u64,
    _check: &mut Part<'_>,
    drop: &mut Part<'_>,
) -> Result<(), Errno> {
    drop(start, end)
}

pub(crate) fn madvise(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let (mem, credentials) = (c.mem, c.process.credentials.clone());
    let mut removing = |from, to, check: &mut Part<'_>, drop: &mut Part<'_>| {
        crate::userfaultfd::remove(c, from, to, check, drop)
    };
    let mut poisoned = None;
    let result = advise(
        mem,
        &credentials,
        a[0],
        a[1],
        a[2],
        &mut removing,
        &mut poisoned,
    );
    if let Some(page) = poisoned {
        signals::queue(c.process, poisoned_sigbus(page));
    }
    if result == Err(paludarium_mmu::GUARD_RESTART) {
        return Err(restart_guard_install(c, nr::MADVISE));
    }
    result.map(|()| 0)
}

/// An install of guards that has to start again
/// ([`paludarium_mmu::GUARD_RESTART`]), by the call `number`: Linux's
/// `madvise_guard_install` gives `restart_syscall`, and the call runs again
/// and again, until a signal is to be taken and after its handler too
/// (`ERESTARTNOINTR`). Here the thread waits for the signal, and the call is
/// to run again after any handler.
pub(crate) fn restart_guard_install(c: &mut Context<'_>, number: u64) -> Errno {
    let error = match wait_for_signal(c) {
        Err(error) => error,
        Ok(_) => Errno(4),
    };
    if error == Errno(4) {
        c.process.restart = Some(number);
        c.process.seccomp_restart = Some(true);
    }
    error
}

/// `madvise(addr, len, advice)` on `mem`, which `process_madvise` gives
/// each of its ranges of the caller's own memory too. Implemented are
/// `MADV_WILLNEED`; `MADV_COLD`, which makes the pages old
/// ([`AddressSpace::advise_cold`]), and `MADV_PAGEOUT`, which nothing to
/// reclaim makes a hint; the access-pattern hints, KSM's `MADV_MERGEABLE`
/// and `MADV_UNMERGEABLE` and THP's `MADV_HUGEPAGE` and `MADV_NOHUGEPAGE`,
/// which change only the flags of the VMAs (`/proc/<pid>/smaps` shows
/// them), as no page here depends on them; the discards `MADV_DONTNEED`,
/// `MADV_DONTNEED_LOCKED` (which takes locked VMAs too) and `MADV_FREE`,
/// which keeps the contents but makes the pages clean and lazily freeable
/// ([`AddressSpace::advise_free`]);
/// and `MADV_POPULATE_READ` and `MADV_POPULATE_WRITE` ([`populate`]); and
/// the flags `fork` and core dumps look at, `MADV_DONTFORK`, `MADV_DOFORK`,
/// `MADV_WIPEONFORK`, `MADV_KEEPONFORK`, `MADV_DONTDUMP` and `MADV_DODUMP`
/// ([`AddressSpace::advise_flags`]); and `MADV_REMOVE`, which frees shared
/// memory as a hole punched in its file ([`remove`]); `MADV_COLLAPSE`,
/// which collapses private anonymous memory as Linux does, but for the huge
/// page itself ([`AddressSpace::collapse`]); and `MADV_HWPOISON` and
/// `MADV_SOFT_OFFLINE` ([`inject_error`]), whose SIGBUS is left in
/// `poisoned`. The others are rejected rather than ignored, so that a guest
/// relying on one of them notices. A discard goes through `removing`, which
/// tells the `userfaultfd`s of each part before it drops it
/// (`userfaultfd_remove`), or [`untold`].
pub(crate) fn advise(
    mem: &AddressSpace,
    credentials: &credentials::Credentials,
    addr: u64,
    len: u64,
    advice: u64,
    removing: &mut Removing<'_>,
    poisoned: &mut Option<u64>,
) -> Result<(), Errno> {
    if !matches!(
        advice,
        0..=4
            | 8..=MADV_COLLAPSE
            | MADV_HWPOISON
            | MADV_SOFT_OFFLINE
            | MADV_GUARD_INSTALL
            | MADV_GUARD_REMOVE
    ) {
        return Err(Errno::EINVAL);
    }
    if addr & 4095 != 0 {
        return Err(Errno::EINVAL);
    }
    let Some(length) = len.checked_add(4095).map(|l| l & !4095) else {
        return Err(Errno::EINVAL);
    };
    if length == 0 {
        return Ok(());
    }
    let Some(end) = addr.checked_add(length) else {
        return Err(Errno::EINVAL);
    };
    if advice == MADV_HWPOISON || advice == MADV_SOFT_OFFLINE {
        return inject_error(mem, credentials, addr, len, advice, poisoned);
    }
    if end > USER_ADDRESS_LIMIT {
        return Err(Errno::ENOMEM);
    }
    // A `VM_PFNMAP` VMA's pages are not dropped, nor without
    // `MADV_DONTNEED_LOCKED` a locked one's, nor huge pages from within one
    // (`madvise_dontneed_free_valid_vma`).
    if advice == MADV_DONTNEED_LOCKED || advice == MADV_DONTNEED {
        let stop = mem.first_undiscardable(GuestAddr(addr), end, advice == MADV_DONTNEED);
        return short_of(mem, addr, end, stop, true, |to| {
            // A sealed VMA refuses before its event (`can_madvise_modify`).
            let mut check = |from: u64, _| {
                if mem.refuses_discard_at(GuestAddr(from)) {
                    Err(Errno::EPERM)
                } else {
                    Ok(())
                }
            };
            let mut drop = |from: u64, to: u64| mem.discard_shared(GuestAddr(from), to - from);
            removing(addr, to, &mut check, &mut drop)
        });
    }
    if advice == MADV_REMOVE {
        return short_of_locked(mem, addr, end, true, |to| {
            // The checks of the VMA come before the event.
            let mut check = |from: u64, to: u64| match mem.removals(GuestAddr(from), to).0.first() {
                Some(Err(e)) => Err(*e),
                _ => Ok(()),
            };
            let mut drop = |from: u64, to: u64| {
                let (removals, hole) = mem.removals(GuestAddr(from), to);
                for removal in removals {
                    remove(credentials, &removal?)?;
                }
                if hole { Err(Errno::ENOMEM) } else { Ok(()) }
            };
            removing(addr, to, &mut check, &mut drop)
        });
    }
    if advice == MADV_GUARD_INSTALL {
        return short_of_locked(mem, addr, end, true, |to| {
            mem.guard(GuestAddr(addr), to, true)
        });
    }
    if advice == MADV_GUARD_REMOVE {
        return mem.guard(GuestAddr(addr), end, false);
    }
    if advice == MADV_COLLAPSE {
        return mem.collapse(GuestAddr(addr), end);
    }
    let flag = match advice {
        0 => Some(paludarium_mmu::FlagAdvice::Read(None)),
        1 => Some(paludarium_mmu::FlagAdvice::Read(Some(
            paludarium_mmu::ReadHint::Random,
        ))),
        2 => Some(paludarium_mmu::FlagAdvice::Read(Some(
            paludarium_mmu::ReadHint::Sequential,
        ))),
        12 => Some(paludarium_mmu::FlagAdvice::Mergeable(true)),
        13 => Some(paludarium_mmu::FlagAdvice::Mergeable(false)),
        14 => Some(paludarium_mmu::FlagAdvice::HugePages(true)),
        15 => Some(paludarium_mmu::FlagAdvice::HugePages(false)),
        10 => Some(paludarium_mmu::FlagAdvice::DontFork),
        11 => Some(paludarium_mmu::FlagAdvice::DoFork),
        16 => Some(paludarium_mmu::FlagAdvice::DontDump),
        17 => Some(paludarium_mmu::FlagAdvice::DoDump),
        18 => Some(paludarium_mmu::FlagAdvice::WipeOnFork),
        19 => Some(paludarium_mmu::FlagAdvice::KeepOnFork),
        _ => None,
    };
    if let Some(flag) = flag {
        return mem.advise_flags(GuestAddr(addr), end, flag);
    }
    if advice == MADV_POPULATE_READ || advice == MADV_POPULATE_WRITE {
        return populate(mem, addr, end, advice == MADV_POPULATE_WRITE);
    }
    if advice == MADV_FREE {
        // Linux frees such pages only under memory pressure, which the
        // emulator never has, so their contents stay as they are; their
        // poison markers go at once (`madvise_free_pte_range`).
        return short_of_locked(mem, addr, end, true, |to| {
            // The event comes before the check of the VMA's kind
            // (`madvise_free_single_vma`).
            // Its pages are made clean and lazily freeable.
            let mut drop = |from: u64, to: u64| {
                mem.check_private_anonymous(GuestAddr(from), to - from)?;
                mem.clear_poisons(GuestAddr(from), to - from);
                mem.advise_free(GuestAddr(from), to);
                Ok(())
            };
            removing(addr, to, &mut |_, _| Ok(()), &mut drop)
        });
    }
    // MADV_COLD and MADV_PAGEOUT take no locked VMA (`can_madv_lru_vma`).
    if advice == MADV_COLD || advice == MADV_PAGEOUT {
        let stop = mem.first_off_lru(GuestAddr(addr), end);
        // MADV_COLD makes the pages it reaches old (`folio_deactivate`).
        // The VMAs it finds take it, though a hole makes it `ENOMEM`
        // (`madvise_walk_vmas`).
        return short_of(mem, addr, end, stop, false, |to| {
            if advice == MADV_COLD {
                mem.advise_cold(GuestAddr(addr), to);
            }
            covered(mem, addr, to)
        });
    }
    covered(mem, addr, end)
}

/// `MADV_HWPOISON` and `MADV_SOFT_OFFLINE` of `[addr, addr+len)`, which
/// Linux's `do_madvise` hands to `madvise_inject_error` once the range's
/// arguments are checked, before the address limit or any VMA: without
/// `CAP_SYS_ADMIN` over the machine they are `EPERM`. With it each page in
/// turn is brought in by reading it, as `get_user_pages_fast` does: one no
/// mapping holds, that may not be read, that maps a `memfd_secret` file or
/// that cannot be brought in is `EFAULT`, a poisoned one `EHWPOISON`,
/// after the pages before it. `MADV_SOFT_OFFLINE` then moves the page's
/// contents to another page, which nothing here can tell from staying, but
/// the zero page is a kernel page Linux master's `soft_offline_page`
/// refuses (`ENOTRECOVERABLE`). `MADV_HWPOISON` poisons the page as
/// `memory_failure` does ([`AddressSpace::hw_poison`]), and the first page
/// poisoned is the address of the SIGBUS (`BUS_MCEERR_AR`) the caller gets
/// at once, `kill_proc` forcing it on the current task; `poisoned` is
/// given it.
fn inject_error(
    mem: &AddressSpace,
    credentials: &credentials::Credentials,
    addr: u64,
    len: u64,
    advice: u64,
    poisoned: &mut Option<u64>,
) -> Result<(), Errno> {
    if !credentials.capable(credentials::CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    // `start + len_in`, which the checks before kept from wrapping.
    let end = addr + len;
    let mut page = addr;
    while page < end {
        let readable = mem
            .mappings()
            .find(|m| m.start.0 <= page && page < m.end())
            .is_some_and(|m| m.prot.contains(Prot::READ));
        if !readable || maps_secret(mem, page, page + 4096) {
            return Err(Errno::EFAULT);
        }
        match mem.read(GuestAddr(page), &mut [0]) {
            // `VM_FAULT_HWPOISON` is `EHWPOISON`.
            Err(fault) if fault.poison => return Err(Errno(133)),
            Err(_) => return Err(Errno::EFAULT),
            Ok(()) => {}
        }
        if advice == MADV_SOFT_OFFLINE {
            if mem.page_state(GuestAddr(page)) == Some(paludarium_mmu::PageState::Zero) {
                return Err(Errno(131)); // ENOTRECOVERABLE
            }
        } else {
            mem.hw_poison(GuestAddr(page))?;
            poisoned.get_or_insert(page);
        }
        page += 4096;
    }
    Ok(())
}

/// The SIGBUS Linux's `kill_proc` forces on the task whose
/// `MADV_HWPOISON` poisoned the page at `addr` (`force_sig_mceerr` with
/// `BUS_MCEERR_AR`), which no mask or `SIG_IGN` keeps back.
pub(crate) fn poisoned_sigbus(addr: u64) -> signals::PendingSignal {
    signals::PendingSignal {
        number: paludarium_types::signal::SIGBUS,
        code: signals::BUS_MCEERR_AR,
        addr,
        ..crate::rseq::forced_sigsegv()
    }
}

/// Whether `[addr, end)` is mapped through (`ENOMEM` for a hole).
fn covered(mem: &AddressSpace, addr: u64, end: u64) -> Result<(), Errno> {
    let mapped = mem.mappings().filter(|m| m.start.0 < end && m.end() > addr);
    let covered = mapped.fold(addr, |covered, m| {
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

/// `op` over `[addr, end)` up to the first locked VMA, which refuses the
/// advice as Linux's `madvise_walk_vmas` meets it: `EINVAL`, or first
/// `EPERM` for advice that `discards` the pages of sealed memory
/// (`can_madvise_modify`). An error before it stands, but not the `ENOMEM`
/// of a hole, which Linux gives only once the walk is done.
fn short_of_locked(
    mem: &AddressSpace,
    addr: u64,
    end: u64,
    discards: bool,
    op: impl FnOnce(u64) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let stop = mem.first_locked(GuestAddr(addr), end);
    short_of(mem, addr, end, stop, discards, op)
}

/// The same, short of the mapping `stop` the advice may not take.
fn short_of(
    mem: &AddressSpace,
    addr: u64,
    end: u64,
    stop: Option<paludarium_mmu::Mapping>,
    discards: bool,
    op: impl FnOnce(u64) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let Some(stop) = stop else {
        return op(end);
    };
    let at = stop.start.0.max(addr);
    if at > addr {
        match op(at) {
            Ok(()) | Err(Errno::ENOMEM) => {}
            Err(e) => return Err(e),
        }
    }
    if discards && mem.refuses_discard_at(GuestAddr(at)) {
        return Err(Errno::EPERM);
    }
    Err(Errno::EINVAL)
}

/// Frees what `MADV_REMOVE` found in a VMA, as Linux's `madvise_remove`
/// punches a hole in the VMA's file: in a file's page cache as `fallocate`
/// would ([`crate::files::punch_hole`]); in shared anonymous memory and a
/// System V segment, whose files are tmpfs's, by zeroing its pages. Any
/// other file has no `fallocate` (`EOPNOTSUPP`).
fn remove(
    credentials: &credentials::Credentials,
    removal: &paludarium_mmu::Removal,
) -> Result<(), Errno> {
    let Some(source) = removal.pages.source() else {
        removal
            .pages
            .zero(removal.offset, removal.offset.wrapping_add(removal.len));
        return Ok(());
    };
    let any = source.as_any().ok_or(Errno::EOPNOTSUPP)?;
    if let Some(pages) = any.downcast_ref::<crate::page_cache::FilePages>() {
        return crate::files::punch_hole(credentials, pages.file(), removal.offset, removal.len);
    }
    if any.is::<crate::shm::Attachment>() {
        removal
            .pages
            .zero(removal.offset, removal.offset.wrapping_add(removal.len));
        return Ok(());
    }
    Err(Errno::EOPNOTSUPP)
}

/// Whether Linux's `populate_vma_page_range` brings the pages of `m` in by
/// writing them (`FOLL_WRITE`): a private mapping that may be written,
/// whose file pages then become copies of their own, as a write fault
/// breaks COW. Any other is brought in by reading.
fn writes_in(mem: &AddressSpace, m: &paludarium_mmu::Mapping) -> bool {
    m.prot.contains(Prot::WRITE) && mem.shared_offset(m.start).is_none()
}

/// Brings the pages of `[start, end)` in as Linux's `mm_populate` does,
/// whose errors its callers ignore: in each mapping there, a private one
/// that may be written by writing them ([`write_in`]), any other by
/// reading them (`FOLL_FORCE`), which takes a shmem file's page into the
/// file (charging it to a tmpfs mount). A mapping locked on fault
/// (`VM_LOCKONFAULT`), with no access, or whose file makes it `VM_IO` or
/// `VM_PFNMAP` (a perf ring's) is passed over, and so is one of a
/// `memfd_secret` file, which `get_user_pages` refuses; a page that
/// cannot be brought in (past the end of its file, or past a tmpfs
/// mount's size) ends its mapping's, as `__get_user_pages` stops there and
/// `__mm_populate` goes on at the next VMA.
fn populate_range_in(mem: &AddressSpace, start: u64, end: u64) {
    let mut mappings: Vec<_> = mem
        .mappings()
        .filter(|m| m.start.0 < end && m.end() > start)
        .collect();
    mappings.sort_by_key(|m| m.start.0);
    const VM_PFNMAP: u64 = 1 << 10;
    const VM_IO: u64 = 1 << 14;
    let view = mem.view();
    for m in mappings {
        let (from, to) = (m.start.0.max(start), m.end().min(end));
        if m.locked == Some(paludarium_mmu::Lock::OnFault)
            || m.prot == Prot::NONE
            || maps_secret(mem, from, to)
            || view
                .vma_from(from)
                .is_some_and(|vma| vma.flags & (VM_IO | VM_PFNMAP) != 0)
        {
            continue;
        }
        let write = writes_in(mem, &m);
        if write {
            mark_written_for(mem, from);
        }
        let mut page = from;
        while page < to {
            let faulted = if write {
                write_in(mem, page).is_err()
            } else {
                read_in(mem, page).is_err()
            };
            if faulted {
                break;
            }
            page += 4096;
        }
    }
}

/// Brings the pages of `[start, end)` in by writing them ([`write_in`]),
/// in each private mapping there that may be written ([`writes_in`]), as
/// Linux's `populate_vma_page_range` does with `FOLL_WRITE` for
/// `mprotect_fixup`, and leaves the others: a page that cannot be written
/// in (past the end of its file) ends its mapping's, whose error is
/// ignored, and so does one a `userfaultfd` should fill, as the space's
/// lock is kept (`locked` null, so no `FOLL_UNLOCKABLE`). Each such mapping
/// is marked written first ([`mark_written_for`]).
fn write_range_in(mem: &AddressSpace, start: u64, end: u64) {
    let mappings: Vec<_> = mem
        .mappings()
        .filter(|m| m.start.0 < end && m.end() > start && writes_in(mem, m))
        .collect();
    for m in mappings {
        let mut page = m.start.0.max(start);
        mark_written_for(mem, page);
        paludarium_mmu::faults::through_gup_locked(|| {
            while page < m.end().min(end) && write_page(mem, page).is_ok() {
                page += 4096;
            }
        });
    }
}

/// Gives the mapping at `page` its `anon_vma`, as the write fault that
/// brings a page of it in does before anything else (`do_cow_fault` and
/// `wp_page_copy` call `vmf_anon_prepare` first): it has one even when
/// the page then cannot be brought in. Done once per mapping, before its
/// first [`write_in`].
fn mark_written_for(mem: &AddressSpace, page: u64) {
    mem.mark_written(GuestAddr(page), 1);
}

/// Brings the page at `page` in by writing it, as a write fault does,
/// leaving its bytes as they were: a private page gets a copy of its own.
/// The caller has marked its mapping written ([`mark_written_for`]). It
/// is `get_user_pages` with `FOLL_WRITE` (`populate_vma_page_range`,
/// `faultin_page_range`), so its fault is no `perf` event
/// ([`paludarium_mmu::faults::through_gup`]).
fn write_in(mem: &AddressSpace, page: u64) -> Result<(), paludarium_mmu::Fault> {
    paludarium_mmu::faults::through_gup(|| write_page(mem, page))
}

/// [`write_in`], as the caller goes through `get_user_pages`.
fn write_page(mem: &AddressSpace, page: u64) -> Result<(), paludarium_mmu::Fault> {
    mem.atomic(
        GuestAddr(page),
        paludarium_mmu::AtomicWidth::W8,
        paludarium_mmu::AtomicOp::Add(0),
    )
    .map(drop)
}

/// Brings the page at `page` in by reading it whatever its protection, as
/// `populate_vma_page_range` does with `FOLL_FORCE`
/// ([`AddressSpace::populate`]).
fn read_in(mem: &AddressSpace, page: u64) -> Result<(), paludarium_mmu::Fault> {
    paludarium_mmu::faults::through_gup(|| mem.populate(GuestAddr(page)))
}

/// `MADV_POPULATE_READ` and `MADV_POPULATE_WRITE` of `[addr, end)`, as
/// Linux's `madvise_populate` faults the pages in a page at a time: a page
/// no mapping holds ends it with `ENOMEM`, one whose mapping may not be read
/// (or, with `write`, written), or that `get_user_pages` refuses (a
/// `memfd_secret` file's, or a mapping of no pages, `VM_IO | VM_PFNMAP`,
/// such as a `perf` ring), with `EINVAL`, and one that cannot be brought in (past the end of its file,
/// `SIGBUS`) with `EFAULT`, or poisoned (`UFFDIO_POISON`) with `EHWPOISON`,
/// after the pages before it. One a `userfaultfd` fills is waited for, with
/// the space unlocked: its mapping is looked up again after. A read maps what a read would (the zero page of
/// private anonymous memory); a write breaks copy-on-write as a write
/// would, and leaves the bytes as they are. Both go through
/// `get_user_pages` without `FOLL_FORCE` (`faultin_page_range`), so their
/// faults count to the caller's `min_flt` with no `perf` event.
fn populate(mem: &AddressSpace, addr: u64, end: u64, write: bool) -> Result<(), Errno> {
    let mut at = addr;
    while at < end {
        let Some(mapping) = mem.mappings().find(|m| m.start.0 <= at && at < m.end()) else {
            return Err(Errno::ENOMEM);
        };
        let needed = if write { Prot::WRITE } else { Prot::READ };
        let stop = mapping.end().min(end);
        // `check_vma_flags` refuses it, which `FOLL_MADV_POPULATE` makes
        // `EINVAL`: a `memfd_secret` file's, or a mapping of no pages
        // (`VM_IO | VM_PFNMAP`, a `perf` ring's).
        if !mapping.prot.contains(needed) || mem.refuses_gup(at, stop) {
            return Err(Errno::EINVAL);
        }
        if write {
            mark_written_for(mem, at);
        }
        while at < stop {
            let faulted = if write {
                write_in(mem, at).err()
            } else {
                paludarium_mmu::faults::through_gup(|| mem.read(GuestAddr(at), &mut [0])).err()
            };
            match faulted {
                // `VM_FAULT_HWPOISON` is `EHWPOISON`.
                Some(fault) if fault.poison => return Err(Errno(133)),
                Some(_) => {
                    let now = mem.mappings().find(|m| m.start.0 <= at && at < m.end());
                    return Err(match now {
                        None => Errno::ENOMEM,
                        Some(m) if !m.prot.contains(needed) || mem.refuses_gup(at, at + 4096) => {
                            Errno::EINVAL
                        }
                        Some(_) => Errno::EFAULT,
                    });
                }
                None => {}
            }
            at += 4096;
        }
    }
    Ok(())
}

/// `map_shadow_stack(addr, size, flags)`, as Linux's on a CPU without
/// user shadow stacks, which the virtual CPU is (`CPUID` reports no
/// `CET_SS`): `EOPNOTSUPP` before anything is looked at.
/// `uretprobe()`, which only the return probe's trampoline may call. No
/// probe is ever set here, so there is no trampoline: Linux then forces
/// `SIGILL` on the caller (`SI_KERNEL`) and returns -1.
fn sys_uretprobe(c: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    signals::queue(c.process, forced_sigill());
    ok(u64::MAX)
}

/// `uprobe()`, which only a probe's trampoline may call: from anywhere else
/// `EPROTO`, and there is never a trampoline here.
fn sys_uprobe(_: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    err(Errno(71))
}

/// `force_sig(SIGILL)`: a `SIGILL` a mask or `SIG_IGN` does not keep back.
fn forced_sigill() -> signals::PendingSignal {
    signals::PendingSignal {
        number: paludarium_types::signal::SIGILL,
        ..crate::rseq::forced_sigsegv()
    }
}

fn sys_map_shadow_stack(_: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    err(Errno::EOPNOTSUPP)
}

fn sys_mprotect(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    mprotect_with_key(c, a, true)
}

/// `pkey_mprotect(addr, len, prot, pkey)`, as Linux's on a CPU without
/// protection keys, which the virtual CPU is (`CPUID` reports no PKU): no key
/// is ever allocated there, not even the default key 0, so only `-1` (no key)
/// is accepted, and that is `mprotect`. Any other key is `EINVAL` once the
/// checks Linux makes before it pass (see [`mprotect_with_key`]).
fn sys_pkey_mprotect(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    // An `int`, sign-extended when the arguments were read.
    mprotect_with_key(c, a, a[3] == u64::MAX)
}

/// Linux's `do_mprotect_pkey`, in its order: `PROT_GROWSDOWN` with
/// `PROT_GROWSUP`, a misaligned start, an empty range (which succeeds even
/// with bad bits), an end that overflows (`ENOMEM`), unknown bits, and only
/// then the key (`allocated` is false for a key that is not) and the
/// mappings. `PROT_GROWSDOWN` extends the range down to the start of the
/// first VMA in it, which must grow down (the main stack, or a mapping made
/// with `MAP_GROWSDOWN`); `PROT_GROWSUP` is `EINVAL` where a VMA holds the
/// start, as no VMA grows up on x86-64.
fn mprotect_with_key(c: &mut Context<'_>, a: [u64; 6], allocated: bool) -> Outcome {
    const PROT_SEM: u64 = 0x8;
    const PROT_GROWSDOWN: u64 = 0x0100_0000;
    const PROT_GROWSUP: u64 = 0x0200_0000;
    let (start, len) = (a[0], a[1]);
    let grows = a[2] & (PROT_GROWSDOWN | PROT_GROWSUP);
    if grows == PROT_GROWSDOWN | PROT_GROWSUP || start & 4095 != 0 {
        return err(Errno::EINVAL);
    }
    if len == 0 {
        return ok(0);
    }
    let end = start.wrapping_add(len.wrapping_add(4095) & !4095);
    if end <= start {
        return err(Errno::ENOMEM);
    }
    // PROT_SEM has no effect on x86-64, but Linux accepts it.
    let Some(prot) = Prot::from_bits(a[2] & !(grows | PROT_SEM)) else {
        return err(Errno::EINVAL);
    };
    if !allocated {
        return err(Errno::EINVAL);
    }
    let prot = read_implies_exec(c.process, prot);
    let mut start = start;
    if grows != 0 {
        let Some(first) = c
            .mem
            .mappings()
            .find(|m| m.end() > start && m.start.0 < end)
        else {
            return err(Errno::ENOMEM);
        };
        if grows == PROT_GROWSUP {
            return err(if first.start.0 > start {
                Errno::ENOMEM
            } else {
                Errno::EINVAL
            });
        }
        if !first.grows_down {
            return err(Errno::EINVAL);
        }
        start = c
            .mem
            .vma_at(first.start)
            .map_or(first.start.0, |(at, _)| at.0);
    }
    // `mprotect_fixup`'s `perf_event_mmap` of each VMA it changes.
    let before = crate::perf::protections(c, start, end);
    // A locked private mapping made writable is written in, so that its
    // first write takes no fault (`mprotect_fixup`'s "trigger COW"), unless
    // it is locked on fault (`populate_vma_page_range` does nothing then).
    let copied: Vec<(u64, u64)> = c
        .mem
        .mappings_in(start, end)
        .into_iter()
        .filter(|m| {
            m.locked == Some(paludarium_mmu::Lock::Populated)
                && !m.prot.contains(Prot::WRITE)
                && c.mem.shared_offset(m.start).is_none()
        })
        .map(|m| (m.start.0.max(start), m.end().min(end)))
        .collect();
    // Private memory that becomes writable charges against overcommit
    // (`mprotect_fixup`).
    let charge = if prot.contains(Prot::WRITE) {
        overcommit(c)
    } else {
        paludarium_mmu::Overcommit::Always
    };
    match c
        .mem
        .protect_charged(GuestAddr(start), end - start, prot, charge)
    {
        Ok(()) => {
            crate::perf::reprotected(c, start, end, before);
            if prot.contains(Prot::WRITE) {
                for (from, to) in copied {
                    write_range_in(c.mem, from, to);
                }
            }
            ok(0)
        }
        Err(e) => err(e),
    }
}

/// `pkey_alloc(flags, access_rights)`: `EINVAL` whatever its arguments, as
/// Linux on a CPU without protection keys, which has a key to give but no
/// register for its rights (`arch_set_user_pkey_access`).
fn sys_pkey_alloc(_: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    err(Errno::EINVAL)
}

/// `pkey_free(pkey)`: `EINVAL`, as no key is allocated (see
/// [`sys_pkey_mprotect`]).
fn sys_pkey_free(_: &mut Context<'_>, _: [u64; 6]) -> Outcome {
    err(Errno::EINVAL)
}

/// Entries a local descriptor table holds (`LDT_ENTRIES`), 8 bytes each.
const LDT_ENTRIES: u64 = 8192;

/// `modify_ldt(func, ptr, bytecount)` on the address space's local
/// descriptor table, as Linux's `arch/x86/kernel/ldt.c`: 0 reads it, 1 and
/// 0x11 write one entry (the old and the new mode), 2 reads the default
/// table, all zeros; any other function is `ENOSYS`. The result is Linux's
/// `int` as an `unsigned int`, so an error reaches the guest as, say,
/// `0xffffffea` rather than `-EINVAL`.
fn sys_modify_ldt(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (ptr, bytecount) = (a[1], a[2]);
    let result = match a[0] as u32 {
        0 => read_ldt(c.mem, ptr, bytecount),
        1 => write_ldt(c.mem, ptr, bytecount, true),
        2 => zero_user(c.mem, ptr, bytecount.min(128)),
        0x11 => write_ldt(c.mem, ptr, bytecount, false),
        _ => Err(Errno::ENOSYS),
    };
    if matches!(a[0] as u32, 1 | 0x11) && result.is_ok() {
        refresh_ldt_segments(c.cpu, c.mem);
    }
    ok(u64::from(
        result.unwrap_or_else(Errno::to_syscall_return) as u32
    ))
}

/// `refresh_ldt_segments`: once the table has changed, DS and ES load
/// again if they name an LDT entry, and become null if it no longer loads
/// (`loadsegment`'s fixup). Only the calling thread's are, where Linux's
/// `flush_ldt` reloads them on every CPU that runs the address space.
fn refresh_ldt_segments(cpu: &mut CpuState, mem: &AddressSpace) {
    use paludarium_cpu::segments;
    let ldt = mem
        .ldt()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for sreg in [segments::DS, segments::ES] {
        let selector = cpu.segments[sreg];
        if selector & 4 != 0 && segments::check_data(selector, &ldt).is_err() {
            cpu.segments[sreg] = 0;
        }
    }
}

/// Writes `len` zero bytes at `ptr` and gives `len` (`EFAULT` if it
/// cannot).
fn zero_user(mem: &AddressSpace, ptr: u64, len: u64) -> Result<u64, Errno> {
    copy_whole(mem, ptr, &vec![0; len as usize])?;
    Ok(len)
}

/// `read_ldt`: nothing (0) while the space has no table; else the entries,
/// at most `bytecount` bytes and at most the whole table's, and zeros up
/// to `bytecount`, which it gives.
fn read_ldt(mem: &AddressSpace, ptr: u64, bytecount: u64) -> Result<u64, Errno> {
    // Copied out with its lock let go, as a signal's return and a segment
    // load take it, and the copy may wait for a `userfaultfd`.
    let mut bytes: Vec<u8> = mem
        .ldt()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .flat_map(|d| d.to_le_bytes())
        .collect();
    if bytes.is_empty() {
        return Ok(0);
    }
    let bytecount = bytecount.min(LDT_ENTRIES * 8);
    bytes.resize(bytecount as usize, 0);
    // The entries' copy_to_user and the rest's clear_user, each up to the
    // page that faults.
    copy_whole(mem, ptr, &bytes)?;
    Ok(bytecount)
}

/// `write_ldt`: one `struct user_desc` (16 bytes, else `EINVAL`), read
/// before its entry number (8192 or more is `EINVAL`) and contents are
/// checked (contents 3, a conforming code segment, is `EINVAL` unless the
/// mode is the new one and the segment is not present). An empty one, or
/// in the old mode one of no base and no limit, clears the entry;
/// otherwise it becomes Linux's `fill_ldt` descriptor (accessed, user,
/// privilege 3, never 64-bit), without the `useable` bit in the old mode.
/// The table grows to hold the entry and never shrinks.
fn write_ldt(mem: &AddressSpace, ptr: u64, bytecount: u64, old: bool) -> Result<u64, Errno> {
    if bytecount != 16 {
        return Err(Errno::EINVAL);
    }
    let [entry, base, limit, flags] = read_words32(mem, ptr)?;
    let bit = |n: u32| u64::from(flags >> n & 1);
    let (seg_32bit, contents, read_exec_only) = (bit(0), u64::from(flags >> 1 & 3), bit(3));
    let (limit_in_pages, not_present, useable) = (bit(4), bit(5), bit(6));
    if u64::from(entry) >= LDT_ENTRIES || contents == 3 && (old || not_present == 0) {
        return Err(Errno::EINVAL);
    }
    let empty = base == 0
        && limit == 0
        && contents == 0
        && read_exec_only == 1
        && seg_32bit == 0
        && limit_in_pages == 0
        && not_present == 1
        && useable == 0;
    let descriptor = if old && base == 0 && limit == 0 || empty {
        0
    } else {
        let (base, limit) = (u64::from(base), u64::from(limit));
        let kind = (read_exec_only ^ 1) << 1 | contents << 2 | 1;
        let available = if old { 0 } else { useable };
        limit & 0xffff
            | (base & 0xff_ffff) << 16
            | kind << 40
            | 1 << 44
            | 3 << 45
            | (not_present ^ 1) << 47
            | (limit >> 16 & 0xf) << 48
            | available << 52
            | seg_32bit << 54
            | limit_in_pages << 55
            | (base >> 24) << 56
    };
    let mut ldt = mem
        .ldt()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let at = entry as usize;
    if ldt.len() <= at {
        ldt.resize(at + 1, 0);
    }
    ldt[at] = descriptor;
    Ok(0)
}

/// Four 32-bit words at `ptr` (`EFAULT` if they cannot be read).
fn read_words32(mem: &AddressSpace, ptr: u64) -> Result<[u32; 4], Errno> {
    let mut b = [0; 16];
    mem.read(GuestAddr(ptr), &mut b)
        .map_err(|_| Errno::EFAULT)?;
    Ok(std::array::from_fn(|i| {
        u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]])
    }))
}

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;

fn sys_mremap(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (addr, old_len, new_len, flags, new_addr) = (a[0], a[1], a[2], a[3], a[4]);
    // The other flag rules depend on the rounded lengths (see `remap`).
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        return err(Errno::EINVAL);
    }
    let how = Remap {
        may_move: flags & MREMAP_MAYMOVE != 0,
        fixed: flags & MREMAP_FIXED != 0,
        keep_old: flags & MREMAP_DONTUNMAP != 0,
        new_addr: GuestAddr(new_addr),
        low: c.process.credentials.may_map_low(),
        overcommit: overcommit(c),
    };
    let keep_old = how.keep_old;
    let align = |len: u64| len.wrapping_add(4095) & !4095;
    let grows = align(new_len).saturating_sub(align(old_len));
    let locked_grows = addr & 4095 == 0
        && grows > 0
        && c.mem
            .first_locked(GuestAddr(addr), addr.saturating_add(1))
            .is_some_and(|m| m.start.0 <= addr);
    // A locked VMA that grows or moves to another length must fit the
    // difference under RLIMIT_MEMLOCK, which the space checks in its order.
    let lock_limit = match lock_limit(c) {
        (_, true) => u64::MAX,
        (limit, false) => limit,
    };
    let events = RemapEvents::new(c, addr, align(old_len), align(new_len), &how);
    match c
        .mem
        .remap_locking(GuestAddr(addr), old_len, new_len, how, lock_limit)
    {
        Ok(at) => {
            c.group.numa().moved(addr, old_len, at.0, new_len, keep_old);
            events.deliver(c, addr, at.0, keep_old);
            // A locked VMA that grew has the new part brought in
            // (`populate_expand`, `mm_populate`).
            if locked_grows {
                let from = at.0 + align(old_len);
                populate_range_in(c.mem, from, from + grows);
            }
            ok(at.0)
        }
        Err(e) => err(e),
    }
}

/// The `userfaultfd` events of an `mremap`, made before it and told once it
/// is done, in the order of Linux's `notify_uffd`: the unmaps of the range
/// `MREMAP_FIXED` replaces and of what a move shrinks off first; the move
/// of the mapping, to the contexts with `UFFD_FEATURE_EVENT_REMAP`
/// (`UFFD_EVENT_REMAP`); then the unmaps of the range it left and of what
/// shrinking in place gave back.
struct RemapEvents {
    early: crate::userfaultfd::Events,
    contexts: Vec<std::sync::Arc<crate::userfaultfd::Userfaultfd>>,
    /// The length that moves, and the unmap of where it was.
    moving: u64,
    left: crate::userfaultfd::Events,
    late: crate::userfaultfd::Events,
}

impl RemapEvents {
    fn new(c: &Context<'_>, addr: u64, old_len: u64, new_len: u64, how: &Remap) -> Self {
        use crate::userfaultfd::{Events, unmap};
        let view = c.mem.view();
        let (mut early, mut left, mut late) =
            (Events::default(), Events::default(), Events::default());
        let fixed = how.fixed && how.may_move;
        if fixed {
            if let Some(end) = how.new_addr.0.checked_add(new_len) {
                unmap(&view, how.new_addr.0, end, &mut early);
            }
            if new_len < old_len {
                unmap(
                    &view,
                    addr.saturating_add(new_len),
                    addr.saturating_add(old_len),
                    &mut early,
                );
            }
        } else if new_len < old_len {
            unmap(
                &view,
                addr.saturating_add(new_len),
                addr.saturating_add(old_len),
                &mut late,
            );
        }
        let moving = if fixed { old_len.min(new_len) } else { old_len };
        unmap(&view, addr, addr.saturating_add(moving), &mut left);
        Self {
            early,
            contexts: crate::userfaultfd::remap_contexts(&view, addr),
            moving,
            left,
            late,
        }
    }
    fn deliver(self, c: &mut Context<'_>, addr: u64, at: u64, keep_old: bool) {
        self.early.deliver(c);
        if at != addr {
            let mut moved = crate::userfaultfd::Events::default();
            crate::userfaultfd::remap(self.contexts, addr, at, self.moving, &mut moved);
            moved.deliver(c);
            if !keep_old {
                self.left.deliver(c);
            }
        }
        self.late.deliver(c);
    }
}

const MS_ASYNC: u64 = 1;
const MS_INVALIDATE: u64 = 2;
const MS_SYNC: u64 = 4;

/// `msync`: checks its arguments and the range, then writes the stores of
/// shared file mappings back to their files (all of them, which the next
/// read of a file would do anyway). With `MS_SYNC`, a shared mapping of a
/// `memfd_secret` file in the range gives `EINVAL`, as Linux's walk of the
/// range reaches it before it can run out of VMAs and its file has no
/// `fsync` (`vfs_fsync_range`), whatever holes the range has.
fn sys_msync(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (addr, len, flags) = (a[0], a[1], a[2]);
    if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || addr & 4095 != 0
        || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC
    {
        return err(Errno::EINVAL);
    }
    if len == 0 {
        return ok(0);
    }
    // A length that rounds up past the top is ENOMEM (0 in Linux 7.0).
    let Some(len) = len.checked_next_multiple_of(4096) else {
        return err(Errno::ENOMEM);
    };
    // MS_INVALIDATE of a locked VMA is EBUSY.
    if flags & MS_INVALIDATE != 0
        && c.mem
            .first_locked(GuestAddr(addr), addr.saturating_add(len))
            .is_some()
    {
        return err(Errno(16));
    }
    // A range that wraps past the top is Linux's `ENOMEM` before any VMA is
    // looked at, so it skips this check and `covers` below refuses it.
    if flags & MS_SYNC != 0
        && addr
            .checked_add(len)
            .is_some_and(|end| maps_secret(c.mem, addr, end))
    {
        return err(Errno::EINVAL);
    }
    match c.mem.covers(GuestAddr(addr), len) {
        Ok(true) if flags & (MS_ASYNC | MS_SYNC) != 0 => match c.files.caches.write_back_all() {
            Ok(()) => ok(0),
            Err(e) => err(e),
        },
        Ok(true) => ok(0),
        Ok(false) | Err(_) => err(Errno::ENOMEM),
    }
}

/// `mseal(addr, len, flags)`, as Linux's: no flags (EINVAL), a page-aligned
/// start, a length rounded up to pages that neither wraps to 0 nor runs
/// past the top (EINVAL), nothing to do for none, then a range every page
/// of which is mapped (ENOMEM), whose mappings are sealed
/// ([`paludarium_mmu::Mapping::sealed`]).
fn sys_mseal(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (start, len, flags) = (a[0], a[1], a[2]);
    if flags != 0 || start & 4095 != 0 {
        return err(Errno::EINVAL);
    }
    let aligned = len.wrapping_add(4095) & !4095;
    if len != 0 && aligned == 0 {
        return err(Errno::EINVAL);
    }
    let Some(end) = start.checked_add(aligned) else {
        return err(Errno::EINVAL);
    };
    if end == start {
        return ok(0);
    }
    match c.mem.seal_shared(GuestAddr(start), aligned) {
        Ok(()) => ok(0),
        Err(e) => err(e),
    }
}

/// `munmap(addr, len)`; the `userfaultfd`s that registered some of the
/// range are told once it is unmapped (`UFFD_EVENT_UNMAP`).
fn sys_munmap(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    // A range that reaches past user space (`do_vmi_munmap`).
    const TASK_SIZE: u64 = 0x7fff_ffff_f000;
    if TASK_SIZE.checked_sub(a[0]).is_none_or(|room| a[1] > room) {
        return err(Errno::EINVAL);
    }
    let mut events = crate::userfaultfd::Events::default();
    if let Some(end) = a[0].checked_add(a[1].wrapping_add(4095) & !4095) {
        crate::userfaultfd::unmap(&c.mem.view(), a[0], end, &mut events);
    }
    match c.mem.unmap_shared(GuestAddr(a[0]), a[1]) {
        Ok(()) => {
            c.group.numa().forget(a[0], a[1]);
            events.deliver(c);
            ok(0)
        }
        Err(e) => err(e),
    }
}

/// What overcommit lets the calling process's address space charge now
/// ([`crate::processes::Processes::overcommit`]), `CAP_SYS_ADMIN` over the
/// machine sparing it the administrator's reserve.
pub(crate) fn overcommit(c: &Context<'_>) -> paludarium_mmu::Overcommit {
    const CAP_SYS_ADMIN: u64 = 1 << 21;
    let admin = c.process.credentials.capable(CAP_SYS_ADMIN);
    c.processes.overcommit(c.mem, admin)
}

fn sys_brk(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    // brk(0) and invalid requests return the current break.
    let old = c.mem.set_break_shared(GuestAddr(0)).0;
    // Under `mlockall`'s MCL_FUTURE the heap it grows into is locked, and
    // must fit under RLIMIT_MEMLOCK (`mlock_future_ok`).
    let grows =
        (a[0].saturating_add(4095) & !4095).saturating_sub(old.saturating_add(4095) & !4095);
    if grows > 0 && c.mem.future_lock().is_some() && !lock_fits(c, grows >> 12) {
        return ok(old);
    }
    // Nor does it grow in a space of more VMAs than `vm.max_map_count`,
    // whether it would make a VMA or grow one (`do_brk_flags`).
    if grows > 0 && c.mem.too_many_maps() {
        return ok(old);
    }
    // Nor past what overcommit allows the pages it grows by
    // (`do_brk_flags`).
    if grows > 0 && !overcommit(c).take(grows >> 12) {
        return ok(old);
    }
    // A break that shrinks unmaps the pages above it (`UFFD_EVENT_UNMAP`).
    let up = |n: u64| n.saturating_add(4095) & !4095;
    let mut events = crate::userfaultfd::Events::default();
    if up(a[0]) < up(old) {
        crate::userfaultfd::unmap(&c.mem.view(), up(a[0]), up(old), &mut events);
    }
    let new = c.mem.set_break_shared(GuestAddr(a[0])).0;
    if up(new) < up(old) {
        events.deliver(c);
    } else {
        drop(events);
    }
    // The pages it gives back, or a new VMA it grows into, have no memory
    // policy (Linux expands the heap's VMA only when it has none).
    // set_break maps and unmaps whole pages between the two breaks rounded
    // up, so the page that holds an unaligned break keeps its policy.
    let (low, high) = (up(old.min(new)), up(old.max(new)));
    if high > low {
        c.group.numa().forget(low, high - low);
    }
    // `do_brk_flags`' `perf_event_mmap` of the VMA it grew or made.
    if up(new) > up(old) {
        crate::perf::grew_break(c, up(old), old);
    }
    ok(new)
}

const SIGKILL: u64 = 9;
const SIGSTOP: u64 = 19;
const NSIG: u64 = 64;
const SIGSET_SIZE: u64 = 8;

fn unblockable() -> u64 {
    (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1))
}

pub(crate) fn read_words<const N: usize>(mem: &AddressSpace, at: u64) -> Result<[u64; N], Errno> {
    let mut out = [0u64; N];
    for (i, w) in out.iter_mut().enumerate() {
        *w = mem
            .read_u64(GuestAddr(at.wrapping_add(8 * i as u64)))
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(out)
}

pub(crate) fn write_words(mem: &AddressSpace, at: u64, words: &[u64]) -> Result<(), Errno> {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    copy_whole(mem, at, &bytes)
}
/// Writes `bytes` to `at` as one `copy_to_user` of a struct: the part
/// before the page that faults ([`copy_out`]), then `EFAULT` if that was not
/// all of it.
pub(crate) fn copy_whole(mem: &AddressSpace, at: u64, bytes: &[u8]) -> Result<(), Errno> {
    if copy_out(mem, at, bytes) == bytes.len() {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// `rt_sigaction`, in Linux's order: the size, the new action read, the
/// signal, an action `SA_IMMUTABLE` (which neither changes nor shows), then
/// the change, and only after it the old action written, so that an old
/// action that cannot be written is EFAULT with the change made. The flags
/// it keeps and shows are those of `UAPI_SA_FLAGS`.
fn sys_rt_sigaction(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (sig, act, oldact, size) = (a[0], a[1], a[2], a[3]);
    if size != SIGSET_SIZE {
        return err(Errno::EINVAL);
    }
    let new = if act != 0 {
        match read_words::<4>(c.mem, act) {
            Ok(w) => Some(SignalAction {
                handler: w[0],
                flags: w[1] & signals::UAPI_SA_FLAGS,
                restorer: w[2],
                mask: w[3] & !unblockable(),
            }),
            Err(e) => return err(e),
        }
    } else {
        None
    };
    if sig == 0 || sig > NSIG || new.is_some() && (sig == SIGKILL || sig == SIGSTOP) {
        return err(Errno::EINVAL);
    }
    let key = i32::try_from(sig).unwrap_or(0);
    let mut old = c
        .process
        .signal_actions
        .get(&key)
        .copied()
        .unwrap_or_default();
    // The group's, which a process sharing the actions may have made
    // immutable since this thread synced its copy.
    let shared = c.group.shared_actions();
    let immutable = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .is_some_and(|action| action.flags & signals::SA_IMMUTABLE != 0);
    if immutable || old.flags & signals::SA_IMMUTABLE != 0 {
        return err(Errno::EINVAL);
    }
    old.flags &= signals::UAPI_SA_FLAGS;
    if let Some(new) = new {
        c.process.signal_actions.insert(key, new);
        // The group's too, before the pending signals are looked at, as
        // Linux changes both under the siglock: a timer that expires
        // meanwhile sees the new action.
        c.group.set_action(key, new);
        // An ignored signal's pending instances go, as in Linux's
        // do_sigaction: SIG_IGN, or SIG_DFL for one whose default is to
        // ignore it (SIGCHLD, SIGCONT, SIGURG, SIGWINCH). A timer's signal
        // kept aside is queued again when SIG_IGN gives way, as Linux's
        // `was_ignored` has it; one ignored by default, or by the init of
        // a nested PID namespace, waits for its timer's next expiry, which
        // finds it queued and puts it back.
        if signals::ignores(new.handler, key, false) {
            c.group.discard_pending(key, c.process);
        } else if old.handler == 1 {
            c.group.unignore_timers(key, Some(c.tid));
        }
    }
    if oldact != 0
        && let Err(e) = write_words(
            c.mem,
            oldact,
            &[old.handler, old.flags, old.restorer, old.mask],
        )
    {
        return err(e);
    }
    ok(0)
}

/// The blocked signals waiting for this thread or its process. As in Linux,
/// a set smaller than eight bytes gets its first bytes.
fn sys_rt_sigpending(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    if a[1] > SIGSET_SIZE {
        return err(Errno::EINVAL);
    }
    c.inbox.drain(c.process);
    let pending = c
        .process
        .pending
        .iter()
        .fold(c.group.process_pending_set().0, |set, signal| {
            set | 1 << (signal.number - 1)
        })
        & c.process.signal_mask;
    match copy_whole(c.mem, a[0], &pending.to_le_bytes()[..a[1] as usize]) {
        Ok(()) => ok(0),
        Err(_) => err(Errno::EFAULT),
    }
}
fn sys_rt_sigprocmask(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (how, set, oldset, size) = (a[0], a[1], a[2], a[3]);
    if size != SIGSET_SIZE {
        return err(Errno::EINVAL);
    }
    let new = if set != 0 {
        match c.mem.read_u64(GuestAddr(set)) {
            Ok(v) => Some(v),
            Err(_) => return err(Errno::EFAULT),
        }
    } else {
        None
    };
    if new.is_some() && how > 2 {
        return err(Errno::EINVAL);
    }
    if oldset != 0 && copy_whole(c.mem, oldset, &c.process.signal_mask.to_le_bytes()).is_err() {
        return err(Errno::EFAULT);
    }
    if let Some(v) = new {
        let mask = c.process.signal_mask;
        c.process.signal_mask = match how {
            0 => mask | v,
            1 => mask & !v,
            _ => v,
        } & !unblockable();
    }
    ok(0)
}

/// Only known terminal queries are interpreted, never forwarded to Host.
fn sys_ioctl(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let mut run = || -> Result<u64, Errno> {
        // Linux's `do_vfs_ioctl` answers these for every file, and an
        // `O_PATH` descriptor for none.
        let descriptor = c.files.descriptor(a[0])?;
        if descriptor.file.flags() & O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        // security_file_ioctl: Landlock's device right, before any command.
        if descriptor.landlock & crate::landlock::IOCTL_DEV == 0
            && let Ok(stat) = descriptor.file.stat()
        {
            crate::landlock::ioctl(descriptor.landlock, &stat, a[1] as u32)?;
        }
        let file = std::sync::Arc::clone(&descriptor.file);
        let read_int = |c: &Context<'_>| {
            let mut bytes = [0; 4];
            c.mem
                .read(GuestAddr(a[2]), &mut bytes)
                .map_err(|_| Errno::EFAULT)
                .map(|()| i32::from_le_bytes(bytes))
        };
        match a[1] {
            // FIONCLEX and FIOCLEX.
            0x5450 | 0x5451 => {
                c.files.set_cloexec(a[0], a[1] == 0x5451)?;
                return Ok(0);
            }
            // FIONBIO.
            0x5421 => {
                let enabled = read_int(c)? != 0;
                let flags = (file.flags() & !crate::events::NONBLOCK)
                    | if enabled { crate::events::NONBLOCK } else { 0 };
                file.set_flags(flags)?;
                return Ok(0);
            }
            // FIOASYNC, ENOTTY for a file without `fasync` only if it would
            // change `O_ASYNC`.
            0x5452 => {
                let async_flag = crate::fasync::O_ASYNC;
                let flags =
                    (file.flags() & !async_flag) | if read_int(c)? != 0 { async_flag } else { 0 };
                if (flags ^ file.flags()) & async_flag != 0 {
                    if !crate::fasync::has_fasync(&file) {
                        return Err(Errno::ENOTTY);
                    }
                    crate::fasync::set_flags(c, &file, a[0], flags, true)?;
                }
                return Ok(0);
            }
            // FIOSETOWN and SIOCSPGRP: a socket's owner, from an int, as
            // `F_SETOWN` takes it (a negative ID names a process group).
            // Other files have no such request (`ENOTTY`).
            0x8901 | 0x8902 if crate::sockets::is_socket(&file) => {
                let who = read_int(c)?;
                return crate::fasync::fcntl(c, &file, 8, i64::from(who).cast_unsigned());
            }
            // FIOGETOWN and SIOCGPGRP: the owner as `F_GETOWN` gives it,
            // into an int.
            0x8903 | 0x8904 if crate::sockets::is_socket(&file) => {
                let owner = crate::fasync::fcntl(c, &file, 9, 0)? as i32;
                c.mem
                    .write(GuestAddr(a[2]), &owner.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            // FIGETBSZ: the block size of the file's file system, as an int
            // (Linux's `EINVAL` for one without, such as overlayfs, is not
            // given).
            0x2 => {
                let block_size = crate::files::descriptor_block_size(c, &c.files.descriptor(a[0])?);
                c.mem
                    .write(GuestAddr(a[2]), &block_size.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            // FIOQSIZE: the bytes a regular file or directory takes, as a
            // loff_t (Linux's `inode_get_bytes`, `st_blocks` in bytes).
            0x5460 => {
                let stat = file.stat()?;
                if !matches!(stat.mode & 0o170000, 0o100000 | 0o040000) {
                    return Err(Errno::ENOTTY);
                }
                let bytes = crate::files::blocks(&stat) * 512;
                c.mem
                    .write(GuestAddr(a[2]), &bytes.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            _ => {}
        }
        // FS_IOC_GETFLAGS, FS_IOC_SETFLAGS, FS_IOC_FSGETXATTR and
        // FS_IOC_FSSETXATTR, which `do_vfs_ioctl` answers for a file whose
        // file system keeps inode flags.
        if let Some(result) = crate::files::attributes::ioctl(c, &descriptor, a[1] as u32, a[2]) {
            return result;
        }
        // A pseudo-terminal's own requests.
        if let Some(result) = crate::pty::ioctl(c, &descriptor, a[1], a[2]) {
            return result;
        }
        // A random device's.
        if let Some(result) = crate::devices::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // An inotify instance's.
        if let Some(result) = crate::inotify::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A timerfd's.
        if let Some(result) = crate::timerfd::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A fanotify group's.
        if let Some(result) = crate::fanotify::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A userfaultfd's.
        if let Some(result) = crate::userfaultfd::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A `pagemap` file's.
        if let Some(result) = crate::pagemap_scan::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A perf event's.
        if let Some(result) = crate::perf::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A seccomp listener's.
        if let Some(result) = crate::seccomp::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A pidfd's.
        if let Some(result) = crate::pidfs::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // A namespace file's.
        if let Some(result) = crate::nsfs::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // An MCTP socket's, which are all but those of every socket.
        if let Some(result) = crate::mctp::ioctl(c, &file, a[1], a[2]) {
            return result;
        }
        // SIOCGIFFLAGS, SIOCSIFFLAGS, SIOCGIFINDEX and SIOCGIFNAME of a
        // socket's network's devices, its loopback and veth ends: a `struct ifreq`
        // of 40 bytes, read whole and written back, as Linux's `dev_ioctl`
        // does for a socket of any family. The network is that of the
        // namespace the socket was made in (`sock_net`), and setting flags
        // needs CAP_NET_ADMIN in the user namespace that owns it.
        let unix_network;
        let network = if let Some(socket) = crate::inet::of(&file) {
            Some(socket.network())
        } else if let Some(socket) = crate::netlink::of(&file) {
            Some(socket.network())
        } else if let Some(end) = file
            .as_any()
            .and_then(|v| v.downcast_ref::<crate::sockets::SocketPairEnd>())
        {
            unix_network = end.unix().and_then(|socket| socket.network().cloned());
            unix_network.as_ref()
        } else {
            None
        };
        if let Some(network) = network
            && matches!(
                a[1],
                crate::inet::SIOCGIFFLAGS
                    | crate::inet::SIOCSIFFLAGS
                    | crate::inet::SIOCGIFINDEX
                    | crate::inet::SIOCGIFNAME
            )
        {
            const CAP_NET_ADMIN: u64 = 1 << 12;
            let mut request = [0; 40];
            c.mem
                .read(GuestAddr(a[2]), &mut request)
                .map_err(|_| Errno::EFAULT)?;
            // SIOCGIFNAME: the name of the interface `ifr_ifindex` names.
            if a[1] == crate::inet::SIOCGIFNAME {
                let index =
                    i32::from_le_bytes([request[16], request[17], request[18], request[19]]);
                let Some(name) = network.devices().by_index(index).map(|d| d.name.clone()) else {
                    return Err(Errno(19));
                };
                request[..16].fill(0);
                request[..name.len()].copy_from_slice(&name);
                c.mem
                    .write(GuestAddr(a[2]), &request)
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            request[15] = 0;
            let flags = u16::from_le_bytes([request[16], request[17]]);
            let admin = c
                .process
                .credentials
                .capable_in(CAP_NET_ADMIN, network.owner());
            let now = c
                .host
                .clock(paludarium_host::ClockId::Monotonic)
                .unwrap_or(0);
            let value = network.interface(&request[..16], a[1], flags, admin, now)?;
            match a[1] {
                crate::inet::SIOCGIFFLAGS => {
                    request[16..18].copy_from_slice(&(value as u16).to_le_bytes());
                }
                crate::inet::SIOCGIFINDEX => {
                    request[16..20].copy_from_slice(&value.to_le_bytes());
                }
                _ => return Ok(0),
            }
            c.mem
                .write(GuestAddr(a[2]), &request)
                .map_err(|_| Errno::EFAULT)?;
            return Ok(0);
        }
        // SIOCATMARK: whether a socket's next read is at its out-of-band mark.
        if a[1] == 0x8905 {
            let at_mark = match crate::inet::of(&file) {
                Some(socket) => socket.at_mark(),
                None => file
                    .as_any()
                    .and_then(|v| v.downcast_ref::<crate::sockets::SocketPairEnd>())
                    .ok_or(Errno::ENOTTY)?
                    .at_mark()?,
            };
            let at_mark = i32::from(at_mark);
            c.mem
                .write(GuestAddr(a[2]), &at_mark.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
            return Ok(0);
        }
        // FIONREAD (SIOCINQ) and SIOCOUTQ of a pipe, a socket or a regular
        // file, which Linux's `do_vfs_ioctl` answers with the size past the
        // offset, or the nearest int. The host's standard streams are not read.
        if matches!(a[1], 0x541b | 0x5411) && c.files.stdio_channel(a[0])?.is_none() {
            let count = match crate::sockets::queued(&file, a[1] == 0x5411) {
                Some(count) => count? as i64,
                None => match file.stat() {
                    Ok(stat) if a[1] == 0x541b && stat.mode & 0o170000 == 0o100000 => {
                        (stat.size as i64 - file.seek(0, 1)? as i64)
                            .clamp(i32::MIN.into(), i32::MAX.into())
                    }
                    _ => return Err(Errno::ENOTTY),
                },
            };
            c.mem
                .write(GuestAddr(a[2]), &(count as i32).to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
            return Ok(0);
        }
        let stream = match c.files.stdio_channel(a[0])? {
            Some(0) => paludarium_host::StreamId::Stdin,
            Some(1) => paludarium_host::StreamId::Stdout,
            Some(2) => paludarium_host::StreamId::Stderr,
            _ => return Err(Errno::ENOTTY),
        };
        if !matches!(a[1], 0x5401 | 0x5413) {
            return Err(Errno::ENOTTY);
        }
        let host_info = c.host.terminal_info(stream)?;
        let info = if let Some((columns, rows)) = c.files.terminal_size {
            let mut info = host_info.unwrap_or_default();
            info.columns = columns;
            info.rows = rows;
            info
        } else {
            host_info.ok_or(Errno::ENOTTY)?
        };
        let mut bytes = [0u8; 36];
        let len = if a[1] == 0x5401 {
            for (i, flag) in [
                info.attributes.input_flags,
                info.attributes.output_flags,
                info.attributes.control_flags,
                info.attributes.local_flags,
            ]
            .into_iter()
            .enumerate()
            {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&flag.to_le_bytes());
            }
            bytes[16] = info.attributes.line;
            bytes[17..36].copy_from_slice(&info.attributes.control_chars);
            36
        } else {
            for (i, value) in [info.rows, info.columns, info.x_pixels, info.y_pixels]
                .into_iter()
                .enumerate()
            {
                bytes[i * 2..i * 2 + 2].copy_from_slice(&value.to_le_bytes());
            }
            8
        };
        // `TCGETS` and `TIOCGWINSZ` copy their struct with one
        // `copy_to_user`.
        copy_whole(c.mem, a[2], &bytes[..len])?;
        Ok(0)
    };
    match run() {
        Ok(v) => ok(v),
        Err(e) => err(e),
    }
}

fn exit_code(value: u64) -> i32 {
    (value & 0xff) as i32
}

fn sys_exit(_: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    // One thread in the core emulator: exit ends the process like exit_group.
    Outcome::Exit(exit_code(a[0]))
}

fn sys_exit_group(_: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    Outcome::Exit(exit_code(a[0]))
}

const SS_ONSTACK: u32 = 1;
const SS_AUTODISARM: u32 = 1 << 31;
const MINSIGSTKSZ: u64 = 2048;

fn sys_sigaltstack(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (ss, old) = (a[0], a[1]);
    let on_stack = signals::on_altstack(c.cpu, c.process.alt_stack);
    if ss != 0 && on_stack {
        return err(Errno::EPERM);
    }
    let new = if ss != 0 {
        let w = match read_words::<3>(c.mem, ss) {
            Ok(w) => w,
            Err(e) => return err(e),
        };
        let flags = w[1] as u32;
        if flags & !(SS_DISABLE | SS_AUTODISARM) != 0 {
            return err(Errno::EINVAL);
        }
        if flags & SS_DISABLE == 0 && w[2] < MINSIGSTKSZ {
            return err(Errno::ENOMEM);
        }
        Some(if flags & SS_DISABLE != 0 {
            AltStack::default()
        } else {
            AltStack {
                sp: w[0],
                flags,
                size: w[2],
            }
        })
    } else {
        None
    };
    if old != 0 {
        let cur = c.process.alt_stack;
        let flags = u64::from((cur.flags & !SS_ONSTACK) | u32::from(on_stack));
        if let Err(e) = write_words(c.mem, old, &[cur.sp, flags, cur.size]) {
            return err(e);
        }
    }
    if let Some(new) = new {
        c.process.alt_stack = new;
    }
    ok(0)
}

const ARCH_SET_GS: u64 = 0x1001;
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;

fn sys_arch_prctl(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (code, addr) = (a[0], a[1]);
    match code {
        ARCH_SET_FS | ARCH_SET_GS => {
            // The last page of the lower half is no base.
            if addr >= crate::vsyscall::TASK_SIZE_MAX {
                return err(Errno::EPERM);
            }
            // The selector becomes null, as Linux's `loadseg(FS, 0)`.
            if code == ARCH_SET_FS {
                c.cpu.fs_base = addr;
                c.cpu.segments[paludarium_cpu::segments::FS] = 0;
            } else {
                c.cpu.gs_base = addr;
                c.cpu.segments[paludarium_cpu::segments::GS] = 0;
            }
            ok(0)
        }
        ARCH_GET_FS | ARCH_GET_GS => {
            let v = if code == ARCH_GET_FS {
                c.cpu.fs_base
            } else {
                c.cpu.gs_base
            };
            match c.mem.write_u64(GuestAddr(addr), v) {
                Ok(()) => ok(0),
                Err(_) => err(Errno::EFAULT),
            }
        }
        _ => err(Errno::EINVAL),
    }
}

/// Linux's `struct utsname`: six NUL-terminated fields of 65 bytes. The host's
/// name and kernel are not revealed, as with `CPUID`: the host and domain
/// names are the thread's UTS namespace's ([`crate::namespaces`]).
///
/// `uname`, with the release and machine a personality asks for, as
/// Linux's `override_release` and `override_architecture`: `UNAME26` makes
/// the release a 2.6 one, its patch level 60 more than the minor version,
/// and `PER_LINUX32` the machine `i686`.
fn sys_uname(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    const FIELD: usize = 65;
    let personality = c.process.personality;
    let old_release = (personality & UNAME26 != 0).then(|| {
        let patch_level = u32::from(paludarium_types::LINUX_VERSION[1]) + 60;
        format!("2.6.{patch_level}-paludarium")
    });
    let release = old_release
        .as_ref()
        .map_or(crate::namespaces::RELEASE, String::as_bytes);
    let machine: &[u8] = if personality & 0xff == PER_LINUX32 {
        b"i686"
    } else {
        crate::namespaces::MACHINE
    };
    let names = c.group.namespaces(c.tid).uts.names();
    let fields: [&[u8]; 6] = [
        crate::namespaces::SYSNAME,
        &names.host,
        release,
        crate::namespaces::VERSION,
        machine,
        &names.domain,
    ];
    let mut bytes = [0u8; FIELD * 6];
    for (i, field) in fields.iter().enumerate() {
        bytes[i * FIELD..i * FIELD + field.len()].copy_from_slice(field);
    }
    match copy_whole(c.mem, a[0], &bytes) {
        Ok(()) => ok(0),
        Err(_) => err(Errno::EFAULT),
    }
}

/// `sethostname(name, len)` and `setdomainname`, as Linux's: CAP_SYS_ADMIN
/// over the thread's UTS namespace (`EPERM`), then a length of at most 64
/// (`EINVAL`), then the name, which may hold any bytes, into it.
fn set_uts_name(c: &mut Context<'_>, a: [u64; 6], host: bool) -> Outcome {
    let namespaces = c.group.namespaces(c.tid);
    if !c
        .process
        .credentials
        .capable_in(crate::credentials::CAP_SYS_ADMIN, namespaces.uts.owner())
    {
        return err(Errno::EPERM);
    }
    let Ok(length) = usize::try_from(a[1] as i64) else {
        return err(Errno::EINVAL);
    };
    if length > crate::namespaces::NAME_LENGTH {
        return err(Errno::EINVAL);
    }
    let mut name = vec![0; length];
    if c.mem.read(GuestAddr(a[0]), &mut name).is_err() {
        return err(Errno::EFAULT);
    }
    let uts = c.group.namespaces(c.tid).uts.clone();
    if host {
        uts.set_host(&name);
    } else {
        uts.set_domain(&name);
    }
    c.processes.sysctls.uts_changed(!host, &c.files.readiness);
    ok(0)
}
fn sys_sethostname(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    set_uts_name(c, a, true)
}
fn sys_setdomainname(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    set_uts_name(c, a, false)
}

fn sys_sched_yield(_c: &mut Context<'_>, _a: [u64; 6]) -> Outcome {
    std::thread::yield_now();
    ok(0)
}

/// Memory a guest is told it has; like `uname`, the host's is not revealed.
pub(crate) const SYSINFO_RAM: u64 = 4 << 30;

/// What a `struct rusage` tells: CPU time in nanoseconds, the peak
/// resident size in pages, the minor and major faults and the voluntary
/// context switches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceUsage {
    pub cpu: crate::CpuTime,
    pub peak: u64,
    pub faults: crate::Faults,
    pub switches: u64,
}

/// A `struct rusage` with `usage.cpu` as user and system time,
/// `usage.peak` pages as `ru_maxrss` in KiB, `usage.faults` as `ru_minflt`
/// and `ru_majflt` and `usage.switches` as `ru_nvcsw`; every page a file's mapping reads is taken to be
/// in the page cache, so the only major faults are those of the kernel's
/// accesses that a `userfaultfd` had try again; nothing preempts a guest
/// thread, so it switches only when it sleeps (`ru_nivcsw` is 0); and the
/// other counts are not kept.
pub(crate) fn rusage(usage: ResourceUsage) -> [u8; 144] {
    let mut bytes = [0u8; 144];
    for (at, ns) in [(0, usage.cpu.user()), (16, usage.cpu.system)] {
        bytes[at..at + 8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&(ns % 1_000_000_000 / 1000).to_le_bytes());
    }
    bytes[32..40].copy_from_slice(&(usage.peak * 4).to_le_bytes());
    bytes[64..72].copy_from_slice(&usage.faults.minor.to_le_bytes());
    bytes[72..80].copy_from_slice(&usage.faults.major.to_le_bytes());
    bytes[128..136].copy_from_slice(&usage.switches.to_le_bytes());
    bytes
}

/// `getrusage(who, usage)`: the CPU time of the process (RUSAGE_SELF), the
/// thread (RUSAGE_THREAD) or the children waited for (RUSAGE_CHILDREN), as
/// [`rusage`] lays it out; any other `who` is `EINVAL`. `ru_maxrss` is the
/// process's peak resident size for the first two, as Linux takes
/// `signal->maxrss` and the address space's high-water mark for both, and
/// the largest of the reaped children's for RUSAGE_CHILDREN. The faults
/// are the process's threads' (`signal->min_flt` and each thread's
/// `min_flt`, and so `maj_flt`), the thread's, or the reaped children's
/// (`cmin_flt` and `cmaj_flt`), as of
/// each thread's latest system call, and so are the voluntary context
/// switches (`signal->nvcsw` and each thread's `nvcsw`, or `cnvcsw`).
fn sys_getrusage(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    crate::account_cpu(c.host, c.group, c.process, c.tid);
    let own = || c.group.peak(c.mem.resident_pages().0);
    let usage = match a[0] as i32 {
        0 => ResourceUsage {
            cpu: c.group.process_times(),
            peak: own(),
            faults: c.group.process_faults(),
            switches: c.group.process_switches(),
        },
        1 => ResourceUsage {
            cpu: c.process.cpu.used.times(),
            peak: own(),
            faults: c.process.cpu.used.fault_counts(),
            switches: c
                .process
                .cpu
                .used
                .switches
                .load(std::sync::atomic::Ordering::SeqCst),
        },
        -1 => ResourceUsage {
            cpu: c
                .group
                .children_times(c.processes.children_cpu(c.process.pid)),
            peak: c.group.children_peak(),
            faults: c.group.children_faults(),
            switches: c.group.children_switches(),
        },
        _ => return err(Errno::EINVAL),
    };
    match copy_whole(c.mem, a[1], &rusage(usage)) {
        Ok(()) => ok(0),
        Err(_) => err(Errno::EFAULT),
    }
}

/// `times(buf)`: the same CPU times in clock ticks (USER_HZ is 100), and the
/// monotonic clock in ticks as the return value.
fn sys_times(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = (|| {
        crate::account_cpu(c.host, c.group, c.process, c.tid);
        let ticks = |ns: u64| ns / 10_000_000;
        if a[0] != 0 {
            let own = c.group.process_times();
            let children = c
                .group
                .children_times(c.processes.children_cpu(c.process.pid));
            let words = [
                ticks(own.user()),
                ticks(own.system),
                ticks(children.user()),
                ticks(children.system),
            ];
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            copy_whole(c.mem, a[0], &bytes)?;
        }
        Ok(ticks(c.host.clock(ClockId::Monotonic)?))
    })();
    outcome(result)
}

/// `struct sysinfo` (112 bytes): the uptime is the boot-time clock's, the
/// memory is a fixed [`SYSINFO_RAM`] with nothing used and no swap, the load
/// averages are 0 and `procs` counts this process's threads.
fn sys_sysinfo(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    // Rounded up to a whole second, as Linux's do_sysinfo rounds it, in the
    // caller's time namespace.
    let uptime = match c.host.clock(ClockId::Boottime) {
        Ok(ns) => ns
            .saturating_add_signed(boottime_offset(c))
            .div_ceil(1_000_000_000),
        Err(e) => return err(e),
    };
    let mut info = [0u8; 112];
    info[0..8].copy_from_slice(&uptime.to_le_bytes());
    info[32..40].copy_from_slice(&SYSINFO_RAM.to_le_bytes()); // totalram
    info[40..48].copy_from_slice(&SYSINFO_RAM.to_le_bytes()); // freeram
    let procs = u16::try_from(c.group.active_threads())
        .unwrap_or(u16::MAX)
        .max(1);
    info[80..82].copy_from_slice(&procs.to_le_bytes());
    info[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
    match copy_whole(c.mem, a[0], &info) {
        Ok(()) => ok(0),
        Err(_) => err(Errno::EFAULT),
    }
}

/// The thread `pid` names for the affinity calls, and its thread group when
/// that is another process's: 0 is the caller, and any live thread of any
/// process is found by its ID, as root may set another's mask (`ESRCH` when
/// none has it).
fn affinity_target(
    c: &Context<'_>,
    pid: i32,
) -> Result<(u32, Option<std::sync::Arc<crate::ThreadGroup>>), Errno> {
    match u32::try_from(pid).map(|p| if p == 0 { 0 } else { c.named(p) }) {
        Ok(0) => Ok((c.tid, None)),
        Ok(p) if p == c.process.pid || c.group.has_member(p) => Ok((p, None)),
        Ok(p) => c
            .processes
            .group_of(p)
            .map(|group| (p, Some(group)))
            .ok_or(Errno(3)),
        Err(_) => Err(Errno(3)), // ESRCH
    }
}

/// The online CPUs thread `pid` may run on: those of the mask
/// `sched_setaffinity` gave it, or every one. Linux copies its whole CPU
/// mask, a whole number of 64-bit words.
fn sys_sched_getaffinity(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let (pid, len) = (a[0] as u32 as i32, a[1] as u32);
    // The bits of it are an `unsigned int`, as the length is.
    if (len.wrapping_mul(8) as usize) < crate::cpus::possible(c.host) || len % 8 != 0 {
        return err(Errno::EINVAL);
    }
    let (tid, other) = match affinity_target(c, pid) {
        Ok(target) => target,
        Err(e) => return err(e),
    };
    let mut set = crate::cpus::online(c.host);
    if let Some(mask) = other.as_deref().unwrap_or(c.group).affinity(tid) {
        set.keep(&crate::cpus::Set::of(mask));
    }
    let mask: Vec<u8> = set
        .words()
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let copied = mask.len().min(len as usize);
    match copy_whole(c.mem, a[2], &mask[..copied]) {
        Ok(()) => ok(copied as u64),
        Err(_) => err(Errno::EFAULT),
    }
}

/// `sched_setaffinity`, as Linux's: the mask is read up to the size of a CPU
/// mask (a shorter one counts the rest as clear, `EFAULT` if it cannot be
/// read), keeps only the CPUs that may be brought up, and is `EINVAL` with
/// none of them online. The mask is kept for `sched_getaffinity` and
/// inherited by new threads and processes; the host still runs the thread on
/// any of its CPUs. A `SCHED_DEADLINE` thread's mask must keep every online
/// CPU (`EBUSY`).
fn sys_sched_setaffinity(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    use crate::cpus::{Set, mask_size, online, possible};
    let (pid, len) = (a[0] as u32 as i32, a[1] as usize);
    let mut bytes = vec![0u8; mask_size(c.host)];
    let read = len.min(bytes.len());
    if c.mem.read(GuestAddr(a[2]), &mut bytes[..read]).is_err() {
        return err(Errno::EFAULT);
    }
    let words = bytes.as_chunks::<8>().0.iter();
    let mut mask = Set::of(words.map(|word| u64::from_le_bytes(*word)).collect());
    mask.keep(&Set::first(possible(c.host)));
    // The mask is read first (EFAULT), then the thread found (ESRCH) and the
    // caller let change it (EPERM), and only then is an empty mask refused
    // (EINVAL), as in Linux.
    let (tid, other) = match affinity_target(c, pid) {
        Ok(target) => target,
        Err(e) => return err(e),
    };
    let group = other.as_deref().unwrap_or(c.group);
    if (tid, &raw const *group) != (c.tid, &raw const *c.group) {
        let pid = if other.is_some() { tid } else { c.process.pid };
        let found = group.task_ids(pid, tid);
        if !c.process.credentials.task_ids().may_set_priority(&found) {
            return err(Errno::EPERM);
        }
    }
    // dl_task_check_affinity: a deadline thread keeps every CPU (EBUSY),
    // unless `kernel.sched_rt_runtime_us` is -1.
    let online = online(c.host);
    if group.sched(tid).deadline_policy()
        && !online.within(&mask)
        && c.processes.sysctls.rt_share().runtime >= 0
    {
        return err(Errno(16)); // EBUSY
    }
    if !online.iter().any(|cpu| mask.contains(cpu)) {
        return err(Errno::EINVAL);
    }
    group.set_affinity(tid, mask.into_words());
    ok(0)
}

/// The CPU the calling thread runs on.
pub(crate) fn cpu(c: &Context<'_>) -> u32 {
    let cpu = c.process.on_cpu.map(|on| on.cpu);
    cpu.unwrap_or_else(|| c.group.lowest_cpu(c.tid))
}

/// `getcpu(cpu, node, cache)`: the CPU the thread runs on, and NUMA node 0,
/// each written where its pointer is not NULL; `EFAULT` when one cannot be
/// written, as Linux, which still writes the other. The cache is ignored,
/// as on Linux. A thread with `rseq` runs on a virtual CPU, the one its area
/// shows; another on none, so it reports the lowest its mask allows
/// ([`cpu`]).
fn sys_getcpu(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let cpu = cpu(c);
    let mut failed = false;
    for (address, value) in [(a[0], cpu), (a[1], 0)] {
        if address != 0 {
            failed |= c
                .mem
                .write(GuestAddr(address), &value.to_le_bytes())
                .is_err();
        }
    }
    if failed { err(Errno::EFAULT) } else { ok(0) }
}

/// `READ_IMPLIES_EXEC`, which makes readable mappings executable.
pub(crate) const READ_IMPLIES_EXEC: u32 = 0x40_0000;
/// The personality flags a set-ID exec clears (`PER_CLEAR_ON_SETID`):
/// `READ_IMPLIES_EXEC`, `ADDR_NO_RANDOMIZE`, `ADDR_COMPAT_LAYOUT` and
/// `MMAP_PAGE_ZERO`.
pub(crate) const PER_CLEAR_ON_SETID: u32 = 0x40_0000 | 0x4_0000 | 0x20_0000 | 0x10_0000;
const UNAME26: u32 = 0x2_0000;
/// `ADDR_COMPAT_LAYOUT` and `MMAP_PAGE_ZERO`, which the next exec applies.
pub(crate) const ADDR_COMPAT_LAYOUT: u32 = 0x20_0000;
pub(crate) const MMAP_PAGE_ZERO: u32 = 0x10_0000;
const PER_LINUX32: u32 = 0x8;

/// A readable mapping is also executable under `READ_IMPLIES_EXEC`, as
/// Linux's `do_mmap` and `mprotect` make it.
pub(crate) fn read_implies_exec(state: &ThreadState, prot: Prot) -> Prot {
    if state.personality & READ_IMPLIES_EXEC != 0 && prot.contains(Prot::READ) {
        prot.union(Prot::EXEC)
    } else {
        prot
    }
}

/// `personality(persona)`: the thread's personality, which becomes
/// `persona` unless that is `0xffffffff`, as Linux stores it whatever it
/// is. `PER_LINUX32` and `UNAME26` change what `uname` reports and
/// `READ_IMPLIES_EXEC` what `mmap` and `mprotect` map; the other flags are
/// kept and reported only (the layout does not change, and is not
/// randomized to begin with).
fn sys_personality(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let old = c.process.personality;
    let persona = a[0] as u32;
    if persona != u32::MAX {
        c.process.personality = persona;
    }
    ok(u64::from(old))
}

/// The thread `pid` names for the `sched_get*` calls (Linux's
/// `find_process_by_pid`), with its scheduling attributes and nice value:
/// 0 is the caller, a negative one is `EINVAL`, and one of no live thread
/// `ESRCH`.
fn sched_target(c: &Context<'_>, pid: u64) -> Result<(crate::scheduling::Sched, i32), Errno> {
    let pid = pid as u32 as i32;
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    let (tid, other) = affinity_target(c, pid)?;
    let group = other.as_deref().unwrap_or(c.group);
    Ok((group.sched(tid), group.nice(tid).unwrap_or(0)))
}

/// `sched_getscheduler(pid)`: the thread's policy, with
/// `SCHED_RESET_ON_FORK` when it is set.
fn sys_sched_getscheduler(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    match sched_target(c, a[0]) {
        Ok((sched, _)) => ok(u64::from(sched.reported_policy())),
        Err(e) => err(e),
    }
}

/// `sched_getparam(pid, param)`: a `struct sched_param` with the thread's
/// real-time priority, 0 under any other policy. A NULL `param` is
/// `EINVAL` before the thread is looked for, as in Linux.
fn sys_sched_getparam(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    if a[1] == 0 {
        return err(Errno::EINVAL);
    }
    let priority = match sched_target(c, a[0]) {
        Ok((sched, _)) if crate::scheduling::rt_policy(sched.policy) => sched.priority,
        Ok(_) => 0,
        Err(e) => return err(e),
    };
    match copy_whole(c.mem, a[1], &priority.to_le_bytes()) {
        Ok(()) => ok(0),
        Err(_) => err(Errno::EFAULT),
    }
}

/// `sched_get_priority_max(policy)` and `sched_get_priority_min(policy)`:
/// 99 and 1 for `SCHED_FIFO` and `SCHED_RR`, 0 for `SCHED_OTHER`,
/// `SCHED_BATCH`, `SCHED_IDLE`, `SCHED_DEADLINE` and `SCHED_EXT`, and
/// `EINVAL` for anything else, as Linux.
fn sys_sched_get_priority(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let maximum = c.number == nr::SCHED_GET_PRIORITY_MAX;
    match a[0] as u32 as i32 {
        1 | 2 => ok(if maximum { 99 } else { 1 }),
        0 | 3 | 5 | 6 | 7 => ok(0),
        _ => err(Errno::EINVAL),
    }
}

/// The normal policy's slice and the tick: the host's where it tells
/// ([`Host::scheduler_slice`]), or else Linux 6.12's default at 1000 Hz,
/// the base slice of 0.75 ms times 1 + log2 of the CPUs (at most 8).
pub(crate) fn scheduler_slice(host: &dyn Host) -> paludarium_host::SchedulerSlice {
    host.scheduler_slice().unwrap_or_else(|| {
        let cpus = crate::cpus::online_count(host);
        paludarium_host::SchedulerSlice {
            slice: 750_000 * (1 + u64::from(cpus.min(8).ilog2())),
            tick: 1_000_000,
        }
    })
}

/// `sched_rr_get_interval(pid, interval)`, as Linux's classes give it:
/// 100 ms under `SCHED_RR` (`sched_rr_timeslice_ms`), 0 under `SCHED_FIFO`
/// and `SCHED_DEADLINE`, and else the thread's slice (the one
/// `sched_setattr` asked for, or [`scheduler_slice`]'s) in whole ticks.
fn sys_sched_rr_get_interval(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    use crate::scheduling::{SCHED_DEADLINE, SCHED_FIFO, SCHED_RR};
    let sched = match sched_target(c, a[0]) {
        Ok((sched, _)) => sched,
        Err(e) => return err(e),
    };
    let interval = match sched.policy {
        SCHED_RR => 100_000_000,
        SCHED_FIFO | SCHED_DEADLINE => 0,
        _ => {
            let host = scheduler_slice(c.host);
            sched.slice.unwrap_or(host.slice) / host.tick * host.tick
        }
    };
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&(interval / 1_000_000_000).to_le_bytes());
    bytes[8..].copy_from_slice(&(interval % 1_000_000_000).to_le_bytes());
    match copy_whole(c.mem, a[1], &bytes) {
        Ok(()) => ok(0),
        Err(_) => err(Errno::EFAULT),
    }
}

/// `sched_getattr(pid, attr, size, flags)`, as Linux's: `EINVAL` for a
/// NULL `attr`, a negative `pid`, a size outside 48 (`SCHED_ATTR_SIZE_VER0`)
/// to a page; then the thread (`ESRCH`); then `EINVAL` for an unknown flag,
/// or [`FLAG_DYNAMIC`](crate::scheduling::FLAG_DYNAMIC) of a task that is no
/// deadline one, which gives the runtime a deadline task has left now, below
/// 0 for one that used more, and its absolute deadline, by the monotonic
/// clock, in place of the two it asked for; and the attributes,
/// cut to `size` with `size` written as what was copied (at most 56) and
/// zeros after them in a larger buffer, as Linux 6.13's
/// `copy_struct_to_user`. A normal policy reports its nice value and its slice as `sched_runtime`.
fn sys_sched_getattr(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    use crate::scheduling::{FLAG_ALL, FLAG_DYNAMIC, FLAG_RESET_ON_FORK, rt_policy};
    let (pid, size, flags) = (a[0] as u32 as i32, a[2] as u32, a[3] as u32);
    if a[1] == 0 || pid < 0 || !(48..=4096).contains(&size) {
        return err(Errno::EINVAL);
    }
    let (sched, nice) = match sched_target(c, a[0]) {
        Ok(target) => target,
        Err(e) => return err(e),
    };
    let dynamic = flags == FLAG_DYNAMIC && sched.deadline_policy();
    if flags != 0 && !dynamic {
        return err(Errno::EINVAL);
    }
    let mut sched_flags = if sched.reset_on_fork {
        FLAG_RESET_ON_FORK
    } else {
        0
    };
    let (mut attr_nice, mut priority, mut runtime, mut deadline, mut period) = (0, 0, 0, 0, 0);
    if sched.deadline_policy() {
        priority = sched.priority;
        runtime = sched.runtime;
        deadline = sched.deadline;
        period = sched.period;
        sched_flags |= sched.dl_flags;
        if dynamic && let Ok((tid, other)) = affinity_target(c, pid) {
            let dl = other.as_deref().unwrap_or(c.group).deadline_now(tid);
            (runtime, deadline) = (dl.runtime as u64, dl.deadline);
        }
    } else if rt_policy(sched.policy) {
        priority = sched.priority;
    } else {
        attr_nice = nice;
        runtime = sched.slice.unwrap_or_else(|| scheduler_slice(c.host).slice);
    }
    sched_flags &= FLAG_ALL;
    let copied = size.min(56);
    let mut bytes = Vec::with_capacity(56);
    bytes.extend_from_slice(&copied.to_le_bytes());
    bytes.extend_from_slice(&sched.policy.to_le_bytes());
    bytes.extend_from_slice(&sched_flags.to_le_bytes());
    bytes.extend_from_slice(&attr_nice.to_le_bytes());
    bytes.extend_from_slice(&priority.to_le_bytes());
    for value in [runtime, deadline, period] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&sched.clamps[0].value.to_le_bytes());
    bytes.extend_from_slice(&sched.clamps[1].value.to_le_bytes());
    // copy_struct_to_user (since Linux 6.13): a larger buffer's tail is
    // cleared first, then the structure copied, each up to the page that
    // faults; a tail that faults leaves the structure unwritten.
    let tail = (size as usize).saturating_sub(bytes.len());
    if tail > 0 && copy_whole(c.mem, a[1].wrapping_add(bytes.len() as u64), &vec![0; tail]).is_err()
    {
        return err(Errno::EFAULT);
    }
    bytes.truncate(size as usize);
    match copy_whole(c.mem, a[1], &bytes) {
        Ok(()) => ok(0),
        Err(e) => err(e),
    }
}

/// `membarrier(cmd, flags, cpu_id)`, as Linux's on x86-64 with `CONFIG_RSEQ`
/// and no `nohz_full` CPUs: the commands, the `MEMBARRIER_CMD_FLAG_CPU`
/// flag only for `PRIVATE_EXPEDITED_RSEQ`, the registrations each private
/// command needs (`EPERM` without), and `GET_REGISTRATIONS` reporting them
/// with Linux's bits of state, one set for the address space, which a
/// fork copies and an exec starts without. Each barrier is one on every
/// thread of the address space ([`AddressSpace::barrier`]). Other processes
/// share only shared memory, whose every access takes the session's
/// serialization lock, which the barrier takes too. `PRIVATE_EXPEDITED_RSEQ`
/// also aborts the `rseq` critical sections of the space's other threads
/// (of the one on the CPU `cpu_id` names, with the flag, and of none for a
/// CPU past the machine's), as Linux's interrupts do, and returns once those
/// that were running guest code have stopped since.
fn sys_membarrier(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    use std::sync::atomic::Ordering;
    const QUERY: i32 = 0;
    const GLOBAL: i32 = 1;
    const GLOBAL_EXPEDITED: i32 = 1 << 1;
    const REGISTER_GLOBAL_EXPEDITED: i32 = 1 << 2;
    const PRIVATE_EXPEDITED: i32 = 1 << 3;
    const REGISTER_PRIVATE_EXPEDITED: i32 = 1 << 4;
    const PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
    const REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
    const PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 7;
    const REGISTER_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 8;
    const GET_REGISTRATIONS: i32 = 1 << 9;
    const FLAG_CPU: u32 = 1;
    // Linux's MEMBARRIER_STATE_* bits: each registration's "ready" bit is
    // the one below its own.
    const PRIVATE_READY: u32 = 1;
    const PRIVATE: u32 = 1 << 1;
    const GLOBAL_READY: u32 = 1 << 2;
    const GLOBAL_STATE: u32 = 1 << 3;
    const SYNC_CORE_READY: u32 = 1 << 4;
    const SYNC_CORE: u32 = 1 << 5;
    const RSEQ_READY: u32 = 1 << 6;
    const RSEQ: u32 = 1 << 7;
    let (cmd, flags) = (a[0] as u32 as i32, a[1] as u32);
    let allowed = if cmd == PRIVATE_EXPEDITED_RSEQ {
        FLAG_CPU
    } else {
        0
    };
    if flags & !allowed != 0 {
        return err(Errno::EINVAL);
    }
    let state = c.mem.membarrier_state();
    let register = |set: u32, ready: u32| {
        if state.load(Ordering::SeqCst) & ready != ready {
            state.fetch_or(set, Ordering::SeqCst);
            state.fetch_or(ready, Ordering::SeqCst);
        }
        ok(0)
    };
    let barrier = |ready: u32| {
        if state.load(Ordering::SeqCst) & ready == 0 {
            return err(Errno::EPERM);
        }
        c.mem.barrier();
        ok(0)
    };
    match cmd {
        QUERY => ok(0x3ff),
        GLOBAL | GLOBAL_EXPEDITED => {
            c.mem.barrier();
            ok(0)
        }
        REGISTER_GLOBAL_EXPEDITED => register(GLOBAL_STATE, GLOBAL_READY),
        PRIVATE_EXPEDITED => barrier(PRIVATE_READY),
        REGISTER_PRIVATE_EXPEDITED => register(PRIVATE, PRIVATE_READY),
        PRIVATE_EXPEDITED_SYNC_CORE => barrier(SYNC_CORE_READY),
        REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => register(PRIVATE | SYNC_CORE, SYNC_CORE_READY),
        PRIVATE_EXPEDITED_RSEQ => {
            if state.load(Ordering::SeqCst) & RSEQ_READY == 0 {
                return err(Errno::EPERM);
            }
            // A negative CPU is every CPU, as Linux's
            // membarrier_private_expedited takes it.
            let cpu = (flags & FLAG_CPU != 0).then_some(a[2] as u32 as i32);
            let cpus = &c.processes.cpus;
            if let Some(cpu) = cpu.filter(|&cpu| cpu >= 0)
                && cpu as usize >= crate::cpus::possible(c.host)
            {
                return ok(0);
            }
            c.mem.barrier();
            crate::rseq::restart_others(
                cpus,
                c.host,
                c.cancellation,
                std::ptr::from_ref(c.mem).addr(),
                c.process.on_cpu.map(|on| on.runner),
                cpu.filter(|&cpu| cpu >= 0).map(|cpu| cpu as u32),
            );
            ok(0)
        }
        REGISTER_PRIVATE_EXPEDITED_RSEQ => register(PRIVATE | RSEQ, RSEQ_READY),
        GET_REGISTRATIONS => {
            let state = state.load(Ordering::SeqCst);
            let registrations = [
                (GLOBAL_STATE | GLOBAL_READY, REGISTER_GLOBAL_EXPEDITED),
                (PRIVATE | PRIVATE_READY, REGISTER_PRIVATE_EXPEDITED),
                (
                    SYNC_CORE | SYNC_CORE_READY,
                    REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
                ),
                (RSEQ | RSEQ_READY, REGISTER_PRIVATE_EXPEDITED_RSEQ),
            ];
            let mask = registrations
                .iter()
                .filter(|(bits, _)| state & bits != 0)
                .fold(0, |mask, (_, command)| mask | command);
            ok(mask as u64)
        }
        _ => err(Errno::EINVAL),
    }
}

fn sys_set_tid_address(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    c.process.clear_child_tid = a[0];
    ok(u64::from(c.process.pid))
}

#[cfg(test)]
mod room_tests {
    use super::{ROOM_WATCHED, make_room_within};
    use paludarium_types::Errno;

    /// [`make_room_within`] asks for nothing where the list has the room, and
    /// else for twice the list's room or what is needed, and never past the
    /// most the list may hold.
    #[test]
    fn room_within_a_bound_is_asked_for_only_when_it_lacks() {
        let mut list: Vec<u64> = Vec::with_capacity(8);
        list.extend(0..5);
        // None to be had: the room it has is enough for three more.
        ROOM_WATCHED.set(0);
        assert_eq!(make_room_within(&mut list, 3, 100), Ok(()));
        assert_eq!(list.capacity(), 8);
        // A fourth needs more, and there is none.
        assert_eq!(make_room_within(&mut list, 4, 100), Err(Errno::ENOMEM));
        ROOM_WATCHED.set(usize::MAX);
        // Twice its room, though one more would do.
        assert_eq!(make_room_within(&mut list, 4, 100), Ok(()));
        assert_eq!(list.capacity(), 16);
        // What is needed, where that is more than twice.
        assert_eq!(make_room_within(&mut list, 40, 100), Ok(()));
        assert_eq!(list.capacity(), 45);
        // Never past the most it may hold.
        assert_eq!(make_room_within(&mut list, 46, 60), Ok(()));
        assert_eq!(list.capacity(), 60);
    }
}

#[cfg(test)]
mod copy_out_tests {
    use super::copy_out;
    use paludarium_mmu::{AddressSpace, MappingKind, Prot};
    use paludarium_types::GuestAddr;

    /// Two writable pages at 0x10000, then a hole.
    fn memory() -> AddressSpace {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x10000)),
            0x2000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem
    }

    #[test]
    fn a_copy_that_does_not_fault_writes_everything() {
        let mem = memory();
        assert_eq!(copy_out(&mem, 0x10ffc, b"abcdefgh"), 8);
        let mut back = [0; 8];
        mem.read(GuestAddr(0x10ffc), &mut back).unwrap();
        assert_eq!(&back, b"abcdefgh");
    }

    #[test]
    fn a_copy_that_faults_on_its_first_page_writes_nothing() {
        let mem = memory();
        assert_eq!(copy_out(&mem, 0x12000, b"abcd"), 0);
        assert_eq!(copy_out(&mem, 0xfffc, b"abcdefgh"), 0);
        assert_eq!(copy_out(&mem, u64::MAX - 1, b"abcd"), 0);
    }

    #[test]
    fn a_copy_that_faults_in_the_middle_writes_the_pages_before() {
        let mem = memory();
        assert_eq!(copy_out(&mem, 0x11ffa, b"abcdefgh"), 6);
        let mut back = [0; 6];
        mem.read(GuestAddr(0x11ffa), &mut back).unwrap();
        assert_eq!(&back, b"abcdef");
        let page = vec![7; 0x1800];
        assert_eq!(copy_out(&mem, 0x10c00, &page), 0x1400);
    }
}
