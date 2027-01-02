//! The /proc files paludarium has, generated when opened: the mount table
//! (`/proc/self/mountinfo`, `/proc/self/mounts`) from the filesystem's mounts,
//! `loadavg`, `meminfo`, `stat`, `uptime` and the system's other files
//! (`version`, `cmdline`, `filesystems`, `devices`, `misc`, `swaps`,
//! `cgroups`), `/proc/sys` ([`crate::sysctl`]),
//! and this process's directory with its
//! `status`, `stat`, `cmdline`, `comm`, the `exe` and `cwd` links, its `fd`
//! directory of links to the open descriptors, its `ns` directory of links
//! to its namespaces, and its `maps`, which is generated as it is read, as
//! `/proc/locks` and `/proc/sysvipc`'s `msg`, `sem` and `shm` are
//! ([`crate::seq`]).
use paludarium_host::{FileHandle, FileStat};
use paludarium_mmu::{MemoryView, Prot, Referenced, Usage, Vma, vm};
use paludarium_types::Errno;
use paludarium_vfs::MountPoint;
use std::sync::{Arc, Mutex, PoisonError};

/// A regular 0444 file of size `length`. What `stat` and `fstat` report for
/// every file of /proc is of size 0, as Linux's: `/proc/sys`'s, built with
/// the length of their line, have it cleared ([`crate::sysctl::stat`]).
pub(crate) fn stat(length: usize) -> FileStat {
    FileStat {
        size: length as u64,
        mode: 0o100_444,
        links: 1,
        blocks: Some(0),
        ..FileStat::default()
    }
}
/// A system-wide file's `stat` (`/proc/loadavg`, `/proc/sysvipc/shm`): a
/// regular 0444 file of size 0, as Linux's `proc_create` makes them.
pub(crate) fn entry_stat() -> FileStat {
    stat(0)
}
/// `environ`'s `stat`: as [`stat`], but 0400, as Linux keeps it to the
/// process's owner.
pub(crate) fn private_stat(length: usize) -> FileStat {
    FileStat {
        mode: 0o100_400,
        ..stat(length)
    }
}
/// `clear_refs`'s `stat`: a regular 0200 file of size 0, as Linux's.
pub(crate) fn write_only_stat() -> FileStat {
    FileStat {
        mode: 0o100_200,
        ..stat(0)
    }
}
/// The paths served, and the table each one is.
pub(crate) fn mount_table(path: &[u8]) -> Option<MountTable> {
    match path {
        b"/proc/self/mountinfo" => Some(MountTable::Info),
        b"/proc/self/mounts" => Some(MountTable::Mounts),
        _ => None,
    }
}
/// Which table of a mount namespace's mounts a file of `/proc` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MountTable {
    /// `mounts`, as Linux's `show_vfsmnt` writes it.
    Mounts,
    /// `mountinfo`, as Linux's `show_mountinfo` writes it.
    Info,
    /// `mountstats`, as Linux's `show_vfsstat` writes it.
    Stats,
}

/// This process's own /proc entries, under `/proc/self` or `/proc/<pid>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnEntry {
    Directory,
    Status,
    Stat,
    Cmdline,
    Environ,
    Comm,
    /// The links to the running program, the current directory and the
    /// root.
    Exe,
    Cwd,
    Root,
    Maps,
    /// `smaps`: `maps` with what each VMA holds and its flags.
    Smaps,
    /// `smaps_rollup`: what all the VMAs hold, in one.
    SmapsRollup,
    /// `numa_maps`: each VMA's memory policy and pages by node.
    NumaMaps,
    /// `pagemap`: an entry of 8 bytes for each page ([`PagemapFile`]).
    Pagemap,
    /// `fd`, and one of its links by descriptor number.
    Descriptors,
    Descriptor(u32),
    /// `fdinfo`, and its file of a descriptor by number.
    DescriptorInfos,
    DescriptorInfo(u32),
}
pub(crate) fn own_entry(path: &[u8], pid: u32) -> Option<OwnEntry> {
    let rest = path.strip_prefix(b"/proc/")?;
    let (head, tail) = rest
        .iter()
        .position(|&b| b == b'/')
        .map_or((rest, &b""[..]), |at| (&rest[..at], &rest[at..]));
    if head != b"self" && head != pid.to_string().as_bytes() {
        return None;
    }
    match tail {
        b"" | b"/" => Some(OwnEntry::Directory),
        b"/status" => Some(OwnEntry::Status),
        b"/stat" => Some(OwnEntry::Stat),
        b"/cmdline" => Some(OwnEntry::Cmdline),
        b"/environ" => Some(OwnEntry::Environ),
        b"/comm" => Some(OwnEntry::Comm),
        b"/exe" => Some(OwnEntry::Exe),
        b"/cwd" => Some(OwnEntry::Cwd),
        b"/root" => Some(OwnEntry::Root),
        b"/maps" => Some(OwnEntry::Maps),
        b"/smaps" => Some(OwnEntry::Smaps),
        b"/smaps_rollup" => Some(OwnEntry::SmapsRollup),
        b"/numa_maps" => Some(OwnEntry::NumaMaps),
        b"/pagemap" => Some(OwnEntry::Pagemap),
        b"/fd" | b"/fd/" => Some(OwnEntry::Descriptors),
        b"/fdinfo" | b"/fdinfo/" => Some(OwnEntry::DescriptorInfos),
        _ => match tail.strip_prefix(b"/fdinfo/") {
            // A regular file, which no `/` follows.
            Some(name) if !name.ends_with(b"/") => {
                descriptor_number(name).map(OwnEntry::DescriptorInfo)
            }
            Some(_) => None,
            None => descriptor_number(tail.strip_prefix(b"/fd/")?).map(OwnEntry::Descriptor),
        },
    }
}
/// The names in this process's directory, with their `d_type`, in the order
/// Linux's `tgid_base_stuff` lists them, of the entries paludarium has.
pub(crate) const OWN_NAMES: [(&[u8], u8); 52] = [
    (b"task", 4),
    (b"fd", 4),
    (b"map_files", 4),
    (b"fdinfo", 4),
    (b"ns", 4),
    (b"net", 4),
    (b"environ", 8),
    (b"auxv", 8),
    (b"status", 8),
    (b"personality", 8),
    (b"limits", 8),
    (b"sched", 8),
    (b"autogroup", 8),
    (b"timens_offsets", 8),
    (b"comm", 8),
    (b"syscall", 8),
    (b"cmdline", 8),
    (b"stat", 8),
    (b"statm", 8),
    (b"maps", 8),
    (b"numa_maps", 8),
    (b"mem", 8),
    (b"cwd", 10),
    (b"root", 10),
    (b"exe", 10),
    (b"mounts", 8),
    (b"mountinfo", 8),
    (b"mountstats", 8),
    (b"clear_refs", 8),
    (b"smaps", 8),
    (b"smaps_rollup", 8),
    (b"pagemap", 8),
    (b"wchan", 8),
    (b"schedstat", 8),
    (b"cgroup", 8),
    (b"oom_score", 8),
    (b"oom_adj", 8),
    (b"oom_score_adj", 8),
    (b"loginuid", 8),
    (b"sessionid", 8),
    (b"coredump_filter", 8),
    (b"io", 8),
    (b"uid_map", 8),
    (b"gid_map", 8),
    (b"projid_map", 8),
    (b"setgroups", 8),
    (b"timers", 8),
    (b"timerslack_ns", 8),
    (b"patch_state", 8),
    (b"arch_status", 8),
    (b"ksm_merging_pages", 8),
    (b"ksm_stat", 8),
];
/// The names in another process's directory, in the same order, with
/// `children`, which only a thread's directory has, where Linux's
/// `tid_base_stuff` lists it.
pub(crate) const TASK_NAMES: [(&[u8], u8); 53] = [
    (b"task", 4),
    (b"fd", 4),
    (b"map_files", 4),
    (b"fdinfo", 4),
    (b"ns", 4),
    (b"net", 4),
    (b"environ", 8),
    (b"auxv", 8),
    (b"status", 8),
    (b"personality", 8),
    (b"limits", 8),
    (b"sched", 8),
    (b"autogroup", 8),
    (b"timens_offsets", 8),
    (b"comm", 8),
    (b"syscall", 8),
    (b"cmdline", 8),
    (b"stat", 8),
    (b"statm", 8),
    (b"maps", 8),
    (b"children", 8),
    (b"numa_maps", 8),
    (b"mem", 8),
    (b"cwd", 10),
    (b"root", 10),
    (b"exe", 10),
    (b"mounts", 8),
    (b"mountinfo", 8),
    (b"mountstats", 8),
    (b"clear_refs", 8),
    (b"smaps", 8),
    (b"smaps_rollup", 8),
    (b"pagemap", 8),
    (b"wchan", 8),
    (b"schedstat", 8),
    (b"cgroup", 8),
    (b"oom_score", 8),
    (b"oom_adj", 8),
    (b"oom_score_adj", 8),
    (b"loginuid", 8),
    (b"sessionid", 8),
    (b"coredump_filter", 8),
    (b"io", 8),
    (b"uid_map", 8),
    (b"gid_map", 8),
    (b"projid_map", 8),
    (b"setgroups", 8),
    (b"timers", 8),
    (b"timerslack_ns", 8),
    (b"patch_state", 8),
    (b"arch_status", 8),
    (b"ksm_merging_pages", 8),
    (b"ksm_stat", 8),
];

/// An entry of another process's directory, `/proc/<pid>`, or of a
/// thread's, `/proc/<pid>/task/<tid>` (the reader's own threads too).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaskEntry {
    Directory,
    /// `task`, the directory of the process's threads.
    Threads,
    Status,
    Stat,
    Cmdline,
    Environ,
    /// `auxv`, the auxiliary vector its program was started with.
    Auxv,
    /// `limits`, its resource limits, and `statm`, its memory in pages.
    Limits,
    Statm,
    Comm,
    Exe,
    Cwd,
    /// `root`, the task's root (`chroot`'s).
    Root,
    /// `maps`, `smaps` or `smaps_rollup` of the task's address space.
    Maps(MapsKind),
    /// `pagemap`, the entry of each page of its address space.
    Pagemap,
    /// `mem`, the bytes of its address space ([`MemFile`]).
    Mem,
    /// `clear_refs`, which a write clears its pages' soft-dirty bits with
    /// ([`ClearRefsFile`]).
    ClearRefs,
    /// `io`, the counts of its reads and writes.
    Io,
    /// `oom_score`, `oom_adj` or `oom_score_adj`, of its process's
    /// `oom_score_adj`.
    Oom(OomFile),
    /// `coredump_filter`, of its address space, which a thread's
    /// directory does not have.
    CoredumpFilter,
    /// `cgroup`, of its control group. There is no `cpuset`, as Ubuntu's
    /// kernel has none (`CONFIG_CPUSETS_V1` is off).
    Cgroup,
    /// `loginuid` and `sessionid`, of its audit login.
    LoginUid,
    SessionId,
    /// `timers`, of its process's POSIX timers ([`render_timers`]), which a
    /// thread's directory does not have.
    Timers,
    /// `timerslack_ns`, of its timer slack, which a thread's directory does
    /// not have.
    TimerSlack,
    /// `arch_status`, of its AVX-512 use ([`render_arch_status`]).
    ArchStatus,
    /// `autogroup`, its process's autogroup, which only a process has.
    Autogroup,
    /// `patch_state`, its live patch state ([`render_patch_state`]).
    PatchState,
    /// `ksm_stat` (`true`) or `ksm_merging_pages`, of the pages KSM merged
    /// in its memory ([`render_ksm`]).
    Ksm(bool),
    /// `children`, the processes it made, which only a thread's directory
    /// has.
    Children,
    /// `personality`, its execution domain and flags.
    Personality,
    /// `wchan`, where it waits in the kernel.
    Wchan,
    /// `schedstat`, its time on and waiting for a CPU ([`render_schedstat`]).
    Schedstat,
    /// `sched`, its scheduling entity ([`render_sched`]).
    Sched,
    /// `syscall`, the call it is in.
    Syscall,
    /// `fd`, and one of its links by descriptor number.
    Descriptors,
    Descriptor(u32),
    /// `fdinfo`, and its file of a descriptor by number.
    DescriptorInfos,
    DescriptorInfo(u32),
    /// `map_files`, and its link of a mapping of a file, named by the
    /// mapping's start and end ([`mapped_range`]).
    MappedFiles,
    MappedFile(u64, u64),
    /// `mounts`, `mountinfo` or `mountstats`: the mounts of the task's
    /// mount namespace, from its root.
    Mounts(MountTable),
    /// `/proc/thread-self`, a link to the reading thread's directory.
    ThreadLink,
    /// `ns`, the directory of the task's namespaces, and one of its links.
    Namespaces,
    Namespace(crate::namespaces::Entry),
    /// `/proc/net`, a link to the reading process's `net`; `net`, the
    /// directory of the task's network namespace, and one of its files.
    NetLink,
    Net,
    /// `/proc/mounts`, a link to the reading process's `mounts`.
    MountsLink,
    NetFile(crate::proc_net::File),
    /// A path on past one of those files.
    BelowNetFile,
    /// `uid_map` or `gid_map`, and `setgroups`, of the task's user
    /// namespace.
    IdMap(crate::users::Ids),
    Setgroups,
    /// `timens_offsets`, of the time namespace the process's children take.
    TimensOffsets,
    /// A name paludarium does not have there.
    Missing,
}
/// A path [`task_path`] found: the process, the thread under `task` if the
/// path names one, and the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TaskPath {
    pub pid: u32,
    pub tid: Option<u32>,
    pub entry: TaskEntry,
}
/// The path under `/proc/<pid>` of a process other than `own`, the reader,
/// under `task` of any process, under `/proc/thread-self`, the reading
/// thread `own_tid`'s, or `/proc/net` and `/proc/mounts` and under them,
/// the reader's; `None` for
/// the rest of the reader's own directory, which [`own_entry`] finds, unless
/// `own_leader_gone`: then the reader's process directory is its zombie
/// leader's, found here as another's is.
/// The path is taken as it reads, `.` and `..` included.
pub(crate) fn task_path(
    path: &[u8],
    own: u32,
    own_tid: u32,
    own_leader_gone: bool,
) -> Option<TaskPath> {
    if !path.starts_with(b"/proc/") {
        return None;
    }
    // `/proc/thread-self` is the link itself, and `/proc/net` and
    // `/proc/mounts`; with a slash
    // or more after it, the directory it leads to.
    let link_itself =
        path.ends_with(b"/thread-self") || path.ends_with(b"/net") || path.ends_with(b"/mounts");
    let path = paludarium_vfs::normalize_path(path).ok()?;
    let rest = path.strip_prefix(b"/proc/")?;
    let mut parts = rest.split(|&b| b == b'/');
    let head = parts.next()?;
    let thread_self = head == b"thread-self";
    let net = head == b"net";
    let mounts = head == b"mounts";
    let pid = if head == b"self" || thread_self || net || mounts {
        own
    } else {
        descriptor_number(head).filter(|&pid| pid != 0)?
    };
    let parts: Vec<&[u8]> = parts.collect();
    let file = |name: &[u8]| match name {
        b"status" => TaskEntry::Status,
        b"stat" => TaskEntry::Stat,
        b"cmdline" => TaskEntry::Cmdline,
        b"environ" => TaskEntry::Environ,
        b"auxv" => TaskEntry::Auxv,
        b"limits" => TaskEntry::Limits,
        b"statm" => TaskEntry::Statm,
        b"comm" => TaskEntry::Comm,
        b"exe" => TaskEntry::Exe,
        b"cwd" => TaskEntry::Cwd,
        b"root" => TaskEntry::Root,
        b"maps" => TaskEntry::Maps(MapsKind::Maps),
        b"smaps" => TaskEntry::Maps(MapsKind::Smaps),
        b"smaps_rollup" => TaskEntry::Maps(MapsKind::Rollup),
        b"numa_maps" => TaskEntry::Maps(MapsKind::NumaMaps),
        b"pagemap" => TaskEntry::Pagemap,
        b"mem" => TaskEntry::Mem,
        b"clear_refs" => TaskEntry::ClearRefs,
        b"io" => TaskEntry::Io,
        b"oom_score" => TaskEntry::Oom(OomFile::Score),
        b"oom_adj" => TaskEntry::Oom(OomFile::Adj),
        b"oom_score_adj" => TaskEntry::Oom(OomFile::ScoreAdj),
        b"coredump_filter" => TaskEntry::CoredumpFilter,
        b"cgroup" => TaskEntry::Cgroup,
        b"loginuid" => TaskEntry::LoginUid,
        b"sessionid" => TaskEntry::SessionId,
        b"timerslack_ns" => TaskEntry::TimerSlack,
        b"timers" => TaskEntry::Timers,
        b"arch_status" => TaskEntry::ArchStatus,
        b"autogroup" => TaskEntry::Autogroup,
        b"patch_state" => TaskEntry::PatchState,
        b"ksm_merging_pages" => TaskEntry::Ksm(false),
        b"ksm_stat" => TaskEntry::Ksm(true),
        b"children" => TaskEntry::Children,
        b"personality" => TaskEntry::Personality,
        b"wchan" => TaskEntry::Wchan,
        b"schedstat" => TaskEntry::Schedstat,
        b"sched" => TaskEntry::Sched,
        b"syscall" => TaskEntry::Syscall,
        b"mounts" => TaskEntry::Mounts(MountTable::Mounts),
        b"mountinfo" => TaskEntry::Mounts(MountTable::Info),
        b"mountstats" => TaskEntry::Mounts(MountTable::Stats),
        b"ns" => TaskEntry::Namespaces,
        b"net" => TaskEntry::Net,
        b"uid_map" => TaskEntry::IdMap(crate::users::Ids::User),
        b"gid_map" => TaskEntry::IdMap(crate::users::Ids::Group),
        b"projid_map" => TaskEntry::IdMap(crate::users::Ids::Project),
        b"setgroups" => TaskEntry::Setgroups,
        b"timens_offsets" => TaskEntry::TimensOffsets,
        _ => TaskEntry::Missing,
    };
    // An entry of the task's directory, a link of its `ns` or `fd`, or a
    // file of its `fdinfo`.
    let entry = |parts: &[&[u8]]| match parts {
        [b"fd"] => TaskEntry::Descriptors,
        [b"fdinfo"] => TaskEntry::DescriptorInfos,
        [b"map_files"] => TaskEntry::MappedFiles,
        [name] => file(name),
        [b"ns", name] => {
            crate::namespaces::Entry::named(name).map_or(TaskEntry::Missing, TaskEntry::Namespace)
        }
        [b"net", name] => {
            crate::proc_net::File::named(name).map_or(TaskEntry::Missing, TaskEntry::NetFile)
        }
        [b"net", name, ..] if crate::proc_net::File::named(name).is_some() => {
            TaskEntry::BelowNetFile
        }
        [b"fd", name] => descriptor_number(name).map_or(TaskEntry::Missing, TaskEntry::Descriptor),
        [b"fdinfo", name] => {
            descriptor_number(name).map_or(TaskEntry::Missing, TaskEntry::DescriptorInfo)
        }
        [b"map_files", name] => mapped_range(name).map_or(TaskEntry::Missing, |(start, end)| {
            TaskEntry::MappedFile(start, end)
        }),
        _ => TaskEntry::Missing,
    };
    let thread = |name: &[u8]| descriptor_number(name).filter(|&tid| tid != 0);
    let (tid, entry) = match parts[..] {
        [] if net && link_itself => (None, TaskEntry::NetLink),
        _ if net => {
            let parts: Vec<&[u8]> = [&b"net"[..]].into_iter().chain(parts).collect();
            (None, entry(&parts))
        }
        [] if mounts && link_itself => (None, TaskEntry::MountsLink),
        _ if mounts => {
            let parts: Vec<&[u8]> = [&b"mounts"[..]].into_iter().chain(parts).collect();
            (None, entry(&parts))
        }
        [] if thread_self && link_itself => (Some(own_tid), TaskEntry::ThreadLink),
        [] if thread_self => (Some(own_tid), TaskEntry::Directory),
        _ if thread_self => (Some(own_tid), entry(&parts)),
        [b"task"] => (None, TaskEntry::Threads),
        [b"task", tid] => (Some(thread(tid)?), TaskEntry::Directory),
        [b"task", tid, ref rest @ ..] => (Some(thread(tid)?), entry(rest)),
        // The process's own `ns`, `net`, user namespace files, mount tables,
        // `auxv`, `limits`, `statm`, `io`, `personality`, `wchan`, `sched`,
        // `schedstat`, `syscall`, `mem`, the OOM, core dump, control group,
        // audit, autogroup, live patch and timer slack files and `children`
        // are here (`/proc/self/mountinfo` and `mounts` are
        // [`mount_table`]'s); the rest of its own directory is `own_entry`'s.
        [b"ns" | b"net" | b"map_files", ..]
        | [
            b"uid_map" | b"gid_map" | b"projid_map" | b"setgroups" | b"mounts" | b"mountinfo"
            | b"mountstats" | b"auxv" | b"limits" | b"statm" | b"io" | b"clear_refs"
            | b"personality" | b"wchan" | b"sched" | b"schedstat" | b"syscall" | b"mem"
            | b"oom_score" | b"oom_adj" | b"oom_score_adj" | b"coredump_filter" | b"cgroup"
            | b"loginuid" | b"sessionid" | b"timerslack_ns" | b"timers" | b"arch_status"
            | b"ksm_merging_pages" | b"ksm_stat" | b"children" | b"timens_offsets" | b"autogroup"
            | b"patch_state",
        ] => (None, entry(&parts)),
        _ if pid == own && !own_leader_gone => return None,
        [] => (None, TaskEntry::Directory),
        _ => (None, entry(&parts)),
    };
    // A thread's directory has no `map_files`, `coredump_filter`,
    // `mountstats`, `autogroup`, `timers`, `timerslack_ns` and
    // `timens_offsets` (`tid_base_stuff`), and only it has `children`.
    let entry = match entry {
        TaskEntry::MappedFiles
        | TaskEntry::MappedFile(..)
        | TaskEntry::Mounts(MountTable::Stats)
        | TaskEntry::Autogroup
        | TaskEntry::CoredumpFilter
        | TaskEntry::Timers
        | TaskEntry::TimerSlack
        | TaskEntry::TimensOffsets
            if tid.is_some() =>
        {
            TaskEntry::Missing
        }
        TaskEntry::Children if tid.is_none() => TaskEntry::Missing,
        found => found,
    };
    Some(TaskPath { pid, tid, entry })
}

/// Whether `path` names an entry of a process's or a thread's `fd`,
/// `fdinfo`, `map_files` or `net`, at any depth in `net`, which Linux
/// master lets nothing be mounted on (`proc_splice_unmountable`).
pub(crate) fn takes_no_mount(path: &[u8]) -> bool {
    let Ok(path) = paludarium_vfs::normalize_path(path) else {
        return false;
    };
    let Some(rest) = path.strip_prefix(b"/proc/") else {
        return false;
    };
    let parts: Vec<&[u8]> = rest.split(|&b| b == b'/').collect();
    let of_task = match &parts[..] {
        [b"net", ..] => &parts[..],
        [head, rest @ ..]
            if matches!(*head, b"self" | b"thread-self") || descriptor_number(head).is_some() =>
        {
            match rest {
                [b"task", _, rest @ ..] => rest,
                rest => rest,
            }
        }
        _ => return false,
    };
    matches!(of_task, [b"fd" | b"fdinfo" | b"map_files" | b"net", _, ..])
}

/// Whether the last name of `path` is a link of a process's or a thread's
/// directory to a file on another mount (`exe`, `cwd`, `root`, and those in
/// `fd`, `map_files` and `ns`), or of a place in `/dev`.
pub(crate) fn leads_out(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/proc/") else {
        return crate::devices::entry(path)
            .is_some_and(|entry| matches!(entry, crate::devices::Entry::Link(_)));
    };
    let mut names = rest.rsplit(|&b| b == b'/').filter(|name| !name.is_empty());
    let last = names.next().unwrap_or_default();
    match names.next() {
        Some(b"fd" | b"map_files" | b"ns") => true,
        Some(b"self" | b"thread-self") => matches!(last, b"exe" | b"cwd" | b"root"),
        Some(task) if descriptor_number(task).is_some() => {
            matches!(last, b"exe" | b"cwd" | b"root")
        }
        _ => false,
    }
}

/// System-wide files under /proc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SystemEntry {
    /// `/proc/cgroups` ([`CGROUPS`]).
    Cgroups,
    /// `/proc/cmdline` ([`CMDLINE`]).
    Cmdline,
    /// `/proc/consoles`, which Linux's `show_console_dev` fills with a line
    /// for every console registered. No console driver registers one here
    /// (there is no `/dev/console`), so it is empty, as Linux's is with
    /// none.
    Consoles,
    /// `/proc/devices` ([`render_devices`]).
    Devices,
    /// `/proc/diskstats`, which Linux's `diskstats_show` fills with a line
    /// for every disk. There are no disks here, so it is empty, as Linux's
    /// is when none is registered.
    Diskstats,
    /// `/proc/execdomains` ([`EXECDOMAINS`]).
    Execdomains,
    /// `/proc/partitions`, which Linux's `show_partition` fills with a line
    /// for every partition, after a header it prints only if a first disk
    /// is found (`show_partition_start`). There are no disks here, so it
    /// is empty, header too.
    Partitions,
    /// `/proc/filesystems` ([`render_filesystems`]).
    Filesystems,
    /// `/proc/misc` ([`render_misc`]).
    Misc,
    /// `/proc/swaps` ([`SWAPS`]).
    Swaps,
    /// `/proc/version` ([`render_version`]).
    Version,
    Loadavg,
    /// `/proc/cpuinfo` ([`crate::cpuinfo::render`]).
    Cpuinfo,
    /// `/proc/locks` ([`crate::record_locks::proc_file`]).
    Locks,
    /// `/proc/key-users` ([`crate::keys::proc_key_users`]).
    KeyUsers,
    /// `/proc/keys` ([`crate::keys::proc_keys`]).
    Keys,
    Meminfo,
    Stat,
    Uptime,
    /// `/proc/sysvipc`'s `msg`, `sem` and `shm`.
    SysvipcMsg,
    SysvipcSem,
    SysvipcShm,
}
pub(crate) fn system_entry(path: &[u8]) -> Option<SystemEntry> {
    match path {
        b"/proc/cgroups" => Some(SystemEntry::Cgroups),
        b"/proc/cmdline" => Some(SystemEntry::Cmdline),
        b"/proc/cpuinfo" => Some(SystemEntry::Cpuinfo),
        b"/proc/consoles" => Some(SystemEntry::Consoles),
        b"/proc/devices" => Some(SystemEntry::Devices),
        b"/proc/diskstats" => Some(SystemEntry::Diskstats),
        b"/proc/execdomains" => Some(SystemEntry::Execdomains),
        b"/proc/filesystems" => Some(SystemEntry::Filesystems),
        b"/proc/misc" => Some(SystemEntry::Misc),
        b"/proc/partitions" => Some(SystemEntry::Partitions),
        b"/proc/swaps" => Some(SystemEntry::Swaps),
        b"/proc/version" => Some(SystemEntry::Version),
        b"/proc/loadavg" => Some(SystemEntry::Loadavg),
        b"/proc/locks" => Some(SystemEntry::Locks),
        b"/proc/key-users" => Some(SystemEntry::KeyUsers),
        b"/proc/keys" => Some(SystemEntry::Keys),
        b"/proc/meminfo" => Some(SystemEntry::Meminfo),
        b"/proc/stat" => Some(SystemEntry::Stat),
        b"/proc/uptime" => Some(SystemEntry::Uptime),
        _ => match path.strip_prefix(b"/proc/sysvipc/".as_slice())? {
            b"msg" => Some(SystemEntry::SysvipcMsg),
            b"sem" => Some(SystemEntry::SysvipcSem),
            b"shm" => Some(SystemEntry::SysvipcShm),
            _ => None,
        },
    }
}
/// Whether `path` is `/proc/sysvipc`, the directory of the System V IPC
/// files, which Linux's `ipc_init` makes.
pub(crate) fn is_sysvipc(path: &[u8]) -> bool {
    matches!(path, b"/proc/sysvipc" | b"/proc/sysvipc/")
}
/// The entries of `/proc/sysvipc` after `.` and `..`, in the order Linux's
/// `proc_readdir_de` lists them: by the length of their names, then by
/// name (`proc_match`).
pub(crate) fn sysvipc_entries() -> Vec<paludarium_host::DirectoryEntry> {
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    [
        (&b"."[..], DT_DIR),
        (b"..", DT_DIR),
        (b"msg", DT_REG),
        (b"sem", DT_REG),
        (b"shm", DT_REG),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (name, kind))| paludarium_host::DirectoryEntry {
        name: name.to_vec(),
        inode: i as u64 + 1,
        kind,
    })
    .collect()
}
/// `/proc/loadavg` as Linux's `loadavg_proc_show` prints it. The averages
/// are 0, as `sysinfo` reports them, since nothing measures the load; the
/// running tasks are those `/proc/stat`'s `procs_running` counts
/// ([`crate::processes::Processes::running_tasks`]).
pub(crate) fn render_loadavg(running: usize, tasks: usize, last_pid: u32) -> Vec<u8> {
    format!("0.00 0.00 0.00 {running}/{tasks} {last_pid}\n").into_bytes()
}
/// `/proc/uptime` as Linux's `uptime_proc_show` prints it, from the
/// monotonic clock that `sysinfo` reports too, with no idle time counted.
pub(crate) fn render_uptime(nanoseconds: u64) -> Vec<u8> {
    let hundredths = nanoseconds / 10_000_000;
    format!("{}.{:02} 0.00\n", hundredths / 100, hundredths % 100).into_bytes()
}
impl SystemEntry {
    /// Its `stat`: of size 0 ([`entry_stat`]), but `/proc/cmdline`, whose
    /// size Linux's `proc_cmdline_init` sets to its line's, newline too.
    pub(crate) fn stat(self) -> FileStat {
        let size = match self {
            Self::Cmdline => CMDLINE.len() as u64,
            _ => 0,
        };
        FileStat {
            inode: self.inode(),
            size,
            ..entry_stat()
        }
    }
    /// The number of its inode.
    pub(crate) fn inode(self) -> u64 {
        crate::proc_inodes::system(self)
    }
}
/// `/proc/cmdline`, as Linux's `cmdline_proc_show` prints the command line
/// the kernel booted with. No kernel boots here, so it is a fixed one that
/// asks for nothing: the root file system read-only at first, as a boot
/// loader's `ro` asks.
pub(crate) const CMDLINE: &[u8] = b"ro\n";
/// `/proc/execdomains`, as Linux's `execdomains_proc_show` prints it: a
/// fixed line naming Linux's own execution domain, the only one it has.
pub(crate) const EXECDOMAINS: &[u8] = b"0-0\tLinux           \t[kernel]\n";
/// `/proc/swaps`, as Linux's `swap_show` prints its header. Nothing swaps:
/// the machine's memory is all the memory there is, as `sysinfo`'s
/// `totalswap` of 0 says, so no area follows.
pub(crate) const SWAPS: &[u8] = b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
/// `/proc/cgroups`, as Linux's `proc_cgroupstats_show` prints its header.
/// Linux then prints a line for every controller built into the kernel,
/// bound to a version 1 hierarchy or not (one of version 2's shows
/// hierarchy 0). The emulator has no controller at all, as a kernel built
/// with none: its only cgroup is version 2's root (`/proc/<pid>/cgroup`'s
/// `0::/`), with nothing to control, so no line follows.
pub(crate) const CGROUPS: &[u8] = b"#subsys_name\thierarchy\tnum_cgroups\tenabled\n";
/// `/proc/version`, as Linux's `version_proc_show` prints
/// `linux_proc_banner` with the UTS names `uname` gives: the system, the
/// release, who built the kernel where, with what, and its version.
pub(crate) fn render_version() -> Vec<u8> {
    use crate::namespaces::{RELEASE, SYSNAME, VERSION};
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    format!(
        "{} version {} (paludarium@paludarium) (rustc) {}\n",
        text(SYSNAME),
        text(RELEASE),
        text(VERSION)
    )
    .into_bytes()
}
/// `/proc/filesystems`, as Linux's `filesystems_proc_show` prints the types
/// `sysfs` numbers ([`crate::filesystems::TYPES`]), in its order: `nodev`
/// before those that need no block device (`FS_REQUIRES_DEV`), which only
/// ext4, the host's files, does.
pub(crate) fn render_filesystems() -> Vec<u8> {
    let mut out = Vec::new();
    for kind in crate::filesystems::TYPES {
        if kind != b"ext4" {
            out.extend_from_slice(b"nodev");
        }
        out.push(b'\t');
        out.extend_from_slice(kind);
        out.push(b'\n');
    }
    out
}
/// `/proc/devices`, as Linux's `devinfo_show` prints the majors of the
/// character devices (`chrdev_show`) and then those of the block ones
/// (`blkdev_show`), each in increasing order: the memory devices of
/// `/dev/null` and its kind, `/dev/tty` and `/dev/ptmx`, the misc devices,
/// and the pseudo-terminals' masters and slaves, as their drivers register
/// them. There are no block devices, but the extended major Linux's
/// `genhd_device_init` always registers.
pub(crate) fn render_devices() -> Vec<u8> {
    const CHARACTER: [(u32, &str); 6] = [
        (1, "mem"),
        (5, "/dev/tty"),
        (5, "/dev/ptmx"),
        (10, "misc"),
        (128, "ptm"),
        (136, "pts"),
    ];
    let mut out = String::from("Character devices:\n");
    for (major, name) in CHARACTER {
        out.push_str(&format!("{major:3} {name}\n"));
    }
    out.push_str("\nBlock devices:\n259 blkext\n");
    out.into_bytes()
}
/// `/proc/misc`, as Linux's `misc_seq_show` prints the misc devices' minor
/// numbers and names, the last registered first: only `/dev/userfaultfd`
/// here.
pub(crate) fn render_misc() -> Vec<u8> {
    format!("{:3} userfaultfd\n", crate::devices::USERFAULTFD_MINOR).into_bytes()
}
/// What the machine's threads have used, for `/proc/stat`: their CPU time
/// in nanoseconds on each CPU, by its number, what of it was system time,
/// and the times they went to sleep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CpuTimes {
    pub(crate) per_cpu: Vec<u64>,
    pub(crate) system: Vec<u64>,
    pub(crate) switches: u64,
}
impl CpuTimes {
    /// Adds what one thread has used, as of the latest look at it.
    pub(crate) fn add(&mut self, used: &crate::Usage) {
        use std::sync::atomic::Ordering::SeqCst;
        used.add_times(&mut self.per_cpu, &mut self.system);
        self.switches = self.switches.saturating_add(used.switches.load(SeqCst));
    }
}
/// The figures `/proc/stat` reports.
pub(crate) struct SystemStat {
    /// The online CPUs.
    pub(crate) cpus: crate::cpus::Set,
    /// When the system booted, in seconds since the epoch: the real-time
    /// clock less the monotonic one.
    pub(crate) boot_time: u64,
    /// The process and thread IDs handed out so far.
    pub(crate) forks: u32,
    /// The threads that are not asleep in a wait nor stopped.
    pub(crate) running: usize,
    pub(crate) times: CpuTimes,
}
/// `/proc/stat` as Linux's `show_stat` prints it. Each CPU's line gives the
/// CPU time the threads have run on it in clock ticks (USER_HZ is 100), as
/// user and system time as `getrusage` and `times` count them, and the
/// `cpu` line their sums over every CPU (`for_each_possible_cpu`); nothing is
/// counted as idle, as `/proc/uptime` counts no idle time, nor as any other
/// state. `ctxt` counts the times threads went to sleep, their voluntary
/// switches, as nothing preempts a guest thread. There are no interrupts or
/// softirqs (a count of 0 with none listed after it, or all 10 kinds at 0),
/// and no task waits for I/O (`procs_blocked`).
pub(crate) fn render_system_stat(stat: &SystemStat) -> Vec<u8> {
    const ZEROS: &str = " 0 0 0 0 0 0 0 0 0";
    // After the user, nice and system times.
    const REST: &str = " 0 0 0 0 0 0 0";
    let ticks = |ns: u64| ns / 10_000_000;
    let at = |cpu: usize| {
        let times = &stat.times;
        crate::CpuTime {
            total: times.per_cpu.get(cpu).copied().unwrap_or(0),
            system: times.system.get(cpu).copied().unwrap_or(0),
        }
    };
    let cpus = stat.times.per_cpu.len().max(stat.times.system.len());
    let total = (0..cpus).fold(crate::CpuTime::default(), |sum, cpu| sum.plus(at(cpu)));
    let line =
        |time: crate::CpuTime| format!("{} 0 {}{REST}\n", ticks(time.user()), ticks(time.system));
    let mut out = format!("cpu  {}", line(total));
    for cpu in stat.cpus.iter() {
        out.push_str(&format!("cpu{cpu} {}", line(at(cpu))));
    }
    out.push_str(&format!(
        "intr 0\nctxt {}\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\nsoftirq 0 0{ZEROS}\n",
        stat.times.switches, stat.boot_time, stat.forks, stat.running
    ));
    out.into_bytes()
}
/// What the machine's memory holds, in kB, for `/proc/meminfo`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MemoryInUse {
    /// Anonymous pages mapped (`AnonPages`: `NR_ANON_MAPPED`).
    pub anonymous: u64,
    /// Pages of a file or of shmem mapped (`Mapped`: `NR_FILE_MAPPED`),
    /// which are also what `Cached` counts here.
    pub mapped: u64,
    /// Of those, shmem's (`Shmem`).
    pub shmem: u64,
    /// Pages resident in locked mappings (`Mlocked`: `NR_MLOCK`).
    pub locked: u64,
    /// The tasks' kernel stacks (`KernelStack`).
    pub kernel_stacks: u64,
    /// The memory charged against overcommit (`Committed_AS`:
    /// `vm_committed_as`), as
    /// [`crate::processes::Processes::charged_memories`] counts it.
    pub committed: u64,
}
/// The pages of `vma` charged against overcommit (`VM_ACCOUNT`).
fn charged_pages(vma: &Vma) -> u64 {
    if vma.flags & vm::ACCOUNT == 0 {
        return 0;
    }
    (vma.end - vma.start) / 4096
}
/// The pages the address spaces `memories` charge against overcommit,
/// each space once: `Committed_AS` ([`memory_in_use`]), which a strict
/// overcommit keeps below its limit
/// ([`crate::processes::Processes::overcommit`]). Shared memory's charges
/// are not among them, but kept apart while it lives
/// ([`crate::processes::Processes::charged_memories`]).
pub(crate) fn committed_pages(memories: &[MemoryView]) -> u64 {
    let mut committed = 0u64;
    for memory in memories {
        let mut next = 0;
        while let Some(vma) = memory.vma_from(next) {
            committed = committed.saturating_add(charged_pages(&vma));
            next = vma.end;
        }
    }
    committed
}
/// [`MemoryInUse`] of the address spaces `memories`, each once, `tasks`
/// tasks that have not ended (a zombie's kernel stack is freed) and
/// `committed` pages charged against overcommit
/// ([`crate::processes::Processes::charged_memories`]). A page several spaces map counts once, as each space's share
/// of it (`Pss`) adds up to the whole page, but a locked page counts in
/// each space that locks it; a task's kernel stack is x86-64's
/// `THREAD_SIZE`, 16 KiB.
pub(crate) fn memory_in_use(memories: &[MemoryView], tasks: usize, committed: u64) -> MemoryInUse {
    const PAGE: u64 = 4096;
    let (mut anonymous, mut file, mut shmem, mut locked) = (0u64, 0u64, 0u64, 0u64);
    for memory in memories {
        let mut next = 0;
        while let Some(vma) = memory.vma_from(next) {
            let usage = memory.usage(vma.start, vma.end).unwrap_or_default();
            anonymous = anonymous.saturating_add(usage.pss_anon);
            file = file.saturating_add(usage.pss_file);
            shmem = shmem.saturating_add(usage.pss_shmem);
            // A page locked is locked whole, however many map it.
            if vma.flags & vm::LOCKED != 0 {
                locked = locked.saturating_add(usage.resident);
            }
            next = vma.end;
        }
    }
    let kb = |pss: u64| (pss >> Usage::PSS_SHIFT) / 1024;
    MemoryInUse {
        anonymous: kb(anonymous),
        mapped: kb(file.saturating_add(shmem)),
        shmem: kb(shmem),
        locked: locked.saturating_mul(PAGE / 1024),
        kernel_stacks: u64::try_from(tasks).unwrap_or(u64::MAX).saturating_mul(16),
        committed: committed.saturating_mul(PAGE / 1024),
    }
}
/// `/proc/meminfo` in Linux master's field order and format for an x86-64
/// machine built as the distributions build it (zswap, memory failure,
/// transparent huge pages, CMA and unaccepted memory configured), and the
/// memory `sysinfo` reports, all of it free, and what `used` counts; no
/// swap, no huge pages and nothing those features hold. The commit limit is
/// `commit_limit` pages ([`crate::sysctl::Machine::commit_limit`]), shown in
/// KiB as Linux's `K` shows pages, wrapping as it does. The
/// direct map covers memory with 2 MiB pages but for its first 2 MiB, and
/// has no `DirectMap1G` line, as the CPU has no 1 GiB pages (no `pdpe1gb`).
pub(crate) fn render_meminfo(total: u64, commit_limit: u64, used: &MemoryInUse) -> Vec<u8> {
    fn line(out: &mut String, name: &str, value: u64) {
        out.push_str(&format!("{:<16}{value:>8} kB\n", format!("{name}:")));
    }
    let kb = total / 1024;
    let mut out = String::new();
    for name in ["MemTotal", "MemFree", "MemAvailable"] {
        line(&mut out, name, kb);
    }
    for (name, value) in [
        ("Buffers", 0),
        ("Cached", used.mapped),
        ("SwapCached", 0),
        ("Active", 0),
        ("Inactive", 0),
        ("Active(anon)", 0),
        ("Inactive(anon)", 0),
        ("Active(file)", 0),
        ("Inactive(file)", 0),
        ("Unevictable", 0),
        ("Mlocked", used.locked),
        ("SwapTotal", 0),
        ("SwapFree", 0),
        ("Zswap", 0),
        ("Zswapped", 0),
        ("Dirty", 0),
        ("Writeback", 0),
        ("AnonPages", used.anonymous),
        ("Mapped", used.mapped),
        ("Shmem", used.shmem),
        ("KReclaimable", 0),
        ("Slab", 0),
        ("SReclaimable", 0),
        ("SUnreclaim", 0),
        ("KernelStack", used.kernel_stacks),
        ("PageTables", 0),
        ("SecPageTables", 0),
        ("NFS_Unstable", 0),
        ("Bounce", 0),
        ("WritebackTmp", 0),
    ] {
        line(&mut out, name, value);
    }
    line(&mut out, "CommitLimit", commit_limit.wrapping_shl(2));
    line(&mut out, "Committed_AS", used.committed);
    // The vmalloc area of 4-level paging: 32 TiB less a byte.
    line(&mut out, "VmallocTotal", ((32u64 << 40) - 1) >> 10);
    for name in ["VmallocUsed", "VmallocChunk", "Percpu"] {
        line(&mut out, name, 0);
    }
    // A longer name with a narrower number, as Linux prints it.
    out.push_str(&format!("{:<19}{:>5} kB\n", "HardwareCorrupted:", 0));
    for name in [
        "AnonHugePages",
        "ShmemHugePages",
        "ShmemPmdMapped",
        "FileHugePages",
        "FilePmdMapped",
        "CmaTotal",
        "CmaFree",
        "Unaccepted",
        "Balloon",
        // What GPU drivers hold, which Linux prints after 7.0.
        "GPUActive",
        "GPUReclaim",
    ] {
        line(&mut out, name, 0);
    }
    // Counts of huge pages have no unit.
    for name in [
        "HugePages_Total",
        "HugePages_Free",
        "HugePages_Rsvd",
        "HugePages_Surp",
    ] {
        out.push_str(&format!("{:<16}{:>8}\n", format!("{name}:"), 0));
    }
    line(&mut out, "Hugepagesize", 2048);
    line(&mut out, "Hugetlb", 0);
    let small = kb.min(2048);
    line(&mut out, "DirectMap4k", small);
    line(&mut out, "DirectMap2M", kb - small);
    out.into_bytes()
}

/// What `/proc/<pid>/stat` reports.
pub(crate) struct ProcessStat<'a> {
    pub pid: u32,
    pub name: &'a [u8],
    /// The state's letter, and whether it is waiting somewhere (`wchan`).
    pub state: char,
    pub waiting: bool,
    pub exit_signal: i32,
    pub parent: u32,
    pub group: u32,
    pub session: u32,
    /// `tty_nr` and `tpgid`: the controlling terminal's device and its
    /// foreground group, or 0 and -1.
    pub terminal: (u32, i32),
    /// Process and waited-for children's CPU time, in nanoseconds.
    pub cpu: crate::CpuTime,
    pub children_cpu: crate::CpuTime,
    /// `min_flt` and `maj_flt`, `cmin_flt` and `cmaj_flt`: the faults of
    /// the process (or of the thread, for a path under `task`) and of its
    /// reaped children.
    pub faults: crate::Faults,
    pub children_faults: crate::Faults,
    /// When the task was made, in nanoseconds since boot (`start_time`).
    pub started: u64,
    /// The pages its memory holds (`get_mm_rss`).
    pub resident: u64,
    pub nice: i32,
    /// `policy` and `rt_priority`, which with the nice value give the
    /// priority (`task_prio`).
    pub policy: u32,
    pub rt_priority: u32,
    /// What waiters for its priority-inheritance locks lend it
    /// ([`crate::futex::Futexes::lent`]).
    pub lent: Option<i32>,
    /// The CPU it last ran on (`task_cpu`).
    pub processor: u32,
    pub threads: usize,
    /// The total size of the mappings, in bytes.
    pub virtual_size: u64,
    pub rss_limit: u64,
    /// Whether it has memory, which a zombie no longer has.
    pub memory: bool,
    /// Whether the reader may see where its memory is, as Linux's
    /// `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` decides.
    pub permitted: bool,
    /// `start_code` and `end_code`, the program's code.
    pub code: (u64, u64),
    /// `start_data` and `end_data`, the program's data.
    pub data: (u64, u64),
    pub start_stack: u64,
    pub start_brk: u64,
    /// `[arg_start, arg_end)` and `[env_start, env_end)`.
    pub arguments: (u64, u64),
    pub environment: (u64, u64),
    pub pending: u64,
    pub blocked: u64,
    pub ignored: u64,
    pub caught: u64,
    /// `exit_code`: the wait status of a process that has ended, or the
    /// signal of its group stop not yet reported to a wait.
    pub exit_code: i32,
}
/// `/proc/<pid>/stat` as Linux's `do_task_stat` prints it: 52 fields, and
/// 0 for what nothing measures (the scheduler's figures).
/// A reader that may not see the task's memory gets 1 for `start_code`
/// and `end_code` and 0 for `start_stack`, `wchan`, the addresses from
/// `start_data` on and `exit_code`, as Linux hides them; without memory the
/// addresses are all 0.
pub(crate) fn render_stat(s: &ProcessStat<'_>) -> Vec<u8> {
    /// USER_HZ, the unit of the times, as on x86-64 Linux.
    const TICKS: u64 = 100;
    let ticks = |ns: u64| ns / (1_000_000_000 / TICKS);
    let seen = s.memory && s.permitted;
    let code = |at: u64| match (s.memory, s.permitted) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => at,
    };
    let address = |at: u64| if seen { at } else { 0 };
    let fields: [String; 50] = [
        s.state.to_string(),
        s.parent.to_string(),
        s.group.to_string(),
        s.session.to_string(),
        s.terminal.0.to_string(),
        s.terminal.1.to_string(),
        // PF_RANDOMIZE, as for a process that address space randomization
        // applies to.
        "4194304".into(),
        s.faults.minor.to_string(),
        s.children_faults.minor.to_string(),
        s.faults.major.to_string(),
        s.children_faults.major.to_string(),
        ticks(s.cpu.user()).to_string(),
        ticks(s.cpu.system).to_string(),
        ticks(s.children_cpu.user()).to_string(),
        ticks(s.children_cpu.system).to_string(),
        priority(s.policy, s.rt_priority, s.nice, s.lent).to_string(),
        s.nice.to_string(),
        s.threads.to_string(),
        "0".into(), // itrealvalue
        ticks(s.started).to_string(),
        s.virtual_size.to_string(),
        s.resident.to_string(),
        s.rss_limit.to_string(),
        code(s.code.0).to_string(),
        code(s.code.1).to_string(),
        address(s.start_stack).to_string(),
        "0".into(), // kstkesp
        "0".into(), // kstkeip
        s.pending.to_string(),
        s.blocked.to_string(),
        s.ignored.to_string(),
        s.caught.to_string(),
        u8::from(s.waiting && s.permitted).to_string(), // wchan
        "0".into(),                                     // nswap
        "0".into(),                                     // cnswap
        s.exit_signal.to_string(),
        s.processor.to_string(),
        s.rt_priority.to_string(),
        s.policy.to_string(),
        "0".into(), // delayacct_blkio_ticks
        "0".into(), // guest_time
        "0".into(), // cguest_time
        address(s.data.0).to_string(),
        address(s.data.1).to_string(),
        address(s.start_brk).to_string(),
        address(s.arguments.0).to_string(),
        address(s.arguments.1).to_string(),
        address(s.environment.0).to_string(),
        address(s.environment.1).to_string(),
        if s.permitted { s.exit_code } else { 0 }.to_string(),
    ];
    // The name's bytes as they are, as `comm` gives them.
    let mut line = format!("{} (", s.pid).into_bytes();
    line.extend(s.name.iter().take_while(|&&b| b != 0));
    line.extend(format!(") {}\n", fields.join(" ")).into_bytes());
    line
}
/// The priority `stat` gives, as Linux's `task_prio`: `prio` less
/// `MAX_RT_PRIO`, where `prio` is the task's own
/// ([`crate::scheduling::normal_prio`]), or what waiters for its
/// priority-inheritance locks lend it when lower (`rt_mutex_setprio`).
fn priority(policy: u32, rt_priority: u32, nice: i32, lent: Option<i32>) -> i32 {
    let own = crate::scheduling::normal_prio(policy, rt_priority, nice);
    lent.map_or(own, |lent| own.min(lent)) - 100
}
/// `/proc/<pid>/statm`, as Linux's `proc_pid_statm` writes `task_statm`'s
/// counts, in pages: the size of the mappings, the resident pages, those of
/// them a file's or shared memory's, the pages of the program's `code`
/// range, 0, the private writable mappings and the stack (`data_vm` and
/// `stack_vm`), and 0; all 0 without memory, as a zombie's.
pub(crate) fn render_statm(memory: Option<&MemoryView>, code: (u64, u64)) -> Vec<u8> {
    const PAGE: u64 = 4096;
    let Some(memory) = memory else {
        return b"0 0 0 0 0 0 0\n".to_vec();
    };
    let (mut size, mut resident, mut shared, mut data) = (0, 0, 0, 0);
    let mut next = 0;
    while let Some(vma) = memory.vma_from(next) {
        let pages = (vma.end - vma.start) / PAGE;
        let usage = memory.usage(vma.start, vma.end).unwrap_or_default();
        size += pages;
        resident += usage.resident;
        shared += usage.resident.saturating_sub(usage.anonymous);
        // Linux's `is_data_mapping` and `is_stack_mapping`.
        let stack = vma.flags & vm::GROWSDOWN != 0;
        if stack || vma.flags & (vm::WRITE | vm::SHARED) == vm::WRITE {
            data += pages;
        }
        next = vma.end;
    }
    // As Linux's `task_statm`, in unsigned arithmetic:
    // `PAGE_ALIGN(end_code) - (start_code & PAGE_MASK)`, in pages.
    let text =
        (code.1.wrapping_add(PAGE - 1) & !(PAGE - 1)).wrapping_sub(code.0 & !(PAGE - 1)) / PAGE;
    format!("{size} {resident} {shared} {text} 0 {data} 0\n").into_bytes()
}
/// The memory fields of `/proc/<pid>/status`, in pages, as Linux's
/// `task_mem` takes them from the `mm`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StatusMemory {
    /// The peak of the pages mapped and those mapped now (`VmPeak`,
    /// `VmSize`: `hiwater_vm`, `total_vm`).
    pub size: (u64, u64),
    /// The pages locked (`VmLck`: `locked_vm`).
    pub locked: u64,
    /// The pages pinned (`VmPin`: `pinned_vm`): a perf ring buffer's
    /// beyond `kernel.perf_event_mlock_kb` and io_uring's registered
    /// buffers ([`crate::perf::Events::pinned`]), which the caller adds.
    pub pinned: u64,
    /// The peak of the resident pages and those resident now (`VmHWM`,
    /// `VmRSS`).
    pub resident: (u64, u64),
    /// Of those resident now, the anonymous ones and shmem's (`RssAnon`,
    /// `RssShmem`); the rest are a file's (`RssFile`).
    pub anonymous: u64,
    pub shmem: u64,
    /// The private writable mappings and the stack (`VmData`, `VmStk`:
    /// `data_vm`, `stack_vm`).
    pub data: u64,
    pub stack: u64,
    /// The executable mappings, neither writable nor a stack (`exec_vm`).
    pub exec: u64,
    /// The program's `code` range, from its start to its end.
    pub code: (u64, u64),
}
/// [`StatusMemory`] of `memory`, whose program's code is `code`, or `None`
/// once the space is gone: VMA by VMA as `vm_stat_account` counts them
/// into `data_vm`, `stack_vm` and `exec_vm`, and the resident pages as
/// `smaps` finds them.
pub(crate) fn status_memory(memory: &MemoryView, code: (u64, u64)) -> Option<StatusMemory> {
    const PAGE: u64 = 4096;
    let mut out = StatusMemory {
        size: memory.size_pages()?,
        locked: memory.locked_pages()?,
        resident: memory.resident_pages()?,
        code,
        ..StatusMemory::default()
    };
    let mut next = 0;
    while let Some(vma) = memory.vma_from(next) {
        let pages = (vma.end - vma.start) / PAGE;
        let usage = memory.usage(vma.start, vma.end).unwrap_or_default();
        out.anonymous += usage.anonymous;
        out.shmem += usage.shmem;
        // Linux's `is_exec_mapping`, `is_stack_mapping` and
        // `is_data_mapping`.
        let flags = vma.flags & (vm::EXEC | vm::WRITE | vm::SHARED | vm::GROWSDOWN);
        if flags & (vm::EXEC | vm::WRITE | vm::GROWSDOWN) == vm::EXEC {
            out.exec += pages;
        }
        if flags & vm::GROWSDOWN != 0 {
            out.stack += pages;
        } else if flags & (vm::WRITE | vm::SHARED) == vm::WRITE {
            out.data += pages;
        }
        next = vma.end;
    }
    Some(out)
}
/// The memory lines of `status`, as Linux's `task_mem` writes them, but for
/// `VmPTE`: there are no page tables whose bytes to count
/// (`mm_pgtables_bytes`). No huge page of hugetlbfs is ever there, as its
/// pool is empty, and nothing is swapped out.
fn status_memory_lines(m: &StatusMemory) -> String {
    const PAGE: u64 = 4096;
    // `PAGE_ALIGN(end_code) - (start_code & PAGE_MASK)`, no more than the
    // executable mappings; the rest of those are libraries'.
    let text = (m.code.1.wrapping_add(PAGE - 1) & !(PAGE - 1))
        .wrapping_sub(m.code.0 & !(PAGE - 1))
        .min(m.exec * PAGE);
    let library = m.exec * PAGE - text;
    let file = m.resident.1.saturating_sub(m.anonymous + m.shmem);
    let mut lines = String::new();
    for (name, kilobytes) in [
        ("VmPeak", m.size.0 * 4),
        ("VmSize", m.size.1 * 4),
        ("VmLck", m.locked * 4),
        ("VmPin", m.pinned * 4),
        ("VmHWM", m.resident.0 * 4),
        ("VmRSS", m.resident.1 * 4),
        ("RssAnon", m.anonymous * 4),
        ("RssFile", file * 4),
        ("RssShmem", m.shmem * 4),
        ("VmData", m.data * 4),
        ("VmStk", m.stack * 4),
        ("VmExe", text >> 10),
        ("VmLib", library >> 10),
        ("VmSwap", 0),
        ("HugetlbPages", 0),
    ] {
        lines.push_str(&format!("{name}:\t{kilobytes:8} kB\n"));
    }
    lines
}
/// `/proc/<pid>/arch_status`, as Linux's `proc_pid_arch_status` writes it
/// on x86: an `AVX512_elapsed_ms` line only on a CPU with AVX512F. The
/// virtual CPU has none (`CPUID` reports no AVX-512), so it is empty.
pub(crate) fn render_arch_status() -> Vec<u8> {
    Vec::new()
}
/// `/proc/<pid>/schedstat`, as Linux's `proc_pid_schedstat` writes it: the
/// task's time on a CPU in nanoseconds (`sum_exec_runtime`), its time
/// waiting for one (`run_delay`) and the times it came onto one (`pcount`).
pub(crate) fn render_schedstat(run: u64, wait: u64, arrivals: u64) -> Vec<u8> {
    format!("{run} {wait} {arrivals}\n").into_bytes()
}
/// What `/proc/<pid>/sched` shows of a task ([`render_sched`]).
pub(crate) struct SchedShow<'a> {
    pub name: &'a [u8],
    /// Its ID, as the proc file system it is read through numbers it.
    pub pid: u32,
    pub threads: usize,
    /// Its time on a CPU, in nanoseconds.
    pub runtime: u64,
    /// The times it moved to another CPU.
    pub migrations: u64,
    /// The times it went to sleep.
    pub switches: u64,
    pub nice: i32,
    pub sched: &'a crate::scheduling::Sched,
    /// The normal policy's slice when it asked for none.
    pub base_slice: u64,
    /// It has an address space (`p->mm`).
    pub memory: bool,
    /// The nanoseconds between two reads of the clock.
    pub clock_delta: u64,
}
/// `sched_prio_to_weight`: the load weight of each nice value from -20,
/// each about 1.25 times the next.
const PRIO_TO_WEIGHT: [u64; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87,
    70, 56, 45, 36, 29, 23, 18, 15,
];
/// `/proc/<pid>/sched`, as Linux's `proc_sched_show_task` writes it with
/// schedstats off (`kernel.sched_schedstats` 0, its default), utilization
/// clamps, `sched_ext` and NUMA balancing built in, on one NUMA node. Its
/// time on a CPU, migrations, switches (all voluntary, as nothing preempts
/// a guest thread), load weight (from its nice value, or `SCHED_IDLE`'s
/// 3, in units of 1/1024), clamps, policy, priority and slice are its
/// own; nothing schedules it here, so the fair class's `exec_start`,
/// `vruntime`, load averages and utilization estimate, and the NUMA fault
/// counts, are 0, a deadline task's runtime is the one it asked for and
/// its deadline 0 (see the limitations page).
pub(crate) fn render_sched(task: &SchedShow<'_>) -> Vec<u8> {
    use crate::scheduling::{SCHED_DEADLINE, SCHED_IDLE, fair_policy, rt_policy};
    use std::fmt::Write as _;
    let sched = task.sched;
    let mut out = String::new();
    let _ = writeln!(out, " ({}, #threads: {})", task.pid, task.threads);
    out.push_str(&"-".repeat(67));
    out.push('\n');
    // Linux's `__PSN`: milliseconds, and the nanoseconds after them.
    for (label, ns) in [
        ("se.exec_start", 0),
        ("se.vruntime", 0),
        ("se.sum_exec_runtime", task.runtime),
    ] {
        let _ = writeln!(
            out,
            "{label:<45}:{:>14}.{:06}",
            ns / 1_000_000,
            ns % 1_000_000
        );
    }
    let as_i64 = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let nice = usize::try_from(task.nice.clamp(-20, 19) + 20).unwrap_or(20);
    let weight = if sched.policy == SCHED_IDLE {
        3
    } else {
        PRIO_TO_WEIGHT[nice]
    } << 10;
    let prio = if sched.policy == SCHED_DEADLINE {
        -1
    } else if rt_policy(sched.policy) {
        99 - i64::from(sched.priority)
    } else {
        120 + i64::from(task.nice)
    };
    let mut rows: Vec<(&str, i64)> = vec![
        ("se.nr_migrations", as_i64(task.migrations)),
        ("nr_switches", as_i64(task.switches)),
        ("nr_voluntary_switches", as_i64(task.switches)),
        ("nr_involuntary_switches", 0),
        ("se.load.weight", as_i64(weight)),
        ("se.avg.load_sum", 0),
        ("se.avg.runnable_sum", 0),
        ("se.avg.util_sum", 0),
        ("se.avg.load_avg", 0),
        ("se.avg.runnable_avg", 0),
        ("se.avg.util_avg", 0),
        ("se.avg.last_update_time", 0),
        ("se.avg.util_est", 0),
        ("uclamp.min", i64::from(sched.clamps[0].value)),
        ("uclamp.max", i64::from(sched.clamps[1].value)),
        ("effective uclamp.min", i64::from(sched.clamps[0].value)),
        ("effective uclamp.max", i64::from(sched.clamps[1].value)),
        ("policy", i64::from(sched.policy)),
        ("prio", prio),
    ];
    if sched.policy == SCHED_DEADLINE {
        rows.push(("dl.runtime", sched.dl.runtime));
        rows.push(("dl.deadline", as_i64(sched.dl.deadline)));
    } else if fair_policy(sched.policy) {
        rows.push(("se.slice", as_i64(sched.slice.unwrap_or(task.base_slice))));
    }
    rows.push(("ext.enabled", 0));
    rows.push(("clock-delta", as_i64(task.clock_delta)));
    if task.memory {
        rows.push(("mm->numa_scan_seq", 0));
    }
    rows.push(("numa_pages_migrated", 0));
    rows.push(("numa_preferred_nid", -1));
    rows.push(("total_numa_faults", 0));
    // Linux's `__PS`.
    for (label, value) in rows {
        let _ = writeln!(out, "{label:<45}:{value:>21}");
    }
    out.push_str(
        "current_node=0, numa_group_id=0\n\
         numa_faults node=0 task_private=0 task_shared=0 group_private=0 group_shared=0\n",
    );
    let name = task.name.split(|&b| b == 0).next().unwrap_or_default();
    [name, out.as_bytes()].concat()
}
/// `/proc/<pid>/patch_state`, as Linux's `proc_pid_patch_state` writes it:
/// `-1` (`KLP_TRANSITION_IDLE`), as no live patch is ever being applied.
pub(crate) fn render_patch_state() -> Vec<u8> {
    b"-1\n".to_vec()
}
/// `/proc/<pid>/autogroup`, as Linux's `proc_sched_autogroup_show_task`
/// writes it: the autogroup's number and nice value.
pub(crate) fn render_autogroup(id: u64, nice: i32) -> Vec<u8> {
    format!("/autogroup-{id} nice {nice}\n").into_bytes()
}
/// `/proc/<pid>/ksm_stat` (`stat`) or `ksm_merging_pages`, as Linux's
/// `proc_pid_ksm_stat` and `proc_pid_ksm_merging_pages` write them. KSM
/// never merges a page here, so every count is 0, as Linux's are while
/// `ksmd` does not run; `ksm_merge_any` says whether `PR_SET_MEMORY_MERGE`
/// turned KSM on for the whole of `memory`, and `ksm_mergeable` whether a
/// VMA of it has `VM_MERGEABLE`, which that and `MADV_MERGEABLE` give. Both
/// are empty without memory, as a zombie's.
pub(crate) fn render_ksm(memory: Option<&MemoryView>, stat: bool) -> Vec<u8> {
    let Some(memory) = memory else {
        return Vec::new();
    };
    if !stat {
        return b"0\n".to_vec();
    }
    let mut mergeable = false;
    let mut next = 0;
    while let Some(vma) = memory.vma_from(next) {
        if vma.flags & vm::MERGEABLE != 0 {
            mergeable = true;
            break;
        }
        next = vma.end;
    }
    let yes = |on: bool| if on { "yes" } else { "no" };
    format!(
        "ksm_rmap_items 0\nksm_zero_pages 0\nksm_merging_pages 0\nksm_process_profit 0\n\
         ksm_merge_any: {}\nksm_mergeable: {}\n",
        yes(memory.merge_any().unwrap_or(false)),
        yes(mergeable)
    )
    .into_bytes()
}
/// `/proc/<pid>/timers`, as Linux's `show_timer` writes each of `timers`
/// (newest first, [`crate::timers::Timers::listed`]): its ID, its signal
/// and value (`sival_ptr` as `%px` prints it), how it notifies (`signal`,
/// `none` or `thread`) and whom, the process or (`SIGEV_THREAD_ID`) a
/// thread numbered by `number`, and its clock. One whose thread has ended
/// (`None`) signals nothing, so it shows as `none` and process 0, as Linux
/// master's does since 0a27f795030c.
pub(crate) fn render_timers(
    timers: &[(i32, crate::timers::PosixTimer)],
    process: u32,
    number: impl Fn(crate::processes::TaskRef) -> Option<u32>,
) -> Vec<u8> {
    const SIGEV_THREAD_ID: u32 = 4;
    let mut out = String::new();
    for (id, timer) in timers {
        let shown = timer.shown;
        let how = match shown.notify & !SIGEV_THREAD_ID {
            1 => "none",
            2 => "thread",
            _ => "signal",
        };
        let (how, whom, task) = match timer.thread {
            Some(thread) if shown.notify & SIGEV_THREAD_ID != 0 => match number(thread) {
                Some(number) => (how, "tid", number),
                None => ("none", "pid", 0),
            },
            _ => (how, "pid", process),
        };
        out.push_str(&format!(
            "ID: {id}\nsignal: {}/{:016x}\nnotify: {how}/{whom}.{}\nClockID: {}\n",
            shown.signal, timer.value, task, shown.clock
        ));
    }
    out.into_bytes()
}

/// `/proc/<pid>/limits`, as Linux's `proc_pid_limits` writes the soft and
/// hard limits, from `RLIMIT_CPU` to `RLIMIT_RTTIME`.
pub(crate) fn render_limits(limits: &[(u64, u64); crate::processes::RLIMITS]) -> Vec<u8> {
    const NAMES: [(&str, &str); crate::processes::RLIMITS] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    let value = |limit: u64| {
        if limit == u64::MAX {
            "unlimited".to_owned()
        } else {
            limit.to_string()
        }
    };
    let mut text = String::from(
        "Limit                     Soft Limit           Hard Limit           Units     \n",
    );
    for (&(soft, hard), (name, unit)) in limits.iter().zip(NAMES) {
        text.push_str(&format!(
            "{name:<25} {:<20} {:<20} ",
            value(soft),
            value(hard)
        ));
        if unit.is_empty() {
            text.push('\n');
        } else {
            text.push_str(&format!("{unit:<10}\n"));
        }
    }
    text.into_bytes()
}
/// `/proc/<pid>/comm`: the name, up to its NUL, and a newline.
pub(crate) fn render_comm(name: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = name.iter().copied().take_while(|&b| b != 0).collect();
    out.push(b'\n');
    out
}

/// A descriptor's name in `fd`: decimal digits without a leading zero (but
/// "0"), within `u32`, as Linux's name_to_int reads them; a trailing slash
/// is allowed.
fn descriptor_number(name: &[u8]) -> Option<u32> {
    let name = name.strip_suffix(b"/").unwrap_or(name);
    if name.is_empty() || name.len() > 1 && name[0] == b'0' || !name.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    std::str::from_utf8(name).ok()?.parse().ok()
}
/// The start and end of a mapping a name in `map_files` gives, as Linux's
/// `dname_to_vma_addr` reads it: two numbers in hex, either of which may
/// have no digits, joined by `-`, with no leading zero but for a start of 0
/// and an end of just `0`.
pub(crate) fn mapped_range(name: &[u8]) -> Option<(u64, u64)> {
    let name = name.strip_suffix(b"/").unwrap_or(name);
    let hex = |part: &[u8]| -> Option<u64> {
        part.iter().try_fold(0u64, |value, &digit| {
            let digit = (digit as char).to_digit(16)?;
            value.checked_mul(16)?.checked_add(u64::from(digit))
        })
    };
    let at = name.iter().position(|&b| b == b'-')?;
    let (start, end) = (&name[..at], &name[at + 1..]);
    if start.len() > 1 && start[0] == b'0' || end.len() > 1 && end[0] == b'0' {
        return None;
    }
    Some((hex(start)?, hex(end)?))
}
/// The `fd` directory's `stat`: 0500 and owned, as Linux shows it.
pub(crate) fn descriptors_stat() -> FileStat {
    FileStat {
        mode: 0o040_500,
        links: 2,
        blocks: Some(0),
        ..FileStat::default()
    }
}
/// The `lstat` of a link in `fd`: user permissions for the descriptor's
/// access (read gives r-x, write -wx, and `O_PATH` neither), from its
/// `flags`, and size 64, as Linux shows them.
pub(crate) fn link_stat(flags: u32) -> FileStat {
    let mut mode = 0o120_000;
    let opened = flags & crate::files::O_PATH == 0;
    if opened && paludarium_host::fs::lets_read(flags) {
        mode |= 0o500;
    }
    if opened && paludarium_host::fs::lets_write(flags) {
        mode |= 0o300;
    }
    FileStat {
        mode,
        links: 1,
        size: 64,
        blocks: Some(0),
        ..FileStat::default()
    }
}
/// `/proc/self` not followed: a symbolic link (0777) to this process's
/// directory, as Linux's `proc_self_get_link` makes it, of size 0.
pub(crate) fn self_link_stat() -> FileStat {
    FileStat {
        mode: 0o120_777,
        links: 1,
        blocks: Some(0),
        ..FileStat::default()
    }
}
/// The `stat` of a task's `ns`: 0511, as Linux's `tgid_base_stuff` has it.
pub(crate) fn namespaces_stat() -> FileStat {
    FileStat {
        mode: 0o040_511,
        ..directory_stat()
    }
}
/// The directory's `stat`: 0555, as Linux shows it.
pub(crate) fn directory_stat() -> FileStat {
    FileStat {
        mode: 0o040_555,
        links: 2,
        blocks: Some(0),
        ..FileStat::default()
    }
}
/// The `stat` of the directory of a process, or of a `thread`: beside `.` and
/// its name above, each directory in it links it, `fd`, `fdinfo`, `net` and
/// `ns`, and a process's `map_files` and `task`.
pub(crate) fn task_directory_stat(thread: bool) -> FileStat {
    FileStat {
        links: if thread { 6 } else { 8 },
        ..directory_stat()
    }
}
/// The `stat` of a process's `task` with the directories of `threads`, none
/// once the process was reaped.
pub(crate) fn threads_stat(threads: u64) -> FileStat {
    FileStat {
        links: 2 + threads,
        ..directory_stat()
    }
}

/// The links in [`root_stat`], which stand for as many as there are when a
/// program is told of them (`files::shown`), however it names the root.
/// Code before that may ask only whether a file has no link or one name, and
/// never count with it.
pub(crate) const ROOT_LINKS: u64 = u64::MAX;

/// The `stat` of the root of a proc file system.
pub(crate) fn root_stat() -> FileStat {
    FileStat {
        inode: crate::proc_inodes::ROOT,
        links: ROOT_LINKS,
        ..directory_stat()
    }
}

/// What `/proc/self/status` reports.
pub(crate) struct Status<'a> {
    pub name: &'a [u8],
    /// The umask and the descriptors in use, which a zombie no longer has.
    pub umask: Option<u32>,
    /// The state as `status` names it, such as `R (running)`.
    pub state: &'a str,
    pub tgid: u32,
    pub pid: u32,
    pub parent: u32,
    /// The process of the tracer, 0 for none.
    pub tracer: u32,
    /// The process group and the session, by their IDs in the emulator.
    pub group_id: u32,
    pub session: u32,
    /// The task's own PID namespace, whose numbers of it and those of each
    /// namespace it is in the `NS*` lines give.
    pub space: &'a crate::namespaces::Namespace,
    /// The PID namespace of the proc file system it is read through, which
    /// numbers the IDs (`ns_of_pid` of the file's mount); none for the
    /// first, the kernel's own `/proc`'s.
    pub from: Option<&'a crate::namespaces::Namespace>,
    pub descriptors: Option<usize>,
    /// Its memory's fields, which a process that no longer has its memory
    /// does not show.
    pub memory: Option<StatusMemory>,
    /// The lines Linux writes after those while the task has its memory:
    /// whether its process is dumping core and whether its space allows
    /// transparent huge pages.
    pub space_flags: Option<SpaceFlags>,
    pub threads: usize,
    /// The times the task went to sleep (Linux's `nvcsw`): nothing
    /// preempts a guest thread, so its involuntary switches are 0.
    pub switches: u64,
    pub queued: u64,
    pub queue_limit: u64,
    /// The signals pending for the task alone, and for its whole process.
    pub pending: u64,
    pub shared_pending: u64,
    pub blocked: u64,
    pub ignored: u64,
    pub caught: u64,
    pub no_new_privs: bool,
    /// The seccomp mode and the number of filters.
    pub seccomp: (u8, u32),
    /// The CPUs its affinity allows, offline ones too, and how many may be
    /// brought up.
    pub cpus: (&'a crate::cpus::Set, usize),
    pub credentials: &'a crate::credentials::Credentials,
    /// The reader's user namespace, which the IDs are shown in.
    pub reader: &'a crate::namespaces::Namespace,
}
/// [`Status::space_flags`]: `CoreDumping` (Linux's `signal->core_state`)
/// and `THP_enabled` (no `MMF_DISABLE_THP_COMPLETELY`, as the CI runners'
/// kernels have `CONFIG_TRANSPARENT_HUGEPAGE`).
#[derive(Clone, Copy)]
pub(crate) struct SpaceFlags {
    pub core_dumping: bool,
    pub thp_enabled: bool,
}
/// `/proc/<pid>/status` in Linux's field order. Of the memory fields
/// `VmPTE` is not there ([`status_memory_lines`]), as nothing measures it,
/// nor are the two of speculation; parsers treat them as optional. The
/// machine has one memory node, which every task may use.
pub(crate) fn render_status(s: &Status<'_>) -> Vec<u8> {
    let mut out = b"Name:\t".to_vec();
    for &b in s.name.iter().take_while(|&&b| b != 0) {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            _ => out.push(b),
        }
    }
    // Linux sizes the descriptor table in powers of two from 64.
    let fd_size = s
        .descriptors
        .map_or(0, |count| count.next_power_of_two().max(64));
    let umask = s.umask.map_or_else(String::new, |umask| {
        format!("Umask:\t{:04o}\n", umask & 0o777)
    });
    let (state, tgid, pid) = (s.state, s.tgid, s.pid);
    let c = s.credentials;
    let (uid, gid) = (
        |id| s.reader.shown(crate::users::Ids::User, id),
        |id| s.reader.shown(crate::users::Ids::Group, id),
    );
    // Each group, then a space Linux has always written after them.
    let groups: Vec<String> = c.groups.iter().map(|&g| gid(g).to_string()).collect();
    let groups = groups.join(" ");
    // Each ID as the PID namespace of the proc file system numbers it, then
    // each namespace below it down to the task's own (`task_state`), 0 when
    // it has none there.
    let levels: Vec<_> = s
        .space
        .levels()
        .into_iter()
        .skip_while(|level| s.from.is_some_and(|from| !std::ptr::eq(*level, from)))
        .collect();
    let shown = |id: u32| s.from.map_or(id, |from| from.number(id));
    let mut numbers = String::new();
    for (name, id) in [
        ("NStgid", tgid),
        ("NSpid", pid),
        ("NSpgid", s.group_id),
        ("NSsid", s.session),
    ] {
        numbers.push_str(name);
        numbers.push(':');
        for level in &levels {
            numbers.push('\t');
            numbers.push_str(&level.number(id).to_string());
        }
        if levels.is_empty() {
            numbers.push_str("\t0");
        }
        numbers.push('\n');
    }
    let (tgid, pid) = (shown(tgid), shown(pid));
    let memory = s
        .memory
        .as_ref()
        .map_or_else(String::new, status_memory_lines);
    // `untag_mask` is all ones: no `ARCH_ENABLE_TAGGED_ADDR` (LAM) is
    // there to clear bits of it.
    let space_flags = s.space_flags.map_or_else(String::new, |flags| {
        format!(
            "CoreDumping:\t{}\nTHP_enabled:\t{}\nuntag_mask:\t{:#x}\n",
            u8::from(flags.core_dumping),
            u8::from(flags.thp_enabled),
            u64::MAX,
        )
    });
    // The x86 thread features end it, as Linux's
    // `arch_proc_pid_thread_features` writes them with user shadow stacks
    // built in: none enabled or locked, as `ARCH_SHSTK_ENABLE` is not here.
    let rest = format!(
        "\n{umask}State:\t{state}\nTgid:\t{tgid}\nNgid:\t0\n\
         Pid:\t{pid}\nPPid:\t{}\nTracerPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\n\
         FDSize:\t{fd_size}\nGroups:\t{groups} \n{numbers}{memory}{space_flags}Threads:\t{}\nSigQ:\t{}/{}\n\
         SigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{:016x}\n\
         SigCgt:\t{:016x}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\n\
         CapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\n\
         NoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\n\
         Cpus_allowed:\t{}\nCpus_allowed_list:\t{}\n\
         Mems_allowed:\t1\nMems_allowed_list:\t0\n\
         voluntary_ctxt_switches:\t{}\nnonvoluntary_ctxt_switches:\t0\n\
         x86_Thread_features:\t\nx86_Thread_features_locked:\t\n",
        shown(s.parent),
        shown(s.tracer),
        uid(c.uid),
        uid(c.euid),
        uid(c.suid),
        uid(c.fsuid),
        gid(c.gid),
        gid(c.egid),
        gid(c.sgid),
        gid(c.fsgid),
        s.threads,
        s.queued,
        s.queue_limit,
        s.pending,
        s.shared_pending,
        s.blocked,
        s.ignored,
        s.caught,
        c.inheritable,
        c.permitted,
        c.effective,
        c.bounding,
        c.ambient,
        u8::from(s.no_new_privs),
        s.seccomp.0,
        s.seccomp.1,
        s.cpus.0.mask(s.cpus.1),
        s.cpus.0.list(),
        s.switches,
    );
    out.extend_from_slice(rest.as_bytes());
    out
}

/// One of this process's generated directories (`/proc/self`, whose entries
/// procfs readers open relative to it, and its `fd`), with its `stat` and
/// the position `getdents` has reached in it.
pub(crate) struct OwnDirectory {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    stat: FileStat,
    position: Mutex<u64>,
    /// Who owns it at each `fstat`, for a process's directory, as Linux's
    /// `pid_getattr` asks `task_dump_owner` then.
    owner: Option<LiveOwner>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
    /// The task of a task's directory, as Linux's `proc_inode` keeps its
    /// `struct pid`: once it is gone, nothing is looked up or listed in it.
    task: Option<Held>,
    /// Its whole `stat` at each `fstat`, for `/dev`, whose mode, owner and
    /// times root may change while it is open ([`Self::stat_from`]).
    live: Option<LiveStat>,
    /// How many descriptors its task has open, for a task's `fd`
    /// ([`Self::counting`]).
    counting: Option<LiveCount>,
    /// How many threads its process has, for `task` ([`Self::with_threads`]).
    threads: Option<LiveCount>,
    /// The node of `/dev` or `/dev/pts`, for one of them
    /// ([`Self::of_devices`]).
    devices: Option<crate::devices::Node>,
    /// Its inode ([`Self::of_inode`]).
    inode: Option<Owner>,
    /// Whether what it shows is gone, for one of `/proc/sys`
    /// ([`Self::of_settings`]).
    settings: Option<LiveGone>,
}
/// Whether the network namespace or device of a directory of `/proc/sys` is
/// gone by now.
pub(crate) type LiveGone = Arc<dyn Fn() -> bool + Send + Sync>;
/// The owner of a process's directory as it is now.
pub(crate) type LiveOwner = Arc<dyn Fn() -> (u32, u32) + Send + Sync>;
/// How many descriptors a task has open now, or how many threads a process
/// has, none once it is gone.
pub(crate) type LiveCount = Arc<dyn Fn() -> Option<u64> + Send + Sync>;
/// The `stat` of a directory as it is now.
pub(crate) type LiveStat = Arc<dyn Fn() -> FileStat + Send + Sync>;
impl OwnDirectory {
    /// The directory an open with `flags` made, which keeps the open's
    /// flags, as Linux's `f_flags` does.
    pub(crate) fn opened(flags: u32, stat: FileStat) -> Self {
        Self {
            position_lock: Mutex::default(),
            status: crate::files::StatusFlags::opened(flags),
            stat,
            position: Mutex::new(0),
            owner: None,
            live: None,
            task: None,
            counting: None,
            threads: None,
            inode: None,
            devices: None,
            settings: None,
        }
    }
    /// The same, of `/proc/sys`, which `gone` says is not there any more.
    pub(crate) fn of_settings(self, gone: LiveGone) -> Self {
        Self {
            settings: Some(gone),
            ..self
        }
    }
    /// Whether what it shows is gone, or `None` for one not of `/proc/sys`.
    pub(crate) fn settings_gone(&self) -> Option<bool> {
        self.settings.as_ref().map(|gone| gone())
    }
    /// The same, not of `/proc` but `/dev` or `/dev/pts`, whose `lseek` is
    /// `dcache_dir_lseek`, and whose mode, owner and times are its `node`'s.
    pub(crate) fn of_devices(self, node: crate::devices::Node) -> Self {
        Self {
            devices: Some(node),
            ..self
        }
    }
    /// The same, of the task `task` keeps.
    pub(crate) fn of_task(self, task: Held) -> Self {
        Self {
            task: Some(task),
            ..self
        }
    }
    /// Whether it is a task's directory whose task is gone
    /// (`get_proc_task` finds none).
    pub(crate) fn task_gone(&self) -> bool {
        self.task.as_ref().is_some_and(Held::gone)
    }
    /// The task of a task's directory.
    pub(crate) fn task(&self) -> Option<&Held> {
        self.task.as_ref()
    }
    /// Whether it is an `fd` whose task is gone, which a `stat` call cannot
    /// count for (`proc_readfd_count`'s `ENOENT`).
    pub(crate) fn uncounted(&self) -> bool {
        self.counting.is_some() && self.task_gone()
    }
    /// The same, a task's `fd`, whose `fstat` counts the task's open
    /// descriptors.
    pub(crate) fn counting(self, count: LiveCount) -> Self {
        Self {
            counting: Some(count),
            ..self
        }
    }
    /// The same, a process's `task`, whose `fstat` counts its threads.
    pub(crate) fn with_threads(self, count: LiveCount) -> Self {
        Self {
            threads: Some(count),
            ..self
        }
    }
    /// The same, whose `fstat` gives what `live` gives at that time.
    pub(crate) fn stat_from(self, live: LiveStat) -> Self {
        Self {
            live: Some(live),
            ..self
        }
    }
    /// The same, owned at each `fstat` by whom `owner` gives.
    pub(crate) fn owned_by(self, owner: LiveOwner) -> Self {
        Self {
            owner: Some(owner),
            ..self
        }
    }
    /// The same, which keeps `inode`: what a lookup or a change of it gives
    /// it, `fstat` shows ([`owned`]), but for the owner of one
    /// [`Self::owned_by`] another.
    pub(crate) fn of_inode(self, inode: Owner) -> Self {
        Self {
            inode: Some(inode),
            ..self
        }
    }
}
impl FileHandle for OwnDirectory {
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EISDIR)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    /// As `generic_file_llseek` goes in a file of size 0, as Linux's
    /// directories of `/proc` are ([`crate::seq::empty_file_seek`]); those
    /// of `/dev` from the start or the current entry only.
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        if self.devices.is_none() {
            let largest = crate::seq::PROC_LARGEST;
            *position = crate::seq::empty_file_seek(*position, (offset, whence), largest)?;
            return Ok(*position);
        }
        let base = match whence {
            0 => 0,
            1 => *position,
            _ => return Err(Errno::EINVAL),
        };
        *position = base.checked_add_signed(offset).ok_or(Errno::EINVAL)?;
        Ok(*position)
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        let node = self.devices.as_ref().ok_or(Errno::EOPNOTSUPP)?;
        node.with_xattrs(f)
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.devices.as_ref().ok_or(Errno::EPERM)?.set_mode(mode)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        let node = self.devices.as_ref().ok_or(Errno::EPERM)?;
        node.set_owner(uid, gid)
    }
    fn set_times(&self, _: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.devices.as_ref().ok_or(Errno::EPERM)?.set_times(mtime)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        if let Some(live) = &self.live {
            return Ok(live());
        }
        let size = match &self.counting {
            Some(count) => count().unwrap_or(0),
            None => self.stat.size,
        };
        let stat = match &self.inode {
            Some(inode) => owned(self.stat, inode),
            None => self.stat,
        };
        let (uid, gid) = match &self.owner {
            Some(owner) => owner(),
            None => (stat.uid, stat.gid),
        };
        let links = match &self.threads {
            Some(count) => threads_stat(count().unwrap_or(0)).links,
            None => stat.links,
        };
        Ok(FileStat {
            size,
            links,
            uid,
            gid,
            ..stat
        })
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EISDIR)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(0)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// A name as /proc writes it: space, tab, newline, backslash and what is in
/// `also` octal, and every other byte as it is.
fn escape(name: &[u8], also: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in name {
        if b" \t\n\\".contains(&b) || also.contains(&b) {
            out.extend_from_slice(format!("\\{b:03o}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// `mountinfo`, `mounts` or `mountstats` lines for `mounts`, as Linux's
/// `show_mountinfo`, `show_vfsmnt` and `show_vfsstat` print them, the last
/// with no statistics, which only NFS has; a mount from start-up has its
/// filesystem type as its source, so host paths are not shown. Mount points
/// are shown from `root`, the process's root, and those not under it are
/// left out, as Linux's `seq_path_root` skips them.
pub(crate) fn render(mounts: &[MountPoint], table: MountTable, root: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for mount in mounts {
        let Some(path) = crate::files::seen_from(root, &mount.path) else {
            continue;
        };
        let path = escape(&path, b"");
        let root = escape(&mount.root, b"");
        let source = escape(&mount.source, b"#");
        let (kind, options) = (mount.kind, &mount.options);
        let (common, fs) = (&mount.common_options, &mount.super_options);
        let state = |read_only: bool| if read_only { "ro" } else { "rw" };
        let line = match table {
            MountTable::Info => {
                let (major, minor) = paludarium_types::device_numbers(mount.device);
                let (own, sb) = (state(mount.read_only), state(mount.super_read_only));
                let tags = &mount.tags;
                let numbers = format!("{} {} {major}:{minor} ", mount.id, mount.parent);
                let shown = format!(" {own}{options}{tags} - {kind} ");
                let rest = format!(" {sb}{common}{fs}\n");
                [
                    numbers.as_bytes(),
                    &root,
                    b" ",
                    &path,
                    shown.as_bytes(),
                    &source,
                    rest.as_bytes(),
                ]
                .concat()
            }
            MountTable::Mounts => {
                // `show_vfsmnt`: read-only when the mount or its superblock is.
                let both = state(mount.read_only || mount.super_read_only);
                let rest = format!(" {kind} {both}{common}{options}{fs} 0 0\n");
                [&source[..], b" ", &path, rest.as_bytes()].concat()
            }
            MountTable::Stats => {
                let rest = format!(" with fstype {kind}\n");
                [
                    b"device ",
                    &source[..],
                    b" mounted on ",
                    &path,
                    rest.as_bytes(),
                ]
                .concat()
            }
        };
        out.extend_from_slice(&line);
    }
    out
}

/// The inode a file of a process's `/proc` directory has on Linux: its
/// number ([`crate::proc_inodes`]), 0 for none, and its owner (`i_uid` and
/// `i_gid`), which `fstat` of an open one shows.
#[derive(Default)]
pub(crate) struct TaskInode {
    pub(crate) number: u64,
    owner: Mutex<(u32, u32)>,
    /// The modification time `futimens` gave it, if any.
    mtime_ns: Mutex<Option<i128>>,
    /// Its dentry is out of the cache ([`Owners::unlink`]), so that a link
    /// in `fd` names it ` (deleted)`.
    unlinked: std::sync::atomic::AtomicBool,
    /// Whether it is the directory of a process or a thread, which is
    /// immutable.
    immutable: bool,
    /// The task it is of, and its thread below `task`.
    of: InodeOf,
    /// The number the first inode of its name had.
    first: u64,
}
std::thread_local! {
    /// The open file a call goes by, while it does ([`by_open_file`]).
    static BY_OPEN_FILE: std::cell::RefCell<Option<Option<Owner>>> = const {
        std::cell::RefCell::new(None)
    };
}
/// Runs `f`, which goes by an open file and looks no name up, though it asks
/// for a `stat` by the file's path: no inode takes its task's owner then,
/// and that of `inode`, the file's own, shows what it has ([`as_held`]).
pub(crate) fn by_open_file<T>(inode: Option<Owner>, f: impl FnOnce() -> T) -> T {
    let was = BY_OPEN_FILE.with(|held| held.replace(Some(inode)));
    let out = f();
    BY_OPEN_FILE.with(|held| *held.borrow_mut() = was);
    out
}
/// `stat` of the file whose inode has the number `number` gives, as the open
/// file the call goes by has it, when that is the same one.
pub(crate) fn as_held(stat: FileStat, number: impl FnOnce() -> u64) -> FileStat {
    BY_OPEN_FILE.with(|held| match &*held.borrow() {
        Some(Some(inode)) if !inode.immutable && inode.number == number() => owned(stat, inode),
        _ => stat,
    })
}
/// `stat` of the directory a call opens again, as its open file has it.
pub(crate) fn as_opened(stat: FileStat) -> FileStat {
    BY_OPEN_FILE.with(|held| match &*held.borrow() {
        Some(Some(inode)) => owned(stat, inode),
        _ => stat,
    })
}
fn looks_up() -> bool {
    BY_OPEN_FILE.with(|held| held.borrow().is_none())
}
impl TaskInode {
    /// `chown` of it, which every open file of it shows until the next
    /// lookup of its name gives it its task's owner again.
    pub(crate) fn change_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        if self.immutable && (uid.is_some() || gid.is_some()) {
            return Err(Errno::EPERM);
        }
        let mut owner = self.owner.lock().unwrap_or_else(PoisonError::into_inner);
        *owner = (uid.unwrap_or(owner.0), gid.unwrap_or(owner.1));
        Ok(())
    }
    /// `utimensat` of it, with `None` for a time left as it is.
    pub(crate) fn change_mtime(&self, mtime_ns: Option<i128>) -> Result<(), Errno> {
        if self.immutable {
            return Err(Errno::EPERM);
        }
        let mut now = self.mtime_ns.lock().unwrap_or_else(PoisonError::into_inner);
        *now = mtime_ns.or(*now);
        Ok(())
    }
    pub(crate) fn unlinked(&self) -> bool {
        self.unlinked.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Whether it is of the process `pid`, or of a thread of it: not of an
    /// earlier task of that number.
    pub(crate) fn is_of(&self, pid: u32, processes: &crate::processes::Processes) -> bool {
        self.of.0.id == pid && !self.task_gone(processes)
    }
    /// Whether its task has been reaped, though another may have its number.
    pub(crate) fn task_gone(&self, processes: &crate::processes::Processes) -> bool {
        let (process, thread) = self.of;
        !processes.has_tasks([process, thread.unwrap_or(process)])
    }
}
impl std::ops::Deref for TaskInode {
    type Target = Mutex<(u32, u32)>;
    fn deref(&self) -> &Self::Target {
        &self.owner
    }
}
pub(crate) type Owner = Arc<TaskInode>;
/// The inode of the open file `file` of a process's `/proc` directory, which
/// answers for its number, owner, times and whether its name is gone; its
/// path, which may name another file by now, does not.
pub(crate) fn task_inode(file: &dyn std::any::Any) -> Option<&Owner> {
    crate::seq::task_inode(file)
        .or_else(|| file.downcast_ref::<OwnDirectory>()?.inode.as_ref())
        .or_else(|| file.downcast_ref::<crate::files::LinkPath>()?.inode())
        .or_else(|| file.downcast_ref::<GeneratedFile>()?.owner.as_ref())
        .or_else(|| Some(&file.downcast_ref::<PagemapFile>()?.owner))
        .or_else(|| Some(&file.downcast_ref::<MemFile>()?.owner))
        .or_else(|| Some(&file.downcast_ref::<ClearRefsFile>()?.owner))
}
/// The process, and the thread for a file below its `task`, that the open
/// file `file` of a process's `/proc` directory at `path` keeps, as it named
/// them when it was opened: none for one that keeps none.
pub(crate) fn task_of(file: &dyn paludarium_vfs::FileHandle, path: &[u8]) -> Option<InodeOf> {
    let file = file.as_any()?;
    if let Some(inode) = task_inode(file) {
        return Some(inode.of);
    }
    let task = file.downcast_ref::<OwnDirectory>()?.task()?;
    let (_, thread, _) = dentry(path, 0, 0)?;
    Some((task.named, thread.map(|_| task.tasks[1])))
}
/// `stat` with `owner`'s user and group, its number and the time it was given.
pub(crate) fn owned(stat: FileStat, owner: &Owner) -> FileStat {
    let (uid, gid) = *owner.lock().unwrap_or_else(PoisonError::into_inner);
    let inode = match owner.number {
        0 => stat.inode,
        number => number,
    };
    let mtime_ns = *owner
        .mtime_ns
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    FileStat {
        inode,
        uid,
        gid,
        mtime_ns: mtime_ns.unwrap_or(stat.mtime_ns),
        ..stat
    }
}
/// A file of a process's `/proc` directory as Linux's dentry names it: the
/// process, the thread for one under `task/<tid>` or `thread-self`, and the
/// path below.
pub(crate) type Dentry = (u32, Option<u32>, Vec<u8>);
/// The owners of the open files in the processes' `/proc` directories, one
/// for each [`Dentry`] while a file of it is open, as Linux keeps an inode
/// for the dentry an open file pins: each lookup of the path gives it the
/// owner of that moment (`pid_revalidate`), which `fstat` of every open
/// file of it then shows, until the next. A dentry is of the handings out
/// of its numbers, as Linux's of their `struct pid`s: a task given a number
/// again has inodes of its own.
#[derive(Default)]
pub(crate) struct Owners(Mutex<Inodes>);
#[derive(Default)]
struct Inodes {
    open: std::collections::HashMap<InodeKey, Inode>,
    /// How often the name of an open file was found gone, by the view and the
    /// number its first inode had, for those that were: a name that comes back
    /// has another inode each time.
    again: std::collections::HashMap<(u64, u64), Again>,
}
/// What [`Inodes`] keeps of a name that came back.
struct Again {
    of: InodeOf,
    /// The proc file system it is in: nothing is kept past it, as another
    /// may have its device's number then. None for the kernel's own.
    mount: Option<crate::proc_mounts::Mounted>,
    times: u32,
}
impl Again {
    fn stands(&self) -> bool {
        self.mount.as_ref().is_none_or(|mount| mount.there())
    }
}
/// The task an inode is of, and its thread below `task`.
pub(crate) type InodeOf = (crate::processes::TaskRef, Option<crate::processes::TaskRef>);
impl Inodes {
    /// The number of the inode a name has now, whose first had `number`.
    fn now(&self, number: u64) -> u64 {
        match self.again.get(&(crate::proc_inodes::view(), number)) {
            Some(again) if again.stands() => crate::proc_inodes::again(number, again.times),
            _ => number,
        }
    }
}
/// The number of the first inode of the name `dentry`.
fn first_number((process, thread, path): &TaskDentry) -> u64 {
    crate::proc_inodes::of_task((*process, *thread, path))
}
/// A [`TaskDentry`] in the proc file system of [`crate::proc_inodes::view`],
/// each of which has inodes of its own.
type InodeKey = (u64, TaskDentry);
/// A [`Dentry`] with the handings out of its numbers ([`task_dentry`]).
pub(crate) type TaskDentry = (
    crate::processes::TaskRef,
    Option<crate::processes::TaskRef>,
    Vec<u8>,
);
/// `dentry` with the handings out its numbers have now.
pub(crate) fn task_dentry(
    processes: &crate::processes::Processes,
    (pid, tid, path): Dentry,
) -> TaskDentry {
    (
        processes.task_ref(pid),
        tid.map(|tid| processes.task_ref(tid)),
        path,
    )
}
/// The owner cell of an open file's inode, gone once no file holds it.
type Inode = std::sync::Weak<TaskInode>;
impl Owners {
    /// A lookup of `dentry`, whose owner is now `owner`: the owner of its
    /// inode, the open files' if there are any.
    pub(crate) fn lookup(&self, dentry: TaskDentry, owner: (u32, u32)) -> Owner {
        let inode = self.open(dentry, owner);
        if !looks_up() {
            return inode;
        }
        *inode.lock().unwrap_or_else(PoisonError::into_inner) = owner;
        inode
    }
    /// The inode of `dentry` with no lookup of it: the open files' if there
    /// are any, else one of `owner`.
    fn open(&self, dentry: TaskDentry, owner: (u32, u32)) -> Owner {
        let mut inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let dentry = (crate::proc_inodes::view(), dentry);
        if let Some(inode) = inodes.open.get(&dentry).and_then(std::sync::Weak::upgrade) {
            return inode;
        }
        let first = first_number(&dentry.1);
        let number = inodes.now(first);
        inodes.open.retain(|_, inode| inode.strong_count() > 0);
        let inode = Arc::new(TaskInode {
            number,
            owner: Mutex::new(owner),
            mtime_ns: Mutex::default(),
            unlinked: false.into(),
            immutable: dentry.1.2.is_empty(),
            of: (dentry.1.0, dentry.1.1),
            first,
        });
        inodes.open.insert(dentry, Arc::downgrade(&inode));
        inode
    }
    /// A lookup of `dentry`, whose owner is now `owner`, which the open files
    /// of it take: the number of its inode.
    pub(crate) fn revalidate(&self, dentry: TaskDentry, owner: (u32, u32)) -> u64 {
        let dentry = (crate::proc_inodes::view(), dentry);
        let inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let number = inodes.now(first_number(&dentry.1));
        if !looks_up() {
            return number;
        }
        let inode = inodes.open.get(&dentry).and_then(std::sync::Weak::upgrade);
        drop(inodes);
        if let Some(inode) = inode {
            *inode.lock().unwrap_or_else(PoisonError::into_inner) = owner;
        }
        number
    }
    /// A lookup of `dentry` found that its name is gone while its task is
    /// not, as an `fdinfo`'s is once its number is closed: the open files
    /// keep the inode, unlinked, and the name has a new one if it comes back.
    pub(crate) fn invalidate(&self, dentry: TaskDentry) {
        let mut inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (crate::proc_inodes::view(), dentry);
        let old = inodes.open.remove(&key);
        if let Some(inode) = old.and_then(|inode| inode.upgrade()) {
            inode
                .unlinked
                .store(true, std::sync::atomic::Ordering::Relaxed);
            inodes.again.retain(|_, again| again.stands());
            let new = || Again {
                of: inode.of,
                mount: crate::proc_mounts::mounted(),
                times: 0,
            };
            let again = inodes.again.entry((key.0, inode.first));
            again.or_insert_with(new).times += 1;
        }
    }
    /// The number of the inode a name has now, whose first had `number`.
    pub(crate) fn now(&self, number: u64) -> u64 {
        let inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        inodes.now(number)
    }
    /// `tasks` have been reaped: no name in their directories comes back.
    pub(crate) fn forget(&self, tasks: &[crate::processes::TaskRef]) {
        let mut inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        inodes.again.retain(|_, again| {
            let (process, thread) = again.of;
            !tasks.contains(&process) && !thread.is_some_and(|thread| tasks.contains(&thread))
        });
    }
    /// How many names that came back it keeps a count for.
    #[cfg(test)]
    pub(crate) fn kept(&self) -> usize {
        let inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        inodes.again.len()
    }
    /// A lookup found the file numbered `number` of a task that is gone,
    /// which takes its dentry out of the cache (`d_invalidate`).
    fn unlink(&self, number: u64) {
        let inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for inode in inodes.open.values().filter_map(std::sync::Weak::upgrade) {
            if inode.first == number {
                inode
                    .unlinked
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    fn unlinked(&self, number: u64) -> bool {
        let inodes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut open = inodes.open.values().filter_map(std::sync::Weak::upgrade);
        open.any(|inode| inode.number == number && inode.unlinked())
    }
}
/// What a file of a task keeps of it: the table, weakly, as the file sits
/// in a descriptor table of theirs, and the handings out of its process's
/// and thread's IDs, as Linux's `proc_inode` holds the `struct pid`: the
/// task is gone for it once either was reaped, whatever has its ID then
/// ([`crate::processes::Processes::has_tasks`]).
#[derive(Clone)]
pub(crate) struct Held {
    processes: std::sync::Weak<crate::processes::Processes>,
    tasks: [crate::processes::TaskRef; 2],
    /// The task whose number the directory at the top of `/proc` it is below
    /// has: the process's, or any thread's of it.
    named: crate::processes::TaskRef,
    /// Who owned the task's directories when it was taken, a 0555 one's
    /// and another's, as each inode keeps the owner its last lookup gave
    /// it (`pid_update_inode`); root's when not known.
    owners: [(u32, u32); 2],
}
impl Held {
    pub(crate) fn new(
        processes: &std::sync::Arc<crate::processes::Processes>,
        pid: u32,
        tid: u32,
    ) -> Self {
        let process = processes.task_ref(pid);
        Self {
            processes: std::sync::Arc::downgrade(processes),
            tasks: [process, processes.task_ref(tid)],
            named: process,
            owners: [(0, 0); 2],
        }
    }
    /// Of no table: never gone.
    #[cfg(test)]
    pub(crate) fn of_none() -> Self {
        Self {
            processes: std::sync::Weak::new(),
            tasks: Default::default(),
            named: Default::default(),
            owners: Default::default(),
        }
    }
    /// The same, below the directory at the top of `/proc` of `named`.
    pub(crate) fn below(self, named: crate::processes::TaskRef) -> Self {
        Self { named, ..self }
    }
    /// The same, its directories owned by `owners`: a 0555 one's and
    /// another's.
    pub(crate) fn owned_by(self, owners: [(u32, u32); 2]) -> Self {
        Self { owners, ..self }
    }
    /// The same, a directory of mode `mode` owned by `owner`.
    pub(crate) fn owned_now(mut self, mode: u32, owner: (u32, u32)) -> Self {
        self.owners[usize::from(mode & 0o7777 != 0o555)] = owner;
        self
    }
    /// Who owned its directory of mode `mode` when it was taken.
    pub(crate) fn owner(&self, mode: u32) -> (u32, u32) {
        self.owners[usize::from(mode & 0o7777 != 0o555)]
    }
    /// The number of the inode of the directory `below` its process's
    /// ([`crate::proc_inodes`]).
    pub(crate) fn inode(&self, below: &[Vec<u8>]) -> u64 {
        let (named, tid, rest) = self.dentry(below);
        crate::proc_inodes::of_task((named, tid, &rest))
    }
    fn dentry(&self, below: &[Vec<u8>]) -> TaskDentry {
        let (tid, rest) = match below {
            [task, _, rest @ ..] if task == b"task" => (Some(self.tasks[1]), rest),
            _ => (None, below),
        };
        (self.named, tid, rest.join(&b'/'))
    }
    /// The inode of the directory `below` its process's, for one more open
    /// file of it ([`Owners::open`]).
    pub(crate) fn opened(&self, below: &[Vec<u8>], owner: (u32, u32)) -> Option<Owner> {
        let processes = self.processes.upgrade()?;
        Some(processes.proc_owners().open(self.dentry(below), owner))
    }
    /// A lookup of `name` in the directory `below` its process's, once the
    /// task is gone ([`Owners::unlink`]).
    pub(crate) fn looked_up(&self, below: &[Vec<u8>], name: &[u8]) {
        if let Some(processes) = self.processes.upgrade() {
            let number = crate::proc_inodes::child(self.inode(below), name);
            processes.proc_owners().unlink(number);
        }
    }
    /// Whether such a lookup found the directory `below` its process's.
    pub(crate) fn unlinked(&self, below: &[Vec<u8>]) -> bool {
        self.processes
            .upgrade()
            .is_some_and(|processes| processes.proc_owners().unlinked(self.inode(below)))
    }
    /// The IDs of its process and thread.
    pub(crate) fn ids(&self) -> (u32, u32) {
        (self.tasks[0].id, self.tasks[1].id)
    }
    /// Whether the table is there but the task the file was opened on is
    /// not.
    pub(crate) fn gone(&self) -> bool {
        self.processes
            .upgrade()
            .is_some_and(|processes| !processes.has_tasks(self.tasks))
    }
    /// The table, while the task is still the one the file was opened on.
    pub(crate) fn upgrade(&self) -> Option<std::sync::Arc<crate::processes::Processes>> {
        let processes = self.processes.upgrade()?;
        processes.has_tasks(self.tasks).then_some(processes)
    }
}
/// The [`Dentry`] of `path`, under `/proc/<pid>`, `/proc/self` or
/// `/proc/thread-self` (the reading process `own` and thread `own_tid`).
pub(crate) fn dentry(path: &[u8], own: u32, own_tid: u32) -> Option<Dentry> {
    let path = paludarium_vfs::normalize_path(path).ok()?;
    let mut parts = path.strip_prefix(b"/proc/")?.split(|&b| b == b'/');
    let (pid, mut tid) = match parts.next()? {
        b"self" => (own, None),
        b"thread-self" => (own, Some(own_tid)),
        head => (descriptor_number(head).filter(|&pid| pid != 0)?, None),
    };
    let mut rest: Vec<&[u8]> = parts.filter(|part| !part.is_empty()).collect();
    if tid.is_none() && rest.len() >= 2 && rest[0] == b"task" {
        tid = Some(descriptor_number(rest[1])?);
        rest.drain(..2);
    }
    Some((pid, tid, rest.join(&b'/')))
}

thread_local! {
    /// The process, thread and CPU whose system call runs on this host
    /// thread, which a write to `comm` and a read of `io` ask of their
    /// caller (Linux's `current`, and `smp_processor_id` for the records a
    /// write to `comm` gives perf events).
    static CALLER: std::cell::Cell<(u32, u32, u32)> = const { std::cell::Cell::new((0, 0, 0)) };
}
/// Records, as a system call starts, the process `pid`, thread `tid` and
/// CPU `cpu` it is of.
pub(crate) fn enter(pid: u32, tid: u32, cpu: u32) {
    CALLER.with(|caller| caller.set((pid, tid, cpu)));
}
/// The process and thread of the system call running ([`enter`]).
pub(crate) fn caller() -> (u32, u32) {
    let (pid, tid, _) = CALLER.with(std::cell::Cell::get);
    (pid, tid)
}
thread_local! {
    /// The ring's worker that runs, if one does ([`as_worker`]).
    static WORKER: std::cell::RefCell<Option<Worker>> = const { std::cell::RefCell::new(None) };
}
/// The credentials and the perf events of a ring's worker.
type Worker = (crate::credentials::Credentials, crate::perf::WorkerEvents);
/// Runs `work` as Linux's `io-wq` worker would, a thread of the caller's
/// process that is none of its own ([`calls`]), with the `credentials` of
/// its request ([`caller_credentials`]) and its `events`
/// ([`crate::io_uring::worker_events`]).
pub(crate) fn as_worker<R>(
    credentials: crate::credentials::Credentials,
    events: crate::perf::WorkerEvents,
    work: impl FnOnce() -> R,
) -> R {
    struct Ended(Option<Worker>);
    impl Drop for Ended {
        fn drop(&mut self) {
            WORKER.replace(self.0.take());
        }
    }
    let _ended = Ended(WORKER.replace(Some((credentials, events))));
    work()
}
/// Whether thread `tid` itself runs the system call.
pub(crate) fn calls(tid: u32) -> bool {
    WORKER.with_borrow(Option::is_none) && caller().1 == tid
}
/// The credentials of what runs (Linux's `current_cred`): the worker's, or
/// those of the thread of the system call.
pub(crate) fn caller_credentials(
    processes: &crate::processes::Processes,
) -> Option<crate::credentials::Credentials> {
    if let Some((credentials, _)) = WORKER.with_borrow(Clone::clone) {
        return Some(credentials);
    }
    let (pid, tid) = caller();
    let thread = processes.view(pid)?.group.public(tid)?;
    Some(thread.credentials.clone())
}
/// The CPU of the system call running ([`enter`]).
fn caller_cpu() -> u32 {
    CALLER.with(std::cell::Cell::get).2
}
thread_local! {
    /// The real user and group IDs of the task whose system call runs on
    /// this host thread, which a filter's `bpf_get_current_uid_gid` gives
    /// for what the call's softirq takes in; none on a thread that runs
    /// no task's call.
    static IDS: std::cell::Cell<Option<(u32, u32)>> = const { std::cell::Cell::new(None) };
}
/// Records, as a system call starts, the real user and group IDs `ids` of
/// its task; `None` as a timer runs, in no task's call.
pub(crate) fn enter_ids(ids: Option<(u32, u32)>) {
    IDS.with(|cell| cell.set(ids));
}
/// The real user and group IDs of the system call running
/// ([`enter_ids`]), if one runs.
pub(crate) fn caller_ids() -> Option<(u32, u32)> {
    IDS.with(std::cell::Cell::get)
}

/// A file of `/proc` whose contents were fixed when it was opened: of size
/// 0, as Linux's are, and read to the end of its content.
pub(crate) struct GeneratedFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    content: Vec<u8>,
    position: Mutex<usize>,
    /// The access mode it was opened with (`O_ACCMODE`), or `O_PATH`, which
    /// opens it for nothing.
    access: u32,
    /// What a write gives on a descriptor opened for writing.
    write_error: Errno,
    /// A system-wide file, as Linux's `proc_create` makes one: its mode is
    /// [`entry_stat`]'s, and a write gives `EIO`.
    entry: bool,
    /// What such a file's `fstat` gives ([`SystemEntry::stat`]).
    entry_stat: FileStat,
    /// The mode and owner `fstat` gives, with size 0, those of the file it
    /// was opened as ([`Self::with_stat`]); a plain 0444 file of root's
    /// without.
    stat: Option<FileStat>,
    /// The owner its inode has now ([`Owners`]), over `stat`'s.
    owner: Option<Owner>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
    /// Whether Linux makes it with `seq_open`; `auxv` has a read operation
    /// of its own instead ([`Self::not_seq_opened`]).
    seq_opened: bool,
}
/// The write operation of `comm` of thread `tid` of process `pid`, of
/// `group`, as Linux's `comm_write`: it renames the thread to the first 15
/// bytes, up to a NUL, when the writer is of the thread's process, `EINVAL`
/// from any other and `ESRCH` once the thread is gone; the whole count is
/// taken, and the file position stays where it was. The rename then gives
/// the perf events that count the writer, or that a ring's worker which
/// writes inherited, a `PERF_RECORD_COMM` of the thread, as
/// `__set_task_comm`'s `perf_event_comm` does.
pub(crate) fn comm_writer(
    processes: Held,
    group: Arc<crate::threads::ThreadGroup>,
    pid: u32,
    tid: u32,
) -> crate::seq::Writer {
    Box::new(move |b, position| {
        if processes.gone() || !group.threads().iter().any(|&(t, _)| t == tid) {
            return Err(Errno(3)); // ESRCH
        }
        if caller().0 != pid {
            return Err(Errno::EINVAL);
        }
        let mut name = [0; 16];
        for (to, &from) in name
            .iter_mut()
            .zip(b.iter().take(15).take_while(|&&byte| byte != 0))
        {
            *to = from;
        }
        group.rename(tid, name);
        if let Some(processes) = processes.upgrade()
            && crate::perf::wanted(&processes.perf_events)
        {
            let (_, writer) = caller();
            let (events, cpu) = (&processes.perf_events, caller_cpu());
            let inherited =
                WORKER.with_borrow(|worker| worker.as_ref().map(|(_, own)| Arc::clone(own)));
            if let Some(inherited) = inherited {
                // A ring's worker has no number here, which 0 stands for.
                let who = crate::perf::Who { pid, tid: 0, cpu };
                crate::perf::comm_by_worker(events, &inherited, &who, (pid, tid), &name);
            } else {
                let who = crate::perf::Who {
                    pid,
                    tid: writer,
                    cpu,
                };
                crate::perf::comm(events, &group, &who, (pid, tid), &name, false);
            }
        }
        Ok((b.len(), position))
    })
}
/// `mountinfo` (`mountinfo` set) or `mounts` of the mount namespace whose
/// filesystem is `fs`, as `root` sees it, opened with `flags`: a line for
/// each mount there is at each read, as Linux's `m_start` and
/// `show_mountinfo` walk the namespace its open took. A poll of them tells
/// of the namespace's changes since ([`paludarium_vfs::MountTable::changes`]);
/// `mountstats` has no poll.
pub(crate) fn mounts_file(
    view: crate::files::MountView,
    table: MountTable,
    (flags, stat, owner): (u32, FileStat, Owner),
) -> crate::seq::SeqFile {
    let crate::files::MountView {
        fs,
        root,
        table: mounts,
    } = view;
    let text = move || render(&fs.mounts(), table, &root);
    let file = crate::seq::SeqFile::of_task(Box::new(crate::seq::Lines(text)), flags, stat, owner);
    if table == MountTable::Stats {
        return file;
    }
    file.telling(Box::new(move || mounts.changes()))
}
impl GeneratedFile {
    /// Whether it has no write operation at all, not one that refuses every
    /// write.
    pub(crate) fn cannot_write(&self) -> bool {
        self.write_error == Errno::EINVAL
    }
    /// A file of a process's `/proc` directory. The files are 0444, but the
    /// guest is root, which may open them for writing anyway; the write
    /// itself then fails, as on Linux: `EINVAL`, as it has no write operation
    /// at all.
    pub(crate) fn open(content: Vec<u8>, flags: u32) -> Self {
        Self::failing_writes(content, flags, Errno::EINVAL, false)
    }
    /// A system-wide file, which Linux makes with `proc_create`
    /// ([`entry_stat`]): its writes go through `proc_reg_write` to
    /// `pde_write`, `EIO` without a `proc_write`.
    pub(crate) fn open_entry(content: Vec<u8>, flags: u32) -> Self {
        Self::failing_writes(content, flags, Errno::EIO, true)
    }
    fn failing_writes(content: Vec<u8>, flags: u32, error: Errno, entry: bool) -> Self {
        Self {
            position_lock: Mutex::default(),
            status: crate::files::StatusFlags::opened(flags),
            content,
            position: Mutex::new(0),
            access: if flags & crate::files::O_PATH != 0 {
                crate::files::O_PATH
            } else {
                flags & 3
            },
            write_error: error,
            entry,
            entry_stat: entry_stat(),
            stat: None,
            owner: None,
            seq_opened: true,
        }
    }
    /// Whether Linux opens it with `seq_open`, which takes no `pwrite`
    /// whatever its access mode.
    pub(crate) fn seq_opened(&self) -> bool {
        self.seq_opened
    }
    /// The same, for a file Linux does not open with `seq_open`, whose
    /// `lseek` is `generic_file_llseek`.
    pub(crate) fn not_seq_opened(self) -> Self {
        Self {
            seq_opened: false,
            ..self
        }
    }
    /// The same system-wide file, which is `entry`.
    pub(crate) fn of_entry(self, entry: SystemEntry) -> Self {
        Self {
            entry_stat: entry.stat(),
            ..self
        }
    }
    /// The same, owned by whom its inode's `owner` says when `fstat` asks.
    pub(crate) fn with_owner(self, owner: Owner) -> Self {
        Self {
            owner: Some(owner),
            ..self
        }
    }
    /// The same, with the mode and owner of `stat`, the file it is (a
    /// process's own file is its owner's, as Linux's `task_dump_owner`), and
    /// size 0.
    pub(crate) fn with_stat(self, stat: FileStat) -> Self {
        Self {
            stat: Some(stat),
            ..self
        }
    }
}
impl FileHandle for GeneratedFile {
    fn operations(&self) -> paludarium_host::Operations {
        if self.cannot_write() {
            paludarium_host::Operations::Read
        } else {
            paludarium_host::Operations::Both
        }
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.access & 3 == 1 {
            return Err(Errno::EBADF);
        }
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        let rest = self.content.get(*position..).unwrap_or(&[]);
        let count = buf.len().min(rest.len());
        buf[..count].copy_from_slice(&rest[..count]);
        *position += count;
        Ok(count)
    }
    /// These files cannot be written: their error, or EBADF on a
    /// descriptor opened read-only.
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(if self.access & 3 == 0 {
            Errno::EBADF
        } else {
            self.write_error
        })
    }
    /// A write's error, at any offset. `pwrite` does not come here where
    /// `seq_open` leaves nowhere to (`ESPIPE`), but a ring's write does.
    fn write_at(&self, _: u64, buf: &[u8]) -> Result<usize, Errno> {
        self.write(buf)
    }
    /// Through its position (`ENODEV`), or nothing from where no `lseek`
    /// goes.
    fn read_at(&self, offset: u64, _: &mut [u8]) -> Result<usize, Errno> {
        if !self.seq_opened && offset > crate::seq::PROC_LARGEST {
            return Ok(0);
        }
        Err(Errno::ENODEV)
    }
    /// As Linux's `seq_lseek`, from the start or the current position,
    /// never the end, which it does not know; one not opened with
    /// `seq_open` goes as a file of size 0 does
    /// ([`crate::seq::empty_file_seek`]).
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.seq_opened {
            let (from, largest) = (*position as u64, crate::seq::PROC_LARGEST);
            let target = crate::seq::empty_file_seek(from, (offset, whence), largest)?;
            *position = usize::try_from(target).map_err(|_| Errno::EINVAL)?;
            return Ok(target);
        }
        let base = match whence {
            0 => 0,
            1 => *position as i64,
            _ => return Err(Errno::EINVAL),
        };
        let target = base
            .checked_add(offset)
            .filter(|t| *t >= 0)
            .ok_or(Errno::EINVAL)?;
        *position = usize::try_from(target).map_err(|_| Errno::EINVAL)?;
        Ok(target as u64)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        let stat = match self.stat {
            // Of size 0, as Linux's `/proc` files are: a reader goes by what
            // `read` gives.
            Some(file) => FileStat { size: 0, ..file },
            None if self.entry => self.entry_stat,
            None => stat(0),
        };
        Ok(match &self.owner {
            Some(owner) => owned(stat, owner),
            None => stat,
        })
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.access)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// One line of `maps`, as Linux's `show_map_vma` writes it: the header with
/// a space after the inode, then, for a VMA with a name, spaces up to column
/// 72 and one more before it. A newline in a path is octal.
fn map_line(vma: &Vma, start_stack: u64, root: &[u8]) -> Vec<u8> {
    let flag = |prot: Prot, letter: char| {
        if vma.prot.contains(prot) { letter } else { '-' }
    };
    let (device, inode) = vma.identity;
    let (major, minor) = paludarium_types::device_numbers(device);
    // Shared anonymous memory's file lies on Linux's first device.
    let minor = match &vma.file {
        Some(file) if !file.source => 1,
        _ => minor,
    };
    let mut line = format!(
        "{:08x}-{:08x} {}{}{}{} {:08x} {major:02x}:{minor:02x} {inode} ",
        vma.start,
        vma.end,
        flag(Prot::READ, 'r'),
        flag(Prot::WRITE, 'w'),
        flag(Prot::EXEC, 'x'),
        if vma.shared { 's' } else { 'p' },
        vma.offset,
    )
    .into_bytes();
    // A file's name as `d_path` gives it: from the root when it is under
    // it, else from the machine's root.
    let seen;
    let anon;
    let name: &[u8] = match &vma.file {
        Some(file) if file.source => {
            let name = file.name.as_deref().unwrap_or_default();
            seen = crate::files::seen_from(root, name);
            seen.as_deref().unwrap_or(name)
        }
        // Shared anonymous memory named by `PR_SET_VMA_ANON_NAME`
        // (`[anon_shmem:<name>]`), and private memory but the heap and the
        // stack (`[anon:<name>]`), as Linux's `get_vma_name` gives them.
        Some(_) => match &vma.anon_name {
            Some(given) => {
                anon = [&b"[anon_shmem:"[..], given, b"]"].concat();
                &anon
            }
            None => b"/dev/zero (deleted)",
        },
        None if vma.start == crate::vsyscall::START => b"[vsyscall]",
        None if vma.heap => b"[heap]",
        None if vma.start <= start_stack && vma.end >= start_stack => b"[stack]",
        None => match &vma.anon_name {
            Some(given) => {
                anon = [&b"[anon:"[..], given, b"]"].concat();
                &anon
            }
            None => b"",
        },
    };
    if !name.is_empty() {
        line.resize(line.len().max(MAPS_NAME_COLUMN), b' ');
        line.push(b' ');
        for &b in name {
            if b == b'\n' {
                line.extend_from_slice(b"\\012");
            } else {
                line.push(b);
            }
        }
    }
    line.push(b'\n');
    line
}
/// The lines `smaps` writes after a VMA's line of `maps`, as Linux's
/// `show_smap` does: its size, what its pages hold ([`smap_usage_lines`]),
/// and its flags. No page here is huge but those a hugetlbfs VMA would have,
/// and the CPU has no protection keys, which leaves out `ProtectionKey`.
fn smap_lines(vma: &Vma, usage: Usage) -> Vec<u8> {
    let locked = if vma.flags & vm::LOCKED != 0 {
        usage.pss
    } else {
        0
    };
    let page = if vma.flags & vm::HUGETLB != 0 {
        crate::hugetlb::HUGE_PAGE >> 10
    } else {
        4
    };
    let mut out = String::new();
    for (name, value) in [
        ("Size:           ", (vma.end - vma.start) >> 10),
        ("KernelPageSize: ", page),
        ("MMUPageSize:    ", page),
    ] {
        out.push_str(&format!("{name}{value:8} kB\n"));
    }
    out.push_str(&smap_usage_lines(&usage, locked, false));
    out.push_str(&format!("THPeligible:    {:8}\n", 0));
    out.push_str("VmFlags: ");
    for bit in 0..64 {
        if vma.flags & (1 << bit) != 0
            && let Some(name) = VM_FLAG_NAMES.get(bit)
            && !name.is_empty()
        {
            out.push_str(name);
            out.push(' ');
        }
    }
    out.push('\n');
    out.into_bytes()
}
/// What `smaps` and `smaps_rollup` show of the pages `usage` counts, as
/// Linux's `__show_smap`: `Pss` counts each page for its share of the
/// entries that map it, and `Locked` is `locked`, the `Pss` of the locked
/// VMAs among them; `rollup` adds `Pss` split by what each page is. No
/// page here is huge, swapped, lazily freed or merged by KSM.
fn smap_usage_lines(usage: &Usage, locked: u64, rollup: bool) -> String {
    let kb = |pages: u64| pages * 4;
    let pss = |sum: u64| sum >> Usage::PSS_SHIFT >> 10;
    let mut fields = vec![
        ("Rss:            ", kb(usage.resident)),
        ("Pss:            ", pss(usage.pss)),
        ("Pss_Dirty:      ", pss(usage.pss_dirty)),
    ];
    if rollup {
        fields.extend([
            ("Pss_Anon:       ", pss(usage.pss_anon)),
            ("Pss_File:       ", pss(usage.pss_file)),
            ("Pss_Shmem:      ", pss(usage.pss_shmem)),
        ]);
    }
    fields.extend([
        ("Shared_Clean:   ", kb(usage.shared_clean)),
        ("Shared_Dirty:   ", kb(usage.shared_dirty)),
        ("Private_Clean:  ", kb(usage.private_clean)),
        ("Private_Dirty:  ", kb(usage.private_dirty)),
        ("Referenced:     ", kb(usage.referenced)),
        ("Anonymous:      ", kb(usage.anonymous)),
        ("KSM:            ", 0),
        ("LazyFree:       ", kb(usage.lazyfree)),
        ("AnonHugePages:  ", 0),
        ("ShmemPmdMapped: ", 0),
        ("FilePmdMapped:  ", 0),
        ("Shared_Hugetlb: ", 0),
    ]);
    let mut out = String::new();
    for (name, value) in fields {
        out.push_str(&format!("{name}{value:8} kB\n"));
    }
    // One column more for the longer name.
    out.push_str(&format!("Private_Hugetlb: {:7} kB\n", 0));
    for (name, value) in [
        ("Swap:           ", 0),
        ("SwapPss:        ", 0),
        ("Locked:         ", pss(locked)),
    ] {
        out.push_str(&format!("{name}{value:8} kB\n"));
    }
    out
}
/// `smaps_rollup` of `memory`, as Linux's `show_smaps_rollup`: one line
/// for the range from the first VMA's start to the last one's end, with no
/// flags, file or name but `[rollup]`, then what all of them hold, the
/// sums taken before `Pss` is rounded to kB ([`smap_usage_lines`]).
fn rollup_lines(memory: &MemoryView) -> Vec<u8> {
    let (mut first, mut last) = (None, 0);
    let mut total = Usage::default();
    let mut locked = 0;
    let mut next = 0;
    while let Some(vma) = memory.vma_from(next) {
        first.get_or_insert(vma.start);
        last = vma.end;
        next = vma.end;
        let usage = memory.usage(vma.start, vma.end).unwrap_or_default();
        if vma.flags & vm::LOCKED != 0 {
            locked += usage.pss;
        }
        total.resident += usage.resident;
        total.referenced += usage.referenced;
        total.shared_clean += usage.shared_clean;
        total.shared_dirty += usage.shared_dirty;
        total.private_clean += usage.private_clean;
        total.private_dirty += usage.private_dirty;
        total.anonymous += usage.anonymous;
        total.lazyfree += usage.lazyfree;
        total.pss += usage.pss;
        total.pss_dirty += usage.pss_dirty;
        total.pss_anon += usage.pss_anon;
        total.pss_file += usage.pss_file;
        total.pss_shmem += usage.pss_shmem;
    }
    let mut line = format!(
        "{:08x}-{last:08x} ---p 00000000 00:00 0 ",
        first.unwrap_or(0)
    )
    .into_bytes();
    line.resize(line.len().max(MAPS_NAME_COLUMN), b' ');
    line.extend_from_slice(b" [rollup]\n");
    line.extend_from_slice(smap_usage_lines(&total, locked, true).as_bytes());
    line
}
/// The names `smaps` gives the bits of `vm_flags`, by bit, as Linux's
/// `show_smap_vma_flags` has them on x86-64: the protection key's bits
/// have none, and one it does not know is `??`.
const VM_FLAG_NAMES: [&str; 44] = [
    "rd", "wr", "ex", "sh", "mr", "mw", "me", "ms", "gd", "um", "pf", "gu", "uw", "lo", "io", "sr",
    "rr", "dc", "de", "lf", "ac", "nr", "ht", "sf", "ar", "wf", "dd", "sd", "mm", "hg", "nh", "mg",
    "", "", "", "", "", "ss", "??", "??", "dp", "ui", "sl", "ur",
];
/// Where `maps` pads a line to before its name (Linux's width of
/// `25 + sizeof(void *) * 6 - 1`).
const MAPS_NAME_COLUMN: usize = 72;
/// Past the last VMA, as Linux's `m_start` is told by its sentinel.
const MAPS_END: u64 = u64::MAX;

/// Which of a process's files of its `oom_score_adj` an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OomFile {
    /// `oom_score`, the badness the OOM killer would find in it.
    Score,
    /// `oom_adj`, the old scale of `oom_score_adj` (-17 to 15).
    Adj,
    ScoreAdj,
}

/// Which of the files of an address space's mappings a [`Maps`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MapsKind {
    /// `maps`: a line for each VMA.
    Maps,
    /// `smaps`, which follows each line with [`smap_lines`].
    Smaps,
    /// `smaps_rollup`: all of them in one ([`rollup_lines`]).
    Rollup,
    /// `numa_maps`: a line for each VMA, or each part of one with a memory
    /// policy of its own ([`numa_line`]).
    NumaMaps,
}

/// The memory policies of a range, as `numa_maps` shows them at each read
/// ([`crate::mempolicy::Numa::shown`]): each part, in order, with its
/// policy's words.
pub(crate) type Policies = Box<dyn Fn(u64, u64) -> Vec<(u64, u64, String)> + Send + Sync>;

/// The lines of `/proc/<pid>/maps` ([`maps_file`]), one for each VMA of the
/// address space it was opened on, by the address it starts at: a read sees
/// the mappings of that moment, from the address it had reached, whatever
/// they were when it was opened. `smaps_rollup` is one record, made at its
/// first read, as Linux's `single_open` makes it.
struct Maps {
    /// None for one opened of a task with no memory left.
    memory: Option<MemoryView>,
    /// The task it was opened of.
    task: Held,
    start_stack: u64,
    kind: MapsKind,
    /// The root of whoever reads, from which file names are shown.
    root: ReaderRoot,
    /// The task's memory policies, for `numa_maps`.
    policies: Option<Policies>,
}
impl crate::seq::Records for Maps {
    /// `ESRCH` once the task was reaped, but for what is past its end;
    /// `smaps_rollup` once its memory is gone too.
    fn start(&self, next: u64) -> Result<(), Errno> {
        const ESRCH: Errno = Errno(3);
        if next == MAPS_END {
            return Ok(());
        }
        let empty = || match &self.memory {
            Some(memory) => memory.mappings().is_none(),
            None => true,
        };
        if self.task.gone() || self.kind == MapsKind::Rollup && empty() {
            return Err(ESRCH);
        }
        Ok(())
    }
    /// The lines of the VMA at `next` or after it, and where the next is
    /// looked for: from this one's end, so that one that has come in between
    /// by then is shown, but for the gate area, which is the next once none
    /// is after this one, whatever comes then.
    fn record(&self, next: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
        if next == MAPS_END {
            return Ok(None);
        }
        let Some(memory) = &self.memory else {
            return Ok(None);
        };
        if self.kind == MapsKind::Rollup {
            return Ok((next == 0).then(|| (rollup_lines(memory), MAPS_END)));
        }
        // The gate area comes after the last VMA, while there is a space
        // (`proc_get_vma`).
        let (vma, after) = match memory.vma_from(next) {
            Some(vma) => {
                let more = memory.any_from(vma.end);
                let after = if more {
                    vma.end
                } else {
                    crate::vsyscall::START
                };
                (vma, after)
            }
            None if memory.mappings().is_some() => (crate::vsyscall::vma(), MAPS_END),
            None => return Ok(None),
        };
        if let (MapsKind::NumaMaps, Some(policies)) = (self.kind, &self.policies) {
            let mut lines = Vec::new();
            // It shows nothing of the gate area, which has no `mm`
            // (`show_numa_map`).
            if after == MAPS_END {
                return Ok(Some((lines, after)));
            }
            for (start, end, policy) in policies(vma.start, vma.end) {
                let usage = memory.usage(start, end).unwrap_or_default();
                lines.extend_from_slice(&numa_line(
                    &vma,
                    start,
                    &policy,
                    self.start_stack,
                    &(self.root)(),
                    usage,
                ));
            }
            return Ok(Some((lines, after)));
        }
        let mut line = map_line(&vma, self.start_stack, &(self.root)());
        if self.kind == MapsKind::Smaps {
            let usage = memory.usage(vma.start, vma.end).unwrap_or_default();
            line.extend_from_slice(&smap_lines(&vma, usage));
        }
        Ok(Some((line, after)))
    }
}
/// The root of the thread that reads a file, as a path from the machine's
/// root, asked at each read.
pub(crate) type ReaderRoot = Box<dyn Fn() -> Vec<u8> + Send + Sync>;

/// `/proc/<pid>/maps`, `smaps` or `smaps_rollup` (`kind`) of `memory`,
/// opened with `flags`: a `seq_file` of [`Maps`], of size 0 and owned by
/// whom its inode's `owner` says when `fstat` asks. Its files are named
/// from the root `root` gives at each read, the reader's, as Linux's
/// `seq_file_path` takes `current`'s root.
pub(crate) fn maps_file(
    (memory, task): (Option<MemoryView>, Held),
    start_stack: u64,
    flags: u32,
    root: ReaderRoot,
    kind: MapsKind,
    owner: Owner,
) -> crate::seq::SeqFile {
    let maps = Maps {
        memory,
        task,
        start_stack,
        kind,
        root,
        policies: None,
    };
    crate::seq::SeqFile::of_task(Box::new(maps), flags, stat(0), owner)
}

/// `/proc/<pid>/numa_maps` of `memory`, as [`maps_file`] makes the others,
/// with the task's memory `policies`.
pub(crate) fn numa_maps_file(
    (memory, task): (Option<MemoryView>, Held),
    start_stack: u64,
    flags: u32,
    root: ReaderRoot,
    policies: Policies,
    owner: Owner,
) -> crate::seq::SeqFile {
    let maps = Maps {
        memory,
        task,
        start_stack,
        kind: MapsKind::NumaMaps,
        root,
        policies: Some(policies),
    };
    crate::seq::SeqFile::of_task(Box::new(maps), flags, stat(0), owner)
}

/// The line of `numa_maps` for the part of `vma` from `start` with memory
/// policy `policy` and pages `usage`, as Linux's `show_numa_map` writes it:
/// the start and the policy; the file (its name escaped as `seq_path`
/// escapes it), else `heap` or `stack`; and, if it has pages, how many are
/// anonymous and dirty, all of them (`mapped`) if that is neither, the most
/// entries that map one (`mapmax`) if more than 1, those counted as
/// referenced (`active`) if fewer than all, and those of node 0 (`N0`),
/// with the page size. A hugetlb VMA is ` huge`, its pages counted and
/// sized as huge pages, as `smaps` sizes them; the empty pool gives it none
/// here, so its line ends there. Nothing is swapped, in the swap cache or
/// under writeback.
fn numa_line(
    vma: &Vma,
    start: u64,
    policy: &str,
    start_stack: u64,
    root: &[u8],
    usage: Usage,
) -> Vec<u8> {
    let mut line = format!("{start:08x} {policy}").into_bytes();
    match &vma.file {
        Some(file) => {
            let seen;
            let name: &[u8] = if file.source {
                let name = file.name.as_deref().unwrap_or_default();
                seen = crate::files::seen_from(root, name);
                seen.as_deref().unwrap_or(name)
            } else {
                b"/dev/zero (deleted)"
            };
            line.extend_from_slice(b" file=");
            for &b in name {
                if matches!(b, b'\n' | b'\t' | b'=' | b' ') {
                    line.extend_from_slice(format!("\\{b:03o}").as_bytes());
                } else {
                    line.push(b);
                }
            }
        }
        None if vma.heap => line.extend_from_slice(b" heap"),
        None if vma.start <= start_stack && vma.end >= start_stack => {
            line.extend_from_slice(b" stack");
        }
        None => {}
    }
    let huge = vma.flags & vm::HUGETLB != 0;
    let (pages_per, page_kb) = if huge {
        line.extend_from_slice(b" huge");
        (
            crate::hugetlb::HUGE_PAGE / 4096,
            crate::hugetlb::HUGE_PAGE >> 10,
        )
    } else {
        (1, 4)
    };
    let usage = Usage {
        resident: usage.resident / pages_per,
        anonymous: usage.anonymous / pages_per,
        shared_dirty: usage.shared_dirty / pages_per,
        private_dirty: usage.private_dirty / pages_per,
        referenced: usage.referenced / pages_per,
        ..usage
    };
    let pages = usage.resident;
    if pages != 0 {
        let dirty = usage.shared_dirty + usage.private_dirty;
        let mut field = |name: &str, value: u64| {
            line.extend_from_slice(format!(" {name}={value}").as_bytes());
        };
        if usage.anonymous != 0 {
            field("anon", usage.anonymous);
        }
        if dirty != 0 {
            field("dirty", dirty);
        }
        if pages != usage.anonymous && pages != dirty {
            field("mapped", pages);
        }
        if usage.mapcount_max > 1 {
            field("mapmax", usage.mapcount_max);
        }
        // Linux leaves a hugetlb VMA's `active` out.
        if usage.referenced < pages && !huge {
            field("active", usage.referenced);
        }
        field("N0", pages);
        field("kernelpagesize_kB", page_kb);
    }
    line.push(b'\n');
    line
}

/// Linux's `TASK_SIZE` with 4-level page tables: where `pagemap` ends.
const PAGEMAP_END: u64 = (1 << 47) - 4096;

/// `/proc/<pid>/pagemap`, as Linux's `pagemap_read` serves it: the entry of
/// each page ([`MemoryView::pagemap`]) at 8 bytes a page, read from the
/// address space it was opened on as it is at that moment. A position and
/// a count must both be whole entries (`EINVAL`), and nothing is read once
/// the space is gone or past the end of user space.
pub(crate) struct PagemapFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    memory: MemoryView,
    /// The access mode it was opened with (`O_ACCMODE`), which `F_GETFL`
    /// shows though it has no write operation (Linux's `f_flags`).
    access: u32,
    writable: bool,
    position: Mutex<u64>,
    /// Its inode's owner, as `fstat` shows it.
    owner: Owner,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}
impl PagemapFile {
    pub(crate) fn open(memory: MemoryView, flags: u32, owner: Owner) -> Self {
        Self {
            position_lock: Mutex::default(),
            status: crate::files::StatusFlags::opened(flags),
            memory,
            access: flags & 3,
            writable: paludarium_host::fs::lets_write(flags),
            position: Mutex::new(0),
            owner,
        }
    }
    /// The address space it was opened on, which `PAGEMAP_SCAN` walks.
    pub(crate) fn memory(&self) -> &MemoryView {
        &self.memory
    }
}
impl FileHandle for PagemapFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Read
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        let count = self.read_at(*position, buf)?;
        *position += count as u64;
        Ok(count)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        // A position past `i64::MAX` is a negative one, which the VFS
        // refuses (`rw_verify_area`).
        if i64::try_from(offset).is_err() {
            return Err(Errno::EINVAL);
        }
        // Gone: `mmget_not_zero` fails before any check.
        if self.memory.pagemap(0, 0).is_none() {
            return Ok(0);
        }
        if !offset.is_multiple_of(8) || !buf.len().is_multiple_of(8) {
            return Err(Errno::EINVAL);
        }
        let start = (offset / 8).saturating_mul(4096);
        if buf.is_empty() || start >= PAGEMAP_END {
            return Ok(0);
        }
        let end = start
            .checked_add(buf.len() as u64 / 8 * 4096)
            .filter(|&end| end < PAGEMAP_END)
            .unwrap_or(PAGEMAP_END);
        let Some(entries) = self.memory.pagemap(start, (end - start) / 4096) else {
            return Ok(0);
        };
        for (slot, entry) in buf.as_chunks_mut::<8>().0.iter_mut().zip(&entries) {
            *slot = entry.to_le_bytes();
        }
        Ok(entries.len() * 8)
    }
    /// It has no write operation: EINVAL, or EBADF on a descriptor opened
    /// read-only.
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(if self.writable {
            Errno::EINVAL
        } else {
            Errno::EBADF
        })
    }
    /// As Linux's `mem_lseek`: from the start or the current position, to
    /// any position, a negative one too, never from the end.
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        *position = match whence {
            0 => offset as u64,
            1 => position.wrapping_add_signed(offset),
            _ => return Err(Errno::EINVAL),
        };
        Ok(*position)
    }
    /// Size 0 and only its owner may read it, as Linux's (0400).
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(owned(private_stat(0), &self.owner))
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.access)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// `/proc/<pid>/mem`, as Linux's `mem_rw` serves it: the bytes of the
/// address space it was opened on, at the address a position gives, read
/// and written as `ptrace` reads and writes them (`access_remote_vm` with
/// `FOLL_FORCE`, as `proc_mem_foll_force` gives by default:
/// [`MemoryView::read_forced`] and [`MemoryView::write_forced`]), a page
/// at a time. A call that moves no byte is `EIO`, one that stops later
/// gives what it moved, and once the space is gone nothing moves. Every
/// position is taken, as `FOP_UNSIGNED_OFFSET` lets it.
pub(crate) struct MemFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    memory: MemoryView,
    /// The access mode it was opened with (`O_ACCMODE`).
    access: u32,
    readable: bool,
    writable: bool,
    position: Mutex<u64>,
    /// Its inode's owner, as `fstat` shows it.
    owner: Owner,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}
impl MemFile {
    pub(crate) fn open(memory: MemoryView, flags: u32, owner: Owner) -> Self {
        Self {
            position_lock: Mutex::default(),
            status: crate::files::StatusFlags::opened(flags),
            memory,
            access: flags & 3,
            readable: paludarium_host::fs::lets_read(flags),
            writable: paludarium_host::fs::lets_write(flags),
            position: Mutex::new(0),
            owner,
        }
    }
    /// Moves `len` bytes at `addr` through `copy`, a page at most at a
    /// time, as `mem_rw`'s loop does: `None` once the space is gone.
    fn transfer(
        &self,
        addr: u64,
        len: usize,
        mut copy: impl FnMut(u64, std::ops::Range<usize>) -> Option<usize>,
    ) -> Result<usize, Errno> {
        let mut done = 0;
        while done < len {
            let this = (len - done).min(4096);
            let at = addr.wrapping_add(done as u64);
            let Some(moved) = copy(at, done..done + this) else {
                break;
            };
            if moved == 0 {
                return if done == 0 { Err(Errno::EIO) } else { Ok(done) };
            }
            done += moved;
            if moved < this {
                break;
            }
        }
        Ok(done)
    }
}
impl FileHandle for MemFile {
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        let count = self.read_at(*position, buf)?;
        *position = position.wrapping_add(count as u64);
        Ok(count)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        if !self.readable {
            return Err(Errno::EBADF);
        }
        // Gone: `mmget_not_zero` fails before anything is copied.
        if self.memory.mappings().is_none() {
            return Ok(0);
        }
        let len = buf.len();
        self.transfer(offset, len, |at, range| {
            self.memory.read_forced(at, &mut buf[range])
        })
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        let count = self.write_at(*position, buf)?;
        *position = position.wrapping_add(count as u64);
        Ok(count)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        if self.memory.mappings().is_none() {
            return Ok(0);
        }
        self.transfer(offset, buf.len(), |at, range| {
            self.memory.write_forced(at, &buf[range])
        })
    }
    /// As Linux's `mem_lseek`: from the start or the current position, to
    /// any position, never from the end.
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        *position = match whence {
            0 => offset as u64,
            1 => position.wrapping_add_signed(offset),
            _ => return Err(Errno::EINVAL),
        };
        Ok(*position)
    }
    /// Size 0 and only its owner may read or write it, as Linux's (0600).
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(owned(
            FileStat {
                mode: 0o100_600,
                ..stat(0)
            },
            &self.owner,
        ))
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.access)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// Whether `file` is one of `/proc`'s files that a read takes at an offset,
/// which have no `mmap` (`ENODEV`), as no file `/proc` generates has.
pub(crate) fn unmappable(file: &dyn FileHandle) -> bool {
    file.as_any().is_some_and(|any| {
        any.is::<PagemapFile>() || any.is::<MemFile>() || any.is::<ClearRefsFile>()
    })
}

/// The address space `clear_refs` acts on at a write: the task's then,
/// `None` once it has none (a zombie), or `ESRCH` once it is gone.
pub(crate) type CurrentMemory = Arc<dyn Fn() -> Result<Option<MemoryView>, Errno> + Send + Sync>;
/// `/proc/<pid>/clear_refs`, as Linux's `clear_refs_write` takes a write:
/// at most 12 bytes of it (`PROC_NUMBUF` less one), which is what it
/// returns, are a number as `kstrtoint` reads one, from 1 to 5 (`EINVAL`
/// otherwise); then the task, which must still be there (`ESRCH`), has
/// its address space changed if it has one. 4 (`CLEAR_REFS_SOFT_DIRTY`)
/// clears the soft-dirty bits ([`MemoryView::clear_soft_dirty`]) and 5
/// (`CLEAR_REFS_MM_HIWATER_RSS`) makes the peak of the resident pages
/// those resident now ([`MemoryView::reset_peak_resident`]); 1 to 3 clear
/// the referenced bits of all pages, of those of VMAs with no file or of
/// those with one ([`MemoryView::clear_referenced`]). It has no read
/// operation.
pub(crate) struct ClearRefsFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    memory: CurrentMemory,
    /// The access mode it was opened with (`O_ACCMODE`).
    access: u32,
    readable: bool,
    writable: bool,
    /// Its inode's owner, as `fstat` shows it.
    owner: Owner,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}
impl ClearRefsFile {
    pub(crate) fn open(memory: CurrentMemory, flags: u32, owner: Owner) -> Self {
        Self {
            position_lock: Mutex::default(),
            status: crate::files::StatusFlags::opened(flags),
            memory,
            access: flags & 3,
            readable: paludarium_host::fs::lets_read(flags),
            writable: paludarium_host::fs::lets_write(flags),
            owner,
        }
    }
    /// The same inode opened again with `flags`.
    pub(crate) fn again(&self, flags: u32) -> Self {
        Self::open(Arc::clone(&self.memory), flags, Arc::clone(&self.owner))
    }
}
/// The kernel's `isspace`, which takes the Latin-1 no-break space too.
fn kernel_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t'..=b'\r' | 0xa0)
}
/// `kstrtoint` in base 10 of `text` with its spaces stripped (`strstrip`):
/// a sign and digits; `EINVAL` for anything else, and
/// `ERANGE` for a number past an `int`.
fn clear_refs_number(text: &[u8]) -> Result<i64, Errno> {
    let end = text
        .iter()
        .rposition(|&b| !kernel_space(b))
        .map_or(0, |at| at + 1);
    let start = text[..end]
        .iter()
        .position(|&b| !kernel_space(b))
        .unwrap_or(end);
    let text = &text[start..end];
    let (negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let count = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    // `kstrtoint`'s one newline is gone with the spaces.
    if count == 0 || count != digits.len() {
        return Err(Errno::EINVAL);
    }
    // At most 12 digits, which an `i64` holds.
    let value = digits[..count]
        .iter()
        .fold(0i64, |value, &b| value * 10 + i64::from(b - b'0'));
    let value = if negative { -value } else { value };
    i32::try_from(value).map_err(|_| Errno(34))?; // ERANGE
    Ok(value)
}
impl FileHandle for ClearRefsFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Write
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(if self.readable {
            Errno::EINVAL
        } else {
            Errno::EBADF
        })
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let _ = offset;
        self.read(buf)
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        let count = buf.len().min(12);
        let text = &buf[..count];
        // The bytes are a C string in a zeroed buffer.
        let text = &text[..text.iter().position(|&b| b == 0).unwrap_or(count)];
        let kind = clear_refs_number(text)?;
        if !(1..=5).contains(&kind) {
            return Err(Errno::EINVAL);
        }
        if let Some(memory) = (self.memory)()? {
            match kind {
                1 => {
                    memory.clear_referenced(Referenced::All);
                }
                2 => {
                    memory.clear_referenced(Referenced::Anonymous);
                }
                3 => {
                    memory.clear_referenced(Referenced::File);
                }
                4 => {
                    memory.clear_soft_dirty();
                }
                5 => {
                    memory.reset_peak_resident();
                }
                _ => {}
            }
        }
        Ok(count)
    }
    fn write_at(&self, _: u64, buf: &[u8]) -> Result<usize, Errno> {
        self.write(buf)
    }
    /// Linux's `noop_llseek`: the position stays 0.
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Ok(0)
    }
    /// Size 0, and only its owner may write it, as Linux's (0200).
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(owned(write_only_stat(), &self.owner))
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.access)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// What makes a file's text when it is read ([`single_file`]).
pub(crate) type Text = Arc<dyn Fn() -> Result<Vec<u8>, Errno> + Send + Sync>;
/// The one record of a [`single_file`].
struct Single(Text);
impl crate::seq::Records for Single {
    fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
        if index > 0 {
            return Ok(None);
        }
        (self.0)().map(|text| Some((text, 1)))
    }
}
/// A file whose text `text` makes when it is first read, and again after a
/// seek to another place, as Linux's `seq_file` of one record
/// (`single_open`) makes it then, with what its checks say at that moment:
/// `io`, `personality`, `wchan` and `syscall`, of size 0 and with the mode
/// of `stat`.
pub(crate) fn single_file(
    text: Text,
    flags: u32,
    stat: FileStat,
    owner: Owner,
) -> crate::seq::SeqFile {
    crate::seq::SeqFile::of_task(Box::new(Single(text)), flags, stat, owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use paludarium_mmu::{AddressSpace, MappingKind};
    use paludarium_types::GuestAddr;

    fn read_all(file: &crate::seq::SeqFile, piece: usize) -> Vec<u8> {
        let mut all = Vec::new();
        let mut buf = vec![0; piece];
        loop {
            let count = file.read(&mut buf).unwrap();
            if count == 0 {
                return all;
            }
            all.extend_from_slice(&buf[..count]);
        }
    }

    #[test]
    fn links_out_of_proc_and_places_no_mount_goes_on_are_told_by_their_names() {
        for task in ["self", "thread-self", "7", "7/task/8", "self/task/8"] {
            for (name, out, refused) in [
                ("exe", true, false),
                ("cwd", true, false),
                ("root", true, false),
                ("fd/3", true, true),
                ("fdinfo/3", false, true),
                ("map_files/1-2", true, true),
                ("ns/mnt", true, false),
                ("net/dev", false, true),
                ("net", false, false),
                ("fd", false, false),
                ("comm", false, false),
            ] {
                let path = format!("/proc/{task}/{name}");
                assert_eq!(leads_out(path.as_bytes()), out, "{path}");
                assert_eq!(takes_no_mount(path.as_bytes()), refused, "{path}");
            }
        }
        // `/proc/net` itself is a link to a directory that takes one.
        assert!(!takes_no_mount(b"/proc/net"));
        assert!(takes_no_mount(b"/proc/net/dev"));
        assert!(!leads_out(b"/proc/sys/kernel/root"));
    }

    #[test]
    fn maps_lines_read_as_linux_writes_them() {
        let mut mem = AddressSpace::new();
        let at = |a: u64| Some(GuestAddr(a));
        mem.map(at(0x1000), 0x1000, Prot::READ, MappingKind::ElfSegment)
            .unwrap();
        mem.map(at(0x5000), 0x2000, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        mem.map(at(0x7fff0000), 0x1000, Prot::READ_WRITE, MappingKind::Stack)
            .unwrap();
        let file = maps_file(
            (Some(mem.view()), Held::of_none()),
            0x7fff0800,
            0,
            Box::new(|| b"/".to_vec()),
            MapsKind::Maps,
            Owner::default(),
        );
        assert_eq!(
            String::from_utf8(read_all(&file, 4096)).unwrap(),
            format!(
                "00001000-00002000 r--p 00000000 00:00 0 \n\
                 00005000-00007000 rw-p 00000000 00:00 0 \n\
                 7fff0000-7fff1000 rw-p 00000000 00:00 0 {}[stack]\n\
                 ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 {}[vsyscall]\n",
                " ".repeat(MAPS_NAME_COLUMN - 40 + 1),
                " ".repeat(MAPS_NAME_COLUMN - 56 + 1)
            )
        );
    }

    /// The entries `file` gives from the page at `addr`, `count` of them.
    fn pagemap_entries(file: &PagemapFile, addr: u64, count: usize) -> Vec<u64> {
        let mut buf = vec![0; count * 8];
        let n = file.read_at(addr / 4096 * 8, &mut buf).unwrap();
        buf[..n]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| u64::from_le_bytes(*b))
            .collect()
    }

    #[test]
    fn mem_reads_and_writes_as_ptrace_does_and_is_eio_where_nothing_moves() {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x10000)),
            0x2000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.map(
            Some(GuestAddr(0x12000)),
            0x1000,
            Prot::READ,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.write(GuestAddr(0x10ffc), b"abcdefgh").unwrap();
        let file = MemFile::open(mem.view(), 2, Arc::default());
        // Across a page boundary, from any position.
        let mut buf = [0u8; 8];
        assert_eq!(file.read_at(0x10ffc, &mut buf), Ok(8));
        assert_eq!(&buf, b"abcdefgh");
        // A read-only page is written, as FOLL_FORCE writes it.
        assert_eq!(file.write_at(0x12000, b"forced"), Ok(6));
        let mut forced = [0u8; 6];
        mem.read(GuestAddr(0x12000), &mut forced).unwrap();
        assert_eq!(&forced, b"forced");
        // A read that runs off the mapped pages gives what it moved; one
        // that moves nothing is EIO.
        let mut long = [0u8; 0x2000];
        assert_eq!(file.read_at(0x12000, &mut long), Ok(0x1000));
        assert_eq!(file.read_at(0x20000, &mut buf), Err(Errno::EIO));
        assert_eq!(file.write_at(u64::MAX - 3, b"x"), Err(Errno::EIO));
        // The position is the address; no seek from the end.
        assert_eq!(file.seek(0x10ffc, 0), Ok(0x10ffc));
        assert_eq!(file.read(&mut buf[..4]), Ok(4));
        assert_eq!(file.seek(0, 1), Ok(0x11000));
        assert_eq!(file.seek(0, 2), Err(Errno::EINVAL));
        // Read-only and write-only descriptors.
        let reader = MemFile::open(mem.view(), 0, Arc::default());
        assert_eq!(reader.write_at(0x10000, b"x"), Err(Errno::EBADF));
        let writer = MemFile::open(mem.view(), 1, Arc::default());
        assert_eq!(writer.read_at(0x10000, &mut buf), Err(Errno::EBADF));
        assert_eq!(file.stat().map(|s| s.mode), Ok(0o100_600));
        // Once the space is gone, nothing moves.
        drop(mem);
        assert_eq!(reader.read_at(0x10000, &mut buf), Ok(0));
    }

    #[test]
    fn pagemap_says_what_each_page_table_entry_holds() {
        use paludarium_mmu::pagemap::{EXCLUSIVE, GUARD_REGION, PRESENT, SOFT_DIRTY, SWAP};
        let mut mem = AddressSpace::new();
        let at = mem
            .map(
                Some(GuestAddr(0x10000)),
                0x5000,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let mut byte = [0];
        mem.read(GuestAddr(0x11000), &mut byte).unwrap();
        mem.write(GuestAddr(0x12000), b"x").unwrap();
        mem.guard(GuestAddr(0x13000), 0x14000, true).unwrap();
        let file = PagemapFile::open(mem.view(), 0, Arc::default());
        assert_eq!(
            pagemap_entries(&file, at.0 - 0x1000, 7),
            [
                0,
                SOFT_DIRTY,
                SOFT_DIRTY | PRESENT,
                SOFT_DIRTY | PRESENT | EXCLUSIVE,
                SOFT_DIRTY | SWAP | GUARD_REGION,
                SOFT_DIRTY,
                0,
            ]
        );
        // `fork` shares the written page until either writes it.
        let child = mem.fork().unwrap();
        assert_eq!(pagemap_entries(&file, 0x12000, 1), [SOFT_DIRTY | PRESENT]);
        let theirs = PagemapFile::open(child.view(), 0, Arc::default());
        assert_eq!(pagemap_entries(&theirs, 0x12000, 1), [SOFT_DIRTY | PRESENT]);
        child.write(GuestAddr(0x12000), b"y").unwrap();
        assert_eq!(
            pagemap_entries(&theirs, 0x12000, 1),
            [SOFT_DIRTY | PRESENT | EXCLUSIVE]
        );
    }

    #[test]
    fn meminfo_counts_a_page_two_spaces_share_once() {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x10000)),
            0x5000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.write(GuestAddr(0x10000), b"x").unwrap();
        mem.write(GuestAddr(0x11000), b"x").unwrap();
        // A page only read is the zero page, which counts nowhere.
        mem.read(GuestAddr(0x12000), &mut [0]).unwrap();
        let child = mem.fork().unwrap();
        let spaces = [mem.view(), child.view()];
        let shared = memory_in_use(&spaces, 3, committed_pages(&spaces));
        assert_eq!(
            shared,
            MemoryInUse {
                anonymous: 8,
                kernel_stacks: 48,
                committed: 40,
                ..MemoryInUse::default()
            }
        );
        // Once the child writes one, each has a page of its own.
        child.write(GuestAddr(0x10000), b"y").unwrap();
        let apart = memory_in_use(&spaces, 3, 0);
        assert_eq!(apart.anonymous, 12);
        // A locked range counts its pages whole, the one it shares too.
        child
            .lock(
                GuestAddr(0x10000),
                0x12000,
                Some(paludarium_mmu::Lock::OnFault),
            )
            .unwrap();
        let locked = memory_in_use(&spaces, 3, committed_pages(&spaces));
        assert_eq!((locked.locked, locked.committed), (8, 40));
        // No space and no task hold nothing.
        assert_eq!(
            memory_in_use(&[], 0, committed_pages(&[])),
            MemoryInUse::default()
        );
    }

    #[test]
    fn clear_refs_cleans_every_page_until_its_next_write() {
        use paludarium_mmu::pagemap::{EXCLUSIVE, PRESENT, SOFT_DIRTY};
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x10000)),
            0x4000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        let mut byte = [0];
        mem.read(GuestAddr(0x10000), &mut byte).unwrap();
        mem.write(GuestAddr(0x11000), b"x").unwrap();
        mem.write(GuestAddr(0x12000), b"x").unwrap();
        let view = mem.view();
        let current: CurrentMemory = Arc::new(move || Ok(Some(view.clone())));
        let clear = ClearRefsFile::open(current, 1, Arc::default());
        let file = PagemapFile::open(mem.view(), 0, Arc::default());
        assert_eq!(clear.write(b"4\n"), Ok(2));
        let written = PRESENT | EXCLUSIVE;
        assert_eq!(
            pagemap_entries(&file, 0x10000, 4),
            [PRESENT, written, written, 0]
        );
        // The next write sets it again, the one this thread's TLB held the
        // page for too.
        mem.write(GuestAddr(0x12000), b"y").unwrap();
        mem.write(GuestAddr(0x10000), b"y").unwrap();
        let dirty = SOFT_DIRTY | written;
        assert_eq!(
            pagemap_entries(&file, 0x10000, 4),
            [dirty, written, dirty, 0]
        );
        // A new mapping merges with it: the VMA is soft-dirty, and stays so
        // when the new part goes again.
        mem.map(
            Some(GuestAddr(0x14000)),
            0x1000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.mapped(GuestAddr(0x14000), 0x15000);
        mem.unmap(GuestAddr(0x14000), 0x1000).unwrap();
        assert_eq!(
            pagemap_entries(&file, 0x11000, 3),
            [dirty, dirty, SOFT_DIRTY]
        );
        // Each page `fork` copies keeps its bit.
        assert_eq!(clear.write(b"4"), Ok(1));
        mem.write(GuestAddr(0x11000), b"z").unwrap();
        let child = mem.fork().unwrap();
        let theirs = PagemapFile::open(child.view(), 0, Arc::default());
        assert_eq!(
            pagemap_entries(&theirs, 0x10000, 3)
                .iter()
                .map(|e| e & SOFT_DIRTY)
                .collect::<Vec<_>>(),
            [0, SOFT_DIRTY, 0]
        );
    }

    #[test]
    fn clear_refs_1_to_3_make_smaps_show_no_page_as_referenced_until_its_next_access() {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x10000)),
            0x2000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.write(GuestAddr(0x10000), b"x").unwrap();
        mem.write(GuestAddr(0x11000), b"x").unwrap();
        let referenced = || {
            let text = String::from_utf8(rollup_lines(&mem.view())).unwrap();
            let line = text.lines().find(|l| l.starts_with("Referenced:")).unwrap();
            line.split_whitespace().nth(1).unwrap().to_owned()
        };
        let view = mem.view();
        let current: CurrentMemory = Arc::new(move || Ok(Some(view.clone())));
        let clear = ClearRefsFile::open(current, 1, Arc::default());
        assert_eq!(referenced(), "8");
        // Those of VMAs with a file only.
        assert_eq!(clear.write(b"3"), Ok(1));
        assert_eq!(referenced(), "8");
        for kind in [b"1", b"2"] {
            assert_eq!(clear.write(kind), Ok(1));
            assert_eq!(referenced(), "0");
            mem.read(GuestAddr(0x10000), &mut [0]).unwrap();
            assert_eq!(referenced(), "4");
        }
    }

    #[test]
    fn clear_refs_takes_a_number_as_kstrtoint_reads_one() {
        let mem = AddressSpace::new();
        let view = mem.view();
        let current: CurrentMemory = Arc::new(move || Ok(Some(view.clone())));
        let clear = ClearRefsFile::open(current, 1, Arc::default());
        assert_eq!(clear.write(b" +4 \n"), Ok(5));
        assert_eq!(clear.write(b"\xa05\0junk"), Ok(7));
        assert_eq!(clear.write(b"1           and more"), Ok(12));
        for bad in [&b""[..], b"0", b"6", b"-1", b"4x", b"0x4", b"--4", b" "] {
            assert_eq!(clear.write(bad), Err(Errno::EINVAL), "{bad:?}");
        }
        assert_eq!(clear.write(b"99999999999"), Err(Errno(34)));
        assert_eq!(clear.write(b"-2147483649"), Err(Errno(34)));
        assert_eq!(clear.write(b"-2147483648"), Err(Errno::EINVAL));
        let mut buf = [0; 4];
        assert_eq!(clear.read(&mut buf), Err(Errno::EBADF));
        // The number is read before the task is looked for.
        let gone: CurrentMemory = Arc::new(|| Err(Errno(3)));
        let gone = ClearRefsFile::open(gone, 2, Arc::default());
        assert_eq!(gone.write(b"7"), Err(Errno::EINVAL));
        assert_eq!(gone.write(b"4"), Err(Errno(3)));
        assert_eq!(gone.read(&mut buf), Err(Errno::EINVAL));
        assert_eq!(gone.stat().map(|s| s.mode), Ok(0o100_200));
        let read_only = ClearRefsFile::open(Arc::new(|| Ok(None)), 0, Arc::default());
        assert_eq!(read_only.write(b"4"), Err(Errno::EBADF));
    }

    #[test]
    fn pagemap_reads_whole_entries_up_to_the_end_of_user_space() {
        let mem = AddressSpace::new();
        let file = PagemapFile::open(mem.view(), 0, Arc::default());
        let mut buf = [0xffu8; 16];
        assert_eq!(file.read_at(4, &mut buf[..8]), Err(Errno::EINVAL));
        assert_eq!(file.read_at(8, &mut buf[..12]), Err(Errno::EINVAL));
        assert_eq!(file.read_at(8, &mut buf[..0]), Ok(0));
        assert_eq!(file.read_at(8, &mut buf), Ok(16));
        assert_eq!(buf, [0; 16]);
        // The last page of user space, and nothing after it.
        let last = (PAGEMAP_END / 4096 - 1) * 8;
        assert_eq!(file.read_at(last, &mut buf), Ok(8));
        assert_eq!(file.read_at(last + 8, &mut buf), Ok(0));
        assert_eq!(file.read_at(u64::MAX / 16 * 8, &mut buf), Ok(0));
        // A negative position is taken, and is no position to read from.
        assert_eq!(file.seek(-8, 0), Ok((-8i64) as u64));
        assert_eq!(file.read(&mut buf), Err(Errno::EINVAL));
        assert_eq!(file.seek(16, 1), Ok(8));
        assert_eq!(file.read(&mut buf), Ok(16));
        assert_eq!(file.seek(0, 1), Ok(24));
        assert_eq!(file.seek(0, 2), Err(Errno::EINVAL));
        // Nothing once the space is gone.
        drop(mem);
        assert_eq!(file.read_at(4, &mut buf), Ok(0));
    }

    #[test]
    fn numa_maps_shows_each_part_s_policy_and_its_pages() {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x5000)),
            0x3000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.map(
            Some(GuestAddr(0x7fff0000)),
            0x1000,
            Prot::READ_WRITE,
            MappingKind::Stack,
        )
        .unwrap();
        // Two pages written, and the middle one only read (the zero page).
        let mut byte = [0];
        mem.write(GuestAddr(0x5000), b"x").unwrap();
        mem.read(GuestAddr(0x6000), &mut byte).unwrap();
        mem.write(GuestAddr(0x7000), b"x").unwrap();
        // The last page has a policy of its own, which cuts the line.
        let file = numa_maps_file(
            (Some(mem.view()), Held::of_none()),
            0x7fff0800,
            0,
            Box::new(|| b"/".to_vec()),
            Box::new(|start, end| {
                if start == 0x5000 {
                    vec![
                        (start, 0x7000, "default".into()),
                        (0x7000, end, "bind:0".into()),
                    ]
                } else {
                    vec![(start, end, "default".into())]
                }
            }),
            Owner::default(),
        );
        let text = String::from_utf8(read_all(&file, 4096)).unwrap();
        // Written pages are anonymous and dirty; the stack has none yet.
        // Every written page counts as referenced, so `active` is not
        // there; no `[vsyscall]` line.
        assert_eq!(
            text,
            "00005000 default anon=1 dirty=1 N0=1 kernelpagesize_kB=4\n\
             00007000 bind:0 anon=1 dirty=1 N0=1 kernelpagesize_kB=4\n\
             7fff0000 default stack\n"
        );
    }

    #[test]
    fn smaps_follows_each_line_with_what_the_vma_holds() {
        let mut mem = AddressSpace::new();
        let at = mem
            .map(
                Some(GuestAddr(0x5000)),
                0x3000,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        mem.map(
            Some(GuestAddr(0x7fff0000)),
            0x1000,
            Prot::READ_WRITE,
            MappingKind::Stack,
        )
        .unwrap();
        // A read shows the zero page, which is not counted; writes are.
        let mut byte = [0];
        mem.read(at, &mut byte).unwrap();
        mem.write(GuestAddr(0x6000), b"x").unwrap();
        mem.write(GuestAddr(0x7000), b"x").unwrap();
        mem.lock(
            GuestAddr(0x7000),
            0x8000,
            Some(paludarium_mmu::Lock::OnFault),
        )
        .unwrap();
        let file = maps_file(
            (Some(mem.view()), Held::of_none()),
            0x7fff0800,
            0,
            Box::new(|| b"/".to_vec()),
            MapsKind::Smaps,
            Owner::default(),
        );
        let text = String::from_utf8(read_all(&file, 4096)).unwrap();
        let blocks: Vec<&str> = text.split_inclusive("VmFlags:").collect();
        assert!(
            text.starts_with(
                "00005000-00007000 rw-p 00000000 00:00 0 \n\
                 Size:                  8 kB\n\
                 KernelPageSize:        4 kB\n\
                 MMUPageSize:           4 kB\n\
                 Rss:                   4 kB\n\
                 Pss:                   4 kB\n\
                 Pss_Dirty:             4 kB\n\
                 Shared_Clean:          0 kB\n\
                 Shared_Dirty:          0 kB\n\
                 Private_Clean:         0 kB\n\
                 Private_Dirty:         4 kB\n\
                 Referenced:            4 kB\n\
                 Anonymous:             4 kB\n\
                 KSM:                   0 kB\n\
                 LazyFree:              0 kB\n\
                 AnonHugePages:         0 kB\n\
                 ShmemPmdMapped:        0 kB\n\
                 FilePmdMapped:         0 kB\n\
                 Shared_Hugetlb:        0 kB\n\
                 Private_Hugetlb:       0 kB\n\
                 Swap:                  0 kB\n\
                 SwapPss:               0 kB\n\
                 Locked:                0 kB\n\
                 THPeligible:           0\n\
                 VmFlags: rd wr mr mw me ac sd \n"
            ),
            "{text}"
        );
        assert_eq!(blocks.len(), 5, "{text}");
        // The locked page is a VMA of its own, and all of it is locked.
        assert!(text.contains("00007000-00008000 rw-p"), "{text}");
        assert!(
            blocks[1].contains("Locked:                4 kB\n"),
            "{text}"
        );
        assert!(
            text.contains("VmFlags: rd wr mr mw me lo lf ac sd \n"),
            "{text}"
        );
        // The initial stack is not soft-dirty.
        assert!(text.contains("VmFlags: rd wr mr mw me gd ac \n"), "{text}");
        // The gate area, of no pages, comes last.
        assert!(blocks[3].contains("[vsyscall]\nSize:                  4 kB\n"));
        assert!(blocks[3].contains("Rss:                   0 kB\n"));
        assert!(text.ends_with("VmFlags: ex \n"), "{text}");
    }

    #[test]
    fn smaps_rollup_sums_every_vma_under_one_line() {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(0x5000)),
            0x3000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.map(
            Some(GuestAddr(0x7fff0000)),
            0x1000,
            Prot::READ_WRITE,
            MappingKind::Stack,
        )
        .unwrap();
        mem.write(GuestAddr(0x6000), b"x").unwrap();
        mem.write(GuestAddr(0x7000), b"x").unwrap();
        mem.lock(
            GuestAddr(0x7000),
            0x8000,
            Some(paludarium_mmu::Lock::OnFault),
        )
        .unwrap();
        let rollup = |mem: &AddressSpace| {
            let file = maps_file(
                (Some(mem.view()), Held::of_none()),
                0x7fff0800,
                0,
                Box::new(|| b"/".to_vec()),
                MapsKind::Rollup,
                Owner::default(),
            );
            String::from_utf8(read_all(&file, 4096)).unwrap()
        };
        // From the first VMA's start to the last one's end; the locked page
        // is a VMA of its own.
        let header = format!(
            "{:<72} [rollup]\n",
            "00005000-7fff1000 ---p 00000000 00:00 0 "
        );
        let text = rollup(&mem);
        assert_eq!(
            text,
            header
                + "Rss:                   8 kB\n\
                   Pss:                   8 kB\n\
                   Pss_Dirty:             8 kB\n\
                   Pss_Anon:              8 kB\n\
                   Pss_File:              0 kB\n\
                   Pss_Shmem:             0 kB\n\
                   Shared_Clean:          0 kB\n\
                   Shared_Dirty:          0 kB\n\
                   Private_Clean:         0 kB\n\
                   Private_Dirty:         8 kB\n\
                   Referenced:            8 kB\n\
                   Anonymous:             8 kB\n\
                   KSM:                   0 kB\n\
                   LazyFree:              0 kB\n\
                   AnonHugePages:         0 kB\n\
                   ShmemPmdMapped:        0 kB\n\
                   FilePmdMapped:         0 kB\n\
                   Shared_Hugetlb:        0 kB\n\
                   Private_Hugetlb:       0 kB\n\
                   Swap:                  0 kB\n\
                   SwapPss:               0 kB\n\
                   Locked:                4 kB\n"
        );
        // An address space with nothing mapped has the range 0-0.
        let empty = rollup(&AddressSpace::new());
        assert!(
            empty.starts_with("00000000-00000000 ---p 00000000 00:00 0 "),
            "{empty}"
        );
    }

    #[test]
    fn maps_shows_the_break_as_the_heap_once_it_has_grown() {
        let mut mem = AddressSpace::new();
        mem.set_initial_break(GuestAddr(0x10000));
        let view = mem.view();
        assert_eq!(view.vma_from(0), None);
        mem.set_break(GuestAddr(0x11000));
        let vma = view.vma_from(0).unwrap();
        assert!(vma.heap);
        assert!(map_line(&vma, 0, b"/").ends_with(b" [heap]\n"));
    }

    #[test]
    fn maps_escapes_only_a_newline_in_a_name() {
        let vma = Vma {
            start: 0x1000,
            end: 0x2000,
            prot: Prot::READ,
            shared: false,
            offset: 0x3000,
            file: Some(paludarium_mmu::MappedFile {
                name: Some(b"/a b\\c\nd".to_vec()),
                source: true,
                offset: 0x3000,
            }),
            identity: (0x0812, 9),
            heap: false,
            flags: 0,
            anon_name: None,
        };
        let line = map_line(&vma, 0, b"/");
        let text = std::str::from_utf8(&line).unwrap();
        assert!(text.starts_with("00001000-00002000 r--p 00003000 08:12 9 "));
        assert_eq!(text.find('/'), Some(MAPS_NAME_COLUMN + 1));
        assert!(text.ends_with("/a b\\c\\012d\n"));
        // A device past 32 bits, as glibc's `makedev(0x189a, 0x234567bc)`
        // encodes it, splits as its `major` and `minor` do.
        let wide = Vma {
            identity: (0x1234_5678_9abc, 9),
            ..vma.clone()
        };
        let line = String::from_utf8(map_line(&wide, 0, b"/")).unwrap();
        assert!(line.starts_with("00001000-00002000 r--p 00003000 189a:234567bc 9 "));
        // Under a root, from there; elsewhere, from the machine's root.
        assert!(map_line(&vma, 0, b"/a b").ends_with(b" /a b\\c\\012d\n"));
        let mut inside = vma.clone();
        inside.file.as_mut().unwrap().name = Some(b"/jail/lib/x".to_vec());
        assert!(map_line(&inside, 0, b"/jail").ends_with(b" /lib/x\n"));
        assert!(map_line(&inside, 0, b"/jai").ends_with(b" /jail/lib/x\n"));
    }

    #[test]
    fn maps_names_shared_anonymous_memory_as_linux_does() {
        let mem = AddressSpace::new();
        let at = mem
            .map_shared(None, 0x1000, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        mem.mark_shared(at, 0x1000).unwrap();
        let vma = mem.view().vma_from(0).unwrap();
        let line = String::from_utf8(map_line(&vma, 0, b"/")).unwrap();
        assert!(line.contains(" rw-s 00000000 00:01 "), "{line}");
        assert!(line.ends_with(" /dev/zero (deleted)\n"), "{line}");
        assert_ne!(vma.identity.1, 0);
    }

    #[test]
    fn maps_is_generated_as_it_is_read() {
        let mem = AddressSpace::new();
        let map = |at: u64| {
            mem.map_shared(
                Some(GuestAddr(at)),
                0x1000,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        };
        map(0x10000);
        map(0x30000);
        let file = maps_file(
            (Some(mem.view()), Held::of_none()),
            0,
            0,
            Box::new(|| b"/".to_vec()),
            MapsKind::Maps,
            Owner::default(),
        );
        let mut buf = [0; 10];
        assert_eq!(file.read(&mut buf).unwrap(), 10);
        // The reader goes on from the end of the VMA it was in, as Linux's
        // does: one made after that is seen, before the next one was too.
        map(0x20000);
        map(0x40000);
        let lines = String::from_utf8(read_all(&file, 7)).unwrap();
        let starts: Vec<&str> = lines.lines().map(|line| &line[..8]).collect();
        let rest = ["00020000", "00030000", "00040000", "ffffffff"];
        assert_eq!(starts[1..], rest, "{lines}");
        // Going back reads them all.
        assert_eq!(file.seek(0, 0).unwrap(), 0);
        let all = read_all(&file, 4096);
        assert_eq!(String::from_utf8_lossy(&all).lines().count(), 5);
        assert_eq!(&all[..10], &buf);
    }

    #[test]
    fn maps_reads_whole_lines_up_to_a_page_and_seeks_within_them() {
        let mem = AddressSpace::new();
        for i in 0..200u64 {
            mem.map_shared(
                Some(GuestAddr(0x100000 + i * 0x2000)),
                0x1000,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        }
        let file = maps_file(
            (Some(mem.view()), Held::of_none()),
            0,
            0,
            Box::new(|| b"/".to_vec()),
            MapsKind::Maps,
            Owner::default(),
        );
        let whole = read_all(&file, 1 << 16);
        // And the gate area's line.
        assert_eq!(whole.len(), 200 * 41 + MAPS_NAME_COLUMN + 12);
        file.seek(0, 0).unwrap();
        let mut big = vec![0; 1 << 16];
        let first = file.read(&mut big).unwrap();
        assert!((4096 - 41..4096).contains(&first), "{first}");
        assert_eq!(big[first - 1], b'\n');
        // Going forward lands within a line, and past the end reads nothing.
        assert_eq!(file.seek(45, 0).unwrap(), 45);
        assert_eq!(read_all(&file, 100), &whole[45..]);
        assert_eq!(file.seek(-5, 1).unwrap(), whole.len() as u64 - 5);
        assert_eq!(read_all(&file, 100), &whole[whole.len() - 5..]);
        assert_eq!(file.seek(1 << 20, 0).unwrap(), 1 << 20);
        assert_eq!(file.read(&mut big).unwrap(), 0);
        assert_eq!(file.seek(0, 2), Err(Errno::EINVAL));
        assert_eq!(file.seek(-1, 0), Err(Errno::EINVAL));
        assert_eq!(file.stat().unwrap().size, 0);
        assert_eq!(file.write(b"x"), Err(Errno::EBADF));
        assert_eq!(
            maps_file(
                (Some(mem.view()), Held::of_none()),
                0,
                2,
                Box::new(|| b"/".to_vec()),
                MapsKind::Maps,
                Owner::default()
            )
            .write(b"x"),
            Err(Errno::EINVAL)
        );
    }

    /// What a read shows after one that ended with a VMA is looked for from
    /// that one's end, but for the gate area, once no VMA was left.
    #[test]
    fn maps_read_in_pieces_show_what_has_come_in_between() {
        type Change = fn(&mut AddressSpace);
        fn add(mem: &mut AddressSpace, at: u64, pages: u64, prot: Prot) {
            let at = Some(GuestAddr(at));
            mem.map(at, pages * 0x1000, prot, MappingKind::Anonymous)
                .unwrap();
        }
        // The VMAs are at 0x5000 to 0x7000, 0xa000 and 0x10000: how many
        // were read, what changes and where those of the rest start.
        let rows: [(usize, Change, &[u64]); 10] = [
            (1, |_| (), &[0xa000, 0x1_0000]),
            (
                1,
                |m| add(m, 0x7000, 1, Prot::NONE),
                &[0x7000, 0xa000, 0x1_0000],
            ),
            (
                1,
                |m| add(m, 0x8000, 1, Prot::NONE),
                &[0x8000, 0xa000, 0x1_0000],
            ),
            // The one it ended with again, as it is longer now.
            (
                1,
                |m| add(m, 0x7000, 1, Prot::READ),
                &[0x5000, 0xa000, 0x1_0000],
            ),
            (1, |m| add(m, 0x9000, 1, Prot::READ), &[0x9000, 0x1_0000]),
            (1, |m| add(m, 0x4000, 1, Prot::NONE), &[0xa000, 0x1_0000]),
            (
                1,
                |m| m.unmap(GuestAddr(0xa000), 0x1000).unwrap(),
                &[0x1_0000],
            ),
            (2, |m| add(m, 0x8000, 1, Prot::NONE), &[0x1_0000]),
            (
                2,
                |m| add(m, 0x2_0000, 1, Prot::READ),
                &[0x1_0000, 0x2_0000],
            ),
            // The gate area was the next.
            (3, |m| add(m, 0x2_0000, 1, Prot::READ), &[]),
        ];
        let starts = |text: &[u8]| -> Vec<u64> {
            let lines = std::str::from_utf8(text).unwrap().lines();
            lines
                .filter_map(|line| line.split([' ', '-']).next())
                .filter(|word| word.len() >= 8)
                .filter_map(|word| u64::from_str_radix(word, 16).ok())
                .filter(|&start| start != crate::vsyscall::START)
                .collect()
        };
        for kind in [MapsKind::Maps, MapsKind::Smaps, MapsKind::NumaMaps] {
            for (row, (read, change, rest)) in rows.into_iter().enumerate() {
                let mut mem = AddressSpace::new();
                add(&mut mem, 0x5000, 2, Prot::READ);
                add(&mut mem, 0xa000, 1, Prot::READ);
                add(&mut mem, 0x1_0000, 1, Prot::READ);
                let of = (Some(mem.view()), Held::of_none());
                let root: ReaderRoot = Box::new(|| b"/".to_vec());
                let file = if kind == MapsKind::NumaMaps {
                    let policies: Policies =
                        Box::new(|start, end| vec![(start, end, "default".into())]);
                    numa_maps_file(of, 0, 0, root, policies, Owner::default())
                } else {
                    maps_file(of, 0, 0, root, kind, Owner::default())
                };
                // Those of each VMA in one read, which makes no more then.
                let whole = read_all(&file, 1 << 16);
                file.seek(0, 0).unwrap();
                let mut ends = (1..=whole.len()).filter(|&end| {
                    end == whole.len()
                        || whole[end - 1] == b'\n' && {
                            let line = whole[end..].split(|&b| b == b'\n').next();
                            line.is_some_and(|line| {
                                !starts(line).is_empty() || line.starts_with(b"ffffffff")
                            })
                        }
                });
                let mut from = 0;
                for _ in 0..read {
                    let end = ends.next().unwrap();
                    let mut lines = vec![0; end - from];
                    assert_eq!(file.read(&mut lines), Ok(end - from));
                    assert_eq!(lines, whole[from..end]);
                    from = end;
                }
                change(&mut mem);
                let left = read_all(&file, 1 << 16);
                assert_eq!(starts(&left), rest, "{kind:?}, row {row}");
            }
        }
    }

    #[test]
    fn maps_reads_nothing_once_its_space_is_gone() {
        let mem = AddressSpace::new();
        mem.map_shared(None, 0x1000, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        let file = maps_file(
            (Some(mem.view()), Held::of_none()),
            0,
            0,
            Box::new(|| b"/".to_vec()),
            MapsKind::Maps,
            Owner::default(),
        );
        drop(mem);
        assert_eq!(file.read(&mut [0; 16]).unwrap(), 0);
    }

    #[test]
    fn own_entries_are_this_process_only() {
        assert_eq!(own_entry(b"/proc/self", 7), Some(OwnEntry::Directory));
        assert_eq!(own_entry(b"/proc/7/", 7), Some(OwnEntry::Directory));
        assert_eq!(own_entry(b"/proc/self/status", 7), Some(OwnEntry::Status));
        assert_eq!(own_entry(b"/proc/7/status", 7), Some(OwnEntry::Status));
        assert_eq!(own_entry(b"/proc/self/maps", 7), Some(OwnEntry::Maps));
        assert_eq!(own_entry(b"/proc/7/maps", 7), Some(OwnEntry::Maps));
        assert_eq!(own_entry(b"/proc/8/maps", 7), None);
        assert_eq!(own_entry(b"/proc/8/status", 7), None);
        assert_eq!(own_entry(b"/proc/self/statm", 7), None);
        assert_eq!(own_entry(b"/proc/selfish", 7), None);
    }
    #[test]
    fn dentries_name_a_file_of_a_process_or_thread() {
        let at = |path: &[u8]| dentry(path, 7, 9);
        assert_eq!(
            at(b"/proc/self/status"),
            Some((7, None, b"status".to_vec()))
        );
        assert_eq!(at(b"/proc/7/status"), at(b"/proc/self/status"));
        assert_eq!(
            at(b"/proc/thread-self/comm"),
            Some((7, Some(9), b"comm".to_vec()))
        );
        assert_eq!(at(b"/proc/7/task/9/comm"), at(b"/proc/thread-self/comm"));
        assert_eq!(at(b"/proc/8/fd/3"), Some((8, None, b"fd/3".to_vec())));
        assert_eq!(at(b"/proc/8/"), Some((8, None, Vec::new())));
        assert_eq!(at(b"/proc/loadavg"), None);
        assert_eq!(at(b"/proc/0/status"), None);
    }
    #[test]
    fn a_lookup_gives_the_open_files_inode_its_owner() {
        let owners = Owners::default();
        let task = crate::processes::TaskRef::test(8, 8);
        let key = || (task, None, b"status".to_vec());
        let open = owners.lookup(key(), (1000, 1000));
        // Another lookup of the path, after the task changed its IDs, while
        // the file is open: the same inode, with the owner of that moment.
        let again = owners.lookup(key(), (0, 0));
        assert!(Arc::ptr_eq(&open, &again));
        assert_eq!(*open.lock().unwrap(), (0, 0));
        // The path of a task given the number again is another inode.
        let other = (
            crate::processes::TaskRef::test(8, 9),
            None,
            b"status".to_vec(),
        );
        let new = owners.lookup(other, (5, 5));
        assert!(!Arc::ptr_eq(&open, &new));
        assert_eq!(*open.lock().unwrap(), (0, 0));
        // Once no file holds it, a lookup makes a new one.
        drop((open, again, new));
        assert_eq!(*owners.lookup(key(), (5, 5)).lock().unwrap(), (5, 5));
    }
    #[test]
    fn timers_are_listed_newest_first_as_linux_writes_them() {
        use crate::processes::TaskRef;
        use crate::timers::{PosixTimer, Shown, Timers};
        let mut timers = Timers::default();
        let plain = PosixTimer {
            shown: Shown {
                signal: 14,
                notify: 0,
                clock: 0,
            },
            ..PosixTimer::default()
        };
        let aimed = PosixTimer {
            thread: Some(TaskRef::test(7, 1)),
            value: 0x55,
            shown: Shown {
                signal: 34,
                notify: 4,
                clock: -6,
            },
            ..PosixTimer::default()
        };
        let silent = PosixTimer {
            value: 0xabcd,
            shown: Shown {
                signal: 7,
                notify: 1,
                clock: 2,
            },
            ..PosixTimer::default()
        };
        let ignored = PosixTimer {
            aside: Some(10),
            ..plain
        };
        for timer in [plain, aimed, silent, ignored] {
            timers.create(timer).unwrap();
        }
        // The one set aside as ignored is listed too, as Linux keeps it on
        // `posix_timers`.
        let listed = timers.listed();
        assert_eq!(
            listed.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [3, 2, 1, 0]
        );
        let text =
            String::from_utf8(render_timers(&listed, 105, |thread| Some(thread.id + 100))).unwrap();
        assert_eq!(
            text,
            "ID: 3\nsignal: 14/0000000000000000\nnotify: signal/pid.105\nClockID: 0\n\
             ID: 2\nsignal: 7/000000000000abcd\nnotify: none/pid.105\nClockID: 2\n\
             ID: 1\nsignal: 34/0000000000000055\nnotify: signal/tid.107\nClockID: -6\n\
             ID: 0\nsignal: 14/0000000000000000\nnotify: signal/pid.105\nClockID: 0\n"
        );
        // Its thread has ended.
        let gone = String::from_utf8(render_timers(&listed[2..3], 105, |_| None)).unwrap();
        assert_eq!(
            gone,
            "ID: 1\nsignal: 34/0000000000000055\nnotify: none/pid.0\nClockID: -6\n"
        );
    }
    #[test]
    fn limits_are_as_linux_writes_them() {
        let mut limits = [(u64::MAX, u64::MAX); crate::processes::RLIMITS];
        limits[7] = (1024, 4096);
        limits[13] = (0, 0);
        let text = String::from_utf8(render_limits(&limits)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 17);
        assert_eq!(
            lines[0],
            "Limit                     Soft Limit           Hard Limit           Units     "
        );
        assert_eq!(
            lines[1],
            "Max cpu time              unlimited            unlimited            seconds   "
        );
        assert_eq!(
            lines[8],
            "Max open files            1024                 4096                 files     "
        );
        assert_eq!(
            lines[14],
            "Max nice priority         0                    0                    "
        );
        assert!(text.ends_with("us        \n"), "{text}");
    }
    #[test]
    fn statm_counts_pages() {
        use paludarium_mmu::{AddressSpace, MappingKind};
        assert_eq!(render_statm(None, (0x1000, 0x2000)), b"0 0 0 0 0 0 0\n");
        let mut mem = AddressSpace::new();
        let at = mem
            .map(None, 3 * 4096, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        mem.map(None, 4096, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        mem.write(at, &[1]).unwrap();
        mem.write(GuestAddr(at.0 + 4096), &[1]).unwrap();
        assert_eq!(render_statm(Some(&mem.view()), (0, 0)), b"4 2 0 0 0 3 0\n");
        // The code's pages, from the page of its start to its end's.
        assert_eq!(
            render_statm(Some(&mem.view()), (0x40_1000, 0x40_5abc)),
            b"4 2 0 5 0 3 0\n"
        );
    }
    #[test]
    fn map_files_names_are_read_as_linux_reads_them() {
        assert_eq!(
            mapped_range(b"7f00a000-7f00c000"),
            Some((0x7f00_a000, 0x7f00_c000))
        );
        assert_eq!(
            mapped_range(b"7F00A000-7F00C000"),
            Some((0x7f00_a000, 0x7f00_c000))
        );
        // A start of 0, and either number of no digits, are read as 0.
        assert_eq!(mapped_range(b"0-1000"), Some((0, 0x1000)));
        assert_eq!(mapped_range(b"-1000"), Some((0, 0x1000)));
        assert_eq!(mapped_range(b"1000-"), Some((0x1000, 0)));
        assert_eq!(mapped_range(b"1000-0"), Some((0x1000, 0)));
        // No other leading zero, nothing else, and nothing past 64 bits.
        assert_eq!(mapped_range(b"01000-2000"), None);
        assert_eq!(mapped_range(b"1000-02000"), None);
        assert_eq!(mapped_range(b"1000-2000-"), None);
        assert_eq!(mapped_range(b"0x1000-2000"), None);
        assert_eq!(mapped_range(b"1000"), None);
        assert_eq!(mapped_range(b"10000000000000000-1"), None);
        assert_eq!(mapped_range(b"ffffffffffffffff-1"), Some((u64::MAX, 1)));
    }
    #[test]
    fn ksm_counts_nothing_merged() {
        use paludarium_mmu::{AddressSpace, FlagAdvice, MappingKind};
        // A zombie's are empty, as Linux's, which have no `mm` to show.
        assert_eq!(render_ksm(None, false), b"");
        assert_eq!(render_ksm(None, true), b"");
        let mut mem = AddressSpace::new();
        let at = mem
            .map(None, 2 * 4096, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        let stat_of = |any: &str, mergeable: &str| {
            format!(
                "ksm_rmap_items 0\nksm_zero_pages 0\nksm_merging_pages 0\n\
                 ksm_process_profit 0\nksm_merge_any: {any}\nksm_mergeable: {mergeable}\n"
            )
            .into_bytes()
        };
        let stat = |mergeable: &str| stat_of("no", mergeable);
        assert_eq!(render_ksm(Some(&mem.view()), false), b"0\n");
        assert_eq!(render_ksm(Some(&mem.view()), true), stat("no"));
        // `MADV_MERGEABLE` on one page of it makes the process mergeable,
        // though nothing is merged; `MADV_UNMERGEABLE` undoes it.
        let second = at.0 + 4096;
        mem.advise_flags(
            GuestAddr(second),
            second + 4096,
            FlagAdvice::Mergeable(true),
        )
        .unwrap();
        assert_eq!(render_ksm(Some(&mem.view()), true), stat("yes"));
        assert_eq!(render_ksm(Some(&mem.view()), false), b"0\n");
        mem.advise_flags(
            GuestAddr(second),
            second + 4096,
            FlagAdvice::Mergeable(false),
        )
        .unwrap();
        assert_eq!(render_ksm(Some(&mem.view()), true), stat("no"));
        // `PR_SET_MEMORY_MERGE` makes every mapping KSM may merge
        // mergeable, and each new one; shared memory stays as it is.
        let flags = |mem: &AddressSpace, addr: u64| {
            mem.view()
                .vma_from(addr)
                .map(|vma| vma.flags & vm::MERGEABLE != 0)
        };
        let shared = mem
            .map_shared(None, 4096, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        mem.mark_shared(shared, 4096).unwrap();
        mem.set_merge_any(true);
        assert!(mem.merge_any());
        assert_eq!(render_ksm(Some(&mem.view()), true), stat_of("yes", "yes"));
        assert_eq!(flags(&mem, at.0), Some(true));
        assert_eq!(flags(&mem, shared.0), Some(false));
        let new = mem
            .map(None, 4096, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        assert_eq!(flags(&mem, new.0), Some(true));
        // `MADV_UNMERGEABLE` takes it from one, which turning it on again
        // does not give back; turning it off takes it from all.
        mem.advise_flags(new, new.0 + 4096, FlagAdvice::Mergeable(false))
            .unwrap();
        mem.set_merge_any(true);
        assert_eq!(flags(&mem, new.0), Some(false));
        mem.set_merge_any(false);
        assert!(!mem.merge_any());
        assert_eq!(flags(&mem, at.0), Some(false));
        assert_eq!(render_ksm(Some(&mem.view()), true), stat("no"));
    }
    #[test]
    fn autogroup_and_patch_state_are_written_as_linux_writes_them() {
        assert_eq!(render_autogroup(12, -3), b"/autogroup-12 nice -3\n");
        assert_eq!(render_patch_state(), b"-1\n");
    }
    #[test]
    fn sched_is_written_as_linux_writes_it() {
        let mut sched = crate::scheduling::Sched::default();
        let show = |sched: &crate::scheduling::Sched, nice, memory| {
            String::from_utf8(render_sched(&SchedShow {
                name: b"cat\0\0",
                pid: 42,
                threads: 2,
                runtime: 12_345_678_901,
                migrations: 4,
                switches: 7,
                nice,
                sched,
                base_slice: 3_000_000,
                memory,
                clock_delta: 51,
            }))
            .unwrap()
        };
        let text = show(&sched, 0, true);
        let wide = |label: &str, value: &str| format!("{label:<45}:{value:>21}\n");
        assert!(text.starts_with(&format!("cat (42, #threads: 2)\n{}\n", "-".repeat(67))));
        for line in [
            format!(
                "{:<45}:{:>14}.{:06}\n",
                "se.sum_exec_runtime", 12_345, 678_901
            ),
            format!("{:<45}:{:>14}.{:06}\n", "se.vruntime", 0, 0),
            wide("se.nr_migrations", "4"),
            wide("nr_switches", "7"),
            wide("nr_voluntary_switches", "7"),
            wide("nr_involuntary_switches", "0"),
            wide("se.load.weight", "1048576"),
            wide("uclamp.max", "1024"),
            wide("effective uclamp.min", "0"),
            wide("policy", "0"),
            wide("prio", "120"),
            wide("se.slice", "3000000"),
            wide("ext.enabled", "0"),
            wide("clock-delta", "51"),
            wide("mm->numa_scan_seq", "0"),
            wide("numa_preferred_nid", "-1"),
        ] {
            assert!(text.contains(&line), "{line:?} in {text}");
        }
        assert!(text.ends_with(
            "current_node=0, numa_group_id=0\n\
             numa_faults node=0 task_private=0 task_shared=0 group_private=0 group_shared=0\n"
        ));
        // A nice value weighs as Linux's table says; `SCHED_IDLE` 3.
        assert!(show(&sched, 5, true).contains(&wide("se.load.weight", "343040")));
        assert!(show(&sched, 5, true).contains(&wide("prio", "125")));
        sched.policy = crate::scheduling::SCHED_IDLE;
        let idle = show(&sched, 0, true);
        assert!(idle.contains(&wide("se.load.weight", "3072")));
        assert!(!idle.contains("se.slice"));
        // A FIFO task has its real-time priority and no slice; a deadline
        // one the runtime it has left and its absolute deadline; a task
        // without memory no scan sequence.
        sched.policy = crate::scheduling::SCHED_FIFO;
        sched.priority = 10;
        let fifo = show(&sched, 0, false);
        assert!(fifo.contains(&wide("prio", "89")));
        assert!(!fifo.contains("se.slice") && !fifo.contains("numa_scan_seq"));
        sched.policy = crate::scheduling::SCHED_DEADLINE;
        sched.runtime = 10_000_000;
        sched.dl = crate::scheduling::Dl {
            deadline: 5_030_000_000,
            runtime: 4_000_000,
            ..Default::default()
        };
        let deadline = show(&sched, 0, true);
        assert!(deadline.contains(&wide("dl.runtime", "4000000")));
        assert!(deadline.contains(&wide("dl.deadline", "5030000000")));
        assert!(deadline.contains(&wide("prio", "-1")));
    }
    #[test]
    fn schedstat_is_one_line_of_three_numbers() {
        assert_eq!(render_schedstat(1_234_567, 0, 3), b"1234567 0 3\n");
    }
    #[test]
    fn arch_status_is_empty_without_avx512() {
        // The virtual CPU reports no AVX512F, for which Linux's
        // `proc_pid_arch_status` writes nothing.
        assert_eq!(render_arch_status(), b"");
        let cpuinfo =
            String::from_utf8(crate::cpuinfo::render(&crate::cpus::Set::first(1))).unwrap();
        assert!(cpuinfo.contains("\nflags\t\t: "));
        assert!(!cpuinfo.split_whitespace().any(|flag| flag == "avx512f"));
    }
    #[test]
    fn task_paths_are_other_processes_and_threads() {
        let path = |p: &[u8]| task_path(p, 7, 9, false);
        let at = |pid, tid, entry| Some(TaskPath { pid, tid, entry });
        assert_eq!(path(b"/proc/8"), at(8, None, TaskEntry::Directory));
        assert_eq!(path(b"/proc/8/"), at(8, None, TaskEntry::Directory));
        assert_eq!(path(b"/proc/./8/."), at(8, None, TaskEntry::Directory));
        assert_eq!(path(b"/proc/8/task/../stat"), at(8, None, TaskEntry::Stat));
        assert_eq!(path(b"/proc/8/stat"), at(8, None, TaskEntry::Stat));
        assert_eq!(path(b"/proc/8/exe"), at(8, None, TaskEntry::Exe));
        assert_eq!(path(b"/proc/8/root"), at(8, None, TaskEntry::Root));
        assert_eq!(path(b"/proc/8/environ"), at(8, None, TaskEntry::Environ));
        // The reader's own directory is `own_entry`'s, but the zombie
        // leader's once its leader has ended.
        assert_eq!(path(b"/proc/self/maps"), None);
        assert_eq!(path(b"/proc/7/fd"), None);
        let gone = |p: &[u8]| task_path(p, 7, 9, true);
        assert_eq!(
            gone(b"/proc/self/maps"),
            at(7, None, TaskEntry::Maps(MapsKind::Maps))
        );
        assert_eq!(gone(b"/proc/7/fd"), at(7, None, TaskEntry::Descriptors));
        assert_eq!(gone(b"/proc/self"), at(7, None, TaskEntry::Directory));
        assert_eq!(
            path(b"/proc/thread-self"),
            at(7, Some(9), TaskEntry::ThreadLink)
        );
        assert_eq!(
            path(b"/proc/thread-self/"),
            at(7, Some(9), TaskEntry::Directory)
        );
        assert_eq!(
            path(b"/proc/thread-self/."),
            at(7, Some(9), TaskEntry::Directory)
        );
        assert_eq!(
            path(b"/proc/thread-self/stat"),
            at(7, Some(9), TaskEntry::Stat)
        );
        // Every task's mount tables, the reader's own too.
        assert_eq!(
            path(b"/proc/8/mountinfo"),
            at(8, None, TaskEntry::Mounts(MountTable::Info))
        );
        assert_eq!(
            path(b"/proc/7/mounts"),
            at(7, None, TaskEntry::Mounts(MountTable::Mounts))
        );
        assert_eq!(
            path(b"/proc/thread-self/mountinfo"),
            at(7, Some(9), TaskEntry::Mounts(MountTable::Info))
        );
        assert_eq!(
            path(b"/proc/8/task/8/mounts"),
            at(8, Some(8), TaskEntry::Mounts(MountTable::Mounts))
        );
        // `mountstats` is the process's only (`tgid_base_stuff`).
        assert_eq!(
            path(b"/proc/self/mountstats"),
            at(7, None, TaskEntry::Mounts(MountTable::Stats))
        );
        assert_eq!(
            path(b"/proc/8/mountstats"),
            at(8, None, TaskEntry::Mounts(MountTable::Stats))
        );
        assert_eq!(
            path(b"/proc/8/task/9/mountstats"),
            at(8, Some(9), TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/thread-self/mountstats"),
            at(7, Some(9), TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/8/maps"),
            at(8, None, TaskEntry::Maps(MapsKind::Maps))
        );
        assert_eq!(
            path(b"/proc/7/task/9/smaps"),
            at(7, Some(9), TaskEntry::Maps(MapsKind::Smaps))
        );
        assert_eq!(path(b"/proc/8/pagemap"), at(8, None, TaskEntry::Pagemap));
        assert_eq!(
            path(b"/proc/thread-self/pagemap"),
            at(7, Some(9), TaskEntry::Pagemap)
        );
        // `auxv`, `limits` and `statm` of every task, the reader's own too.
        assert_eq!(path(b"/proc/8/statm"), at(8, None, TaskEntry::Statm));
        assert_eq!(path(b"/proc/7/auxv"), at(7, None, TaskEntry::Auxv));
        assert_eq!(path(b"/proc/self/limits"), at(7, None, TaskEntry::Limits));
        assert_eq!(
            path(b"/proc/8/task/8/auxv"),
            at(8, Some(8), TaskEntry::Auxv)
        );
        assert_eq!(path(b"/proc/8/stack"), at(8, None, TaskEntry::Missing));
        assert_eq!(
            path(b"/proc/8/personality"),
            at(8, None, TaskEntry::Personality)
        );
        assert_eq!(path(b"/proc/self/wchan"), at(7, None, TaskEntry::Wchan));
        // `autogroup` of a process only, the reader's own too, and
        // `patch_state` of a thread too.
        assert_eq!(
            path(b"/proc/self/autogroup"),
            at(7, None, TaskEntry::Autogroup)
        );
        assert_eq!(
            path(b"/proc/8/task/9/autogroup"),
            at(8, Some(9), TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/self/patch_state"),
            at(7, None, TaskEntry::PatchState)
        );
        assert_eq!(
            path(b"/proc/8/task/9/patch_state"),
            at(8, Some(9), TaskEntry::PatchState)
        );
        // `sched` of a process, the reader's own too, and of a thread.
        assert_eq!(path(b"/proc/self/sched"), at(7, None, TaskEntry::Sched));
        assert_eq!(
            path(b"/proc/8/task/9/sched"),
            at(8, Some(9), TaskEntry::Sched)
        );
        // `schedstat` of a process, the reader's own too, and of a thread.
        assert_eq!(
            path(b"/proc/self/schedstat"),
            at(7, None, TaskEntry::Schedstat)
        );
        assert_eq!(
            path(b"/proc/8/task/9/schedstat"),
            at(8, Some(9), TaskEntry::Schedstat)
        );
        // The OOM files, the reader's own too, and `coredump_filter` of a
        // process but not of a thread.
        assert_eq!(
            path(b"/proc/self/oom_score_adj"),
            at(7, None, TaskEntry::Oom(OomFile::ScoreAdj))
        );
        assert_eq!(
            path(b"/proc/8/task/9/oom_adj"),
            at(8, Some(9), TaskEntry::Oom(OomFile::Adj))
        );
        assert_eq!(
            path(b"/proc/8/oom_score"),
            at(8, None, TaskEntry::Oom(OomFile::Score))
        );
        assert_eq!(
            path(b"/proc/self/coredump_filter"),
            at(7, None, TaskEntry::CoredumpFilter)
        );
        assert_eq!(
            path(b"/proc/8/task/8/coredump_filter"),
            at(8, Some(8), TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/thread-self/coredump_filter"),
            at(7, Some(9), TaskEntry::Missing)
        );
        // `timerslack_ns` is a process's, `children` a thread's.
        assert_eq!(
            path(b"/proc/self/timerslack_ns"),
            at(7, None, TaskEntry::TimerSlack)
        );
        assert_eq!(
            path(b"/proc/8/task/9/timerslack_ns"),
            at(8, Some(9), TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/8/task/9/children"),
            at(8, Some(9), TaskEntry::Children)
        );
        assert_eq!(
            path(b"/proc/self/children"),
            at(7, None, TaskEntry::Missing)
        );
        assert_eq!(path(b"/proc/8/children"), at(8, None, TaskEntry::Missing));
        assert_eq!(
            path(b"/proc/self/loginuid"),
            at(7, None, TaskEntry::LoginUid)
        );
        assert_eq!(
            path(b"/proc/thread-self/sessionid"),
            at(7, Some(9), TaskEntry::SessionId)
        );
        assert_eq!(path(b"/proc/8/cgroup"), at(8, None, TaskEntry::Cgroup));
        assert_eq!(
            path(b"/proc/8/task/9/cpuset"),
            at(8, Some(9), TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/self/projid_map"),
            at(7, None, TaskEntry::IdMap(crate::users::Ids::Project))
        );
        assert_eq!(
            path(b"/proc/8/task/9/syscall"),
            at(8, Some(9), TaskEntry::Syscall)
        );
        assert_eq!(path(b"/proc/8/fd/1"), at(8, None, TaskEntry::Descriptor(1)));
        // `ksm_stat` and `ksm_merging_pages`, the process's own and a
        // thread's too.
        assert_eq!(
            path(b"/proc/self/ksm_stat"),
            at(7, None, TaskEntry::Ksm(true))
        );
        assert_eq!(
            path(b"/proc/8/task/9/ksm_merging_pages"),
            at(8, Some(9), TaskEntry::Ksm(false))
        );
        // `arch_status`, the process's own and a thread's too.
        assert_eq!(
            path(b"/proc/self/arch_status"),
            at(7, None, TaskEntry::ArchStatus)
        );
        assert_eq!(
            path(b"/proc/8/task/9/arch_status"),
            at(8, Some(9), TaskEntry::ArchStatus)
        );
        // `map_files`, the process's own too, but no thread's.
        assert_eq!(
            path(b"/proc/self/map_files"),
            at(7, None, TaskEntry::MappedFiles)
        );
        assert_eq!(
            path(b"/proc/8/map_files/400000-401000"),
            at(8, None, TaskEntry::MappedFile(0x40_0000, 0x40_1000))
        );
        assert_eq!(
            path(b"/proc/8/map_files/1x-2"),
            at(8, None, TaskEntry::Missing)
        );
        assert_eq!(
            path(b"/proc/8/task/9/map_files"),
            at(8, Some(9), TaskEntry::Missing)
        );
        assert_eq!(path(b"/proc/8/fd/"), at(8, None, TaskEntry::Descriptors));
        assert_eq!(
            path(b"/proc/8/fdinfo/12"),
            at(8, None, TaskEntry::DescriptorInfo(12))
        );
        assert_eq!(
            path(b"/proc/thread-self/fdinfo"),
            at(7, Some(9), TaskEntry::DescriptorInfos)
        );
        assert_eq!(path(b"/proc/8/fd/01"), at(8, None, TaskEntry::Missing));
        assert_eq!(path(b"/proc/8/fd/1/x"), at(8, None, TaskEntry::Missing));
        assert_eq!(path(b"/proc/8/task"), at(8, None, TaskEntry::Threads));
        assert_eq!(path(b"/proc/self/task/"), at(7, None, TaskEntry::Threads));
        assert_eq!(
            path(b"/proc/7/task/9"),
            at(7, Some(9), TaskEntry::Directory)
        );
        assert_eq!(
            path(b"/proc/self/task/9/comm"),
            at(7, Some(9), TaskEntry::Comm)
        );
        assert_eq!(
            path(b"/proc/8/task/8/task"),
            at(8, Some(8), TaskEntry::Missing)
        );
        // The reader's own directory is own_entry's; names that are no
        // process are not these.
        for none in [
            &b"/proc/7"[..],
            b"/proc/self/stat",
            b"/proc/7/stack",
            b"/proc/08",
            b"/proc/0",
            b"/proc/loadavg",
            b"/proc/8/task/x",
            b"/proc/8/task/0",
        ] {
            assert_eq!(path(none), None, "{}", String::from_utf8_lossy(none));
        }
    }
    #[test]
    fn status_has_the_fields_parsers_require() {
        // Tasks 3 and 4 in a PID namespace below the first, as 1 and 2.
        let namespaces = crate::namespaces::Namespaces::default()
            .for_child(
                crate::namespaces::CLONE_NEWPID,
                false,
                &crate::credentials::Credentials::default(),
            )
            .unwrap();
        namespaces.pid.enter(3, &[]).unwrap();
        namespaces.pid.enter(4, &[]).unwrap();
        let text = String::from_utf8(render_status(&Status {
            name: b"a\\b\nc\0\0",
            umask: Some(0o22),
            state: "S (sleeping)",
            tgid: 3,
            pid: 4,
            parent: 1,
            tracer: 0,
            group_id: 3,
            session: 2,
            space: &namespaces.pid,
            from: None,
            descriptors: Some(70),
            memory: Some(StatusMemory {
                size: (40, 30),
                locked: 3,
                pinned: 2,
                resident: (9, 5),
                anonymous: 2,
                shmem: 1,
                data: 6,
                stack: 2,
                exec: 4,
                code: (0x40_1000, 0x40_2abc),
            }),
            space_flags: Some(SpaceFlags {
                core_dumping: true,
                thp_enabled: false,
            }),
            threads: 2,
            switches: 7,
            queued: 1,
            queue_limit: 4096,
            pending: 1 << 9,
            shared_pending: 1 << 24,
            blocked: 1 << 9,
            ignored: 1 << 12,
            caught: 1,
            no_new_privs: true,
            seccomp: (2, 3),
            cpus: (&crate::cpus::Set::of(vec![0b101]), 6),
            credentials: &crate::credentials::Credentials {
                uid: 1,
                euid: 2,
                suid: 3,
                fsuid: 4,
                groups: vec![5, 6],
                effective: 0,
                inheritable: 0x42,
                bounding: 0xfff,
                ambient: 0x2,
                ..crate::credentials::Credentials::default()
            },
            reader: crate::users::first(),
        }))
        .unwrap();
        for line in [
            "Name:\ta\\\\b\\nc\n",
            "Umask:\t0022\n",
            "State:\tS (sleeping)\n",
            "Tgid:\t3\n",
            "Pid:\t4\n",
            "PPid:\t1\n",
            "FDSize:\t128\n",
            "Threads:\t2\n",
            "SigQ:\t1/4096\n",
            "SigPnd:\t0000000000000200\nShdPnd:\t0000000001000000\n",
            "SigIgn:\t0000000000001000\n",
            "Uid:\t1\t2\t3\t4\n",
            "Gid:\t0\t0\t0\t0\n",
            // In Linux's place, the session's leader outside the namespace.
            "Groups:\t5 6 \nNStgid:\t3\t1\nNSpid:\t4\t2\nNSpgid:\t3\t1\nNSsid:\t2\t0\nVmPeak:\t     160 kB\nVmSize:\t     120 kB\n\
             VmLck:\t      12 kB\nVmPin:\t       8 kB\nVmHWM:\t      36 kB\nVmRSS:\t      20 kB\n\
             RssAnon:\t       8 kB\nRssFile:\t       8 kB\nRssShmem:\t       4 kB\n\
             VmData:\t      24 kB\nVmStk:\t       8 kB\nVmExe:\t       8 kB\n\
             VmLib:\t       8 kB\nVmSwap:\t       0 kB\nHugetlbPages:\t       0 kB\n\
             CoreDumping:\t1\nTHP_enabled:\t0\nuntag_mask:\t0xffffffffffffffff\nThreads:",
            "CapInh:\t0000000000000042\n",
            "CapPrm:\t000001ffffffffff\n",
            "CapEff:\t0000000000000000\n",
            "CapBnd:\t0000000000000fff\n",
            "CapAmb:\t0000000000000002\n",
            "NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t3\n\
             Cpus_allowed:\t05\nCpus_allowed_list:\t0,2\n\
             Mems_allowed:\t1\nMems_allowed_list:\t0\nvoluntary_",
            "voluntary_ctxt_switches:\t7\nnonvoluntary_ctxt_switches:\t0\n",
        ] {
            assert!(text.contains(line), "{line:?} in {text}");
        }
        assert!(text.starts_with("Name:"));
        // No shadow stack or WRSS is enabled or locked (`ARCH_SHSTK_*`).
        assert!(
            text.ends_with(
                "\nnonvoluntary_ctxt_switches:\t0\n\
                 x86_Thread_features:\t\nx86_Thread_features_locked:\t\n"
            ),
            "{text}"
        );
    }
    /// Bytes that are not ASCII stay as they are, and a `#` is escaped in a
    /// source alone, as Linux 7.4 writes them.
    #[test]
    fn mount_table_lines_keep_the_bytes_of_names() {
        let mut mount = MountPoint::boot(0, b"/\xc3\xa9#\xff".to_vec(), "tmpfs");
        mount.source = b"so#\xc3\xa9".to_vec();
        for (table, line) in [
            (
                MountTable::Info,
                &b"21 1 0:1 / /\xc3\xa9#\xff rw,relatime - tmpfs so\\043\xc3\xa9 rw\n"[..],
            ),
            (
                MountTable::Mounts,
                b"so\\043\xc3\xa9 /\xc3\xa9#\xff tmpfs rw,relatime 0 0\n",
            ),
            (
                MountTable::Stats,
                b"device so\\043\xc3\xa9 mounted on /\xc3\xa9#\xff with fstype tmpfs\n",
            ),
        ] {
            let shown = render(std::slice::from_ref(&mount), table, b"/");
            assert_eq!(
                shown.escape_ascii().to_string(),
                line.escape_ascii().to_string()
            );
        }
    }
    #[test]
    fn mount_table_lines_escape_paths() {
        let mounts = [
            MountPoint::boot(0, b"/".to_vec(), "tmpfs"),
            MountPoint::boot(1, b"/my dir".to_vec(), "hostfs"),
        ];
        assert_eq!(
            String::from_utf8(render(&mounts, MountTable::Info, b"/")).unwrap(),
            "21 1 0:1 / / rw,relatime - tmpfs tmpfs rw\n\
             22 21 0:2 / /my\\040dir rw,relatime - hostfs hostfs rw\n"
        );
        assert_eq!(
            String::from_utf8(render(&mounts, MountTable::Mounts, b"/")).unwrap(),
            "tmpfs / tmpfs rw,relatime 0 0\nhostfs /my\\040dir hostfs rw,relatime 0 0\n"
        );
        // From a root, only the mounts at or under it, from there.
        assert_eq!(
            String::from_utf8(render(&mounts, MountTable::Info, b"/my dir")).unwrap(),
            "22 21 0:2 / / rw,relatime - hostfs hostfs rw\n"
        );
        assert_eq!(render(&mounts, MountTable::Mounts, b"/my"), b"");
        // `show_vfsstat`'s lines, with no statistics.
        assert_eq!(
            String::from_utf8(render(&mounts, MountTable::Stats, b"/")).unwrap(),
            "device tmpfs mounted on / with fstype tmpfs\n\
             device hostfs mounted on /my\\040dir with fstype hostfs\n"
        );
        assert_eq!(render(&mounts, MountTable::Stats, b"/my"), b"");
        let file = GeneratedFile::open(b"abc".to_vec(), 0);
        let mut buf = [0; 2];
        assert_eq!(file.read(&mut buf), Ok(2));
        assert_eq!(file.read(&mut buf), Ok(1));
        assert_eq!(file.seek(0, 0), Ok(0));
        assert_eq!(file.read(&mut buf), Ok(2));
        assert_eq!(file.write(b"x"), Err(Errno::EBADF));
        assert_eq!(
            GeneratedFile::open(Vec::new(), 1).write(b"x"),
            Err(Errno::EINVAL)
        );
    }
}

#[cfg(test)]
mod descriptor_tests {
    use super::*;
    #[test]
    fn descriptor_names_are_read_as_linux_reads_them() {
        let entry = |path: &[u8]| own_entry(path, 7);
        assert_eq!(entry(b"/proc/self/fd"), Some(OwnEntry::Descriptors));
        assert_eq!(entry(b"/proc/7/fd/"), Some(OwnEntry::Descriptors));
        assert_eq!(entry(b"/proc/self/fd/0"), Some(OwnEntry::Descriptor(0)));
        assert_eq!(entry(b"/proc/7/fd/12/"), Some(OwnEntry::Descriptor(12)));
        for bad in [
            &b"/proc/self/fd/03"[..],
            b"/proc/self/fd/1a",
            b"/proc/self/fd/4294967296",
            b"/proc/8/fd/1",
        ] {
            assert_eq!(entry(bad), None);
        }
        assert_eq!(link_stat(0).mode, 0o120_500);
        assert_eq!(link_stat(2).mode, 0o120_700);
        assert_eq!(link_stat(crate::files::O_PATH).mode, 0o120_000);
    }
}

#[cfg(test)]
mod generated_tests {
    use super::*;
    #[test]
    fn own_and_system_entries_are_found_by_name() {
        let entry = |path: &[u8]| own_entry(path, 7);
        assert_eq!(entry(b"/proc/self/stat"), Some(OwnEntry::Stat));
        assert_eq!(entry(b"/proc/7/cmdline"), Some(OwnEntry::Cmdline));
        assert_eq!(entry(b"/proc/self/environ"), Some(OwnEntry::Environ));
        assert_eq!(entry(b"/proc/self/comm"), Some(OwnEntry::Comm));
        assert_eq!(entry(b"/proc/self/exe"), Some(OwnEntry::Exe));
        assert_eq!(entry(b"/proc/self/cwd"), Some(OwnEntry::Cwd));
        assert_eq!(entry(b"/proc/self/root"), Some(OwnEntry::Root));
        assert_eq!(entry(b"/proc/8/stat"), None);
        assert_eq!(system_entry(b"/proc/cpuinfo"), Some(SystemEntry::Cpuinfo));
        assert_eq!(system_entry(b"/proc/loadavg"), Some(SystemEntry::Loadavg));
        assert_eq!(
            system_entry(b"/proc/key-users"),
            Some(SystemEntry::KeyUsers)
        );
        assert_eq!(system_entry(b"/proc/keys"), Some(SystemEntry::Keys));
        assert_eq!(system_entry(b"/proc/locks"), Some(SystemEntry::Locks));
        assert_eq!(system_entry(b"/proc/meminfo"), Some(SystemEntry::Meminfo));
        assert_eq!(system_entry(b"/proc/stat"), Some(SystemEntry::Stat));
        assert_eq!(system_entry(b"/proc/uptime"), Some(SystemEntry::Uptime));
        assert_eq!(system_entry(b"/proc/self/uptime"), None);
        assert_eq!(system_entry(b"/proc/cgroups"), Some(SystemEntry::Cgroups));
        assert_eq!(system_entry(b"/proc/cmdline"), Some(SystemEntry::Cmdline));
        assert_eq!(system_entry(b"/proc/devices"), Some(SystemEntry::Devices));
        assert_eq!(
            system_entry(b"/proc/filesystems"),
            Some(SystemEntry::Filesystems)
        );
        assert_eq!(
            system_entry(b"/proc/diskstats"),
            Some(SystemEntry::Diskstats)
        );
        assert_eq!(
            system_entry(b"/proc/partitions"),
            Some(SystemEntry::Partitions)
        );
        assert_eq!(system_entry(b"/proc/self/partitions"), None);
        assert_eq!(system_entry(b"/proc/misc"), Some(SystemEntry::Misc));
        assert_eq!(system_entry(b"/proc/swaps"), Some(SystemEntry::Swaps));
        assert_eq!(system_entry(b"/proc/consoles"), Some(SystemEntry::Consoles));
        assert_eq!(
            system_entry(b"/proc/execdomains"),
            Some(SystemEntry::Execdomains)
        );
        assert_eq!(system_entry(b"/proc/version"), Some(SystemEntry::Version));
        assert_eq!(system_entry(b"/proc/self/version"), None);
    }
    #[test]
    fn stat_has_linux_s_52_fields_after_the_name() {
        let line = render_stat(&ProcessStat {
            pid: 5,
            name: b"a b) \xe9\0junk",
            state: 'R',
            waiting: false,
            exit_signal: 17,
            parent: 1,
            group: 5,
            session: 1,
            terminal: (0, -1),
            cpu: crate::CpuTime {
                total: 1_230_000_000,
                system: 450_000_000,
            },
            children_cpu: crate::CpuTime {
                total: 20_000_000,
                system: 10_000_000,
            },
            faults: crate::Faults {
                minor: 70,
                major: 2,
            },
            children_faults: crate::Faults { minor: 9, major: 1 },
            started: 4_560_000_000,
            resident: 3,
            nice: 3,
            policy: 0,
            rt_priority: 0,
            lent: None,
            processor: 3,
            threads: 2,
            virtual_size: 8192,
            rss_limit: u64::MAX,
            memory: true,
            permitted: true,
            code: (0x40_1000, 0x40_5abc),
            data: (0x40_6000, 0x40_7010),
            start_stack: 0x7fff_0000,
            start_brk: 0x60_0000,
            arguments: (10, 20),
            environment: (20, 30),
            pending: 0,
            blocked: 512,
            ignored: 2048,
            caught: 1,
            exit_code: 0,
        });
        // The name's bytes stay as they are, not UTF-8 encoded.
        assert!(line.starts_with(b"5 (a b) \xe9) R 1 5 1 0 -1 "));
        let line = String::from_utf8_lossy(&line);
        // The fields start after the name's last ')'.
        assert!(line.ends_with(" 0\n"));
        let rest = &line[line.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = rest.split_whitespace().collect();
        assert_eq!(fields.len() + 2, 52);
        // minflt, cminflt, majflt and cmajflt.
        assert_eq!(&fields[7..11], ["70", "9", "2", "1"]);
        // utime, stime, cutime and cstime in USER_HZ ticks; priority,
        // nice, threads.
        assert_eq!(&fields[11..15], ["78", "45", "1", "1"]);
        assert_eq!(&fields[15..18], ["23", "3", "2"]);
        // starttime in ticks, vsize, rss in pages.
        assert_eq!(&fields[19..22], ["456", "8192", "3"]);
        assert_eq!(fields[22], "18446744073709551615");
        assert_eq!(&fields[23..25], ["4198400", "4217532"]);
        assert_eq!(&fields[28..32], ["0", "512", "2048", "1"]);
        // exit_signal, processor, rt_priority and policy.
        assert_eq!(&fields[35..39], ["17", "3", "0", "0"]);
        assert_eq!(&fields[42..44], ["4218880", "4222992"]);
        assert_eq!(&fields[45..49], ["10", "20", "20", "30"]);
    }
    #[test]
    fn stat_gives_the_priority_of_each_policy_as_task_prio() {
        use crate::scheduling::{SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_RR};
        assert_eq!(priority(0, 0, -20, None), 0);
        assert_eq!(priority(SCHED_BATCH, 0, 19, None), 39);
        assert_eq!(priority(SCHED_IDLE, 0, 5, None), 25);
        assert_eq!(priority(SCHED_FIFO, 1, 7, None), -2);
        assert_eq!(priority(SCHED_RR, 99, 0, None), -100);
        assert_eq!(priority(SCHED_DEADLINE, 0, 3, None), -101);
        // What waiters lend counts only when lower.
        assert_eq!(priority(0, 0, 5, Some(89)), -11);
        assert_eq!(priority(0, 0, 5, Some(110)), 10);
        assert_eq!(priority(SCHED_FIFO, 20, 0, Some(110)), -21);
        assert_eq!(priority(SCHED_FIFO, 20, 0, Some(-1)), -101);
    }
    #[test]
    fn stat_hides_where_the_memory_is_from_a_reader_that_may_not_see_it() {
        let stat = |memory, permitted| {
            let line = render_stat(&ProcessStat {
                pid: 5,
                name: b"a",
                state: 'S',
                waiting: true,
                exit_signal: 17,
                parent: 1,
                group: 5,
                session: 1,
                terminal: (0, -1),
                cpu: crate::CpuTime::default(),
                children_cpu: crate::CpuTime::default(),
                faults: crate::Faults::default(),
                children_faults: crate::Faults::default(),
                started: 0,
                resident: 0,
                nice: 0,
                policy: 0,
                rt_priority: 0,
                lent: None,
                processor: 0,
                threads: 1,
                virtual_size: 8192,
                rss_limit: 0,
                memory,
                permitted,
                code: (2, 3),
                data: (4, 5),
                start_stack: 6,
                start_brk: 7,
                arguments: (8, 9),
                environment: (10, 11),
                pending: 0,
                blocked: 0,
                ignored: 0,
                caught: 0,
                exit_code: 12,
            });
            let line = String::from_utf8(line).unwrap();
            let fields: Vec<String> = line.split_whitespace().map(String::from).collect();
            // start_code, end_code, start_stack; wchan; 45 to 52.
            let mut shown = fields[25..28].to_vec();
            shown.push(fields[34].clone());
            shown.extend_from_slice(&fields[44..52]);
            shown.join(" ")
        };
        assert_eq!(stat(true, true), "2 3 6 1 4 5 7 8 9 10 11 12");
        assert_eq!(stat(true, false), "1 1 0 0 0 0 0 0 0 0 0 0");
        // A zombie's exit code stays, as its memory goes.
        assert_eq!(stat(false, true), "0 0 0 1 0 0 0 0 0 0 0 12");
    }
    #[test]
    fn system_cpu_times_count_each_thread_s_time_on_the_cpu_it_ran_on() {
        use paludarium_host::ClockId::Monotonic;
        let host = paludarium_host::testing::RecordingHost::default();
        let group = crate::ThreadGroup::default();
        let mut state = crate::ThreadState::default();
        let _ = paludarium_host::switches::take();
        host.set_clock(Monotonic, 1_000);
        crate::account_cpu(&host, &group, &mut state, 5);
        // 50 ms on CPU 0 and two sleeps; then the thread moves to CPU 2,
        // and the 30 ms since count to CPU 0, where it was seen to run.
        host.set_clock(Monotonic, 1_000 + 50_000_000);
        paludarium_host::switches::sleep(&mut false);
        paludarium_host::switches::sleep(&mut false);
        crate::account_cpu(&host, &group, &mut state, 5);
        group.set_affinity(5, vec![0b100]);
        host.set_clock(Monotonic, 1_000 + 80_000_000);
        crate::account_cpu(&host, &group, &mut state, 5);
        host.set_clock(Monotonic, 1_000 + 100_000_000);
        crate::account_cpu(&host, &group, &mut state, 5);
        let mut times = CpuTimes::default();
        group.add_cpu_times(&mut times);
        assert_eq!(
            times,
            CpuTimes {
                per_cpu: vec![80_000_000, 0, 20_000_000],
                system: Vec::new(),
                switches: 2,
            }
        );
        // Another thread's adds to them.
        let other = crate::ThreadGroup::default();
        let mut state = crate::ThreadState::default();
        crate::account_cpu(&host, &other, &mut state, 6);
        host.set_clock(Monotonic, 1_000 + 110_000_000);
        crate::account_cpu(&host, &other, &mut state, 6);
        other.add_cpu_times(&mut times);
        assert_eq!(times.per_cpu, vec![90_000_000, 0, 20_000_000]);
    }
    #[test]
    fn system_files_have_linux_s_formats() {
        assert_eq!(render_loadavg(1, 4, 9), b"0.00 0.00 0.00 1/4 9\n");
        assert_eq!(render_uptime(1_234_567_891), b"1.23 0.00\n");
        assert_eq!(render_uptime(5_000_000), b"0.00 0.00\n");
        assert_eq!(
            render_version(),
            b"Linux version 7.4.0-paludarium (paludarium@paludarium) (rustc) #1 SMP PREEMPT_DYNAMIC\n"
        );
        assert_eq!(SystemEntry::Cmdline.stat().size, 3);
        assert_eq!(SystemEntry::Version.stat().size, 0);
        assert_eq!(SystemEntry::Version.stat().mode, 0o100_444);
        let filesystems = String::from_utf8(render_filesystems()).unwrap();
        let lines: Vec<&str> = filesystems.lines().collect();
        assert_eq!(lines.len(), crate::filesystems::TYPES.len());
        assert_eq!(lines[0], "nodev\tsysfs");
        assert!(lines.contains(&"\text4"));
        assert_eq!(
            render_devices(),
            b"Character devices:\n  1 mem\n  5 /dev/tty\n  5 /dev/ptmx\n 10 misc\n128 ptm\n136 pts\n\n\
              Block devices:\n259 blkext\n"
        );
        assert_eq!(
            render_misc(),
            format!("{:3} userfaultfd\n", crate::devices::USERFAULTFD_MINOR).into_bytes()
        );
        assert_eq!(
            String::from_utf8(render_meminfo(4 << 30, 1 << 19, &MemoryInUse::default())).unwrap(),
            "MemTotal:        4194304 kB\n\
             MemFree:         4194304 kB\n\
             MemAvailable:    4194304 kB\n\
             Buffers:               0 kB\n\
             Cached:                0 kB\n\
             SwapCached:            0 kB\n\
             Active:                0 kB\n\
             Inactive:              0 kB\n\
             Active(anon):          0 kB\n\
             Inactive(anon):        0 kB\n\
             Active(file):          0 kB\n\
             Inactive(file):        0 kB\n\
             Unevictable:           0 kB\n\
             Mlocked:               0 kB\n\
             SwapTotal:             0 kB\n\
             SwapFree:              0 kB\n\
             Zswap:                 0 kB\n\
             Zswapped:              0 kB\n\
             Dirty:                 0 kB\n\
             Writeback:             0 kB\n\
             AnonPages:             0 kB\n\
             Mapped:                0 kB\n\
             Shmem:                 0 kB\n\
             KReclaimable:          0 kB\n\
             Slab:                  0 kB\n\
             SReclaimable:          0 kB\n\
             SUnreclaim:            0 kB\n\
             KernelStack:           0 kB\n\
             PageTables:            0 kB\n\
             SecPageTables:         0 kB\n\
             NFS_Unstable:          0 kB\n\
             Bounce:                0 kB\n\
             WritebackTmp:          0 kB\n\
             CommitLimit:     2097152 kB\n\
             Committed_AS:          0 kB\n\
             VmallocTotal:   34359738367 kB\n\
             VmallocUsed:           0 kB\n\
             VmallocChunk:          0 kB\n\
             Percpu:                0 kB\n\
             HardwareCorrupted:     0 kB\n\
             AnonHugePages:         0 kB\n\
             ShmemHugePages:        0 kB\n\
             ShmemPmdMapped:        0 kB\n\
             FileHugePages:         0 kB\n\
             FilePmdMapped:         0 kB\n\
             CmaTotal:              0 kB\n\
             CmaFree:               0 kB\n\
             Unaccepted:            0 kB\n\
             Balloon:               0 kB\n\
             GPUActive:             0 kB\n\
             GPUReclaim:            0 kB\n\
             HugePages_Total:       0\n\
             HugePages_Free:        0\n\
             HugePages_Rsvd:        0\n\
             HugePages_Surp:        0\n\
             Hugepagesize:       2048 kB\n\
             Hugetlb:               0 kB\n\
             DirectMap4k:        2048 kB\n\
             DirectMap2M:     4192256 kB\n"
        );
        assert_eq!(render_comm(b"name\0rest"), b"name\n");
        let stat = render_system_stat(&SystemStat {
            cpus: crate::cpus::Set::first(2),
            boot_time: 1_700_000_000,
            forks: 9,
            running: 1,
            times: CpuTimes {
                // Time on a CPU past those online counts to the total only.
                per_cpu: vec![1_234_567_891, 5_000_000, 20_000_000],
                system: vec![234_000_000, 0, 10_000_000],
                switches: 42,
            },
        });
        assert_eq!(
            String::from_utf8(stat).unwrap(),
            "cpu  101 0 24 0 0 0 0 0 0 0\n\
             cpu0 100 0 23 0 0 0 0 0 0 0\n\
             cpu1 0 0 0 0 0 0 0 0 0 0\n\
             intr 0\n\
             ctxt 42\n\
             btime 1700000000\n\
             processes 9\n\
             procs_running 1\n\
             procs_blocked 0\n\
             softirq 0 0 0 0 0 0 0 0 0 0 0\n"
        );
    }
}
