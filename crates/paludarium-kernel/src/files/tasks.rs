//! The /proc directories of other processes, the `task` directories of
//! threads, and the listing of /proc itself, as Linux's `fs/proc/base.c`
//! and `array.c` show them to root: generated from what each thread
//! publishes at its checkpoints ([`crate::threads::PublicThread`]).
use super::{BLOCK_SIZE, SMALL_BLOCK_SIZE, device};
use crate::proc::{TaskEntry, TaskPath};
use crate::processes::ProcessView;
use crate::syscalls::Context;
use crate::threads::PublicThread;
use paludarium_host::{DirectoryEntry, FileStat};
use paludarium_types::Errno;
use paludarium_vfs::Route;

const DT_DIR: u8 = 4;
/// `S_IFDIR | S_IRUGO | S_IXUGO`, the mode of the directories whose owner
/// `task_dump_owner` takes whether or not the task is dumpable.
pub(super) const OPEN_DIRECTORY: u32 = 0o040_555;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

/// The thread a [`TaskPath`] names, the leader for a process's own entries,
/// with what /proc shows of it.
pub(super) struct Task {
    pid: u32,
    tid: u32,
    /// The path is under `task`, naming the thread rather than the process.
    thread: bool,
    view: ProcessView,
    public: PublicThread,
    /// The state's letter and its name in `status`.
    state: (char, &'static str),
    /// The process tracing it, 0 for none (`TracerPid`).
    tracer: u32,
    /// The `exit_code` of its ptrace stop until a wait reports it, 0
    /// otherwise.
    stop_code: i32,
    /// It is a leader that ended before its process's other threads: a
    /// zombie that, as Linux's after `exit_mm`, `exit_files`, `exit_fs` and
    /// `exit_task_namespaces`, has no memory, descriptors, directories or
    /// namespaces but its PID and user ones, which its process still has.
    gone: bool,
}

/// The thread of `path`: ENOENT for a process that is not there (reaped,
/// or never was) and for a thread not in it. A thread's ID other than its
/// process's names a directory too, which /proc does not list, as on Linux:
/// that of the process, as the thread sees it. The `/proc` it is reached
/// through may hide it from the reader ([`hidden`]).
pub(super) fn find(c: &Context<'_>, path: &TaskPath) -> Result<Task, Errno> {
    let task = found(c, path)?;
    hidden(c, &task, path)?;
    Ok(task)
}
/// [`find`] whatever the `/proc` it is reached through hides.
fn found(c: &Context<'_>, path: &TaskPath) -> Result<Task, Errno> {
    let (view, pid) = match c.processes.view(path.pid) {
        Some(view) => (view, path.pid),
        None => {
            let pid = c.processes.thread_leader(path.pid).ok_or(Errno::ENOENT)?;
            (c.processes.view(pid).ok_or(Errno::ENOENT)?, pid)
        }
    };
    let tid = path.tid.unwrap_or(path.pid);
    shown(c.processes, view, (pid, tid, path.tid.is_some()), c.tid).ok_or(Errno::ENOENT)
}
/// Whether the thread of `path` is there, hidden or not.
pub(super) fn there(c: &Context<'_>, path: &TaskPath) -> bool {
    found(c, path).is_ok()
}
/// `file`, which `entry` of a task's directory was opened as, opened again
/// with `flags` once the task is gone, as an open by a link in `fd` finds
/// its inode: those whose open looks for the task's memory (`proc_mem_open`)
/// are `ESRCH` and those of its namespaces `EINVAL`, a file of `net` is its
/// network namespace's still, and the rest open but have nothing to read or
/// write a task of (`ESRCH`).
pub(super) fn reopened(
    c: &Context<'_>,
    file: &std::sync::Arc<dyn paludarium_host::FileHandle>,
    entry: TaskEntry,
    flags: u32,
    stat: FileStat,
) -> Result<std::sync::Arc<dyn paludarium_host::FileHandle>, Errno> {
    if flags & super::O_PATH != 0 {
        return Ok(super::PathOnly::of(std::sync::Arc::clone(file), flags));
    }
    const ESRCH: Errno = Errno(3);
    match entry {
        TaskEntry::Mounts(_) | TaskEntry::MountsLink | TaskEntry::IdMap(_) => Err(Errno::EINVAL),
        TaskEntry::Maps(_)
        | TaskEntry::Pagemap
        | TaskEntry::Mem
        | TaskEntry::Environ
        | TaskEntry::Auxv
        | TaskEntry::Setgroups => Err(ESRCH),
        TaskEntry::NetFile(net) => {
            if paludarium_host::fs::lets_write(flags) && !net.opens_to_write() {
                return Err(Errno::EACCES);
            }
            let user = c.process.credentials.user.clone();
            let file = crate::seq::opened_again(&**file, user, flags).ok_or(Errno::ENOENT)?;
            Ok(std::sync::Arc::new(file))
        }
        _ => {
            let held = file.as_any();
            if let Some(file) = held.and_then(|held| crate::seq::of_the_same_task(held, flags)) {
                return Ok(std::sync::Arc::new(file));
            }
            if let Some(file) = held.and_then(|v| v.downcast_ref::<crate::proc::ClearRefsFile>()) {
                return Ok(std::sync::Arc::new(file.again(flags)));
            }
            // One that keeps no more of it than its inode.
            let owner = held.and_then(crate::proc::task_inode);
            let owner = owner.cloned().unwrap_or_default();
            let text: crate::proc::Text = std::sync::Arc::new(|| Err(ESRCH));
            let file = crate::proc::single_file(text, flags, stat, owner);
            Ok(std::sync::Arc::new(file))
        }
    }
}
/// What the `/proc` the call came through hides of `task` from the reader
/// (`hidepid`, `proc_pid_lookup` and `proc_pid_permission`): with
/// `invisible` or `ptraceable`, its directory is not there (`ENOENT`), and
/// with `noaccess` the names in it, a thread's directory under `task`
/// included, may not be reached (`EPERM`), unless the reader may trace it
/// in read mode, or, but for `ptraceable`, is in the file system's group
/// (`gid`). The directory itself is there for `stat` ([`entered`]).
fn hidden(c: &Context<'_>, task: &Task, path: &TaskPath) -> Result<(), Errno> {
    shows(c, task, !own_directory(path))
}
/// Whether `path` is a process's own directory, and not a thread's or a file.
fn own_directory(path: &TaskPath) -> bool {
    path.entry == TaskEntry::Directory && path.tid.is_none()
}
/// Whether the `/proc` the call came through shows `task` to the reader, and
/// the `names` in its directory too, by its options as they are at one
/// moment: a mount again meanwhile gives the answer of the old ones or of the
/// new ones, and no other.
fn shows(c: &Context<'_>, task: &Task, names: bool) -> Result<(), Errno> {
    use crate::proc_mounts::{HIDEPID_INVISIBLE, HIDEPID_NO_ACCESS};
    let options = crate::proc_mounts::options(c.files);
    if !shown_to(c, options, task, HIDEPID_INVISIBLE) {
        return Err(Errno::ENOENT);
    }
    if names && !shown_to(c, options, task, HIDEPID_NO_ACCESS) {
        return Err(Errno::EPERM);
    }
    Ok(())
}
/// The permission check of a process's own directory at `path` that an
/// open, `access`, `chdir`, or a watch or a mark makes
/// (`proc_pid_permission`, whatever it asks for): `EPERM` where `hidepid=noaccess` hides `task` from the reader
/// ([`hidden`]), as a `stat` of it does not.
pub(super) fn entered(c: &Context<'_>, task: &Task, path: &TaskPath) -> Result<(), Errno> {
    match own_directory(path) {
        true => shows(c, task, true),
        false => Ok(()),
    }
}
/// What a file of a task's directory, held open, asks of the task at `path`
/// where a path leads to the file itself and not by its name: the process's
/// own directory and its `task` whether the `/proc` hides it, and `fdinfo` and
/// what is in it to read the task. None when the task is gone.
pub(super) fn held_permission(c: &Context<'_>, path: &TaskPath) -> Option<Result<(), Errno>> {
    let task = found(c, path).ok()?;
    Some(match path.entry {
        TaskEntry::Directory | TaskEntry::Threads => {
            hidden(c, &task, path).and_then(|()| entered(c, &task, path))
        }
        entry => check(c, &task, entry),
    })
}
/// Whether a walk may go on from `task`'s own directory at `path`: from the
/// process's as [`entered`] tells, from `fd` and `map_files` as their mode lets, and from
/// `fdinfo` for who may read the task. The others are open to all.
pub(super) fn searched(c: &Context<'_>, task: &Task, path: &TaskPath) -> Result<(), Errno> {
    match path.entry {
        TaskEntry::Descriptors | TaskEntry::MappedFiles => {
            descriptors_permission(c, task, crate::permissions::MAY_EXEC)
        }
        TaskEntry::DescriptorInfos => check(c, task, path.entry),
        _ => entered(c, task, path),
    }
}
/// `has_pid_permissions`: whether a `/proc` with `options` shows `task` to the
/// reader where it hides processes with `hidepid` from `least` on.
fn shown_to(
    c: &Context<'_>,
    options: crate::proc_mounts::Options,
    task: &Task,
    least: u32,
) -> bool {
    if options.hidepid == crate::proc_mounts::HIDEPID_NOT_PTRACEABLE {
        return task.may_access(c);
    }
    options.hidepid < least
        || crate::permissions::in_group(&c.process.credentials, options.gid)
        || task.may_access(c)
}
/// Thread `tid` of process `pid` (a path under `task` when `thread` is
/// set) with what /proc shows of it to thread `reader`; `None` for a
/// thread that is not in it.
fn shown(
    processes: &crate::processes::Processes,
    view: ProcessView,
    (pid, tid, thread): (u32, u32, bool),
    reader: u32,
) -> Option<Task> {
    let threads = view.group.threads();
    let member = threads.iter().find(|&&(t, _)| t == tid).copied();
    // The leader stays, a zombie once it has ended, until its process is
    // reaped (Linux's delayed group leader).
    if thread && member.is_none() && tid != pid {
        return None;
    }
    let public = view
        .group
        .public(tid)
        .or_else(|| view.group.public(pid))
        .unwrap_or_default();
    // A thread is shown asleep while it is blocked in a wait, as Linux shows
    // a task that is not running, `D` in one Linux's task sleeps
    // `TASK_KILLABLE` in, and running otherwise, in a system call or not;
    // the reader is running, reading.
    let state = match member {
        _ if view.zombie => ('Z', "Z (zombie)"),
        // A leader that ended before its other threads.
        None => ('Z', "Z (zombie)"),
        Some(_) if processes.traces.in_stop(tid) => ('t', "t (tracing stop)"),
        Some(_) if view.group.is_stopped() => ('T', "T (stopped)"),
        Some((_, blocked)) if blocked && tid != reader => {
            if view.group.sleeps_uninterruptible(tid) {
                ('D', "D (disk sleep)")
            } else {
                ('S', "S (sleeping)")
            }
        }
        Some(_) => ('R', "R (running)"),
    };
    let gone = !view.zombie && tid == pid && member.is_none();
    Some(Task {
        pid,
        tid,
        // Only under `task`: a thread's own ID names a directory of
        // Linux's `tgid_base_stuff`, whose `stat` is the whole process's
        // (`proc_tgid_stat`), as `/proc/<pid>/stat` is.
        thread,
        view,
        public,
        state,
        tracer: processes.traces.tracer_of(tid).unwrap_or(0),
        stop_code: processes.traces.stop_code(tid),
        gone,
    })
}

/// How many threads process `pid` of `group` has as Linux counts them: a
/// leader that ended before the others until they all have, and one for a
/// zombie.
fn threads_of(group: &crate::ThreadGroup, pid: u32) -> usize {
    let leader_gone = !group.has_member(pid);
    (group.active_threads() + usize::from(leader_gone)).max(1)
}
impl Task {
    /// Its process has not ended.
    fn live(&self) -> bool {
        !self.view.zombie
    }
    /// It still has what a task gives up at its exit: memory, descriptors,
    /// directories and the namespaces of its `nsproxy` (not its PID and user
    /// ones, which it keeps until it is reaped, [`namespace`]). A zombie
    /// process does not, nor a leader that ended before its other threads.
    fn holds(&self) -> bool {
        self.live() && !self.gone
    }
    /// The memory a live task has, which a zombie no longer does.
    fn memory(&self) -> Option<&paludarium_mmu::MemoryView> {
        self.public.memory.as_ref().filter(|_| self.holds())
    }
    fn read(&self, at: u64, buf: &mut [u8]) -> bool {
        self.memory().is_some_and(|memory| memory.read(at, buf))
    }
    /// Its program's code range, which a zombie no longer has.
    fn code(&self) -> (u64, u64) {
        if self.holds() {
            self.view.group.code()
        } else {
            (0, 0)
        }
    }
    fn start_stack(&self) -> u64 {
        if self.holds() {
            self.view.group.start_stack()
        } else {
            0
        }
    }
    fn string_ranges(&self) -> ((u64, u64), (u64, u64)) {
        if self.memory().is_none() {
            return ((0, 0), (0, 0));
        }
        crate::coredump::string_ranges_in(&|at, buf| self.read(at, buf), self.start_stack())
    }
    /// Its process's threads as Linux counts them (`nr_threads`): a leader
    /// that ended before the others counts until they all have, and a
    /// zombie process counts as one.
    fn threads(&self) -> usize {
        if self.live() {
            threads_of(&self.view.group, self.pid)
        } else {
            1
        }
    }
    /// The ignored and the caught signals, from the process's dispositions.
    fn handled(&self) -> (u64, u64) {
        let actions = self.view.group.shared_actions();
        let actions = actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        actions.iter().filter(|(n, _)| (1..=64).contains(*n)).fold(
            (0, 0),
            |(ignored, caught), (&n, action)| match action.handler {
                0 => (ignored, caught),
                1 => (ignored | 1 << (n - 1), caught),
                _ => (ignored, caught | 1 << (n - 1)),
            },
        )
    }
    /// The user namespace of the task's credentials.
    pub(super) fn user(&self) -> std::sync::Arc<crate::namespaces::Namespace> {
        std::sync::Arc::clone(&self.public.credentials.user.0)
    }
    /// Its files' owner: the task's effective IDs, as Linux's
    /// `task_dump_owner` gives a dumpable task's, and an undumpable one's
    /// root of the user namespace its program runs in ([`dump_root`]) but
    /// for a directory any reader may read and look in (0555), which is
    /// always the task's. A task with no memory left (a zombie, or a leader
    /// that ended before its other threads) keeps both, as the flag is in
    /// its `exec_state`, not its `mm`.
    pub(super) fn owned(&self, stat: FileStat) -> FileStat {
        let ids = &self.public.credentials;
        let (uid, gid) = if self.view.dumpable.user() || stat.mode == OPEN_DIRECTORY {
            (ids.euid, ids.egid)
        } else {
            dump_root(&self.view.exec_user)
        };
        FileStat { uid, gid, ..stat }
    }
    /// Whether the reader may see the task's memory and links, as Linux's
    /// `ptrace_may_access` in read mode decides: its own process, or what
    /// [`crate::credentials::Credentials::may_read_task`] allows with the
    /// filesystem IDs.
    fn may_access(&self, c: &Context<'_>) -> bool {
        self.pid == c.process.pid
            || c.process.credentials.may_read_task(
                &self.public.credentials,
                (self.view.dumpable.user(), &self.view.exec_user),
                false,
            )
    }
    /// Whether the reader may see the task's memory, as Linux's `mm_access`
    /// in read mode decides: its own, that of a task [`Self::may_access`]
    /// lets it read, and any with `CAP_PERFMON` or `CAP_SYS_ADMIN` in the
    /// first user namespace.
    fn may_see_memory(&self, c: &Context<'_>) -> bool {
        self.memory().is_some_and(|memory| memory.is_of(c.mem))
            || self.may_access(c)
            || c.process.credentials.perfmon_capable()
    }
}

/// Refuses what the reader may not see of the task: `environ`, `auxv`, `maps`,
/// `smaps`, `smaps_rollup`, `pagemap`, `exe`, `cwd`, the links of `ns` and
/// `fd`, and `fdinfo` (`EACCES`), as Linux's `proc_mem_open`,
/// `proc_fd_access_allowed`, `proc_ns_get_link` and `proc_fdinfo_permission`
/// do; and `fd` itself, read or looked in, as its mode lets
/// (`proc_fd_permission`). `environ`, `auxv` and `pagemap` of a task with no
/// memory left are `ESRCH` for a reader their mode lets open them
/// ([`Task::owned`]), as Linux's `__mem_open` and `pagemap_open` refuse them
/// before they check the reader, and so are the names of `map_files`
/// ([`mapped_file`]), and `smaps_rollup` for any reader, as
/// `smaps_rollup_open` finds no `mm`, while `maps` and `smaps`
/// (`proc_maps_open`) then open for anyone and read nothing.
pub(super) fn check(c: &Context<'_>, task: &Task, entry: TaskEntry) -> Result<(), Errno> {
    match entry {
        TaskEntry::Environ
        | TaskEntry::Auxv
        | TaskEntry::Pagemap
        | TaskEntry::Maps(crate::proc::MapsKind::Rollup)
            if task.memory().is_none() =>
        {
            Err(Errno(3)) // ESRCH
        }
        TaskEntry::Environ if !task.may_see_memory(c) => Err(Errno::EACCES),
        TaskEntry::Auxv if !task.may_see_memory(c) => Err(Errno::EACCES),
        TaskEntry::Descriptors | TaskEntry::MappedFiles => {
            descriptors_permission(c, task, crate::permissions::MAY_READ)
        }
        // Looked up only in a task that has memory, by a reader that may
        // read it, as Linux's `proc_map_files_lookup` asks `mm_access`.
        TaskEntry::MappedFile(..) => {
            descriptors_permission(c, task, crate::permissions::MAY_EXEC)?;
            task.memory().ok_or(Errno(3))?; // ESRCH
            may_list_mapped(c, task)
        }
        // Followed only by a reader that may read the task, as Linux's
        // `proc_fd_access_allowed` checks, once the descriptor is found open.
        TaskEntry::Descriptor(n) => {
            descriptors_permission(c, task, crate::permissions::MAY_EXEC)?;
            descriptor(task, n).ok_or(Errno::ENOENT)?;
            if task.may_access(c) {
                Ok(())
            } else {
                Err(Errno::EACCES)
            }
        }
        TaskEntry::DescriptorInfos | TaskEntry::DescriptorInfo(_) if !task.may_access(c) => {
            Err(Errno::EACCES)
        }
        // Without memory, `proc_mem_open` has no mm and checks nothing.
        TaskEntry::Maps(_) if task.memory().is_some() && !task.may_see_memory(c) => {
            Err(Errno::EACCES)
        }
        TaskEntry::Pagemap if !task.may_see_memory(c) => Err(Errno::EACCES),
        TaskEntry::Exe | TaskEntry::Cwd | TaskEntry::Root | TaskEntry::Namespace(_)
            if !task.may_access(c) =>
        {
            Err(Errno::EACCES)
        }
        _ => Ok(()),
    }
}

/// What of [`check`] the lookup of the name asks, as an open that follows no link
/// comes to: of a link of `fd`, or `exe`, `cwd`, `root` and those of `ns`, not
/// whether the task may be read, which following it asks.
pub(super) fn named(c: &Context<'_>, task: &Task, entry: TaskEntry) -> Result<(), Errno> {
    match entry {
        TaskEntry::Descriptor(n) => {
            descriptors_permission(c, task, crate::permissions::MAY_EXEC)?;
            descriptor(task, n).map(drop).ok_or(Errno::ENOENT)
        }
        TaskEntry::Exe | TaskEntry::Cwd | TaskEntry::Root | TaskEntry::Namespace(_) => Ok(()),
        _ => check(c, task, entry),
    }
}

/// Whether the reader may read (`MAY_READ`) or look in (`MAY_EXEC`) the
/// task's `fd`, 0500 and its owner's, as Linux's `proc_fd_permission`
/// decides: by its mode, and always in the reader's own process.
pub(super) fn descriptors_permission(c: &Context<'_>, task: &Task, mask: u32) -> Result<(), Errno> {
    if task.pid == c.process.pid {
        return Ok(());
    }
    let stat = crate::proc::as_opened(task.owned(crate::proc::descriptors_stat()));
    crate::permissions::permission(&c.process.credentials, &stat, mask)
}
/// Whether the reader may see the task's mappings in `map_files` (`EACCES`),
/// ([`Task::may_see_memory`]); one without memory has none to refuse.
pub(super) fn may_list_mapped(c: &Context<'_>, task: &Task) -> Result<(), Errno> {
    if task.memory().is_some() && !task.may_see_memory(c) {
        return Err(Errno::EACCES);
    }
    Ok(())
}
/// Whether the caller may follow a link of `map_files`: with CAP_SYS_ADMIN
/// or CAP_CHECKPOINT_RESTORE in the first user namespace, as Linux's
/// `checkpoint_restore_ns_capable(&init_user_ns)` (`EPERM`).
pub(super) fn may_follow_mapped(c: &Context<'_>) -> Result<(), Errno> {
    let creds = &c.process.credentials;
    if creds.capable(crate::credentials::CAP_SYS_ADMIN)
        || creds.capable(crate::credentials::CAP_CHECKPOINT_RESTORE)
    {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}
/// Whether `vma` maps a file (Linux's `vm_file`), as shared anonymous
/// memory does too, but not the special mappings `[vvar]`,
/// `[vvar_vclock]` and `[vdso]`, which Linux makes of no file.
fn maps_file(vma: &paludarium_mmu::Vma) -> bool {
    vma.file.as_ref().is_some_and(|file| {
        !file.source
            || file
                .name
                .as_ref()
                .is_none_or(|name| name.first() != Some(&b'['))
    })
}
/// The VMA of a file that a link of `map_files` names: one that starts at
/// `start` and ends at `end`, and maps a file (Linux's `find_exact_vma` with
/// a `vm_file`).
pub(super) fn mapped_file(task: &Task, start: u64, end: u64) -> Option<paludarium_mmu::Vma> {
    let vma = task.memory()?.vma_from(start)?;
    (vma.start == start && vma.end == end && maps_file(&vma)).then_some(vma)
}
/// The open file of the mapping that a link of `map_files` names
/// ([`mapped_file`], [`mapped_open_file`]): the mapping, its file and the
/// shared memory it shows are of one look, so the file is the one at just
/// this range. `None` for a mapping of huge pages (a hugetlbfs file, a
/// System V segment of them) and of a `memfd_secret` file, whose file
/// systems were not asked here.
pub(super) fn mapped_file_at(task: &Task, start: u64, end: u64) -> Option<super::Descriptor> {
    let (vma, source, shared) = task.memory()?.vma_with_source(start)?;
    if vma.start != start || vma.end != end || !maps_file(&vma) {
        return None;
    }
    let attached = source
        .as_ref()
        .and_then(|source| source.as_any())
        .and_then(|any| any.downcast_ref::<crate::shm::Attachment>());
    match (&source, attached) {
        (Some(_), Some(attached)) if attached.huge() => None,
        // Shared memory of no name, of `/dev/zero` and of System V.
        (None, _) | (Some(_), Some(_)) => {
            let file = crate::shared_memory::file(shared?)?;
            Some(super::Descriptor::unnamed(std::sync::Arc::new(file), false))
        }
        (Some(source), None) => {
            if source.secret() || crate::hugetlb::mapped_file(&**source).is_some() {
                return None;
            }
            source_open_file(&vma, source)
        }
    }
}
/// The VMAs of files `map_files` lists, in order.
fn mapped_files(task: &Task) -> Vec<paludarium_mmu::Vma> {
    let Some(memory) = task.memory() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut next = 0;
    while let Some(vma) = memory.vma_from(next) {
        next = vma.end;
        if maps_file(&vma) {
            found.push(vma);
        }
    }
    found
}
/// The open file of a mapping, which a link of `map_files` leads to: an
/// ordinary file's, or an inode's of no type ([`super::MappedInode`]);
/// or shared memory's ([`crate::shared_memory`]); `None` for a mapping of a
/// hugetlbfs file.
pub(super) fn mapped_open_file(
    task: &Task,
    vma: &paludarium_mmu::Vma,
) -> Option<super::Descriptor> {
    let memory = task.memory()?;
    let source = memory.vma_source(vma.start);
    let source = match source {
        Some(source)
            if !source
                .as_any()
                .is_some_and(|any| any.is::<crate::shm::Attachment>()) =>
        {
            source
        }
        _ => {
            let file = crate::shared_memory::file(memory.shared_pages(vma.start)?)?;
            return Some(super::Descriptor::unnamed(std::sync::Arc::new(file), false));
        }
    };
    source_open_file(vma, &source)
}
/// The open file of the mapping `vma` whose file is `source`, for
/// [`mapped_open_file`].
fn source_open_file(
    vma: &paludarium_mmu::Vma,
    source: &std::sync::Arc<dyn paludarium_mmu::PageSource>,
) -> Option<super::Descriptor> {
    let source = &**source;
    if let Some(file) = crate::hugetlb::mapped_file(source) {
        return Some(super::Descriptor::unnamed(file, false));
    }
    if let Some(inode) = super::MappedInode::of(source) {
        return Some(super::Descriptor::unnamed(inode, false));
    }
    let pages = source
        .as_any()?
        .downcast_ref::<crate::page_cache::FilePages>()?;
    let mut d = super::Descriptor::unnamed(std::sync::Arc::clone(pages.file()), false);
    let name = vma.file.as_ref()?.name.clone()?;
    d.path = name
        .strip_suffix(b" (deleted)")
        .map_or(name.clone(), <[u8]>::to_vec);
    Some(d)
}
/// Lets the shared memory whose file `d` is, about to be opened through its
/// link in `map_files`, end where that file does from now on: only such an
/// open can make it shorter.
pub(super) fn ends_as_its_file(c: &Context<'_>, d: &super::Descriptor) {
    let any = d.file.as_any();
    let memfd = any.and_then(|any| any.downcast_ref::<crate::memfd::Memfd>());
    let Some((memory, _)) = memfd.and_then(crate::memfd::Memfd::memory) else {
        return;
    };
    crate::shared_memory::ends(c, &memory);
}
/// The link's `stat` in `map_files`: 0400, with 0200 when its file is open
/// for writing, as Linux's `proc_map_files_instantiate` gives it from the
/// file's `f_mode`, and of size 64. Shared anonymous memory's file is open
/// for both; another mapping not of an ordinary file, as a `shmat`'s, is
/// taken as its `VM_MAYWRITE` tells, which a shared mapping has only when it
/// is. A private one, as the program's own of the file `execve` opened to
/// read, tells nothing by it and is taken as open to read.
fn mapped_link_stat(task: &Task, vma: &paludarium_mmu::Vma) -> FileStat {
    const WRITTEN: u64 = paludarium_mmu::vm::MAYSHARE | paludarium_mmu::vm::MAYWRITE;
    let shared_memory = |d: &super::Descriptor| {
        let any = d.file.as_any();
        any.and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
            .is_some_and(crate::memfd::Memfd::is_shared_memory)
    };
    let writes = match mapped_open_file(task, vma).filter(|d| !shared_memory(d)) {
        Some(d) => d.file.flags() & 3 != 0,
        None => {
            vma.file.as_ref().is_some_and(|file| !file.source) || vma.flags & WRITTEN == WRITTEN
        }
    };
    FileStat {
        mode: 0o120_400 | if writes { 0o200 } else { 0 },
        links: 1,
        size: 64,
        blocks: Some(0),
        ..FileStat::default()
    }
}
/// Whose the task's descriptors are ([`super::Holder`]); `None` once it has
/// ended.
pub(super) fn holder(task: &Task) -> Option<super::Holder> {
    task.holds().then(|| task.public.files.holder()).flatten()
}
/// Descriptor `n` of the task while it is open; none once it has ended.
pub(super) fn descriptor(task: &Task, n: u32) -> Option<super::Descriptor> {
    task.holds()
        .then(|| task.public.files.descriptor(n))
        .flatten()
}
/// How many descriptors the task has open, none once it has ended.
fn open_count(task: &Task) -> u64 {
    if task.holds() {
        task.public.files.open_count() as u64
    } else {
        0
    }
}
/// [`open_count`] of the task `held` keeps at each `fstat` of its `fd`, as
/// Linux's `proc_readfd_count` asks for the task then; none once it is gone.
pub(super) fn live_descriptors(held: crate::proc::Held) -> crate::proc::LiveCount {
    std::sync::Arc::new(move || {
        let processes = held.upgrade()?;
        let (pid, tid) = held.ids();
        processes.descriptors_of(pid, tid)
    })
}
/// How many threads the process `held` keeps has at each `fstat` of its
/// `task`; none once it was reaped.
pub(super) fn live_threads(held: crate::proc::Held) -> crate::proc::LiveCount {
    std::sync::Arc::new(move || {
        let processes = held.upgrade()?;
        let (pid, _) = held.ids();
        let view = processes.view(pid)?;
        Some(threads_of(&view.group, pid) as u64)
    })
}
/// The task's open descriptors, none once it has ended.
pub(super) fn descriptors(task: &Task) -> Vec<(u32, super::Descriptor)> {
    if task.holds() {
        task.public.files.all()
    } else {
        Vec::new()
    }
}

/// The contents of `status`, `statm`, `limits`, `auxv` or `comm`, and the others made of the task; `None` for any other entry.
pub(super) fn content(c: &Context<'_>, task: &Task, entry: TaskEntry) -> Option<Vec<u8>> {
    let cpus = crate::cpus::possible(c.host);
    text(task, entry, &c.process.credentials.user, c.processes, cpus)
}
/// [`content`] of `entry`, the IDs in it as user namespace `reader` sees
/// them, and what it names, and the pages its address space has pinned, as
/// `processes` knows them, on a machine of `cpus` CPUs.
fn text(
    task: &Task,
    entry: TaskEntry,
    reader: &crate::users::UserNs,
    processes: &crate::processes::Processes,
    cpus: usize,
) -> Option<Vec<u8>> {
    let public = &task.public;
    let pins = &processes.perf_events;
    let seen = crate::proc_mounts::current();
    let (ignored, caught) = task.handled();
    Some(match entry {
        TaskEntry::Comm => crate::proc::render_comm(&public.name),
        TaskEntry::Statm => crate::proc::render_statm(task.memory(), task.code()),
        TaskEntry::Limits => crate::proc::render_limits(&task.view.limits),
        TaskEntry::ArchStatus => crate::proc::render_arch_status(),
        TaskEntry::PatchState => crate::proc::render_patch_state(),
        // The task's own, the leader's for the process. A guest thread is
        // seen to wait for no CPU, and as nothing preempts it, it comes onto
        // one at its start and after each time it went to sleep: once more
        // than those while it runs.
        TaskEntry::Schedstat => {
            let group = &task.view.group;
            let slept = group.last_thread_usage(task.tid).map_or(0, |usage| {
                usage.switches.load(std::sync::atomic::Ordering::SeqCst)
            });
            crate::proc::render_schedstat(
                group.last_thread_cpu(task.tid).unwrap_or(0),
                0,
                slept.saturating_add(u64::from(task.state.0 == 'R')),
            )
        }
        TaskEntry::Ksm(stat) => crate::proc::render_ksm(task.memory(), stat),
        // The process's POSIX timers as they are now, each thread numbered
        // as the proc file system it is read through numbers it, while it
        // is there.
        TaskEntry::Timers => {
            let space = seen.as_ref().and_then(|view| view.space());
            let process = space.map_or(task.pid, |space| space.number(task.pid));
            crate::proc::render_timers(&task.view.group.listed_timers(), process, |thread| {
                processes
                    .refers(thread)
                    .then(|| space.map_or(thread.id, |space| space.number(thread.id)))
            })
        }
        // What its exec saved, as Linux's `auxv_read`; nothing once its
        // memory is gone, when it no longer opens.
        TaskEntry::Auxv if task.memory().is_some() => task.view.group.auxv(),
        TaskEntry::Auxv => Vec::new(),
        TaskEntry::IdMap(ids) => public.credentials.user.map_text(ids, reader),
        // The control group's path from the root of the reader's control
        // group namespace (Linux's `proc_cgroup_show`): one group, the
        // root, of the unified hierarchy (ID 0, no controllers named).
        TaskEntry::Cgroup => b"0::/\n".to_vec(),
        // As Linux's `proc_loginuid_read` and `proc_sessionid_read` write
        // them, with no newline: the login user as the opener's namespace
        // has it (-1 for none or one it does not map), and the session.
        TaskEntry::LoginUid => {
            let login = task.view.group.login(task.tid);
            reader
                .id_of(crate::users::Ids::User, login.user)
                .unwrap_or(crate::users::INVALID)
                .to_string()
                .into_bytes()
        }
        TaskEntry::SessionId => task
            .view
            .group
            .login(task.tid)
            .session
            .to_string()
            .into_bytes(),
        TaskEntry::Setgroups => public.credentials.user.setgroups_text().to_vec(),
        // Nothing once it has ended, whose open is `EINVAL` ([`mounts`]).
        TaskEntry::Mounts(table) => mounts(task).map_or_else(Vec::new, |view| {
            crate::proc::render(&view.fs.mounts(), table, &view.root)
        }),
        // The environment strings as they are in its memory now; nothing for
        // a zombie.
        TaskEntry::Environ => {
            let (_, (start, end)) = task.string_ranges();
            let length = usize::try_from(end - start).unwrap_or(0);
            let mut bytes = vec![0; length];
            if !task.read(start, &mut bytes) {
                bytes.clear();
            }
            bytes
        }
        // Numbered as the proc file system it is read through numbers it.
        TaskEntry::Status => crate::proc::render_status(&crate::proc::Status {
            name: &public.name,
            umask: task.holds().then(|| public.files.umask()),
            state: task.state.1,
            tgid: task.pid,
            pid: task.tid,
            parent: task.view.parent,
            tracer: task.tracer,
            group_id: task.view.group_id,
            session: task.view.session,
            space: &task.view.space,
            from: seen.as_ref().and_then(|view| view.space()),
            descriptors: task.holds().then(|| public.files.descriptors()),
            memory: task.memory().and_then(|memory| {
                let mut lines = crate::proc::status_memory(memory, task.code())?;
                lines.pinned = memory.id().map_or(0, |space| pins.pinned(space));
                Some(lines)
            }),
            space_flags: task
                .memory()
                .and_then(paludarium_mmu::MemoryView::thp_disable)
                .map(|thp| crate::proc::SpaceFlags {
                    core_dumping: task.view.group.dumping_core(),
                    thp_enabled: thp != paludarium_mmu::ThpDisable::Completely,
                }),
            threads: task.threads(),
            // The task's own, the leader's for the process.
            switches: task
                .view
                .group
                .last_thread_usage(task.tid)
                .map_or(0, |usage| {
                    usage.switches.load(std::sync::atomic::Ordering::SeqCst)
                }),
            queued: task.view.group.queued_signals(task.tid),
            queue_limit: task.view.queue_limit,
            pending: task.view.group.own_pending(task.tid),
            shared_pending: task.view.group.shared_pending(),
            blocked: public.blocked,
            ignored,
            caught,
            // The task's own, or every task's after a TSYNC gave it.
            no_new_privs: public.no_new_privs || task.view.group.no_new_privs(),
            seccomp: public.seccomp,
            // Every CPU that may be brought up until `sched_setaffinity`
            // gives it others.
            cpus: (
                &task
                    .view
                    .group
                    .affinity(task.tid)
                    .map_or_else(|| crate::cpus::Set::first(cpus), crate::cpus::Set::of),
                cpus,
            ),
            credentials: &public.credentials,
            reader,
        }),
        _ => return None,
    })
}

/// `stat` of the task, which shows a reader where its memory is only if
/// Linux's `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` lets it read the
/// task (`permitted`), as `do_task_stat` decides at each read. Its start
/// time is in the reader's time namespace, `boottime` its boot-time offset.
fn render_stat(task: &Task, permitted: bool, boottime: i64) -> Vec<u8> {
    let (ignored, caught) = task.handled();
    let (arguments, environment) = task.string_ranges();
    let (virtual_size, start_brk) = task
        .memory()
        .and_then(paludarium_mmu::MemoryView::size_and_break)
        .unwrap_or((0, 0));
    let threads = task.threads();
    let sched = task.view.group.sched(task.tid);
    // Numbered as the proc file system it is read through numbers them, 0
    // for one outside its PID namespace.
    let shown = |id: u32| crate::files::shown_number(id).unwrap_or(id);
    let seen = crate::proc_mounts::current();
    let (tty, foreground) = crate::pty::stat_fields(
        task.view.terminal.as_deref(),
        seen.as_ref().and_then(|view| view.space()),
    );
    crate::proc::render_stat(&crate::proc::ProcessStat {
        pid: shown(task.tid),
        name: &task.public.name,
        state: task.state.0,
        // As root sees it: whether the task sleeps, though not for a
        // process of more than one thread as a whole.
        waiting: task.state.0 != 'R' && (task.thread || threads < 2),
        exit_signal: task.view.exit_signal,
        parent: shown(task.view.parent),
        group: shown(task.view.group_id),
        session: shown(task.view.session),
        terminal: (tty, foreground),
        // As `do_task_stat`: the process's, or for a path under `task` the
        // thread's own.
        cpu: if task.thread {
            task.view
                .group
                .last_thread_times(task.tid)
                .unwrap_or_default()
        } else {
            task.view.group.process_times()
        },
        children_cpu: task.view.group.children_times(task.view.children_cpu),
        // As `do_task_stat`: the process's, its ended threads' too, or for
        // a path under `task` the thread's own.
        faults: if task.thread {
            task.view.group.thread_faults(task.tid)
        } else {
            task.view.group.process_faults()
        },
        children_faults: task.view.group.children_faults(),
        started: task
            .view
            .group
            .started(task.tid)
            .unwrap_or(0)
            .saturating_add_signed(boottime),
        resident: task
            .memory()
            .and_then(paludarium_mmu::MemoryView::resident_pages)
            .map_or(0, |(_, now)| now),
        nice: task.view.group.nice(task.tid).unwrap_or(0),
        policy: sched.policy,
        rt_priority: sched.priority,
        lent: task.view.group.futexes.lent(task.tid),
        // The CPU it was last seen on; before it was ever seen, the one it
        // would report (`getcpu`).
        processor: task.view.group.last_thread_usage(task.tid).map_or_else(
            || task.view.group.lowest_cpu(task.tid),
            |usage| usage.last_cpu.load(std::sync::atomic::Ordering::SeqCst),
        ),
        threads,
        virtual_size,
        rss_limit: task.view.rss_limit,
        memory: task.memory().is_some(),
        permitted,
        code: task.code(),
        data: if task.holds() {
            task.view.group.data()
        } else {
            (0, 0)
        },
        start_stack: task.start_stack(),
        start_brk,
        arguments,
        environment,
        pending: task.view.group.own_pending(task.tid),
        blocked: task.public.blocked,
        ignored,
        caught,
        // As Linux's `do_task_stat`: the process's group exit or stop code
        // for its own `stat` (`group_exit_code`, a stop's until a wait
        // reports it), else the task's own `exit_code`, the leader's for the
        // process: its ptrace stop's until a wait reports it, or the
        // leader's `exit` before the other threads'; the same wait status
        // once it has ended.
        exit_code: match task.view.stop_report {
            _ if task.view.zombie => task.view.exit_code,
            Some(signal) if !task.thread => signal,
            _ if task.stop_code != 0 => task.stop_code,
            _ if task.tid == task.pid => task.view.exit_code,
            _ => 0,
        },
    })
}

/// The mounts of the task's mount namespace and its root, which
/// `mountinfo` and `mounts` show; `None` for a task that has ended, whose
/// open Linux's `mounts_open_common` refuses (`EINVAL`) as it has no
/// `nsproxy`, the leader of live threads too.
pub(super) fn mounts(task: &Task) -> Option<super::MountView> {
    if task.state.0 == 'Z' {
        return None;
    }
    task.public.files.mount_view()
}

/// `maps`, `smaps` or `smaps_rollup` (`kind`) of the task, opened with
/// `flags`, its files named from the reader's `root` as Linux's
/// `seq_file_path` names them; empty once it has ended, as Linux's
/// `m_start` finds no `mm` (`smaps_rollup`'s open is `ESRCH` then,
/// [`check`]), and `ESRCH` once `held` finds it reaped.
pub(super) fn maps(
    (task, held): (&Task, crate::proc::Held),
    kind: crate::proc::MapsKind,
    flags: u32,
    root: crate::proc::ReaderRoot,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let of = (task.memory().cloned(), held);
    std::sync::Arc::new(if kind == crate::proc::MapsKind::NumaMaps {
        let policies = policies(&task.view.group, task.tid);
        crate::proc::numa_maps_file(of, task.start_stack(), flags, root, policies, owner)
    } else {
        crate::proc::maps_file(of, task.start_stack(), flags, root, kind, owner)
    })
}
/// The memory policies of thread `tid` of `group` and of its address
/// space's ranges, as `numa_maps` shows them at each read.
pub(super) fn policies(
    group: &std::sync::Arc<crate::ThreadGroup>,
    tid: u32,
) -> crate::proc::Policies {
    let group = std::sync::Arc::clone(group);
    Box::new(move |start, end| group.numa().shown(tid, start, end))
}
/// `pagemap` of the task, opened with `flags`: its pages' entries;
/// `ESRCH` once it has no memory, as Linux's `pagemap_open`.
pub(super) fn pagemap(
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> Result<std::sync::Arc<dyn paludarium_host::FileHandle>, Errno> {
    let memory = task.memory().ok_or(Errno(3))?; // ESRCH
    Ok(std::sync::Arc::new(crate::proc::PagemapFile::open(
        memory.clone(),
        flags,
        owner,
    )))
}
/// `mem` of the task, opened with `flags`, as Linux's `mem_open` takes it
/// (`proc_mem_open` with `PTRACE_MODE_ATTACH`, then `mm_access` with the
/// filesystem IDs): `ESRCH` once it has no memory; `EACCES` unless the
/// memory is the reader's own or the reader may attach to the task
/// ([`crate::processes::may_attach_task`], which a thread of its own
/// process always may). The file keeps that memory, which it reads and
/// writes until it is gone ([`crate::proc::MemFile`]).
pub(super) fn mem(
    c: &Context<'_>,
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> Result<std::sync::Arc<dyn paludarium_host::FileHandle>, Errno> {
    // The reader's own process's memory is the reader's, but for a leader
    // that is gone, which has none.
    let memory = if task.pid == c.process.pid && !task.gone {
        c.mem.view()
    } else {
        task.memory().ok_or(Errno(3))?.clone() // ESRCH
    };
    let own = task.pid == c.process.pid || memory.is_of(c.mem);
    if !own
        && !crate::processes::may_attach_task(
            c.processes,
            (c.process.pid, &c.process.credentials),
            (task.pid, &task.view, &task.public),
            false,
        )
    {
        return Err(Errno::EACCES);
    }
    Ok(std::sync::Arc::new(crate::proc::MemFile::open(
        memory, flags, owner,
    )))
}
/// `clear_refs` of the task, opened with `flags`: a write acts on the
/// address space the task has then (`get_task_mm`), as Linux's
/// `clear_refs_write`, and is `ESRCH` once it is gone.
pub(super) fn clear_refs(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let processes = crate::proc::Held::new(processes, task.pid, task.tid);
    let (pid, tid, thread) = (task.pid, task.tid, task.thread);
    let memory: crate::proc::CurrentMemory = std::sync::Arc::new(move || {
        let processes = processes.upgrade().ok_or(Errno(3))?; // ESRCH
        let view = processes.view(pid).ok_or(Errno(3))?;
        let member = view.group.threads().iter().any(|&(t, _)| t == tid);
        if thread && !member && tid != pid {
            return Err(Errno(3));
        }
        // A zombie, or a leader that ended before its other threads, has
        // no address space left to clear.
        if view.zombie || (tid == pid && !member) {
            return Ok(None);
        }
        Ok(view
            .group
            .public(tid)
            .or_else(|| view.group.public(pid))
            .and_then(|public| public.memory))
    });
    std::sync::Arc::new(crate::proc::ClearRefsFile::open(memory, flags, owner))
}
/// Who owns, at each `fstat`, the task's directory, or its `ns` (`open`
/// false), as Linux's `pid_getattr` asks `task_dump_owner` then: root once
/// the task is gone.
pub(super) fn live_owner(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    open: bool,
) -> crate::proc::LiveOwner {
    own_live_owner(processes, task.pid, task.tid, open)
}
/// [`live_owner`] of thread `tid` of process `pid`.
pub(crate) fn own_live_owner(
    processes: &std::sync::Arc<crate::processes::Processes>,
    pid: u32,
    tid: u32,
    open: bool,
) -> crate::proc::LiveOwner {
    // Weak, as the file that holds it sits in a descriptor table of theirs.
    let processes = crate::proc::Held::new(processes, pid, tid);
    std::sync::Arc::new(move || {
        let Some(view) = processes
            .upgrade()
            .and_then(|processes| processes.view(pid))
        else {
            return (0, 0);
        };
        // As [`Task::owned`].
        match view.group.public(tid) {
            Some(public) if open || view.dumpable.user() => {
                (public.credentials.euid, public.credentials.egid)
            }
            Some(_) => dump_root(&view.exec_user),
            None => (0, 0),
        }
    })
}
/// Who owns an undumpable task's files, as Linux's `task_dump_owner`: root
/// of the user namespace its program runs in, or, where that namespace
/// maps no root, the first one's.
pub(super) fn dump_root(exec_user: &crate::namespaces::Namespace) -> (u32, u32) {
    use crate::users::Ids;
    (
        exec_user.kernel_of(Ids::User, 0).unwrap_or(0),
        exec_user.kernel_of(Ids::Group, 0).unwrap_or(0),
    )
}
/// What a file of the task's that is made when it is read
/// ([`crate::proc::single_file`]) finds then, as Linux's `proc_single_show`
/// does: the task's process, the thread it shows (or its process's, for a
/// zombie), and who reads it. A thread or process that has been reaped is
/// `ESRCH`.
struct AtRead {
    processes: std::sync::Arc<crate::processes::Processes>,
    view: crate::processes::ProcessView,
    pid: u32,
    target: PublicThread,
    reader_pid: u32,
    reader: Reader,
}
/// Who reads a file of a task's.
enum Reader {
    /// A thread of the task's own process, which may read it all.
    Own,
    /// A thread of another process, as it last published itself.
    Other(Box<PublicThread>),
    /// A thread that has not published itself, or whose process is gone:
    /// no reader that may see the task.
    Unknown,
}
impl AtRead {
    fn find(
        processes: &crate::proc::Held,
        (pid, tid, thread): (u32, u32, bool),
    ) -> Result<Self, Errno> {
        let processes = processes.upgrade().ok_or(Errno(3))?; // ESRCH
        let view = processes.view(pid).ok_or(Errno(3))?;
        let member = view.group.threads().iter().any(|&(t, _)| t == tid);
        if thread && !member && tid != pid {
            return Err(Errno(3));
        }
        let target = view
            .group
            .public(tid)
            .or_else(|| view.group.public(pid))
            .unwrap_or_default();
        let (reader_pid, reader_tid) = crate::proc::caller();
        let reader = if reader_pid == pid {
            Reader::Own
        } else {
            processes
                .view(reader_pid)
                .and_then(|reader| reader.group.public(reader_tid))
                .map_or(Reader::Unknown, |reader| Reader::Other(Box::new(reader)))
        };
        Ok(Self {
            processes,
            view,
            pid,
            target,
            reader_pid,
            reader,
        })
    }
    /// Whether the reader may read the task, as Linux's
    /// `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` decides: its own
    /// process always, and another as its dumpability lets, which a zombie
    /// keeps (`task_still_dumpable`).
    fn may_read(&self) -> bool {
        match &self.reader {
            Reader::Own => true,
            Reader::Other(reader) => reader.credentials.may_read_task(
                &self.target.credentials,
                (self.view.dumpable.user(), &self.view.exec_user),
                false,
            ),
            Reader::Unknown => false,
        }
    }
    /// Whether the reader may attach to the task, as Linux's `lock_trace`
    /// asks with `PTRACE_MODE_ATTACH_FSCREDS`
    /// ([`crate::processes::may_attach_task`] with the filesystem IDs).
    fn may_attach(&self) -> bool {
        match &self.reader {
            Reader::Own => true,
            Reader::Other(reader) => crate::processes::may_attach_task(
                &self.processes,
                (self.reader_pid, &reader.credentials),
                (self.pid, &self.view, &self.target),
                false,
            ),
            Reader::Unknown => false,
        }
    }
}
/// The root of the thread that reads, at each read: the caller's, as its
/// process last published its files ([`crate::proc::caller`]), so a
/// `chroot` after the open, or another process that got the descriptor,
/// names files from its own root, as Linux's `d_path` takes `current`'s.
/// The opener's `root` stands in for a reader not found (none in a unit
/// test, or one that has ended).
pub(super) fn reader_root(c: &Context<'_>, opener: Vec<u8>) -> crate::proc::ReaderRoot {
    let processes = std::sync::Arc::downgrade(c.processes);
    Box::new(move || {
        let (pid, tid) = crate::proc::caller();
        processes
            .upgrade()
            .and_then(|processes| processes.view(pid))
            .and_then(|view| view.group.public(tid))
            .and_then(|reader| reader.files.root())
            .unwrap_or_else(|| opener.clone())
    })
}
/// What a file of the task keeps of it ([`crate::proc::Held`]), below
/// `/proc/<named>`, with who owns its directories now.
pub(super) fn held(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    named: u32,
) -> crate::proc::Held {
    let owner = |stat: FileStat| {
        let stat = task.owned(stat);
        (stat.uid, stat.gid)
    };
    crate::proc::Held::new(processes, task.pid, task.tid)
        .below(processes.task_ref(named))
        .owned_by([
            owner(crate::proc::directory_stat()),
            owner(crate::proc::descriptors_stat()),
        ])
}
/// The `stat` of a directory of a task that is gone, `below` its process's
/// directory ([`super::below_task`]), which `task` kept, as Linux's
/// `getattr` gives it from the inode alone: the process's or a thread's
/// directory and their `ns` are root's (`pid_getattr`), `task`, `net` and the rest
/// keep the owner their last lookup gave them, and `fd` is `ENOENT`
/// (`proc_readfd_count`). None for a directory paludarium does not know
/// there.
pub(super) fn gone_stat(
    c: &Context<'_>,
    path: &Route,
    below: &[Vec<u8>],
    task: &crate::proc::Held,
) -> Option<Result<(FileStat, u64, u32), Errno>> {
    let last = match below {
        [] => None,
        [task, _] if task == b"task" => None,
        [name] | [_, _, name] => Some(&name[..]),
        _ => return None,
    };
    let (stat, root) = match last {
        None => (crate::proc::task_directory_stat(!below.is_empty()), true),
        Some(b"task") if below.len() == 1 => (crate::proc::directory_stat(), false),
        Some(b"net" | b"fdinfo") => (crate::proc::directory_stat(), false),
        Some(b"map_files") => (crate::proc::descriptors_stat(), false),
        Some(b"ns") => (crate::proc::namespaces_stat(), true),
        Some(b"fd") => return Some(Err(Errno::ENOENT)),
        _ => return None,
    };
    let (uid, gid) = if root { (0, 0) } else { task.owner(stat.mode) };
    Some(Ok((
        FileStat {
            inode: task.inode(below),
            uid,
            gid,
            ..stat
        },
        device(c, path),
        SMALL_BLOCK_SIZE,
    )))
}
/// The task's process, thread and whether it is a thread's file, for
/// [`AtRead::find`], with what the file keeps of it ([`Held`]).
fn at_read(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
) -> (crate::proc::Held, (u32, u32, bool)) {
    (
        crate::proc::Held::new(processes, task.pid, task.tid),
        (task.pid, task.tid, task.thread),
    )
}
/// `io` of the task: its counts, of the thread or of the whole process,
/// made when it is read, as Linux's `do_io_accounting`. The reader then must
/// be of its process or one `ptrace_may_access` lets read it with its file
/// system IDs (`EACCES`), and a task that has been reaped is `ESRCH`. A
/// zombie keeps its dumpable flag for it, as Linux 7.1 and later do.
pub(super) fn io(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let now = AtRead::find(&processes, which)?;
        if !now.may_read() {
            return Err(Errno::EACCES);
        }
        let (_, tid, thread) = which;
        Ok(crate::io_accounting::render(
            now.view.group.io(thread.then_some(tid)),
        ))
    });
    std::sync::Arc::new(crate::proc::single_file(
        text,
        flags,
        crate::proc::private_stat(0),
        owner,
    ))
}
/// `personality` of the task, as Linux's `proc_pid_personality` writes it
/// when it is read: the thread's execution domain and flags, in 8 hex
/// digits, for a reader that may attach to it (`lock_trace`, else `EPERM`).
/// 0400.
pub(super) fn personality(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let now = AtRead::find(&processes, which)?;
        if !now.may_attach() {
            return Err(Errno::EPERM);
        }
        Ok(format!("{:08x}\n", now.target.personality).into_bytes())
    });
    std::sync::Arc::new(crate::proc::single_file(
        text,
        flags,
        crate::proc::private_stat(0),
        owner,
    ))
}
/// The memory pages of the task's process, while a thread of it still runs
/// in its address space (Linux's `find_lock_task_mm`).
fn process_memory(view: &crate::processes::ProcessView) -> Option<paludarium_mmu::MemoryView> {
    if view.zombie {
        return None;
    }
    view.group
        .threads()
        .iter()
        .find_map(|&(tid, _)| view.group.public(tid)?.memory)
}
/// `oom_score`, `oom_adj` or `oom_score_adj` of the task, as Linux's
/// `proc_oom_score`, `oom_adj_read` and `oom_score_adj_read` write them
/// when they are read, from its process's `oom_score_adj` then: `oom_adj`
/// scaled to -17 to 15 (15 for 1000), and `oom_score` as
/// `oom_badness` finds it, in thousandths of the memory, plus 1000, by
/// two thirds: 0 for a process the OOM killer leaves (`oom_score_adj`
/// -1000, a `vfork` child that has neither exec'd nor exited, or one with
/// no memory), else from its resident pages and its `oom_score_adj` in
/// thousandths of the memory there is (`totalram_pages` of the machine
/// `sysinfo` reports, and no swap). Nothing counts page tables here.
/// `oom_adj` and `oom_score_adj` take a write as `oom_adj_write` and
/// `oom_score_adj_write` ([`oom_writer`]). `ESRCH` once the task has been
/// reaped.
pub(super) fn oom(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    kind: crate::proc::OomFile,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    use crate::proc::OomFile;
    let (weak, which) = at_read(processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let now = AtRead::find(&weak, which)?;
        let (adj, vfork) = now.processes.oom(now.pid).ok_or(Errno(3))?;
        let text = match kind {
            OomFile::ScoreAdj => format!("{adj}\n"),
            OomFile::Adj => format!("{}\n", oom_adj(adj)),
            OomFile::Score => {
                let resident = process_memory(&now.view)
                    .and_then(|memory| memory.resident_pages())
                    .map(|(_, now)| now);
                format!("{}\n", oom_score(adj, vfork, resident))
            }
        };
        Ok(text.into_bytes())
    });
    let file = crate::proc::single_file(text, flags, stat, owner);
    std::sync::Arc::new(match kind {
        OomFile::Score => file,
        OomFile::Adj => file
            .not_seq_opened()
            .writing(oom_writer(processes, task, true))
            .reading(|count, _| Ok(count.min(12))),
        OomFile::ScoreAdj => file
            .not_seq_opened()
            .seeking_anywhere()
            .writing(oom_writer(processes, task, false))
            .reading(|count, _| Ok(count.min(12))),
    })
}
/// `oom_adj` of `oom_score_adj` `adj` (`oom_adj_read`).
fn oom_adj(adj: i16) -> i32 {
    const OOM_DISABLE: i32 = -17;
    const OOM_ADJUST_MAX: i32 = 15;
    if adj == 1000 {
        OOM_ADJUST_MAX
    } else {
        (i32::from(adj) * -OOM_DISABLE / 1000).min(OOM_ADJUST_MAX)
    }
}
/// `oom_score` of a process (`proc_oom_score`), of `oom_score_adj` `adj`
/// and `resident` pages, or none when no thread of it runs in its memory.
fn oom_score(adj: i16, vfork: bool, resident: Option<u64>) -> u64 {
    // `totalram_pages() + total_swap_pages`.
    const TOTAL: i64 = (crate::syscalls::SYSINFO_RAM / 4096) as i64;
    let Some(resident) = resident.filter(|_| adj != -1000 && !vfork) else {
        return 0;
    };
    let badness = i64::try_from(resident).unwrap_or(i64::MAX) + i64::from(adj) * (TOTAL / 1000);
    // In C's arithmetic, which divides toward zero.
    u64::try_from((1000 + badness * 1000 / TOTAL) * 2 / 3).unwrap_or(0)
}
/// The write operation of `oom_adj` (`legacy`) or `oom_score_adj`, as
/// Linux's `oom_adj_write` and `oom_score_adj_write`: of what is written
/// it takes up to 12 bytes (`PROC_NUMBUF` less one), which it returns, as
/// `kstrtoint` reads them with their spaces stripped; a value outside -1000
/// to 1000 (for `oom_adj`, -16 to 15 or -17, which it scales by 1000 / 17,
/// and 15 to 1000) is `EINVAL`, and the task's process then takes it with
/// the writer's `CAP_SYS_RESOURCE` ([`crate::processes::Processes::set_oom`]).
/// The file position stays where it was.
fn oom_writer(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    legacy: bool,
) -> crate::seq::Writer {
    let (weak, which) = at_read(processes, task);
    Box::new(move |bytes, position| {
        let count = bytes.len().min(12);
        let value = crate::kstrto::int(crate::kstrto::strstrip(&bytes[..count]), 0)?;
        let value = if legacy {
            if !(-16..=15).contains(&value) && value != -17 {
                return Err(Errno::EINVAL);
            }
            if value == 15 { 1000 } else { value * 1000 / 17 }
        } else {
            if !(-1000..=1000).contains(&value) {
                return Err(Errno::EINVAL);
            }
            value
        };
        let now = AtRead::find(&weak, which)?;
        let resource = crate::proc::caller_credentials(&now.processes)
            .is_some_and(|writer| writer.capable(crate::credentials::CAP_SYS_RESOURCE));
        let value = i16::try_from(value).map_err(|_| Errno::EINVAL)?;
        now.processes.set_oom(now.pid, value, legacy, resource)?;
        Ok((count, position))
    })
}
/// `sched` of the task, as Linux's `sched_show` makes it at each read
/// ([`crate::proc::render_sched`]): of the thread, the leader for the
/// process, numbered as the proc file system it is read through numbers
/// it; `ESRCH` once it has been reaped. A write, as Linux's `sched_write`,
/// clears the schedstats, of which there are none here, takes all that is
/// written and leaves the position where it was; `ESRCH` once the task has
/// been reaped.
fn sched(
    c: &Context<'_>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(c.processes, task);
    let held = processes.clone();
    let host = std::sync::Arc::clone(c.shared_host);
    let seen = crate::proc_mounts::current();
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        crate::proc_mounts::viewing(seen.clone(), || {
            let AtRead {
                processes, view, ..
            } = AtRead::find(&processes, which)?;
            let (_, reader) = crate::proc::caller();
            let task = shown(&processes, view, which, reader).ok_or(Errno(3))?;
            let group = &task.view.group;
            let usage = group.last_thread_usage(task.tid);
            let count = |pick: fn(&crate::Usage) -> &std::sync::atomic::AtomicU64| {
                usage.as_ref().map_or(0, |usage| {
                    pick(usage).load(std::sync::atomic::Ordering::SeqCst)
                })
            };
            let monotonic = || host.clock(paludarium_host::ClockId::Monotonic);
            let (before, after) = (monotonic()?, monotonic()?);
            Ok(crate::proc::render_sched(&crate::proc::SchedShow {
                name: &task.public.name,
                pid: crate::files::shown_number(task.tid).unwrap_or(task.tid),
                threads: task.threads(),
                runtime: group.last_thread_cpu(task.tid).unwrap_or(0),
                migrations: count(|usage| &usage.migrations),
                switches: count(|usage| &usage.switches),
                nice: group.nice(task.tid).unwrap_or(0),
                sched: &group.sched(task.tid),
                base_slice: crate::syscalls::scheduler_slice(&*host).slice,
                memory: task.memory().is_some(),
                clock_delta: after.saturating_sub(before),
            }))
        })
    });
    std::sync::Arc::new(
        crate::proc::single_file(text, flags, stat, owner)
            .writing(Box::new(move |bytes, position| {
                AtRead::find(&held, which)?;
                Ok((bytes.len(), position))
            }))
            .reading(|_, _| Ok(0)),
    )
}
/// `autogroup` of the process, made when it is read, as Linux's
/// `sched_autogroup_show` makes it: its autogroup's number and nice value;
/// `ESRCH` once it has been reaped. A write sets that nice value for every
/// process in the autogroup ([`autogroup_writer`]).
fn autogroup(
    c: &Context<'_>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (weak, which) = at_read(c.processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let now = AtRead::find(&weak, which)?;
        let group = now.processes.autogroup(now.pid).ok_or(Errno(3))?;
        Ok(crate::proc::render_autogroup(group.id, group.nice()))
    });
    std::sync::Arc::new(
        crate::proc::single_file(text, flags, stat, owner)
            .writing(autogroup_writer(c, task))
            .reading(|count, _| Ok(count.min(12))),
    )
}
/// The write operation of `autogroup`, as Linux's `sched_autogroup_write`
/// and `proc_sched_autogroup_set_nice`: of what is written it takes up to
/// 12 bytes (`PROC_NUMBUF` less one), which it returns, as `kstrtoint`
/// reads them with their spaces stripped; `ESRCH` once the process has been
/// reaped; a nice value outside -20 to 19 is `EINVAL`, and one below 0
/// needs room in the writer's `RLIMIT_NICE` or `CAP_SYS_NICE` (`EPERM`).
/// Without `CAP_SYS_ADMIN` a write within a tenth of a second of the last
/// one that got this far, any process's, is `EAGAIN`. The file position
/// stays where it was.
fn autogroup_writer(c: &Context<'_>, task: &Task) -> crate::seq::Writer {
    let (weak, which) = at_read(c.processes, task);
    let host = std::sync::Arc::clone(c.shared_host);
    Box::new(move |bytes, position| {
        let count = bytes.len().min(12);
        let nice = crate::kstrto::int(crate::kstrto::strstrip(&bytes[..count]), 0)?;
        let now = AtRead::find(&weak, which)?;
        if !(-20..=19).contains(&nice) {
            return Err(Errno::EINVAL);
        }
        let (writer_pid, _) = crate::proc::caller();
        let writer = crate::proc::caller_credentials(&now.processes);
        let capable = |cap| writer.as_ref().is_some_and(|writer| writer.capable(cap));
        let nice_limit = now
            .processes
            .soft_limit(writer_pid, crate::processes::RLIMIT_NICE);
        if nice < 0
            && u64::from(20_i32.abs_diff(nice)) > nice_limit
            && !capable(crate::credentials::CAP_SYS_NICE)
        {
            return Err(Errno::EPERM);
        }
        let clock = host.clock(paludarium_host::ClockId::Monotonic)?;
        let mut last = now
            .processes
            .autogroups
            .last_change
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !capable(crate::credentials::CAP_SYS_ADMIN)
            && last.is_some_and(|at| clock < at.saturating_add(100_000_000))
        {
            return Err(Errno::EAGAIN);
        }
        *last = Some(clock);
        drop(last);
        let group = now.processes.autogroup(now.pid).ok_or(Errno(3))?;
        group.set_nice(nice);
        Ok((count, position))
    })
}
/// `coredump_filter` of the task, as Linux's `proc_coredump_filter_read`
/// writes it when it is read: the filter bits of its process's address
/// space in 8 hex digits, or nothing once no thread of it runs there; a
/// write sets them as `proc_coredump_filter_write` does, from what
/// `kstrtouint` reads in the base its prefix gives (of up to 34 bytes),
/// the low 9 bits of it, and is `ESRCH` with no address space. `ESRCH` once
/// the task has been reaped. The file position stays where it was.
pub(super) fn coredump_filter(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (weak, which) = at_read(processes, task);
    let text: crate::proc::Text = {
        let weak = weak.clone();
        std::sync::Arc::new(move || {
            let now = AtRead::find(&weak, which)?;
            Ok(process_memory(&now.view)
                .and_then(|memory| memory.dump_filter())
                .map(|filter| format!("{filter:08x}\n").into_bytes())
                .unwrap_or_default())
        })
    };
    let writer: crate::seq::Writer = Box::new(move |bytes, position| {
        // `kstrtouint_from_user`'s buffer: a sign, 32 digits, a newline.
        let value = crate::kstrto::uint(&bytes[..bytes.len().min(34)], 0)?;
        let now = AtRead::find(&weak, which)?;
        let memory = process_memory(&now.view).ok_or(Errno(3))?;
        if !memory.set_dump_filter(value) {
            return Err(Errno(3));
        }
        Ok((bytes.len(), position))
    });
    std::sync::Arc::new(
        crate::proc::single_file(text, flags, stat, owner)
            .not_seq_opened()
            .writing(writer)
            .reading(|count, _| Ok(count.min(34))),
    )
}
/// `timerslack_ns` of the task, as Linux's `timerslack_ns_show` writes it
/// when it is read: its thread's timer slack in nanoseconds, to a reader
/// that is that thread or has `CAP_SYS_NICE` in the task's user namespace
/// (`EPERM` else). A write sets it as `timerslack_ns_write` does, to what
/// `kstrtoull` reads in decimal (of up to 66 bytes), by the same writers:
/// none for a real-time or deadline thread, and the default for 0
/// ([`crate::scheduling::Sched::set_slack`]); it takes all that is
/// written, and leaves the position where it was. `ESRCH` once the task
/// has been reaped.
pub(super) fn timer_slack(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (weak, which) = at_read(processes, task);
    let (_, tid, _) = which;
    // Whether the caller may see or set the slack of thread `tid` of
    // `now`'s process.
    let permitted = move |now: &AtRead| {
        if crate::proc::calls(tid) {
            return true;
        }
        let target = now.view.group.public(tid).unwrap_or_default();
        crate::proc::caller_credentials(&now.processes).is_some_and(|caller| {
            caller.capable_in(crate::credentials::CAP_SYS_NICE, &target.credentials.user)
        })
    };
    let text: crate::proc::Text = {
        let weak = weak.clone();
        std::sync::Arc::new(move || {
            let now = AtRead::find(&weak, which)?;
            if !permitted(&now) {
                return Err(Errno::EPERM);
            }
            Ok(format!("{}\n", now.view.group.sched(tid).slack).into_bytes())
        })
    };
    let writer: crate::seq::Writer = Box::new(move |bytes, position| {
        // `kstrtoull_from_user`'s buffer: a sign, 64 digits, a newline.
        let slack = crate::kstrto::ull(&bytes[..bytes.len().min(66)], 10)?;
        let now = AtRead::find(&weak, which)?;
        if !permitted(&now) {
            return Err(Errno::EPERM);
        }
        now.view
            .group
            .change_sched(tid, |sched| sched.set_slack(slack));
        Ok((bytes.len(), position))
    });
    std::sync::Arc::new(
        crate::proc::single_file(text, flags, stat, owner)
            .writing(writer)
            .reading(|count, _| Ok(count.min(66))),
    )
}
/// `timens_offsets` of the process: the offsets of the time namespace its
/// children take (`time_for_children`), as `unshare(CLONE_NEWTIME)` makes
/// one to set them in before a task enters it. A read shows each clock's,
/// `monotonic` then `boottime`, as `%-10s %10lld %9ld`. A write from the
/// start, shorter than a page, reads up to two lines of a clock (by name,
/// or `1` or `7`), whole seconds and nanoseconds below a second (`EINVAL`
/// else), and takes only the lines it read. It then needs the opener to
/// have `CAP_SYS_TIME` in the user namespace that owns the time namespace
/// (`EPERM`); `ERANGE` for an offset that would put that clock in the
/// namespace now below 0 or above half of `KTIME_SEC_MAX` seconds; and
/// `EACCES` once a task has entered it. `ESRCH` once the process has been
/// reaped.
pub(super) fn timens_offsets(
    c: &Context<'_>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (weak, which) = at_read(c.processes, task);
    let (_, tid, _) = which;
    let namespace = move |now: &AtRead| now.view.group.namespaces(tid).time_for_children.clone();
    let text: crate::proc::Text = {
        let weak = weak.clone();
        std::sync::Arc::new(move || {
            let now = AtRead::find(&weak, which)?;
            // One that ended, though not reaped, has no `nsproxy`.
            if now.view.zombie || !now.view.group.has_member(tid) {
                return Ok(Vec::new());
            }
            let (monotonic, boottime) = namespace(&now).offsets.get();
            let line = |name: &str, offset: i64| {
                let seconds = offset.div_euclid(1_000_000_000);
                let nanoseconds = offset.rem_euclid(1_000_000_000);
                format!("{name:<10} {seconds:>10} {nanoseconds:>9}\n")
            };
            Ok((line("monotonic", monotonic) + &line("boottime", boottime)).into_bytes())
        })
    };
    let creds = c.process.credentials.clone();
    let host = std::sync::Arc::clone(c.shared_host);
    let writer: crate::seq::Writer = Box::new(move |bytes, position| {
        // One write from the start, shorter than a page.
        if position != 0 || bytes.len() >= 4096 {
            return Err(Errno::EINVAL);
        }
        let (offsets, taken) = parse_timens_offsets(bytes)?;
        let now = AtRead::find(&weak, which)?;
        let target = namespace(&now);
        if !creds.capable_in(crate::credentials::CAP_SYS_TIME, target.owner()) {
            return Err(Errno::EPERM);
        }
        // Each offset moves its own clock, the monotonic or the boot-time
        // one, as Linux's `proc_timens_set_offset` reads them.
        let monotonic = i128::from(host.clock(paludarium_host::ClockId::Monotonic)?);
        let boottime = i128::from(host.clock(paludarium_host::ClockId::Boottime)?);
        // KTIME_SEC_MAX: KTIME_MAX in whole seconds. Each offset, and the
        // clock it moves, stay within it, the clock within half and not
        // below 0.
        const MOST: i128 = i64::MAX as i128 / 1_000_000_000;
        for &(boot, offset) in &offsets {
            let clock = if boot { boottime } else { monotonic };
            let seconds = offset.div_euclid(1_000_000_000);
            let moved = (clock + offset).div_euclid(1_000_000_000);
            if !(-MOST..=MOST).contains(&seconds) || !(0..=MOST / 2).contains(&moved) {
                return Err(Errno(34)); // ERANGE
            }
        }
        target.offsets.set(|(mut monotonic, mut boottime)| {
            for (boot, offset) in offsets {
                let offset = i64::try_from(offset).map_err(|_| Errno(34))?;
                if boot {
                    boottime = offset;
                } else {
                    monotonic = offset;
                }
            }
            Ok((monotonic, boottime))
        })?;
        Ok((taken, position))
    });
    std::sync::Arc::new(
        crate::proc::single_file(text, flags, stat, owner)
            .writing(writer)
            .reading(|count, position| {
                if position != 0 || count >= 4096 {
                    return Err(Errno::EINVAL);
                }
                Ok(count)
            }),
    )
}
/// The offsets a write of `timens_offsets` gives, and how much of it they
/// take. Each line is a clock, `monotonic` or `1`, `boottime` or `7`, read
/// as a word of at most nine bytes, then its offset in whole seconds and
/// nanoseconds below a second, anything after them left; the two first
/// lines are read, and the write takes no more. `EINVAL` for a line that
/// is not one, an empty one included; the write ends at a NUL.
fn parse_timens_offsets(bytes: &[u8]) -> Result<(Vec<(bool, i128)>, usize), Errno> {
    let text = bytes.split(|&b| b == 0).next().unwrap_or_default();
    let mut offsets = Vec::new();
    let mut start = 0;
    loop {
        let rest = &text[start..];
        let (line, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(end) => (
                &rest[..end],
                Some(start + end + 1).filter(|&n| n < text.len()),
            ),
            None => (rest, None),
        };
        offsets.push(parse_timens_offset(line).ok_or(Errno::EINVAL)?);
        match next {
            Some(next) if offsets.len() < 2 => start = next,
            Some(next) => return Ok((offsets, next)),
            None => return Ok((offsets, bytes.len())),
        }
    }
}
/// One line of a `timens_offsets` write: whether it is the boot-time
/// clock's, and its offset in nanoseconds.
fn parse_timens_offset(line: &[u8]) -> Option<(bool, i128)> {
    let mut rest = line;
    let skip = |rest: &mut &[u8]| {
        while let [first, tail @ ..] = *rest
            && first.is_ascii_whitespace()
        {
            *rest = tail;
        }
    };
    let digits = |rest: &mut &[u8]| -> Option<i128> {
        let count = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let (number, tail) = rest.split_at(count);
        *rest = tail;
        (count > 0).then_some(())?;
        number.iter().try_fold(0i128, |n, &d| {
            n.checked_mul(10)?.checked_add(i128::from(d - b'0'))
        })
    };
    skip(&mut rest);
    let word = rest
        .iter()
        .take(9)
        .take_while(|b| !b.is_ascii_whitespace())
        .count();
    let (clock, tail) = rest.split_at(word);
    rest = tail;
    skip(&mut rest);
    let negative = rest.first() == Some(&b'-');
    if negative {
        rest = &rest[1..];
    }
    let seconds = digits(&mut rest)?;
    let seconds = if negative { -seconds } else { seconds };
    i64::try_from(seconds).ok()?;
    skip(&mut rest);
    let nanoseconds = digits(&mut rest)?;
    if nanoseconds >= 1_000_000_000 {
        return None;
    }
    let boot = match clock {
        b"monotonic" | b"1" => false,
        b"boottime" | b"7" => true,
        _ => return None,
    };
    Some((boot, seconds * 1_000_000_000 + nanoseconds))
}
/// `children` of a thread, as Linux's `children_seq_show` writes it when
/// it is read: the PID of each process the thread made, as `fork` puts it
/// on the thread's list of children, each with a space after it, until it
/// is reaped. A child whose maker has ended belongs to its process's first
/// thread left, as `forget_original_parent` gives it to one.
pub(super) fn children(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (weak, which) = at_read(processes, task);
    // Numbered as the proc file system it was opened through numbers them.
    let seen = crate::proc_mounts::current();
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        // A task that is gone has none.
        let Ok(now) = AtRead::find(&weak, which) else {
            return Ok(Vec::new());
        };
        let (pid, tid, _) = which;
        let mut text = String::new();
        for child in now.processes.children_of_thread(pid, tid) {
            let child = seen.as_ref().map_or(child, |view| view.number(child));
            text.push_str(&format!("{child} "));
        }
        Ok(text.into_bytes())
    });
    std::sync::Arc::new(crate::proc::single_file(text, flags, stat, owner))
}
/// `syscall` of the task, as Linux's `proc_pid_syscall` writes it when it
/// is read, for a reader that may attach to it (`lock_trace`, else
/// `EPERM`), as `task_current_syscall` finds the thread then: the call the
/// reading thread itself is in; `running` for another that is running (in
/// no system call and not stopped); and for one that is asleep in a call or
/// stopped, the registers of its last entry into the kernel: the call's
/// number, its six arguments, the stack pointer and the instruction pointer
/// in hex, or -1 and the last two for an entry that was no call. A thread
/// that has ended has no kernel stack left: -1 and zeros. 0400.
pub(super) fn syscall(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let now = AtRead::find(&processes, which)?;
        if !now.may_attach() {
            return Err(Errno::EPERM);
        }
        let (_, tid, _) = which;
        let threads = now.view.group.threads();
        let entry = match threads.iter().find(|&&(t, _)| t == tid) {
            None => None,
            Some(&(_, blocked)) => {
                let (_, reader) = crate::proc::caller();
                let waits = reader == tid
                    || blocked
                    || now.view.group.is_stopped()
                    || now.processes.traces.in_stop(tid);
                if !waits {
                    return Ok(b"running\n".to_vec());
                }
                now.view.group.kernel_entry(tid)
            }
        };
        let entry = entry.unwrap_or(crate::inbox::KernelEntry {
            number: u64::MAX,
            ..Default::default()
        });
        Ok(render_syscall(&entry))
    });
    std::sync::Arc::new(crate::proc::single_file(
        text,
        flags,
        crate::proc::private_stat(0),
        owner,
    ))
}
/// A line of `syscall`, as `proc_pid_syscall` prints `struct syscall_info`:
/// the number as an `int`, then the arguments, for a call, and the stack and
/// instruction pointers, in hex.
fn render_syscall(entry: &crate::inbox::KernelEntry) -> Vec<u8> {
    let number = entry.number as i32;
    let (sp, ip) = (entry.stack_pointer, entry.instruction_pointer);
    if number < 0 {
        return format!("{number} {sp:#x} {ip:#x}\n").into_bytes();
    }
    let a = entry.arguments;
    format!(
        "{number} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {sp:#x} {ip:#x}\n",
        a[0], a[1], a[2], a[3], a[4], a[5]
    )
    .into_bytes()
}
/// `wchan` of the task, as Linux's `proc_pid_wchan` writes it when it is
/// read: `0`, with no newline, for a reader that may not read the task and
/// for a task that is not waiting. There are no kernel functions here to
/// name where a waiting task waits, so it is `0` for that too. Any reader
/// may open it (0444).
pub(super) fn wchan(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    flags: u32,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        AtRead::find(&processes, which)?;
        Ok(b"0".to_vec())
    });
    std::sync::Arc::new(crate::proc::single_file(
        text,
        flags,
        crate::proc::stat(0),
        owner,
    ))
}
/// `stat` of the task, made when it is read, as Linux's `proc_tgid_stat`
/// and `proc_tid_stat` write it then: the task as it is at that moment,
/// with its addresses for a reader that may then read it
/// ([`AtRead::may_read`]); `ESRCH` once it has been reaped. Any reader may
/// open it (0444).
pub(super) fn stat_file(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    flags: u32,
    stat: FileStat,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(processes, task);
    // Read as the proc file system it was opened through shows it.
    let seen = crate::proc_mounts::current();
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        crate::proc_mounts::viewing(seen.clone(), || {
            let now = AtRead::find(&processes, which)?;
            let (reader_pid, reader) = crate::proc::caller();
            let permitted = now.may_read();
            let AtRead {
                processes, view, ..
            } = now;
            let boottime = crate::namespaces::time_offsets(|| {
                processes
                    .view(reader_pid)
                    .map_or_else(Default::default, |own| own.group.namespaces(reader))
            })
            .1;
            let task = shown(&processes, view, which, reader).ok_or(Errno(3))?;
            Ok(render_stat(&task, permitted, boottime))
        })
    });
    std::sync::Arc::new(crate::proc::single_file(text, flags, stat, owner))
}
/// Whether `entry` is one [`text_file`] makes at each read: `status`,
/// `statm`, `limits` and `comm`, which Linux's `proc_single_show` and
/// `comm_show` make from the task as it is then.
pub(super) fn made_at_read(entry: TaskEntry) -> bool {
    matches!(
        entry,
        TaskEntry::Status
            | TaskEntry::Statm
            | TaskEntry::Limits
            | TaskEntry::Timers
            | TaskEntry::ArchStatus
            | TaskEntry::PatchState
            | TaskEntry::Schedstat
            | TaskEntry::Ksm(_)
            | TaskEntry::Comm
            | TaskEntry::Cgroup
            | TaskEntry::LoginUid
            | TaskEntry::SessionId
    )
}
/// `fdinfo/<n>` of the task, made of its descriptor `n` as it is at each
/// read ([`super::fdinfo`]), whatever file that is by then; `ENOENT` while
/// it is closed and once the task has ended, as Linux's `seq_show` finds.
struct DescriptorInfo {
    held: crate::proc::Held,
    /// Its process, and which of its threads it is.
    group: std::sync::Weak<crate::threads::ThreadGroup>,
    tid: u32,
    n: u32,
    space: std::sync::Arc<crate::namespaces::Namespace>,
    caches: std::sync::Arc<crate::page_cache::PageCaches>,
    lasting: std::sync::Mutex<Option<super::Lasting>>,
}
impl crate::seq::Records for DescriptorInfo {
    fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
        let mut text = Vec::new();
        let after = self.record_into(index, &mut text)?;
        Ok(after.map(|after| (text, after)))
    }
    fn record_into(&self, index: u64, out: &mut Vec<u8>) -> Result<Option<u64>, Errno> {
        if index > 0 {
            return Ok(None);
        }
        let processes = self.held.upgrade().ok_or(Errno::ENOENT)?;
        let group = self.group.upgrade().ok_or(Errno::ENOENT)?;
        let table = group.descriptor_table(self.tid).ok_or(Errno::ENOENT)?;
        let locks = crate::record_locks::Shown {
            locks: processes.locks(),
            caches: &self.caches,
            space: &self.space,
        };
        let mut lasting = self
            .lasting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let files = || group.files(self.tid);
        super::fdinfo(out, &locks, self.n, &table, &mut lasting, files).ok_or(Errno::ENOENT)?;
        Ok(Some(1))
    }
}
/// The open file of [`DescriptorInfo`].
fn descriptor_info(
    c: &Context<'_>,
    task: &Task,
    n: u32,
    opened: (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let shown = descriptor(task, n).zip(task.public.files.holder());
    descriptor_info_of(c, (task.pid, task.tid), (n, shown), opened)
}
/// [`descriptor_info`] of the caller, the first thread of its process.
pub(super) fn own_descriptor_info(
    c: &Context<'_>,
    n: u32,
    opened: (u32, FileStat, crate::proc::Owner),
) -> Result<std::sync::Arc<dyn paludarium_host::FileHandle>, Errno> {
    let d = super::staying(|| c.files.descriptor(u64::from(n)));
    let shown = (d.map_err(|_| Errno::ENOENT)?, super::Holder::of(c));
    let which = (c.process.pid, c.tid);
    Ok(descriptor_info_of(c, which, (n, Some(shown)), opened))
}
fn descriptor_info_of(
    c: &Context<'_>,
    (pid, tid): (u32, u32),
    (n, shown): (u32, Option<(super::Descriptor, super::Holder)>),
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let lasting = shown.map(|(d, holder)| super::Lasting::of(&holder, &d));
    let group = c.processes.living_group(pid);
    let records = DescriptorInfo {
        held: crate::proc::Held::new(c.processes, pid, tid),
        group: group
            .as_ref()
            .map(std::sync::Arc::downgrade)
            .unwrap_or_default(),
        tid,
        n,
        space: crate::proc_mounts::space(c),
        caches: std::sync::Arc::clone(&c.files.caches),
        lasting: std::sync::Mutex::new(lasting),
    };
    let file = crate::seq::SeqFile::of_task(Box::new(records), flags, stat, owner);
    std::sync::Arc::new(file)
}
/// `entry` of the task opened with `flags`, for one Linux makes at each
/// read or reads from what its open took: `stat` ([`stat_file`]),
/// `environ` ([`environ_file`]) and those [`made_at_read`]; `None` for any
/// other.
pub(super) fn at_read_file(
    c: &Context<'_>,
    task: &Task,
    entry: TaskEntry,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> Option<std::sync::Arc<dyn paludarium_host::FileHandle>> {
    Some(match entry {
        TaskEntry::Stat => stat_file(c.processes, task, flags, stat, owner),
        TaskEntry::Environ => environ_file(task, flags, stat, owner),
        TaskEntry::Cmdline => cmdline_file(c.processes, task, (flags, stat, owner)),
        TaskEntry::TimerSlack => timer_slack(c.processes, task, (flags, stat, owner)),
        TaskEntry::TimensOffsets => timens_offsets(c, task, (flags, stat, owner)),
        TaskEntry::Children => children(c.processes, task, (flags, stat, owner)),
        TaskEntry::Autogroup => autogroup(c, task, (flags, stat, owner)),
        TaskEntry::Sched => sched(c, task, (flags, stat, owner)),
        TaskEntry::DescriptorInfo(n) => descriptor_info(c, task, n, (flags, stat, owner)),
        _ if made_at_read(entry) => text_file(c, task, entry, flags, stat, owner),
        _ => return None,
    })
}
/// `entry` of the task (one [`made_at_read`]), opened with `flags`: made
/// at each read from its start of the task as it is then, the IDs in it as
/// the opener's user namespace sees them (Linux's `seq_user_ns`, the
/// file's credentials); `ESRCH` once the task has been reaped, as Linux's
/// `get_pid_task` finds none.
pub(super) fn text_file(
    c: &Context<'_>,
    task: &Task,
    entry: TaskEntry,
    flags: u32,
    stat: FileStat,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let (processes, which) = at_read(c.processes, task);
    let opener = c.process.credentials.user.clone();
    let cpus = crate::cpus::possible(c.host);
    // Read as the proc file system it was opened through shows it.
    let seen = crate::proc_mounts::current();
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        crate::proc_mounts::viewing(seen.clone(), || {
            let AtRead {
                processes, view, ..
            } = AtRead::find(&processes, which)?;
            let (_, reader) = crate::proc::caller();
            let task = shown(&processes, view, which, reader).ok_or(Errno(3))?;
            Ok(text(&task, entry, &opener, &processes, cpus).unwrap_or_default())
        })
    });
    let file = crate::proc::single_file(text, flags, stat, owner);
    // `comm` renames its thread when written, as Linux's `comm_write`.
    std::sync::Arc::new(match entry {
        TaskEntry::Comm => {
            let (group, pid, tid) = comm(task);
            file.writing(crate::proc::comm_writer(
                crate::proc::Held::new(c.processes, task.pid, task.tid),
                group,
                pid,
                tid,
            ))
            .reading(|count, _| Ok(count.min(15)))
        }
        TaskEntry::SessionId => file.not_seq_opened(),
        TaskEntry::LoginUid => {
            let (group, tid) = (std::sync::Arc::clone(&task.view.group), task.tid);
            file.not_seq_opened()
                .writing(login_writer(c, task))
                .reading(move |count, position| {
                    login_writable(&group, tid, position)?;
                    Ok(count.min(34))
                })
        }
        _ => file,
    })
}
/// What a write to `loginuid` of thread `tid` of `group` asks before it
/// reads anything: the thread itself writes (`EPERM`), at the start of the
/// file (`EINVAL`).
fn login_writable(
    group: &crate::threads::ThreadGroup,
    tid: u32,
    position: u64,
) -> Result<(), Errno> {
    if !crate::proc::calls(tid) || group.public(tid).is_none() {
        return Err(Errno::EPERM);
    }
    if position != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}
/// The write operation of a task's `loginuid`, as Linux's
/// `proc_loginuid_write` and `audit_set_loginuid`: only the task itself
/// may write it (`EPERM`), at the start of the file (`EINVAL`), a decimal
/// user ID as `kstrtou32` reads it (of up to 34 bytes), as the opener's
/// namespace names it (`EINVAL` for one it does not map; -1 for none).
/// Once the task has a login user, it changes only with
/// `CAP_AUDIT_CONTROL` over the machine (`EPERM` else). A login user starts a
/// new session, which no other has had; none leaves none. It takes all
/// that is written and leaves the position where it was.
fn login_writer(c: &Context<'_>, task: &Task) -> crate::seq::Writer {
    let group = std::sync::Arc::clone(&task.view.group);
    let tid = task.tid;
    let opener = c.process.credentials.user.clone();
    Box::new(move |bytes, position| {
        login_writable(&group, tid, position)?;
        let value = crate::kstrto::uint(&bytes[..bytes.len().min(34)], 10)?;
        let user = if value == crate::users::INVALID {
            crate::users::INVALID
        } else {
            opener
                .kernel_of(crate::users::Ids::User, value)
                .ok_or(Errno::EINVAL)?
        };
        let login = group.login(tid);
        let may_change = group.public(tid).is_some_and(|public| {
            public
                .credentials
                .capable(crate::credentials::CAP_AUDIT_CONTROL)
        });
        if login.user != crate::users::INVALID && !may_change {
            return Err(Errno::EPERM);
        }
        let session = if user == crate::users::INVALID {
            crate::users::INVALID
        } else {
            new_session()
        };
        group.set_login(tid, crate::threads::Login { user, session });
        Ok((bytes.len(), position))
    })
}
/// A session number no other login has had (Linux's `session_id`), from 1,
/// which passes over -1, the number of none.
fn new_session() -> u32 {
    static LAST: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    loop {
        let session = LAST
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .wrapping_add(1);
        if session != crate::users::INVALID {
            return session;
        }
    }
}
/// `environ` of the task, opened with `flags`: the environment strings,
/// read at each read from the address space it had when opened, as Linux's
/// `environ_read` reads the `mm` its open took; nothing once that space is
/// gone, after the task's `execve` or exit.
pub(super) fn environ_file(
    task: &Task,
    flags: u32,
    stat: FileStat,
    owner: crate::proc::Owner,
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    let memory = task.memory().cloned();
    let start_stack = task.start_stack();
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let Some(memory) = &memory else {
            return Ok(Vec::new());
        };
        let read = |at: u64, buf: &mut [u8]| memory.read(at, buf);
        let (_, (start, end)) = crate::coredump::string_ranges_in(&read, start_stack);
        let mut bytes = vec![0; usize::try_from(end - start).unwrap_or(0)];
        if !read(start, &mut bytes) {
            bytes.clear();
        }
        Ok(bytes)
    });
    std::sync::Arc::new(crate::proc::single_file(text, flags, stat, owner).not_seq_opened())
}
/// `cmdline` of the task: its argument strings, read at each read, the one
/// that finds the end too, from the memory it has then; nothing once it has
/// ended and `ESRCH` once it was reaped. It looks for no more of the task than
/// these take, as a program that lists processes reads it of each.
fn cmdline_file(
    processes: &std::sync::Arc<crate::processes::Processes>,
    task: &Task,
    (flags, stat, owner): (u32, FileStat, crate::proc::Owner),
) -> std::sync::Arc<dyn paludarium_host::FileHandle> {
    const ESRCH: Errno = Errno(3);
    let (held, (pid, tid, thread)) = at_read(processes, task);
    let text: crate::proc::Text = std::sync::Arc::new(move || {
        let processes = held.upgrade().ok_or(ESRCH)?;
        let (group, ended) = processes.threads_and_ended(pid).ok_or(ESRCH)?;
        let member = group.has_member(tid);
        if thread && !member && tid != pid {
            return Err(ESRCH);
        }
        // Neither a zombie nor a leader that ended before its other threads
        // has any memory.
        if ended || !member && tid == pid {
            return Ok(Vec::new());
        }
        let memory = group
            .public_memory(tid)
            .or_else(|| group.public_memory(pid));
        let Some(memory) = memory.flatten() else {
            return Ok(Vec::new());
        };
        let read = |at: u64, buf: &mut [u8]| memory.read(at, buf);
        let (start, end) = crate::coredump::argument_range_in(&read, group.start_stack());
        let mut bytes = vec![0; usize::try_from(end - start).unwrap_or(0)];
        if !read(start, &mut bytes) {
            bytes.clear();
        }
        Ok(bytes)
    });
    std::sync::Arc::new(crate::proc::single_file(text, flags, stat, owner).not_seq_opened())
}
/// The group of the task and the thread a write to its `comm` renames.
pub(super) fn comm(task: &Task) -> (std::sync::Arc<crate::threads::ThreadGroup>, u32, u32) {
    (std::sync::Arc::clone(&task.view.group), task.pid, task.tid)
}

/// The program a task's `exe` link leads to: none once the process has
/// ended.
pub(super) fn program(task: &Task) -> Option<crate::program_name::ProgramName> {
    task.holds().then(|| task.view.group.program())
}

/// Where `exe` or `cwd` leads: the program and the current directory, or
/// ENOENT once the process has ended; `thread-self`, the thread's
/// directory, relative to /proc as Linux's link reads; what a link of
/// `ns` reads, such as `uts:[4026531838]`; and a link of `fd`, ENOENT
/// once its descriptor is closed. `None` for any other entry.
pub(super) fn link(task: &Task, entry: TaskEntry) -> Option<Result<Vec<u8>, Errno>> {
    let target = match entry {
        // What the descriptor's file is, as this process's own `fd` names
        // it.
        TaskEntry::Descriptor(n) => {
            return Some(
                descriptor(task, n)
                    .ok_or(Errno::ENOENT)
                    .and_then(|d| super::link_target(&holder(task).ok_or(Errno::ENOENT)?, &d)),
            );
        }
        // The mapping's file, as `maps` names it.
        TaskEntry::MappedFile(start, end) => {
            mapped_file(task, start, end).map(|vma| match vma.file {
                Some(file) if file.source => file.name.unwrap_or_default(),
                _ => b"/dev/zero (deleted)".to_vec(),
            })
        }
        TaskEntry::ThreadLink => {
            // By their numbers where the reader's `/proc` shows them.
            let shown = |id: u32| crate::files::shown_number(id).unwrap_or(id);
            Some(format!("{}/task/{}", shown(task.pid), shown(task.tid)).into_bytes())
        }
        TaskEntry::NetLink => Some(b"self/net".to_vec()),
        TaskEntry::MountsLink => Some(b"self/mounts".to_vec()),
        TaskEntry::Exe => task.holds().then(|| task.view.group.executable()),
        TaskEntry::Cwd if task.holds() && task.public.files.cwd_in_failfs() => {
            Some(super::FAILFS_NAME.to_vec())
        }
        TaskEntry::Cwd => task.holds().then(|| task.public.files.cwd()).flatten(),
        TaskEntry::Root if task.holds() && task.public.files.root_in_failfs() => {
            Some(super::FAILFS_NAME.to_vec())
        }
        TaskEntry::Root => task.holds().then(|| task.public.files.root()).flatten(),
        TaskEntry::Namespace(entry) => namespace(task, entry).map(|namespace| namespace.link()),
        _ => return None,
    };
    Some(target.ok_or(Errno::ENOENT))
}
/// The unique ID of the mount that the task's working directory, for `cwd`, or its
/// root, for `root`, is on, if that is at `led` still, where the link led: none
/// once the task went elsewhere ([`super::FilesView::on_mount_at`]).
pub(super) fn on_mount(task: &Task, entry: TaskEntry, led: &[u8]) -> Option<u64> {
    match entry {
        TaskEntry::Cwd => task.public.files.on_mount_at(false, led),
        TaskEntry::Root => task.public.files.on_mount_at(true, led),
        _ => None,
    }
}
/// Where the task's `cwd` or `root` link leads, whose text is `led`: that
/// directory on its mount, whatever covers it since. Any other link is its text,
/// and so is a directory on a mount that the caller's namespace has not.
pub(super) fn place(c: &Context<'_>, task: &Task, entry: TaskEntry, led: Route) -> Route {
    let fs = c.files.fs();
    let files = &task.public.files;
    let removed = |on| super::removed_of(&fs, files, entry == TaskEntry::Cwd, (on, &led));
    let on = on_mount(task, entry, &led);
    if let Some(removed) = on.and_then(removed) {
        return removed;
    }
    let below = on.and_then(|on| match entry {
        TaskEntry::Cwd => super::covered(&fs, on, &led, || files.cwd_held()),
        _ => fs.covered(on, &led),
    });
    below.unwrap_or(led)
}
/// Whether the task's working directory, for `cwd`, or its root, for
/// `root`, left its mount, which `readlink` then reads as `/`.
pub(super) fn left(task: &Task, entry: TaskEntry) -> bool {
    match entry {
        TaskEntry::Cwd => task.public.files.left(false),
        TaskEntry::Root => task.public.files.left(true),
        _ => false,
    }
}
/// Whether the task's working directory, for `cwd`, or its root, for `root`, was
/// removed, which `readlink` marks.
pub(super) fn removed(task: &Task, entry: TaskEntry) -> bool {
    match entry {
        TaskEntry::Cwd => task.public.files.cwd_removed(),
        TaskEntry::Root => task.public.files.removed_root().is_some(),
        _ => false,
    }
}
/// The namespace a link of the task's `ns` names; none once it has ended,
/// as Linux's task then has no `nsproxy`. `pid_for_children` names a PID
/// namespace with no init yet too (since Linux's a3bdc23ba8ea; 7.0 gives
/// none then). A task keeps its PID and user ones until it is reaped, a
/// zombie and a leader that ended before its other threads too, which
/// Linux's `pidns_get` and `userns_get` take from its PID and credentials
/// rather than its `nsproxy`.
pub(super) fn namespace(
    task: &Task,
    entry: crate::namespaces::Entry,
) -> Option<std::sync::Arc<crate::namespaces::Namespace>> {
    use crate::namespaces::Entry;
    let group = &task.view.group;
    if matches!(entry, Entry::Pid | Entry::User) {
        return Some(group.namespaces(task.tid).entry(entry).clone());
    }
    let held = group.held_namespaces(task.tid).filter(|_| task.holds())?;
    Some(held.entry(entry).clone())
}

/// The namespace `entry` of task `id`, which a pidfd names, as Linux's
/// `pidfd_ioctl` finds it: `ESRCH` for a task that is reaped, `EACCES` for
/// one the caller may not read, whether or not it has ended (9688a4680293
/// asks this first, which the CI runners' kernel has), and then `ESRCH` for
/// one that has ended, whose PID and user namespaces go too as its
/// `nsproxy` is gone. `pid_for_children` is one before its first task too,
/// which only its link in `/proc` waits for.
pub(crate) fn namespace_of(
    c: &Context<'_>,
    id: u32,
    entry: crate::namespaces::Entry,
) -> Result<std::sync::Arc<crate::namespaces::Namespace>, Errno> {
    const ESRCH: Errno = Errno(3);
    let path = TaskPath {
        pid: id,
        tid: None,
        entry: TaskEntry::Namespace(entry),
    };
    let task = find(c, &path).map_err(|_| ESRCH)?;
    if !task.may_access(c) {
        return Err(Errno::EACCES);
    }
    let held = task.view.group.held_namespaces(task.tid);
    let held = held.filter(|_| task.holds()).ok_or(ESRCH)?;
    Ok(held.entry(entry).clone())
}

/// What keeps the mode and owner of the file at `path` when it is one of a
/// task's `net`, and its name there.
pub(super) fn net_nodes(
    c: &Context<'_>,
    path: &[u8],
) -> Option<(std::sync::Arc<crate::proc_nodes::Nodes>, &'static [u8])> {
    let path = super::task_path(c, path)?;
    let TaskEntry::NetFile(file) = path.entry else {
        return None;
    };
    let task = find(c, &path).ok()?;
    let namespace = namespace(&task, crate::namespaces::Entry::Net)?;
    let nodes = std::sync::Arc::clone(&namespace.sockets.proc_files);
    Some((nodes, file.name()))
}
/// `net/<file>` of the task, opened with `flags`, of the network its
/// namespace has then (`get_proc_task_net`); `ENOENT` once it has none, and
/// `EACCES` to write but for a few ([`crate::proc_net::File::opens_to_write`]),
/// which `O_PATH` does not ask.
pub(super) fn net_file(
    c: &Context<'_>,
    task: &Task,
    file: crate::proc_net::File,
    (flags, stat): (u32, FileStat),
) -> Result<std::sync::Arc<dyn paludarium_host::FileHandle>, Errno> {
    let namespace = namespace(task, crate::namespaces::Entry::Net).ok_or(Errno::ENOENT)?;
    const O_DIRECTORY: u32 = 0o200000;
    if flags & O_DIRECTORY != 0 {
        return Err(Errno::ENOTDIR);
    }
    let writes = paludarium_host::fs::lets_write(flags) && flags & super::O_PATH == 0;
    if writes && !file.opens_to_write() {
        return Err(Errno::EACCES);
    }
    // The first one's are the session's, if it has a network.
    let own = namespace.sockets.network.get().cloned();
    let unix = match own {
        Some(_) => namespace.sockets.unix.get().cloned(),
        None => Some(std::sync::Arc::clone(&c.files.unix)),
    };
    let source = crate::proc_net::Source {
        network: own.or_else(|| c.files.network.clone()),
        unix,
        user: c.process.credentials.user.clone(),
    };
    let host = std::sync::Arc::clone(c.shared_host);
    let now = std::sync::Arc::new(move || host.clock(paludarium_host::ClockId::Monotonic).ok());
    let kept = std::sync::Arc::new(crate::proc_nodes::Opened {
        nodes: std::sync::Arc::clone(&namespace.sockets.proc_files),
        name: file.name(),
        stat: std::sync::Mutex::new(stat),
    });
    let file = file.open(source, now, flags, kept);
    Ok(std::sync::Arc::new(file))
}

/// The `stat` of the entry, with its device and block size; a link is
/// followed to its file when `follow` is set. `None` for a missing entry.
pub(super) fn stat(
    c: &Context<'_>,
    path: &Route,
    task: &Task,
    entry: TaskEntry,
    follow: bool,
) -> Result<(FileStat, u64, u32), Errno> {
    let stat = match entry {
        TaskEntry::Directory => crate::proc::task_directory_stat(task.thread),
        TaskEntry::ThreadLink if follow => crate::proc::task_directory_stat(true),
        TaskEntry::Threads => crate::proc::threads_stat(task.threads() as u64),
        TaskEntry::Net => crate::proc::directory_stat(),
        TaskEntry::NetLink if follow => crate::proc::directory_stat(),
        // Root's, as Linux's `proc_symlink` makes it.
        TaskEntry::NetLink => {
            let stat = FileStat {
                inode: crate::proc_inodes::top(b"net"),
                size: b"self/net".len() as u64,
                ..crate::proc::self_link_stat()
            };
            return Ok((stat, device(c, path), SMALL_BLOCK_SIZE));
        }
        TaskEntry::MountsLink if follow => {
            return stat(
                c,
                path,
                task,
                TaskEntry::Mounts(crate::proc::MountTable::Mounts),
                true,
            );
        }
        TaskEntry::MountsLink => {
            let stat = FileStat {
                inode: crate::proc_inodes::top(b"mounts"),
                size: b"self/mounts".len() as u64,
                ..crate::proc::self_link_stat()
            };
            return Ok((stat, device(c, path), SMALL_BLOCK_SIZE));
        }
        TaskEntry::BelowNetFile => return Err(Errno::ENOTDIR),
        TaskEntry::NetFile(file) => {
            let net = namespace(task, crate::namespaces::Entry::Net).ok_or(Errno::ENOENT)?;
            let network = net.sockets.network.get();
            let (uid, gid) = network.map_or((0, 0), |network| network.proc_owner);
            let namespace = crate::namespaces::file_stat(&net).inode;
            let stat = FileStat {
                inode: crate::proc_inodes::of_net(namespace, file.name()),
                uid,
                gid,
                ..crate::proc::entry_stat()
            };
            let stat = net.sockets.proc_files.on(file.name(), stat);
            return Ok((stat, device(c, path), SMALL_BLOCK_SIZE));
        }
        TaskEntry::ThreadLink => FileStat {
            inode: crate::proc_inodes::top(b"thread-self"),
            ..crate::proc::self_link_stat()
        },
        TaskEntry::Exe | TaskEntry::Cwd | TaskEntry::Root if follow => {
            check(c, task, entry)?;
            if entry == TaskEntry::Exe
                && let Some(d) = program(task).and_then(|program| program.descriptor())
            {
                let holder = holder(task).ok_or(Errno::ENOENT)?;
                return Ok((
                    super::descriptor_stat(c, &d)?,
                    holder.device(&d),
                    super::descriptor_block_size(c, &d),
                ));
            }
            let target = Route::from_root(link(task, entry).ok_or(Errno::ENOENT)??);
            let target = place(c, task, entry, target);
            let stat = c.files.fs().metadata(&target, true)?;
            return Ok((stat, device(c, &target), BLOCK_SIZE));
        }
        TaskEntry::Exe | TaskEntry::Cwd | TaskEntry::Root => crate::proc::self_link_stat(),
        TaskEntry::Namespaces => crate::proc::namespaces_stat(),
        TaskEntry::Namespace(entry) if follow => {
            check(c, task, TaskEntry::Namespace(entry))?;
            let namespace = namespace(task, entry).ok_or(Errno::ENOENT)?;
            return Ok((
                crate::namespaces::file_stat(&namespace),
                crate::namespaces::DEVICE,
                BLOCK_SIZE,
            ));
        }
        TaskEntry::Namespace(_) => crate::proc::self_link_stat(),
        TaskEntry::Missing => return Err(Errno::ENOENT),
        // As Linux's `proc_fd_getattr`: its size is the number of open
        // descriptors.
        TaskEntry::Descriptors => FileStat {
            size: open_count(task),
            ..crate::proc::descriptors_stat()
        },
        TaskEntry::DescriptorInfos => FileStat {
            mode: 0o040_555,
            ..crate::proc::directory_stat()
        },
        // 0500 and the owner's, as `fd`, of size 0.
        TaskEntry::MappedFiles => crate::proc::descriptors_stat(),
        // Looked up by a reader that may read the task while the mapping is
        // there; followed only with CAP_SYS_ADMIN or CAP_CHECKPOINT_RESTORE
        // in the first user namespace (`EPERM`), as Linux's
        // `proc_map_files_get_link` lets it, to the file it leads to.
        TaskEntry::MappedFile(start, end) => {
            check(c, task, entry)?;
            let vma = mapped_file(task, start, end).ok_or(Errno::ENOENT)?;
            if !follow {
                let stat = mapped_link_stat(task, &vma);
                return Ok((stat, device(c, path), SMALL_BLOCK_SIZE));
            }
            may_follow_mapped(c)?;
            let d = mapped_open_file(task, &vma).ok_or(Errno::ENOENT)?;
            let holder = holder(task).ok_or(Errno::ENOENT)?;
            return Ok((
                d.file.stat()?,
                holder.device(&d),
                super::descriptor_block_size(c, &d),
            ));
        }
        // Looked up in `fd`, which its mode lets the reader look in, while
        // the descriptor is open; followed, the file it leads to.
        TaskEntry::Descriptor(n) => {
            if follow {
                check(c, task, entry)?;
            } else {
                descriptors_permission(c, task, crate::permissions::MAY_EXEC)?;
            }
            let d = descriptor(task, n).ok_or(Errno::ENOENT)?;
            if follow {
                let holder = holder(task).ok_or(Errno::ENOENT)?;
                return Ok((
                    super::descriptor_stat(c, &d)?,
                    holder.device(&d),
                    super::descriptor_block_size(c, &d),
                ));
            }
            crate::proc::link_stat(d.file.flags())
        }
        // Of size 0, as Linux's, in `fdinfo`, which only a reader that may
        // read the task looks in.
        TaskEntry::DescriptorInfo(n) => {
            check(c, task, entry)?;
            if descriptor(task, n).is_none() {
                super::proc_name_gone(c, path);
                return Err(Errno::ENOENT);
            }
            crate::proc::stat(0)
        }
        // As Linux's, of size 0, as they are made as they are read.
        TaskEntry::Maps(_) => crate::proc::stat(0),
        // 0400, as Linux's.
        TaskEntry::Pagemap
        | TaskEntry::Io
        | TaskEntry::Personality
        | TaskEntry::Syscall
        | TaskEntry::Ksm(_)
        | TaskEntry::PatchState
        | TaskEntry::Mounts(crate::proc::MountTable::Stats) => crate::proc::private_stat(0),
        // 0444, as Linux's.
        TaskEntry::Wchan | TaskEntry::Schedstat => crate::proc::stat(0),
        // 0200, as Linux's.
        TaskEntry::ClearRefs => crate::proc::write_only_stat(),
        // 0600, as Linux's.
        TaskEntry::Mem => FileStat {
            mode: 0o100_600,
            ..crate::proc::stat(0)
        },
        // 0644, which their owner may write.
        TaskEntry::IdMap(_)
        | TaskEntry::Setgroups
        | TaskEntry::Comm
        | TaskEntry::Oom(crate::proc::OomFile::Adj | crate::proc::OomFile::ScoreAdj)
        | TaskEntry::CoredumpFilter
        | TaskEntry::TimensOffsets
        | TaskEntry::Autogroup
        | TaskEntry::Sched
        | TaskEntry::LoginUid => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(0)
        },
        // 0666, as Linux's: whether a write takes is the file's to say.
        TaskEntry::TimerSlack => FileStat {
            mode: 0o100_666,
            ..crate::proc::stat(0)
        },
        TaskEntry::Environ | TaskEntry::Auxv => crate::proc::private_stat(0),
        // Of size 0 as every file of Linux's `/proc/<pid>` is, whatever its
        // reads give.
        _ => crate::proc::stat(0),
    };
    let stat = crate::proc::as_held(task.owned(stat), || super::task_inode(c, path));
    Ok((stat, device(c, path), SMALL_BLOCK_SIZE))
}

/// Numbered entries after `.` and `..`, as `getdents` returns them.
fn listing(names: impl IntoIterator<Item = (Vec<u8>, u8)>) -> Vec<DirectoryEntry> {
    [(b".".to_vec(), DT_DIR), (b"..".to_vec(), DT_DIR)]
        .into_iter()
        .chain(names)
        .enumerate()
        .map(|(i, (name, kind))| DirectoryEntry {
            name,
            inode: i as u64 + 1,
            kind,
        })
        .collect()
}

/// The entries of a process's or a thread's directory, of `task`, of `ns`,
/// or of `net`.
pub(super) fn entries(task: &Task, entry: TaskEntry) -> Vec<DirectoryEntry> {
    match entry {
        TaskEntry::Namespaces => listing(
            crate::namespaces::ENTRIES
                .into_iter()
                .map(|entry| (entry.name().to_vec(), DT_LNK)),
        ),
        TaskEntry::Descriptors | TaskEntry::DescriptorInfos => {
            let kind = if entry == TaskEntry::Descriptors {
                DT_LNK
            } else {
                DT_REG
            };
            listing(
                descriptors(task)
                    .into_iter()
                    .map(|(n, _)| (n.to_string().into_bytes(), kind)),
            )
        }
        // Each mapping of a file by its start and end in hex, as Linux's
        // `proc_map_files_readdir` names them.
        TaskEntry::MappedFiles => listing(mapped_files(task).into_iter().map(|vma| {
            (
                format!("{:x}-{:x}", vma.start, vma.end).into_bytes(),
                DT_LNK,
            )
        })),
        TaskEntry::Threads => {
            let mut threads: Vec<u32> = task
                .view
                .group
                .threads()
                .into_iter()
                .map(|(tid, _)| tid)
                .collect();
            // The leader stays first while it is a zombie, its process's too.
            if !threads.contains(&task.pid) {
                threads.insert(0, task.pid);
            }
            // By their numbers where the reader's `/proc` shows them.
            listing(
                threads
                    .into_iter()
                    .filter_map(|tid| crate::files::shown_number(tid).filter(|&n| n != 0))
                    .map(|tid| (tid.to_string().into_bytes(), DT_DIR)),
            )
        }
        TaskEntry::Net => listing(
            crate::proc_net::File::ALL
                .into_iter()
                .map(|file| (file.name().to_vec(), DT_REG)),
        ),
        _ => listing(
            crate::proc::TASK_NAMES
                .into_iter()
                .filter(|(name, _)| {
                    if task.thread {
                        !matches!(
                            *name,
                            b"task"
                                | b"map_files"
                                | b"coredump_filter"
                                | b"mountstats"
                                | b"autogroup"
                                | b"timers"
                                | b"timerslack_ns"
                                | b"timens_offsets"
                        )
                    } else {
                        *name != b"children"
                    }
                })
                .map(|(name, kind)| (name.to_vec(), kind)),
        ),
    }
}

/// The names /proc generates at its top, with their types.
const ROOT_NAMES: [(&[u8], u8); 25] = [
    (b"self", DT_LNK),
    (b"thread-self", DT_LNK),
    (b"mounts", DT_LNK),
    (b"net", DT_LNK),
    (b"cgroups", DT_REG),
    (b"cmdline", DT_REG),
    (b"consoles", DT_REG),
    (b"cpuinfo", DT_REG),
    (b"devices", DT_REG),
    (b"diskstats", DT_REG),
    (b"execdomains", DT_REG),
    (b"filesystems", DT_REG),
    (b"key-users", DT_REG),
    (b"keys", DT_REG),
    (b"loadavg", DT_REG),
    (b"locks", DT_REG),
    (b"meminfo", DT_REG),
    (b"misc", DT_REG),
    (b"partitions", DT_REG),
    (b"stat", DT_REG),
    (b"swaps", DT_REG),
    (b"uptime", DT_REG),
    (b"version", DT_REG),
    (b"sys", DT_DIR),
    (b"sysvipc", DT_DIR),
];

/// How many links the root of a proc file system has now: `.`, `..`, one for
/// each directory the kernel makes in it and one for each process of the whole
/// machine, zombies too, whichever PID namespace the mount shows.
pub(super) fn root_links(processes: &crate::processes::Processes) -> u64 {
    let made = ROOT_NAMES.iter().filter(|(_, kind)| *kind == DT_DIR);
    (2 + made.count() + processes.count()) as u64
}

/// The entries of /proc: what the filesystem has there that is not a
/// process (a mounted host's own processes are not the guest's), the files
/// paludarium generates, and then a directory for every process, zombies
/// too, as Linux's `proc_pid_readdir` lists them after the rest. A `/proc`
/// with `subset=pid` has only `self`, `thread-self` and the processes, and
/// one with `hidepid` from `invisible` on leaves out those it hides.
pub(super) fn root_entries(c: &Context<'_>) -> Vec<DirectoryEntry> {
    let options = crate::proc_mounts::options(c.files);
    let mut names: Vec<(Vec<u8>, u8)> = c
        .files
        .fs()
        .read_dir(&Route::from_root("/proc"))
        .unwrap_or_default()
        .into_iter()
        .filter(|e| {
            !matches!(&e.name[..], b"." | b".." | b"thread-self")
                && !e.name.iter().all(u8::is_ascii_digit)
        })
        .map(|e| (e.name, e.kind))
        .collect();
    for (name, kind) in ROOT_NAMES {
        if !names.iter().any(|(other, _)| other == name) {
            names.push((name.to_vec(), kind));
        }
    }
    if options.pid_only {
        names.retain(|(name, _)| crate::proc_mounts::in_subset(name));
    }
    // Through a proc file system `mount` made, the processes of its PID
    // namespace, by their numbers there, in their order (`next_tgid`).
    let mut pids: Vec<u32> = c
        .processes
        .pids()
        .into_iter()
        .filter(|&pid| {
            let path = TaskPath {
                pid,
                tid: None,
                entry: TaskEntry::Directory,
            };
            found(c, &path).is_ok_and(|task| {
                shown_to(c, options, &task, crate::proc_mounts::HIDEPID_INVISIBLE)
            })
        })
        .filter_map(|pid| crate::files::shown_number(pid).filter(|&n| n != 0))
        .collect();
    pids.sort_unstable();
    names.extend(
        pids.into_iter()
            .map(|pid| (pid.to_string().into_bytes(), DT_DIR)),
    );
    listing(names)
}

/// Whether `path` is /proc itself.
pub(super) fn is_root(path: &[u8]) -> bool {
    path.starts_with(b"/proc")
        && paludarium_vfs::normalize_path(path)
            .is_ok_and(|path| super::Generated::of(&path) == super::Generated::ProcRoot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbox::KernelEntry;

    #[test]
    fn oom_adj_and_oom_score_scale_oom_score_adj_as_linux_does() {
        assert_eq!(oom_adj(0), 0);
        assert_eq!(oom_adj(1000), 15);
        assert_eq!(oom_adj(999), 15);
        assert_eq!(oom_adj(-1000), -17);
        assert_eq!(oom_adj(-941), -15);
        assert_eq!(oom_adj(-500), -8);
        assert_eq!(oom_adj(58), 0);
        // 1048 thousandths of the 4 GiB machine for each step.
        assert_eq!(oom_score(0, false, Some(300)), 666);
        assert_eq!(oom_score(0, false, Some(1049)), 667);
        assert_eq!(oom_score(-500, false, Some(300)), 334);
        assert_eq!(oom_score(1000, false, Some(0)), 1332);
        assert_eq!(oom_score(1000, false, Some(600)), 1333);
        assert_eq!(oom_score(-999, false, Some(0)), 1);
        assert_eq!(oom_score(-1000, false, Some(300)), 0);
        assert_eq!(oom_score(0, true, Some(300)), 0);
        assert_eq!(oom_score(0, false, None), 0);
    }

    #[test]
    fn a_syscall_line_is_proc_pid_syscall_s() {
        let call = KernelEntry {
            number: 0,
            arguments: [3, 0x7ffd_1000, 64, 0, u64::MAX, 1],
            stack_pointer: 0x7ffd_0ff8,
            instruction_pointer: 0x40_1234,
        };
        assert_eq!(
            render_syscall(&call),
            b"0 0x3 0x7ffd1000 0x40 0x0 0xffffffffffffffff 0x1 0x7ffd0ff8 0x401234\n"
        );
        // An entry that was no call: -1, and only the two pointers.
        let interrupt = KernelEntry {
            number: u64::MAX,
            stack_pointer: 0x10,
            instruction_pointer: 0x20,
            ..KernelEntry::default()
        };
        assert_eq!(render_syscall(&interrupt), b"-1 0x10 0x20\n");
        // The number is an int, as Linux's `syscall_info` keeps it.
        let x32 = KernelEntry {
            number: 0x4000_0000 | 1,
            ..KernelEntry::default()
        };
        assert!(render_syscall(&x32).starts_with(b"1073741825 0x0 "));
    }
    #[test]
    fn an_entry_reads_back_whole_while_its_thread_writes() {
        let inbox = std::sync::Arc::new(crate::inbox::SignalInbox::default());
        let writer = std::sync::Arc::clone(&inbox);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = std::sync::Arc::clone(&done);
        let thread = std::thread::spawn(move || {
            for n in 0..20_000u64 {
                writer.enter_kernel(KernelEntry {
                    number: n,
                    arguments: [n; 6],
                    stack_pointer: n,
                    instruction_pointer: n,
                });
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        while !done.load(std::sync::atomic::Ordering::Relaxed) {
            let entry = inbox.entry();
            let n = entry.number;
            assert_eq!(entry.arguments, [n; 6]);
            assert_eq!((entry.stack_pointer, entry.instruction_pointer), (n, n));
        }
        thread.join().unwrap();
        assert_eq!(inbox.entry().number, 19_999);
    }
}
