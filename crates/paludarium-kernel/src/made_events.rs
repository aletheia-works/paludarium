//! What the watches of the files the kernel makes in `/proc` and `/dev` hear
//! of an open one (`fsnotify_file`): its open, reads, writes and last close.
//! These files are in no file system that could be asked where one is, so an
//! open keeps what tells it, and works it out only while anything watches.
//!
//! One rule says when the close is told: as the last of those that keep the
//! open file lets go of it. They are its descriptors, a slot of an io_uring's
//! registered files, a pending `IOCB_CMD_POLL` or request of an io_uring, a
//! message in flight, and the system calls that [`Holding::of_call`] lists,
//! while they use it.
use crate::devices::Entry;
use crate::files::Descriptor;
use crate::inotify::{CLOSE_NOWRITE, CLOSE_WRITE};
use crate::page_cache::PageCaches;
use crate::proc::InodeOf;
use crate::proc_mounts::View;
use crate::processes::TaskRef;
use crate::syscalls::Context;
use paludarium_vfs::FileHandle;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

/// Tells the watches of an open file of what is done with it. A descriptor
/// keeps it as a trait object: with [`Opened`] by its own name, the types a
/// descriptor holds nest deeper than rustc follows to see that a thread may
/// be given them.
pub(crate) trait Tell: Send + Sync {
    /// Tells the watches of `mask`, done with the open file.
    fn tell(&self, mask: u32);
    /// Tells the watches of `mask`, a change of the file itself
    /// (`fsnotify_change`).
    fn tell_change(&self, mask: u32);
    /// The device of the mount the file was opened on, whatever is mounted
    /// over its place since.
    fn device(&self) -> u64;
    /// What an open of the same file again takes from this one.
    fn again(&self) -> Again;
    /// The device a watch by the link of a descriptor that holds the file is
    /// kept by: its own, with a number above it for a file whose name leads to
    /// another inode each time ([`Again::linked`]).
    fn watched_by_link(&self) -> u64;
}
/// What the opens of one inode have in common, however its path is looked up
/// by now.
#[derive(Clone, Default)]
pub(crate) struct Again {
    /// The task whose file it is, if it knows.
    task: Option<InodeOf>,
    /// The number of the inode among those its name led to, once a watch by a
    /// descriptor's link needed one, else 0: only such a watch hears of a file
    /// whose name leads to another inode each time.
    linked: Arc<AtomicU64>,
}
impl Tell for Opened {
    fn tell(&self, mask: u32) {
        self.told(mask, true);
    }
    fn tell_change(&self, mask: u32) {
        self.told(mask, false);
    }
    fn device(&self) -> u64 {
        self.device
    }
    fn again(&self) -> Again {
        Again {
            task: match self.of {
                Of::Task(process, thread) => Some((process, thread)),
                _ => None,
            },
            linked: Arc::clone(&self.linked),
        }
    }
    fn watched_by_link(&self) -> u64 {
        static LAST: AtomicU64 = AtomicU64::new(0);
        if self.named_anew() {
            let next = LAST.fetch_add(1, Ordering::SeqCst) % u64::from(u32::MAX) + 1;
            // Another thread's watch may have numbered it just now.
            let _ = (self.linked).compare_exchange(0, next, Ordering::SeqCst, Ordering::SeqCst);
        }
        self.linked_device(self.linked.load(Ordering::SeqCst))
    }
}
/// An open file description of such a file, which its descriptors share:
/// the last of them to go drops it, and tells of the close.
pub(crate) struct Opened {
    caches: Arc<PageCaches>,
    device: u64,
    file: Weak<dyn FileHandle>,
    /// Its path, by the numbers its proc file system gives, and that file
    /// system, none for the kernel's own.
    path: Vec<u8>,
    view: Option<Arc<View>>,
    of: Of,
    linked: Arc<AtomicU64>,
    writing: bool,
    /// It was opened with `O_PATH`, and tells nothing.
    path_only: bool,
}
/// Whose the file is, as the open found it: another may have the number, or
/// the names of `/proc/sys`, by the close.
enum Of {
    /// A process's, or its thread's below `task`.
    Task(TaskRef, Option<TaskRef>),
    /// Of `/proc/sys`, some of whose names are those of the opener's
    /// network namespace: its directory's inode.
    Sysctl(Option<u64>),
    /// Of `/proc/sysvipc`, or of the top of `/proc` or `/dev`.
    Machine,
    /// Of a task that was gone before it could be told which.
    Gone,
}
impl Opened {
    /// The open of `d` with `flags`, by the link of a descriptor that keeps
    /// the same file, `again` from that one.
    pub(crate) fn new(c: &Context<'_>, d: &Descriptor, flags: u32, again: Option<Again>) -> Self {
        let again = again.unwrap_or_default();
        let view = d.proc_view.clone();
        let of = if d.path.starts_with(b"/proc/sys/") {
            let directory = above(crate::permissions::trimmed(&d.path));
            Of::Sysctl(crate::sysctl::entry(c, directory).map(crate::sysctl::inode))
        } else if let Some((pid, tid)) = crate::proc::task_of(&*d.file, &d.path).or(again.task) {
            // A task that is gone has no number to find it by.
            Of::Task(pid, tid)
        } else if let Some((pid, tid)) = numbers(&d.path) {
            let task = |number| {
                let id = match &view {
                    Some(view) => view.task(number)?,
                    None => number,
                };
                Some(c.processes.task_ref(id))
            };
            task(pid).map_or(Of::Gone, |pid| Of::Task(pid, tid.and_then(task)))
        } else {
            Of::Machine
        };
        Self {
            caches: Arc::clone(&c.files.caches),
            device: if crate::files::in_proc(&d.path) {
                crate::proc_mounts::device(c.files, view.as_deref())
            } else {
                crate::mqueue::watched_device(&*d.file)
                    .unwrap_or_else(|| crate::files::descriptor_device(c, d))
            },
            file: Arc::downgrade(&d.file),
            path: d.path.clone(),
            view,
            of,
            linked: again.linked,
            writing: paludarium_host::fs::lets_write(flags),
            path_only: flags & crate::files::O_PATH != 0,
        }
    }
    /// Whether its name leads to another inode each time.
    fn named_anew(&self) -> bool {
        matches!(self.of, Of::Task(..) | Of::Gone)
            && crate::files::in_net(crate::permissions::trimmed(&self.path))
    }
    /// The device its own watches are kept by ([`Tell::watched_by_link`]),
    /// as the inode `linked`.
    fn linked_device(&self, linked: u64) -> u64 {
        self.device | linked << 32
    }
    fn told(&self, mask: u32, opened: bool) {
        let notify = &self.caches.notify;
        if self.path_only || !notify.watching() {
            return;
        }
        let Some(file) = self.file.upgrade() else {
            return;
        };
        let Ok(stat) = file.stat() else {
            return;
        };
        let device = self.device;
        // Once: a first watch by a link may come between.
        let linked = self.linked.load(Ordering::SeqCst);
        let path = crate::permissions::trimmed(&self.path);
        let name = &path[(above(path).len() + 1).min(path.len())..];
        notify.made_event(
            self.directory().map(|inode| ((device, inode), name)),
            (self.linked_device(linked), &stat),
            linked == 0 && self.named_anew(),
            mask,
            (opened, crate::files::name_gone(&*file, &self.path)),
        );
    }
    /// The number of the inode of the directory that holds the file: none
    /// for the root of a mount, whose directory is on another.
    fn directory(&self) -> Option<u64> {
        let path = crate::permissions::trimmed(&self.path);
        if !path.starts_with(b"/proc") {
            return match crate::devices::entry(path)? {
                Entry::Directory | Entry::Pts | Entry::Mqueue => None,
                Entry::Slave(_) => Some(crate::pty::directory_stat().inode),
                _ => Some(crate::devices::directory_stat().inode),
            };
        }
        if path == b"/proc" {
            return None;
        }
        let directory = above(path);
        if directory == b"/proc" {
            return Some(crate::proc_inodes::ROOT);
        }
        // The numbers are those of the file's own proc file system.
        let before = crate::proc_mounts::current();
        crate::proc_mounts::restore(self.view.clone());
        let inode = match &self.of {
            Of::Machine => Some(crate::files::sysvipc_stat().inode),
            Of::Sysctl(inode) => *inode,
            Of::Gone => None,
            Of::Task(pid, tid) => crate::proc::dentry(path, 0, 0)
                .map(|(_, _, below)| crate::proc_inodes::above(&(*pid, *tid, below))),
        };
        crate::proc_mounts::restore(before);
        inode
    }
}
impl Drop for Opened {
    fn drop(&mut self) {
        self.tell(if self.writing {
            CLOSE_WRITE
        } else {
            CLOSE_NOWRITE
        });
    }
}
thread_local! {
    /// The open files whose watches may hear of the system call running on
    /// this thread, by their descriptors; none while no call runs.
    static HELD: RefCell<Option<Files>> = const { RefCell::new(None) };
}
/// The open files a call keeps: the last of each descriptor, and those that a
/// descriptor was before `dup2` in another thread.
#[derive(Default)]
struct Files {
    /// Before `last`, as fields are dropped in order.
    before: Vec<Descriptor>,
    last: BTreeMap<u32, Descriptor>,
}
impl Files {
    fn hold(&mut self, fd: u32, d: Descriptor) {
        self.before.extend(self.last.insert(fd, d));
    }
    fn replaced(&mut self, fd: u32) {
        self.before.extend(self.last.remove(&fd));
    }
}
/// Keeps the files [`hold`] is given while a system call ([`Self::of_call`]) or
/// a part of one ([`Self::part`]) runs; with those of the call around it.
pub(crate) struct Holding(Option<Files>);
impl Holding {
    /// For system call `number`, until it ends, if it is one of those that
    /// were compared with Linux 7.4. The others keep nothing here, and let go
    /// of a file as they are done with it (`limitations.md`):
    ///
    /// | Call | What it keeps |
    /// |---|---|
    /// | `read`, `readv`, `vmsplice` | its file |
    /// | `poll`, `ppoll`, `select`, `pselect6` | the FIFOs and terminals it waits on ([`Self::end`]) |
    pub(crate) fn of_call(number: u64) -> Option<Self> {
        // read, poll, readv, select, pselect6, ppoll, vmsplice.
        matches!(number, 0 | 7 | 19 | 23 | 270 | 271 | 278).then(Self::part)
    }
    /// Ends a look of a `poll` or a `select` at its files, with
    /// [`Self::part`] made before it. Of the `first`, the call keeps those
    /// that a wait is on; an ordinary file or `/dev/null` has no such wait.
    pub(crate) fn end(mut self, first: bool) {
        if first && let Some(around) = &mut self.0 {
            HELD.with(|held| {
                let mut held = held.borrow_mut();
                let Some(held) = &mut *held else { return };
                for (fd, d) in held.last.extract_if(.., |_, d| waited_on(d)) {
                    around.hold(fd, d);
                }
                around
                    .before
                    .extend(held.before.extract_if(.., |d| waited_on(d)));
            });
        }
    }
    /// For a part of a call that lets go of its files as it ends.
    pub(crate) fn part() -> Self {
        Self(HELD.with(|held| held.borrow_mut().replace(Files::default())))
    }
}
impl Drop for Holding {
    fn drop(&mut self) {
        // Their closes are told with the list free again.
        let around = self.0.take();
        let held = HELD.with(|held| std::mem::replace(&mut *held.borrow_mut(), around));
        drop(held);
    }
}
/// Whether a poll of `d` waits on the file: a FIFO or a pseudo-terminal.
fn waited_on(d: &Descriptor) -> bool {
    d.file
        .as_any()
        .is_some_and(|any| any.is::<crate::sockets::PipeEnd>() || any.is::<crate::pty::Slave>())
}
/// Keeps `d`, the open file of `fd`, until the [`Holding`] around it ends, if
/// there is one: also after another that `fd` was before `dup2` in another
/// thread.
pub(crate) fn hold(fd: u32, d: &Descriptor) {
    HELD.with(|held| {
        if let Some(held) = &mut *held.borrow_mut()
            && (held.last.get(&fd)).is_none_or(|last| !Arc::ptr_eq(&last.file, &d.file))
        {
            held.hold(fd, d.clone());
        }
    });
}
/// Tells that the call found a file at `fd` that it does not keep, in the
/// place of one it does.
pub(crate) fn replaced(fd: u32) {
    HELD.with(|held| {
        if let Some(held) = &mut *held.borrow_mut() {
            held.replaced(fd);
        }
    });
}
/// The file [`hold`] keeps of `fd`, if it is the last the call looked up.
pub(crate) fn held(fd: u32) -> Option<Descriptor> {
    HELD.with(|held| held.borrow().as_ref()?.last.get(&fd).cloned())
}
/// The directory of `path`.
fn above(path: &[u8]) -> &[u8] {
    &path[..path.iter().rposition(|&b| b == b'/').unwrap_or(0)]
}
/// The numbers of the process and the thread, if it is below `task`, whose
/// file `path` is.
fn numbers(path: &[u8]) -> Option<(u32, Option<u32>)> {
    let mut names = path.strip_prefix(b"/proc/")?.split(|&b| b == b'/');
    let number = |name: &[u8]| std::str::from_utf8(name).ok()?.parse().ok();
    let pid = number(names.next()?)?;
    let tid = match names.next() {
        Some(b"task") => names.next().and_then(number),
        _ => None,
    };
    Some((pid, tid))
}
