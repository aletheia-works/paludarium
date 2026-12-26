//! What the watches of the files the kernel makes in `/proc` and `/dev` hear
//! of an open one (`fsnotify_file`): its open, reads, writes and last close.
//! These files are in no file system that could be asked where one is, so an
//! open keeps what tells it, and works it out only while anything watches.
use crate::devices::Entry;
use crate::files::Descriptor;
use crate::inotify::{CLOSE_NOWRITE, CLOSE_WRITE};
use crate::page_cache::PageCaches;
use crate::proc_mounts::View;
use crate::processes::TaskRef;
use crate::syscalls::Context;
use paludarium_vfs::{FileHandle, FileSystem};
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
}
impl Tell for Opened {
    fn tell(&self, mask: u32) {
        self.told(mask, true);
    }
    fn tell_change(&self, mask: u32) {
        self.told(mask, false);
    }
}
/// An open file description of such a file, which its descriptors share:
/// the last of them to go drops it, and tells of the close.
pub(crate) struct Opened {
    caches: Arc<PageCaches>,
    fs: Arc<dyn FileSystem>,
    file: Weak<dyn FileHandle>,
    /// Its path, by the numbers its proc file system gives, and that file
    /// system, none for the kernel's own.
    path: Vec<u8>,
    view: Option<Arc<View>>,
    of: Of,
    writing: bool,
}
/// Whose the file is, as the open found it: another may have the number, or
/// the names of `/proc/sys/net`, by the close.
enum Of {
    /// A process's, or its thread's below `task`.
    Task(TaskRef, Option<TaskRef>),
    /// Of `/proc/sys/net`, whose names are those of the opener's network: its
    /// directory's inode.
    NetworkSysctl(Option<u64>),
    /// Another of `/proc/sys`.
    Sysctl,
    /// The whole machine's.
    Machine,
}
impl Opened {
    /// The open of `d` with `flags`.
    pub(crate) fn new(c: &Context<'_>, d: &Descriptor, flags: u32) -> Self {
        let view = d.proc_view.clone();
        let of = if d.path.starts_with(b"/proc/sys/net/") {
            let directory = above(crate::permissions::trimmed(&d.path));
            Of::NetworkSysctl(crate::sysctl::entry(c, directory).map(crate::sysctl::inode))
        } else if d.path.starts_with(b"/proc/sys/") {
            Of::Sysctl
        } else if let Some((pid, tid)) = numbers(&d.path) {
            let task = |number| {
                let id = match &view {
                    Some(view) => view.task(number)?,
                    None => number,
                };
                Some(c.processes.task_ref(id))
            };
            task(pid).map_or(Of::Machine, |pid| Of::Task(pid, tid.and_then(task)))
        } else {
            Of::Machine
        };
        Self {
            caches: Arc::clone(&c.files.caches),
            fs: c.files.fs(),
            file: Arc::downgrade(&d.file),
            path: d.path.clone(),
            view,
            of,
            writing: paludarium_host::fs::lets_write(flags),
        }
    }
    fn told(&self, mask: u32, opened: bool) {
        let notify = &self.caches.notify;
        if !notify.watching() {
            return;
        }
        let Some(file) = self.file.upgrade() else {
            return;
        };
        let Ok(stat) = file.stat() else {
            return;
        };
        let device = crate::files::made_device(&*self.fs, &self.path, &*file, self.view.as_deref());
        let mount = if notify.fan.active() {
            crate::files::mount_id_in(&*self.fs, device, stat.mode, &self.path, None)
        } else {
            0
        };
        let opener = || {
            let (path, view) = (self.path.clone(), self.view.clone());
            Arc::new(move |c: &mut Context<'_>, flags| {
                crate::files::open_made(c, &path, view.clone(), flags)
            }) as crate::fanotify::Opener
        };
        notify.made_event(
            &self.path,
            self.directory().map(|inode| (device, inode)),
            (device, &stat),
            crate::files::made_kind(&self.path),
            matches!(self.of, Of::Task(..)) && crate::files::in_net(&self.path),
            mask,
            opened.then_some((mount, &opener)),
        );
    }
    /// The number of the inode of the directory that holds the file: none
    /// for the root of a mount, whose directory is on another.
    fn directory(&self) -> Option<u64> {
        let path = crate::permissions::trimmed(&self.path);
        if !path.starts_with(b"/proc") {
            return match crate::devices::entry(path)? {
                Entry::Directory | Entry::Pts => None,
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
            Of::NetworkSysctl(inode) => *inode,
            Of::Sysctl => crate::sysctl::lookup(directory, None).map(crate::sysctl::inode),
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
