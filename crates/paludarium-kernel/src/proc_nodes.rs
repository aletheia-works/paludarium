//! What `chmod`, `chown` and `utimensat` changed of `/proc`'s own files.
//! Linux keeps a new mode and owner of a system-wide file for the machine,
//! whichever proc file system it came through; the root of each proc file
//! system, its links and all times are the file system's own, and the files
//! in `/proc/net` are their network namespace's; an open one of those keeps a
//! new modification time for itself.
use crate::files::{Files, Generated};
use paludarium_host::FileStat;
use paludarium_vfs::Route;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// A new mode (its permission bits), owner, group and modification time,
/// each `None` for one that stays.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Changed {
    pub(crate) mode: Option<u32>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
    pub(crate) mtime_ns: Option<i128>,
}
/// What was changed, by the file's path below the kernel's own `/proc`.
#[derive(Debug, Default)]
pub(crate) struct Nodes {
    any: AtomicBool,
    nodes: Mutex<BTreeMap<Vec<u8>, Changed>>,
}
impl Nodes {
    pub(crate) fn change(&self, path: &[u8], new: Changed) {
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let node = nodes.entry(path.to_vec()).or_default();
        node.mode = new.mode.map(|mode| mode & 0o7777).or(node.mode);
        node.uid = new.uid.or(node.uid);
        node.gid = new.gid.or(node.gid);
        node.mtime_ns = new.mtime_ns.or(node.mtime_ns);
    }
    pub(crate) fn on(&self, path: &[u8], stat: FileStat) -> FileStat {
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = nodes.get(path) else {
            return stat;
        };
        FileStat {
            mode: node
                .mode
                .map_or(stat.mode, |mode| stat.mode & !0o7777 | mode),
            uid: node.uid.unwrap_or(stat.uid),
            gid: node.gid.unwrap_or(stat.gid),
            mtime_ns: node.mtime_ns.unwrap_or(stat.mtime_ns),
            ..stat
        }
    }
}
/// An open file of `/proc/net`, whose mode and owner its network namespace
/// keeps by its name there. The open file shows those it was opened with
/// and what was changed through itself; such a change gives the namespace's
/// file all three. A new modification time stays with the open file. An open
/// by its link in `fd` is of the same inode, so it shares this.
pub(crate) struct Opened {
    pub(crate) nodes: Arc<Nodes>,
    pub(crate) name: &'static [u8],
    pub(crate) stat: Mutex<FileStat>,
}
impl Opened {
    pub(crate) fn stat(&self) -> FileStat {
        *self.stat.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(crate) fn change(&self, new: Changed) {
        let mut stat = self.stat.lock().unwrap_or_else(PoisonError::into_inner);
        stat.mode = new
            .mode
            .map_or(stat.mode, |mode| stat.mode & !0o7777 | mode & 0o7777);
        stat.uid = new.uid.unwrap_or(stat.uid);
        stat.gid = new.gid.unwrap_or(stat.gid);
        stat.mtime_ns = new.mtime_ns.unwrap_or(stat.mtime_ns);
        self.nodes.change(
            self.name,
            Changed {
                mode: Some(stat.mode),
                uid: Some(stat.uid),
                gid: Some(stat.gid),
                // A time is the open file's alone, as its inode's on Linux.
                mtime_ns: None,
            },
        );
    }
}
/// Who keeps a file's mode and owner.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keeper {
    Machine,
    FileSystem,
}
/// Who keeps the mode and owner of the file at `path`, a path below the
/// kernel's own `/proc`; none for a file of a task and a sysctl. `link`
/// says that a link there is meant itself.
fn keeper(path: &[u8], link: bool) -> Option<Keeper> {
    match path {
        b"/proc" => Some(Keeper::FileSystem),
        b"/proc/self" | b"/proc/thread-self" | b"/proc/net" | b"/proc/mounts" => {
            link.then_some(Keeper::FileSystem)
        }
        _ => (crate::proc::is_sysvipc(path) || crate::proc::system_entry(path).is_some())
            .then_some(Keeper::Machine),
    }
}
/// `path` with one slash where it has more, and none at its end.
fn plain(path: &[u8]) -> Cow<'_, [u8]> {
    if !path.ends_with(b"/") && !path.windows(2).any(|two| two == b"//") {
        return Cow::Borrowed(path);
    }
    let mut out = path.to_vec();
    out.dedup_by(|next, before| *next == b'/' && *before == b'/');
    if out.ends_with(b"/") {
        out.pop();
    }
    Cow::Owned(out)
}
/// Whether a new mode and owner of the file at `path` are kept here
/// ([`keeper`]).
pub(crate) fn kept(path: &[u8], link: bool) -> bool {
    keeper(&plain(path), link).is_some()
}
/// Whether new times of the file at `path` are: a sysctl's too.
pub(crate) fn times_kept(path: &[u8], link: bool) -> bool {
    let path = &*plain(path);
    kept(path, link) || path == b"/proc/sys" || path.starts_with(b"/proc/sys/")
}
/// Keeps `new` of the file at `path`, reached through the running call's
/// proc file system.
pub(crate) fn change(files: &Files, path: &[u8], link: bool, new: Changed) {
    let path = &*plain(path);
    let times = Changed {
        mtime_ns: new.mtime_ns,
        ..Changed::default()
    };
    let rest = Changed {
        mtime_ns: None,
        ..new
    };
    if keeper(path, link) == Some(Keeper::Machine) {
        files.proc_nodes.change(path, rest);
        crate::proc_mounts::nodes(files, |own| own.change(path, times));
    } else {
        crate::proc_mounts::nodes(files, |own| own.change(path, new));
    }
    files.proc_nodes.any.store(true, Ordering::Release);
}
/// `stat`, the file's at `path`, with what was changed of it, as the
/// running call's proc file system shows it.
pub(crate) fn changed(files: &Files, path: &[u8], link: bool, stat: FileStat) -> FileStat {
    if !files.proc_nodes.any.load(Ordering::Acquire) {
        return stat;
    }
    let path = &*plain(path);
    // A file that is no link is not the link at its path.
    let link = link && stat.mode & 0o170000 == 0o120000;
    if !times_kept(path, link) {
        return stat;
    }
    let stat = files.proc_nodes.on(path, stat);
    crate::proc_mounts::nodes(files, |own| own.on(path, stat))
}
/// The `stat` of the directory at `path`, from the machine's root, when it
/// is one of `/proc`'s that may have another mode than 0555, for a walk to
/// search it: none while nothing was changed, and for one a proc file
/// system with only the processes (`subset=pid`) does not have.
pub(crate) fn directory(files: &Files, path: &Route) -> Option<FileStat> {
    if !files.proc_nodes.any.load(Ordering::Acquire) {
        return None;
    }
    let of = |path: &[u8]| {
        (path == b"/proc"
            || crate::proc::is_sysvipc(path) && !crate::proc_mounts::options(files).pid_only)
            .then(|| changed(files, path, false, crate::proc::directory_stat()))
    };
    if matches!(Generated::of(path), Generated::ProcRoot | Generated::Proc) {
        return of(path);
    }
    let at = files
        .namespaced()
        .generated_in(&files.root_place(), path, false)?;
    let view = crate::proc_mounts::View::of(at.instance, at.kept.as_ref());
    crate::proc_mounts::viewing(view, || of(&at.file))
}
