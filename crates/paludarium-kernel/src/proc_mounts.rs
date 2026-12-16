//! What each proc file system `mount` made shows (`mount -t proc`): the
//! PID namespace of the process that mounted it, as Linux's procfs keeps
//! `pid_ns` from `proc_init_fs_context`, and its own device. Its files are
//! the kernel's own `/proc`'s, found by their paths there, so the file
//! system a path or a descriptor came through rides along with the system
//! call ([`View`]): a walk through one of its mounts sets it
//! ([`crate::files::Files::through_generated`]), as does a descriptor
//! opened there, which keeps it ([`crate::files::Descriptor`]); the files'
//! contents take it when they are opened. The kernel's own `/proc`, and a
//! path that came through no such mount, shows the first PID namespace.
use std::cell::RefCell;
use std::sync::Arc;

use crate::namespaces::Namespace;

/// A proc file system's own: the PID namespace whose IDs and processes it
/// shows, and its device. The namespace is kept as the file system keeps
/// it ([`paludarium_vfs::Kept`]), which a descriptor holding this need not
/// look into to be sent between threads.
#[derive(Debug)]
pub(crate) struct View {
    pid: paludarium_vfs::Kept,
    pub(crate) device: u64,
}
impl View {
    /// The number task `id` (a global ID) has in its PID namespace, 0 when
    /// it has none there (`pid_nr_ns`).
    pub(crate) fn number(&self, id: u32) -> u32 {
        self.space().map_or(0, |space| space.number(id))
    }
    /// Its PID namespace.
    pub(crate) fn space(&self) -> Option<&Namespace> {
        self.pid.0.downcast_ref()
    }
    /// The task (a global ID) that has `number` in its PID namespace
    /// (`find_pid_ns`).
    pub(crate) fn task(&self, number: u32) -> Option<u32> {
        self.space()?.task(number)
    }
}

impl View {
    /// What a walk that reached a file of the kernel's in a mount of
    /// file system `instance`, which keeps `kept`, came through: none for
    /// the kernel's own `/proc`.
    pub(crate) fn of(instance: u64, kept: Option<&paludarium_vfs::Kept>) -> Option<Arc<Self>> {
        let pid = kept?.clone();
        (instance != 0 && pid.0.is::<Namespace>()).then(|| {
            Arc::new(Self {
                pid,
                device: instance,
            })
        })
    }
    /// What the file system keeps of its PID namespace, for a bind mount
    /// of a file in it.
    pub(crate) fn kept_again(&self) -> paludarium_vfs::Kept {
        self.pid.clone()
    }
    /// What a proc file system made by a process in PID namespace `pid`
    /// keeps of it ([`paludarium_vfs::GeneratedSource::kept`]).
    pub(crate) fn kept(pid: &Arc<Namespace>) -> paludarium_vfs::Kept {
        paludarium_vfs::Kept(Arc::clone(pid) as Arc<dyn std::any::Any + Send + Sync>)
    }
}

thread_local! {
    /// The proc file system the system call running on this thread reached
    /// a file of, if not the kernel's own.
    static CURRENT: RefCell<Option<Arc<View>>> = const { RefCell::new(None) };
}

/// What the running system call's proc file system shows, none for the
/// kernel's own `/proc`.
pub(crate) fn current() -> Option<Arc<View>> {
    CURRENT.with(|current| current.borrow().clone())
}
/// Takes `view` as the running system call's proc file system, once a
/// walk or a descriptor came through it; none leaves the one before.
pub(crate) fn enter(view: Option<Arc<View>>) {
    if view.is_some() {
        CURRENT.with(|current| *current.borrow_mut() = view);
    }
}
/// A new system call starts with the kernel's own `/proc`, and has reached
/// no file of the kernel's through a mount.
pub(crate) fn reset() {
    CURRENT.with(|current| *current.borrow_mut() = None);
    REACHED.with(|reached| reached.borrow_mut().clear());
}

/// A file the kernel generates that the running system call reached through
/// a mount of it: its own path, by which the call goes on, and the mount.
#[derive(Clone, Debug)]
struct Reached {
    file: Vec<u8>,
    through: Through,
}
/// The mount a file of the kernel's was reached through.
#[derive(Clone, Debug)]
pub(crate) enum Through {
    /// Its flags ([`paludarium_vfs::mount_flags`]) and whether it is
    /// read-only, as the walk found them.
    Mount { flags: u32, read_only: bool },
    /// The one at the place a descriptor was opened through, looked at only
    /// when it is asked for.
    Place(Vec<u8>),
}
thread_local! {
    /// The files the running system call reached through mounts, the last
    /// few of them: a call names two paths at most, each from a descriptor
    /// perhaps, and each by the caller's number too for `self`.
    static REACHED: RefCell<Vec<Reached>> = const { RefCell::new(Vec::new()) };
}
/// Notes that the running system call reached the kernel's `file` `through`
/// a mount of it.
pub(crate) fn reach(file: &[u8], through: Through) {
    const KEPT: usize = 8;
    REACHED.with(|reached| {
        let mut reached = reached.borrow_mut();
        reached.retain(|one| one.file != file);
        if reached.len() == KEPT {
            reached.remove(0);
        }
        reached.push(Reached {
            file: file.to_vec(),
            through,
        });
    });
}
/// The mount the running system call reached the kernel's `file` through,
/// none for one it named by the file's own path on the kernel's own mounts.
pub(crate) fn reached(file: &[u8]) -> Option<Through> {
    REACHED.with(|reached| {
        let reached = reached.borrow();
        let one = reached.iter().find(|one| one.file == file)?;
        Some(one.through.clone())
    })
}
/// Runs `f` with `view` as the proc file system, then puts back the one
/// before: what a descriptor kept, for a call on it.
pub(crate) fn viewing<T>(view: Option<Arc<View>>, f: impl FnOnce() -> T) -> T {
    let was = CURRENT.with(|current| current.replace(view));
    let out = f();
    CURRENT.with(|current| *current.borrow_mut() = was);
    out
}
