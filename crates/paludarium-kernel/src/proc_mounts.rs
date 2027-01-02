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
use std::cell::{Cell, RefCell};
use std::sync::{Arc, Mutex, PoisonError};

use crate::namespaces::Namespace;

/// `hidepid`'s values (`enum proc_hidepid`): every process's directory
/// open to all, those of processes the reader may not trace (`ptrace`'s
/// read mode) open to none but their names, or not there at all, and the
/// last of those whatever the group.
pub(crate) const HIDEPID_OFF: u32 = 0;
pub(crate) const HIDEPID_NO_ACCESS: u32 = 1;
pub(crate) const HIDEPID_INVISIBLE: u32 = 2;
pub(crate) const HIDEPID_NOT_PTRACEABLE: u32 = 4;

/// A proc file system's options (`proc_fs_info`): `hidepid`, the group
/// (a kernel ID) whose members it does not hide processes from (`gid`),
/// and whether it has the process directories alone (`subset=pid`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) hidepid: u32,
    pub(crate) gid: u32,
    pub(crate) pid_only: bool,
}
impl Options {
    /// What mountinfo shows of them after the common options
    /// (`proc_show_options`): the group when it is not root's (as the first
    /// user namespace numbers it), `hidepid` when it hides anything, and
    /// `subset=pid`.
    pub(crate) fn shown(&self) -> String {
        let mut shown = String::new();
        if self.gid != 0 {
            let gid = if self.gid == u32::MAX {
                65534
            } else {
                self.gid
            };
            shown.push_str(&format!(",gid={gid}"));
        }
        let hidepid = match self.hidepid {
            HIDEPID_NO_ACCESS => Some("noaccess"),
            HIDEPID_INVISIBLE => Some("invisible"),
            HIDEPID_NOT_PTRACEABLE => Some("ptraceable"),
            _ => None,
        };
        if let Some(hidepid) = hidepid {
            shown.push_str(&format!(",hidepid={hidepid}"));
        }
        if self.pid_only {
            shown.push_str(",subset=pid");
        }
        shown
    }
}

/// What a proc file system keeps ([`paludarium_vfs::Kept`]): the PID
/// namespace it shows, none for the kernel's own `/proc`, and its options,
/// which a remount changes for every mount of it.
#[derive(Debug, Default)]
pub(crate) struct Super {
    pid: Option<Arc<Namespace>>,
    options: Mutex<Options>,
    /// What was changed of its root, its links and its files' times.
    nodes: crate::proc_nodes::Nodes,
    /// The device of the kernel's own `/proc`, whatever covers it.
    device: std::sync::OnceLock<u64>,
}
impl Super {
    /// The kernel's own `/proc` is on `device`.
    pub(crate) fn set_device(&self, device: u64) {
        let _ = self.device.set(device);
    }
    /// Its options as they are now.
    pub(crate) fn options(&self) -> Options {
        *self.options.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Its options become `options`.
    pub(crate) fn set_options(&self, options: Options) {
        *self.options.lock().unwrap_or_else(PoisonError::into_inner) = options;
    }
    /// The file system's [`paludarium_vfs::Kept`], which shows its options
    /// in mountinfo.
    pub(crate) fn kept(this: &Arc<Self>) -> paludarium_vfs::Kept {
        let shown = Arc::clone(this);
        paludarium_vfs::Kept(
            Arc::clone(this) as Arc<dyn std::any::Any + Send + Sync>,
            Some(Arc::new(move || shown.options().shown())),
        )
    }
    /// The user namespace that owns it (`s_user_ns`): its PID
    /// namespace's owner, the first one for the kernel's own `/proc`.
    pub(crate) fn owner(&self) -> &Namespace {
        self.pid
            .as_deref()
            .map_or(crate::users::first(), Namespace::owner)
    }
    /// The proc file system that `kept` is of, if it is one.
    pub(crate) fn of(kept: &paludarium_vfs::Kept) -> Option<Arc<Self>> {
        Arc::clone(&kept.0).downcast::<Self>().ok()
    }
}

/// A proc file system's own: the PID namespace whose IDs and processes it
/// shows, its options, and its device. They are kept as the file system
/// keeps them ([`paludarium_vfs::Kept`]), which a descriptor holding this
/// need not look into to be sent between threads.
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
        self.pid.0.downcast_ref::<Super>()?.pid.as_deref()
    }
    /// Its file system's options.
    pub(crate) fn options(&self) -> Options {
        self.pid
            .0
            .downcast_ref::<Super>()
            .map(Super::options)
            .unwrap_or_default()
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
        (instance != 0 && pid.0.is::<Super>()).then(|| {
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
    /// What a proc file system made by a process in PID namespace `pid`,
    /// with `options`, keeps ([`paludarium_vfs::GeneratedSource::kept`]).
    pub(crate) fn kept(pid: &Arc<Namespace>, options: Options) -> paludarium_vfs::Kept {
        Super::kept(&Arc::new(Super {
            pid: Some(Arc::clone(pid)),
            options: Mutex::new(options),
            nodes: crate::proc_nodes::Nodes::default(),
            device: std::sync::OnceLock::new(),
        }))
    }
}

/// The PID namespace of the `/proc` the running system call came through
/// (`proc_pid_ns`), whose numbers its files give processes whoever reads
/// them: the proc file system's it reached, else the first one.
pub(crate) fn space(c: &crate::syscalls::Context<'_>) -> Arc<Namespace> {
    let shown = current().and_then(|view| view.pid.0.downcast_ref::<Super>()?.pid.clone());
    shown.unwrap_or_else(|| {
        let mut space = c.pid_space();
        while let Some(parent) = space.pid_parent().cloned() {
            space = parent;
        }
        space
    })
}
/// The options of the `/proc` the running system call came through: the
/// proc file system it reached, else the kernel's own (`files`').
pub(crate) fn options(files: &crate::files::Files) -> Options {
    let options = current().map_or_else(|| files.proc_super.options(), |view| view.options());
    #[cfg(test)]
    mount_again::read(files);
    options
}
/// A mount again of the kernel's own `/proc` just after a given read of its
/// options.
#[cfg(test)]
pub(crate) mod mount_again {
    use std::cell::Cell;
    thread_local! {
        /// How many reads are left, and the `hidepid` it has from then on.
        pub(crate) static AFTER: Cell<Option<(u32, u32)>> = const { Cell::new(None) };
    }
    pub(super) fn read(files: &crate::files::Files) {
        let Some((reads, hidepid)) = AFTER.get() else {
            return;
        };
        AFTER.set(reads.checked_sub(1).map(|left| (left, hidepid)));
        if reads == 0 {
            let options = files.proc_super.options();
            files
                .proc_super
                .set_options(super::Options { hidepid, ..options });
        }
    }
}
/// The device of the proc file system `view`, the kernel's own (`files`') for
/// none.
pub(crate) fn device(files: &crate::files::Files, view: Option<&View>) -> u64 {
    match view {
        Some(view) => view.device,
        None => files.proc_super.device.get().copied().unwrap_or_default(),
    }
}
/// Runs `f` on what was changed of the files of the `/proc` the running
/// system call came through ([`crate::proc_nodes`]).
pub(crate) fn nodes<T>(
    files: &crate::files::Files,
    f: impl FnOnce(&crate::proc_nodes::Nodes) -> T,
) -> T {
    let view = current();
    match view
        .as_ref()
        .and_then(|view| view.pid.0.downcast_ref::<Super>())
    {
        Some(own) => f(&own.nodes),
        None => f(&files.proc_super.nodes),
    }
}
/// Whether a `/proc` with `subset=pid` has the name `name` at its top:
/// `self`, `thread-self` and the processes' numbers
/// (`proc_root_lookup`, `proc_pid_lookup`).
pub(crate) fn in_subset(name: &[u8]) -> bool {
    name == b"self"
        || name == b"thread-self"
        || !name.is_empty() && name.iter().all(u8::is_ascii_digit)
}

thread_local! {
    /// The proc file system the system call running on this thread reached
    /// a file of, if not the kernel's own.
    static CURRENT: RefCell<Option<Arc<View>>> = const { RefCell::new(None) };
    /// The device of the one an `openat2` walk ended in, while the rest of the
    /// open takes a path in `/proc` as a file's own there.
    static ENDED_IN: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Until [`end_own_paths`], a path in `/proc` is a file's own in the running
/// call's proc file system, whatever is mounted at `/proc` now.
pub(crate) fn begin_own_paths() {
    ENDED_IN.set(current().map(|view| view.device));
}
/// A path in `/proc` is looked for among the mounts again.
pub(crate) fn end_own_paths() {
    ENDED_IN.set(None);
}
/// Whether a path in `/proc` is a file's own ([`begin_own_paths`]): not once
/// the call went on into another proc file system.
pub(crate) fn own_paths() -> bool {
    ENDED_IN
        .get()
        .is_some_and(|device| current().is_some_and(|view| view.device == device))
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
/// Takes `view` back as the running system call's proc file system, none
/// too: the one it had before a look ahead entered another.
pub(crate) fn restore(view: Option<Arc<View>>) {
    CURRENT.with(|current| *current.borrow_mut() = view);
}
/// A new system call starts with the kernel's own `/proc`, and has reached
/// no file of the kernel's through a mount.
pub(crate) fn reset() {
    CURRENT.with(|current| *current.borrow_mut() = None);
    end_own_paths();
    REACHED.with(|reached| reached.borrow_mut().clear());
}
/// The host thread runs no guest thread any more ([`crate::end_host_thread`]).
pub(crate) fn leave() {
    CURRENT.with(|current| current.borrow_mut().take());
    REACHED.with(|reached| reached.take());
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
    /// Its unique ID, its flags ([`paludarium_vfs::mount_flags`]), whether it is read-only,
    /// its superblock's other flags, its file system's type and the file's
    /// place there, as the walk found them.
    Mount {
        unique: u64,
        flags: u32,
        read_only: paludarium_vfs::ReadOnly,
        common: u64,
        kind: &'static str,
        place: Vec<u8>,
    },
    /// The one at the place a descriptor was opened through, looked at only
    /// when it is asked for.
    Place(Vec<u8>),
    /// The one a descriptor keeps, asked itself when it is asked for,
    /// wherever it is by now, and the place the descriptor shows its file
    /// at.
    Kept {
        pin: Arc<paludarium_vfs::MountPin>,
        place: Vec<u8>,
    },
}
impl Through {
    /// The file's place there.
    pub(crate) fn into_place(self) -> Vec<u8> {
        match self {
            Self::Mount { place, .. } | Self::Place(place) | Self::Kept { place, .. } => place,
        }
    }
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
        let file = crate::permissions::trimmed(file);
        let one = reached.iter().find(|one| one.file == file)?;
        Some(one.through.clone())
    })
}
/// The proc file system the running call goes through, without keeping it.
pub(crate) struct Mounted(std::sync::Weak<dyn std::any::Any + Send + Sync>);
impl Mounted {
    /// Whether a mount, an open file of one, or a file system context keeps
    /// it.
    pub(crate) fn there(&self) -> bool {
        self.0.strong_count() > 0
    }
}
/// [`Mounted`] of the running call; none for the kernel's own `/proc`.
pub(crate) fn mounted() -> Option<Mounted> {
    current().map(|view| Mounted(Arc::downgrade(&view.pid.0)))
}
/// Runs `f` with `view` as the proc file system, then puts back the one
/// before: what a descriptor kept, for a call on it.
pub(crate) fn viewing<T>(view: Option<Arc<View>>, f: impl FnOnce() -> T) -> T {
    let was = CURRENT.with(|current| current.replace(view));
    let out = f();
    CURRENT.with(|current| *current.borrow_mut() = was);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_thread_that_ends_keeps_no_view_and_no_file() {
        let file_system: Arc<dyn std::any::Any + Send + Sync> = Arc::new(());
        let view = View {
            pid: paludarium_vfs::Kept(Arc::clone(&file_system), None),
            device: 1,
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                enter(Some(Arc::new(view)));
                reach(b"/proc/uptime", Through::Place(b"/mnt".to_vec()));
                assert_eq!(Arc::strong_count(&file_system), 2);
                crate::end_host_thread();
                assert_eq!(Arc::strong_count(&file_system), 1);
                assert_eq!(REACHED.with(|reached| reached.borrow().capacity()), 0);
            });
        });
    }
}
