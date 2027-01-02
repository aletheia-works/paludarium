//! Linux x86-64 file ABI and descriptor table. All guest memory is checked.
use crate::permissions::Chosen;
use crate::syscalls::{Context, Outcome};
pub(crate) mod attributes;
mod generated_names;
mod mount_walk;
pub(crate) mod splice;
#[cfg(test)]
mod starts_tests;
mod tasks;
pub(crate) use tasks::namespace_of;
mod xattrs;
use paludarium_host::{ClockId, FileHandle, FileStat, New};
use paludarium_mmu::AddressSpace;
use paludarium_types::{Errno, GuestAddr};
use paludarium_vfs::{FileSystem, HostFs, MemFs, MountPin, OfFiles, Route, Walks};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
pub(crate) use xattrs::{
    get_open as fgetxattr_open, name as xattr_name, set_open as fsetxattr_open,
    value as xattr_value,
};
pub const NUMBERS: &[u64] = &[
    0, 2, 3, 4, 5, 6, 8, 17, 18, 19, 20, 21, 22, 32, 33, 40, 72, 73, 74, 75, 76, 77, 78, 79, 80,
    81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 132, 133, 136, 137, 138, 161, 162,
    187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 217, 221, 235, 257, 258, 259,
    260, 261, 262, 263, 264, 265, 266, 267, 268, 269, 275, 276, 277, 278, 280, 285, 292, 293, 295,
    296, 303, 304, 306, 316, 319, 326, 327, 328, 332, 436, 437, 439, 447, 451, 452, 463, 464, 465,
    466, 468, 469, 472,
];
#[derive(Clone)]
pub(crate) struct Descriptor {
    /// What tells the watches of a file the kernel makes in `/proc` or `/dev`
    /// what is done with its open file description, and of its last close.
    /// Before `file`, as fields are dropped in order: it asks the file, which
    /// it holds weakly, for its status as it tells of the close.
    pub(crate) told: Option<Arc<dyn crate::made_events::Tell>>,
    pub(crate) file: Arc<dyn FileHandle>,
    /// The path it was opened at, from the machine's root.
    pub(crate) path: Vec<u8>,
    cloexec: bool,
    /// Its open file description came from an open by path, which gives
    /// it `O_LARGEFILE` ([`status_flags`]), with those of [`OPEN_SHOWN`] it
    /// had; a `dup` or `SCM_RIGHTS` copy shares that, as it shares Linux's
    /// description.
    opened: Option<u32>,
    /// What `getdents64` has returned from it, shared as the position is.
    listed: Arc<Mutex<Listed>>,
    /// The Landlock rights its open file description keeps
    /// (`LANDLOCK_ACCESS_FS_TRUNCATE`), all of them unless a Landlock domain
    /// opened it ([`crate::landlock::open`]).
    pub(crate) landlock: u64,
    /// Where a file the kernel generates was opened through a bind mount
    /// of it, which its link in `/proc/self/fd` reads, as Linux's `d_path`
    /// names the mount's place; `path` is still the file's own.
    pub(crate) shown: Option<Vec<u8>>,
    /// The proc file system `mount` made that it was opened through, whose
    /// view calls on it take ([`crate::proc_mounts`]); none for the
    /// kernel's own `/proc` and any other file.
    pub(crate) proc_view: Option<Arc<crate::proc_mounts::View>>,
    /// The mount its open file description keeps in use until its last
    /// close, of a file system whose files the kernel makes, which hold
    /// none themselves: the one it was opened through (`umount2` gives
    /// `EBUSY`), or the detached one that `fsmount` gave it for, as Linux's
    /// `dissolve_on_fput` keeps it.
    pub(crate) keeps: Option<Arc<paludarium_vfs::MountPin>>,
    /// The keyrings of the credentials its open file description was opened
    /// with, which it keeps until its last close as Linux's `f_cred` keeps
    /// them: a thread that changes its credentials meanwhile leaves the old
    /// ones counted in `/proc/keys`. None until a table takes it
    /// ([`Files::stamp`]).
    pub(crate) opener: Option<crate::keys::Keyrings>,
    /// The ID of the mount namespace its open file description was opened
    /// in, whose mounts hold its file: a bind mount of a removed file
    /// through its link checks it as Linux's `check_mnt` checks the file's
    /// mount. None until a table takes it ([`Files::stamped`]).
    pub(crate) mount_namespace: Option<u64>,
}
/// The names a directory's position has passed, in the order they came. The
/// position counts these and not places in the listing, which a later call
/// reads anew: an unlink must not make it pass an entry that was not returned.
#[derive(Default)]
struct Listed {
    order: Vec<Vec<u8>>,
    names: BTreeSet<Vec<u8>>,
    /// Where the last call left the position: past the end of the listing
    /// it is more than `order` holds.
    position: usize,
}
impl Listed {
    /// Follows a position that `lseek` moved: back forgets the names after
    /// it, and ahead passes the next ones in `entries`.
    fn seek(&mut self, position: usize, entries: &[paludarium_host::DirectoryEntry]) {
        if position == self.position {
            return;
        }
        self.position = position;
        while self.order.len() > position {
            if let Some(name) = self.order.pop() {
                self.names.remove(&name);
            }
        }
        for e in entries {
            if self.order.len() >= position {
                break;
            }
            self.pass(&e.name);
        }
    }
    fn pass(&mut self, name: &[u8]) {
        if self.names.insert(name.to_vec()) {
            self.order.push(name.to_vec());
        }
    }
    /// The call returned `names`, which moved the position past them.
    fn returned(&mut self, names: &[&Vec<u8>]) {
        for name in names {
            self.pass(name);
        }
        self.position += names.len();
    }
}
impl Descriptor {
    /// A descriptor of `file`, which has no path, as a socket's.
    pub(crate) fn unnamed(file: Arc<dyn FileHandle>, cloexec: bool) -> Self {
        Self {
            file,
            path: Vec::new(),
            cloexec,
            opened: None,
            listed: Arc::default(),
            landlock: crate::landlock::FS,
            shown: None,
            proc_view: None,
            keeps: None,
            told: None,
            opener: None,
            mount_namespace: None,
        }
    }
    /// The descriptor a process gets for this one's open file over
    /// `SCM_RIGHTS`: the same file and path, with its own close-on-exec flag.
    pub(crate) fn received(self, cloexec: bool) -> Self {
        Self { cloexec, ..self }
    }
}
#[derive(Clone)]
pub struct Files {
    pub(crate) readiness: Arc<crate::events::ReadinessHub>,
    pub terminal_size: Option<(u16, u16)>,
    /// The session's network, when it has one.
    pub(crate) network: Option<Arc<crate::inet::Network>>,
    /// The machine's AF_UNIX abstract names.
    pub(crate) unix: Arc<crate::unix::Names>,
    /// The machine's pseudo-terminals.
    pub(crate) devpts: Arc<crate::pty::Devpts>,
    /// What was changed of the machine's `/dev` nodes.
    pub(crate) dev_nodes: Arc<crate::devices::Changes>,
    /// The queues `/dev/mqueue` shows, whose root a walk there searches.
    pub(crate) mqueue_root: crate::mqueue::Queues,
    /// The device of the message queue file system as the machine made it at
    /// its start, which the events of its files go by. It is the one a watch
    /// finds wherever `/dev/mqueue` is still at its own place for the caller.
    pub(crate) mqueue_device: u64,
    /// The modes and owners root gave `/proc`'s system-wide files, shared as
    /// `dev_nodes` is.
    pub(crate) proc_nodes: Arc<crate::proc_nodes::Nodes>,
    /// The names in the machine's `/dev` that the kernel does not make,
    /// which root adds there and devtmpfs keeps for the whole machine.
    pub(crate) dev_names: paludarium_vfs::GeneratedBacking,
    /// The kernel's own `/proc`'s options, which a remount of it changes.
    pub(crate) proc_super: Arc<crate::proc_mounts::Super>,
    /// The machine's devtmpfs, which a remount of `/dev` changes.
    pub(crate) dev_super: Arc<crate::mounts::DevSuper>,
    /// The machine's shmem charges, which the pages of `/dev/shm`'s files
    /// go to ([`crate::processes::Processes::shmem_charges`]).
    pub(crate) shmem_charges: paludarium_mmu::ShmemCharges,
    /// The machine's auxiliary clocks, which `/sys` turns on and off
    /// ([`crate::processes::Processes::aux_clocks`]).
    pub(crate) aux_clocks: Arc<crate::aux_clocks::AuxClocks>,
    /// The machine's sysfs, which `/sys` and each other mount of it show.
    pub(crate) sys: Arc<crate::sysfs::SysFs>,
    /// The machine's filesystem through the mount namespace's table, from
    /// the machine's root ([`Self::fs`] keeps to the process's), shared with
    /// the working directory (`CLONE_FS`), as Linux's `fs_struct` holds the
    /// mounts of its root and working directory.
    space: Arc<Mutex<Space>>,
    /// The first mount namespace's table, which every process's files share.
    first_mounts: Arc<paludarium_vfs::MountTable>,
    pub(crate) fds: Arc<Mutex<BTreeMap<u32, Descriptor>>>,
    /// The table's number, shared exactly as `fds` is: the owner of the POSIX
    /// record locks set through it (Linux's `files_struct` as `flc_owner`).
    table: Arc<Table>,
    /// Numbers an unfinished open has taken, as Linux's alloc_fd marks them
    /// before the file exists: no allocation gets them and no lookup sees
    /// them. Shared exactly as `fds` is; locked after it.
    reserved: Arc<Mutex<BTreeSet<u32>>>,
    /// The numbers the table has room for (Linux's `max_fdtable`), shared
    /// exactly as `fds` is and changed with it locked: a number past them
    /// grows the table, as far as `fs.nr_open` lets it ([`Slots`]).
    slots: Arc<AtomicU32>,
    /// The machine's `fs.nr_open` ([`crate::sysctl::Machine::nr_open`]).
    pub(crate) nr_open: Arc<AtomicU32>,
    /// The machine's `fs.protected_symlinks`
    /// ([`crate::permissions::may_follow_links`]).
    pub(crate) protected_symlinks: Arc<std::sync::atomic::AtomicI32>,
    /// The working directory and the root with what goes with each
    /// ([`FsStruct`]), which `CLONE_FS` shares.
    fs_struct: Arc<Mutex<FsStruct>>,
    /// The holds of the working directory and the root ([`FsHolds`]), shared
    /// as they are, and let go of by a task that exits ([`Self::release_home`]).
    fs_holds: Arc<Mutex<FsHolds>>,
    /// Held while a call sets the working directory or the root, each with
    /// its mount, hold and task, or copies or reads them together, as
    /// `fs->seq` is; shared with the cwd ([`Self::entering`]).
    entering: Arc<Mutex<()>>,
    /// Shared with the cwd: `CLONE_FS` shares both, as on Linux.
    umask: Arc<AtomicU32>,
    /// Held by the tasks that share the working directory and the root and by
    /// nothing else, for [`Self::shares_fs`] to count them: what reads the
    /// others' cells from outside ([`FilesView`]) holds them meanwhile, and
    /// has no reference to this one.
    sharers: Arc<()>,
    /// The page caches of the files mapped shared, which `fs` keeps its
    /// files in step with; one for the whole machine.
    pub(crate) caches: Arc<crate::page_cache::PageCaches>,
    /// The host whose realtime clock times the files of the tmpfs on
    /// `/dev/shm`; none for the epoch.
    host: Option<Arc<dyn paludarium_host::Host>>,
    /// The thread these files make open file descriptions for.
    pub(crate) opener: Opener,
    /// The paths the current call read, each with the length of the part
    /// the last magic link on the way led to, where its walk goes on from,
    /// or none when it went through no such link ([`Self::jumped`]).
    /// Emptied as each call begins.
    jumps: std::cell::RefCell<Vec<Jump>>,
    /// The directories those links led to that something covers since, each by the
    /// part of such a path that leads there.
    jumped_to: std::cell::RefCell<Vec<LedWay>>,
    /// The paths the current call read through links of `/proc` or `/dev`,
    /// each with how many links the walk followed to get there
    /// ([`Self::links_used`]). Emptied as each call begins.
    link_counts: std::cell::RefCell<Vec<(Vec<u8>, usize)>>,
    /// The beginnings of the paths the current call read that go up from a
    /// link of a `/proc` mounted at another place, each with where the walk
    /// led ([`named_from`]). Emptied as each call begins.
    led: std::cell::RefCell<Vec<LedWay>>,
    /// What the current call's paths start from ([`Starts`]).
    starts: Starts,
}
/// What the paths of the running call start from, each as the call first
/// read it: another thread may change the working directory or the root, or
/// open another file by a descriptor's number, while the call checks a path
/// and then uses it, and both must start at the same place (Linux's
/// `path_init` reads each once). Let go of as the call ends, and kept by no
/// copy of the [`Files`]: outside a call nothing is kept.
#[derive(Default)]
struct Starts {
    running: bool,
    cwd: std::cell::RefCell<Option<Cwd>>,
    root: std::cell::RefCell<Option<Option<Root>>>,
    /// The mount the root left, if it did.
    root_left: std::cell::RefCell<Option<Option<Left>>>,
    descriptors: std::cell::RefCell<Vec<(u64, Box<Descriptor>)>>,
}
impl Clone for Starts {
    fn clone(&self) -> Self {
        Self::default()
    }
}
/// A directory that is removed, as a hold knows it, and what keeps it.
type RemovedDirectory = ((u64, u64), Option<paludarium_vfs::KeptFile>);
/// The working directory of one moment.
#[derive(Clone)]
struct Cwd {
    path: Vec<u8>,
    /// Whether it was removed ([`FsStruct::removed`]).
    removed: bool,
    /// The unique ID of the mount it is on ([`OnMounts`]).
    on: Option<u64>,
    /// The mount it left, if it did.
    left: Option<Left>,
    task: Option<crate::proc::Held>,
    in_failfs: bool,
}
/// A path as a call read it, and how much of it a magic link on the way led to,
/// if one did.
type Jump = (Vec<u8>, Option<usize>);
/// What the paths of a call are known by ([`Files::jumped`],
/// [`Files::links_used`], [`Files::led`]) and start from ([`Starts`]), set
/// aside while a request of an io_uring runs, a call of its own.
pub(crate) struct CallWalks {
    jumps: Vec<Jump>,
    jumped_to: Vec<LedWay>,
    link_counts: Vec<(Vec<u8>, usize)>,
    led: Vec<LedWay>,
    starts: Starts,
}
/// The thread whose credentials the open file descriptions it makes take,
/// as Linux's `alloc_file` takes `current_cred()`: its group, and its ID,
/// which each call sets.
#[derive(Clone, Default)]
pub(crate) struct Opener {
    group: std::sync::Weak<crate::ThreadGroup>,
    pub(crate) tid: u32,
    /// The keyrings of the credentials an io_uring request runs with in
    /// place of the thread's (`override_creds`), for as long as it runs.
    pub(crate) lent: Option<crate::keys::Keyrings>,
}
impl Opener {
    pub(crate) fn new(group: &Arc<crate::ThreadGroup>, tid: u32) -> Self {
        Self {
            group: Arc::downgrade(group),
            tid,
            lent: None,
        }
    }
    /// The keyrings of the credentials the call runs with: those lent to
    /// it, or the thread's; none for a group that is gone.
    pub(crate) fn keyrings(&self) -> crate::keys::Keyrings {
        if let Some(lent) = &self.lent {
            return lent.clone();
        }
        self.group
            .upgrade()
            .map(|group| group.keyrings(self.tid))
            .unwrap_or_default()
    }
}
/// The directories in devtmpfs that other file systems are mounted on in
/// the kernel's own `/dev`, which systemd makes there: plain ones, that any
/// other mount of devtmpfs shows.
const DEV_MOUNT_POINTS: [&str; 3] = ["pts", "shm", "mqueue"];
/// The file system that holds the names in `/dev` that are not the
/// kernel's nodes, those root adds and, from the start,
/// [`DEV_MOUNT_POINTS`]: its root is devtmpfs's (`0755`, root's), and its
/// files' times are from `host`'s realtime clock. The kernel's own nodes
/// count among its inodes ([`crate::mounts::DevSuper`] has its limits).
fn device_names(host: Option<&Arc<dyn paludarium_host::Host>>) -> Arc<MemFs> {
    let fs = match host {
        Some(host) => {
            let host = Arc::clone(host);
            MemFs::with_clock(Arc::new(move || {
                host.clock(paludarium_host::ClockId::Realtime)
            }))
        }
        None => MemFs::new(),
    };
    fs.mark_shmem();
    let _ = fs.set_mode(b"/", 0o755);
    // Past the inodes of the kernel's own names ([`crate::devices`]).
    fs.number_from(1024);
    for name in DEV_MOUNT_POINTS {
        let _ = fs.mkdir(format!("/{name}").as_bytes(), 0o755);
    }
    fs.hold_inodes(own_nodes());
    Arc::new(fs)
}
/// How many nodes and links the kernel has in `/dev` itself, without the
/// directories ([`device_names`] has those).
fn own_nodes() -> u64 {
    // Without `.` and `..`.
    crate::devices::entries(0).len() as u64 - 2
}
/// `/dev`'s `stat`, as `nodes` keeps its mode, owner and time, with the size
/// and link count tmpfs gives a directory: `names`, the directories and
/// root's own names ([`device_names`]), and the kernel's nodes and links,
/// which are no directories.
fn dev_stat(nodes: &crate::devices::Changes, names: &paludarium_vfs::GeneratedBacking) -> FileStat {
    const NAME: u64 = 20;
    let stat = nodes.stat(crate::devices::Entry::Directory);
    let Ok(held) = names.0.metadata(b"/", true) else {
        return stat;
    };
    FileStat {
        size: held.size + NAME * own_nodes(),
        blocks: held.blocks,
        links: held.links,
        ..stat
    }
}
/// The first mount namespace's table on `lower`: its mounts, then the
/// kernel's own `/dev` (a devtmpfs, which the lower filesystem need not
/// have), the tmpfs on `/dev/shm` and the sysfs on `/sys`
/// ([`crate::sysfs`], which turns `aux_clocks` on and off), as Linux has
/// them from start-up, whose files take their times from `host`'s realtime
/// clock and charge their pages to `shmem_charges`. The machine's sysfs
/// comes with it. `devpts` is on `/dev/pts`. The last one is the device of the
/// message queue file system in it.
fn first_table(
    lower: &Arc<dyn FileSystem>,
    host: Option<&Arc<dyn paludarium_host::Host>>,
    dev_names: &Arc<MemFs>,
    devpts: &Arc<crate::pty::Devpts>,
    proc_super: &Arc<crate::proc_mounts::Super>,
    shmem_charges: &paludarium_mmu::ShmemCharges,
    aux_clocks: &Arc<crate::aux_clocks::AuxClocks>,
) -> (
    Arc<paludarium_vfs::MountTable>,
    Arc<crate::sysfs::SysFs>,
    Arc<crate::mounts::DevSuper>,
    u64,
) {
    let table = paludarium_vfs::MountTable::new(&**lower);
    let clock: Arc<dyn Fn() -> Result<u64, Errno> + Send + Sync> = match host {
        Some(host) => {
            let host = Arc::clone(host);
            Arc::new(move || host.clock(paludarium_host::ClockId::Realtime))
        }
        None => Arc::new(|| Ok(0)),
    };
    let flags = |p: &[u8]| generated_mount(p).map_or(0, |(_, _, flags)| flags);
    let proc = paludarium_vfs::GeneratedSource {
        kind: "proc",
        options: "",
        device: lower.device(b"/proc"),
        base: b"/proc".to_vec(),
        path: b"/".to_vec(),
        stat: crate::proc::root_stat(),
        flags: flags(b"/proc"),
        shallow: true,
        mount_namespace: None,
        instance: 0,
        kept: Some(crate::proc_mounts::Super::kept(proc_super)),
        backing: None,
    };
    let namespaced = paludarium_vfs::NamespacedFs::new(Arc::clone(lower), Arc::clone(&table));
    dev_names.set_account(crate::shmem_account::ShmemBlocks::new(shmem_charges));
    let dev_super = Arc::new(crate::mounts::DevSuper::new(
        namespaced.generated_super(false, paludarium_vfs::CommonFlags::default()),
        Arc::clone(dev_names),
    ));
    let devices = paludarium_vfs::GeneratedSource {
        kind: "devtmpfs",
        options: "",
        device: lower.device(b"/dev"),
        base: b"/dev".to_vec(),
        path: b"/".to_vec(),
        stat: crate::devices::directory_stat(),
        flags: flags(b"/dev"),
        shallow: true,
        mount_namespace: None,
        instance: 0,
        kept: Some(crate::mounts::DevSuper::kept(&dev_super)),
        backing: Some(paludarium_vfs::GeneratedBacking(Arc::clone(dev_names) as _)),
    };
    // devpts and mqueue, which the kernel answers for by their paths: the
    // stand-ins' roots are what a walk sees going through.
    let below_dev = |kind, base: &[u8], stat, kept| paludarium_vfs::GeneratedSource {
        kind,
        options: "",
        device: 0,
        base: base.to_vec(),
        path: b"/".to_vec(),
        stat,
        flags: flags(base),
        shallow: true,
        mount_namespace: None,
        instance: 0,
        kept,
        backing: None,
    };
    let pts = below_dev(
        "devpts",
        b"/dev/pts",
        crate::pty::directory_stat(),
        Some(crate::pty::Devpts::kept(devpts)),
    );
    let queues = below_dev(
        "mqueue",
        b"/dev/mqueue",
        FileStat {
            inode: 1,
            mode: 0o041_777,
            links: 2,
            ..FileStat::default()
        },
        None,
    );
    let started = i128::from(clock().unwrap_or(0));
    let sys = crate::sysfs::SysFs::new(
        Arc::clone(aux_clocks),
        started,
        {
            let host = host.cloned();
            Arc::new(move || {
                host.as_ref()
                    .and_then(|host| host.clock(paludarium_host::ClockId::Monotonic).ok())
                    .unwrap_or(0)
            })
        },
        {
            let host = host.cloned();
            Arc::new(move || host.as_deref().map_or(1, crate::cpus::possible))
        },
    );
    // As systemd mounts it.
    let sys_flags = {
        use paludarium_vfs::mount_flags as mnt;
        mnt::NOSUID | mnt::NODEV | mnt::NOEXEC | mnt::RELATIME
    };
    // A new table has no mount yet that would refuse these.
    let _ = namespaced.mount_devices(
        proc,
        (devices, &dev_super.superblock),
        [pts, queues],
        crate::mounts::device_shm(clock, shmem_charges),
        |superblock| {
            sys.first_super(&superblock);
            sys.root(&superblock, sys_flags, true)
        },
    );
    proc_super.set_device(namespaced.device(b"/proc"));
    let mqueue_device = namespaced.device(b"/dev/mqueue");
    (table, sys, dev_super, mqueue_device)
}
/// The machine's filesystem as a mount namespace's table shows it: the
/// lower filesystem (its mounts from start-up), the table's view of it, and
/// that view with its files in step with their page caches.
#[derive(Clone)]
struct Space {
    lower: Arc<dyn FileSystem>,
    namespaced: Arc<paludarium_vfs::NamespacedFs>,
    machine: Arc<dyn FileSystem>,
}
impl Space {
    fn new(
        lower: Arc<dyn FileSystem>,
        table: Arc<paludarium_vfs::MountTable>,
        caches: &Arc<crate::page_cache::PageCaches>,
    ) -> Self {
        let namespaced = Arc::new(paludarium_vfs::NamespacedFs::new(Arc::clone(&lower), table));
        caches.add_space(&namespaced);
        let machine = Arc::new(crate::page_cache::CoherentFs::new(
            Arc::clone(&namespaced) as Arc<dyn FileSystem>,
            Arc::clone(caches),
        ));
        Self {
            lower,
            namespaced,
            machine,
        }
    }
}
/// Tells the machine's fanotify of each mount of `table`, and of every
/// table copied from it, that is freed ([`crate::fanotify::Registry::unmounted`]),
/// as Linux's `cleanup_mnt` calls `fsnotify_vfsmount_delete`, and its
/// inotify and fanotify of each superblock that goes
/// ([`crate::inotify::Notifier::unmounted`],
/// [`crate::fanotify::Registry::superblock_gone`]), as
/// `generic_shutdown_super` calls `fsnotify_sb_delete`.
fn released_to_notifiers(
    table: &paludarium_vfs::MountTable,
    caches: &Arc<crate::page_cache::PageCaches>,
    readiness: &Arc<crate::events::ReadinessHub>,
) {
    let readiness = Arc::clone(readiness);
    table.set_list_hook(Some(Arc::new(move || readiness.changed())));
    let fan = Arc::downgrade(&caches.notify.fan);
    table.set_release_hook(Some(Arc::new(move |id| {
        if let Some(fan) = fan.upgrade() {
            fan.unmounted(id);
        }
    })));
    let notify = Arc::downgrade(&caches.notify);
    let hints = Arc::downgrade(caches);
    table.set_superblock_hook(Some(Arc::new(move |device| {
        if let Some(notify) = notify.upgrade() {
            notify.unmounted(device);
            notify.fan.superblock_gone(device);
        }
        if let Some(caches) = hints.upgrade() {
            caches.write_hints.forget_device(device);
        }
    })));
    mounts_to_fanotify(table, caches, crate::namespaces::FIRST_MOUNT_INODE);
}

/// Tells fanotify of the mounts that come into `table`, the mount
/// namespace whose inode is `namespace`, go or move
/// ([`crate::fanotify::Registry::mount_events`]), as Linux's `mnt_notify`
/// does.
pub(crate) fn mounts_to_fanotify(
    table: &paludarium_vfs::MountTable,
    caches: &Arc<crate::page_cache::PageCaches>,
    namespace: u32,
) {
    caches.notify.fan.mount_namespace(u64::from(namespace));
    let fan = Arc::downgrade(&caches.notify.fan);
    let ended_caches = Arc::downgrade(caches);
    table.set_end_hook(Some(Arc::new(move |table| {
        if let Some(caches) = ended_caches.upgrade() {
            caches.namespace_ended(table);
        }
    })));
    table.set_mount_hook(Some(Arc::new(move |changes, ended| {
        if let Some(fan) = fan.upgrade() {
            fan.mount_events(u64::from(namespace), changes);
            if ended {
                fan.mount_namespace_ended(u64::from(namespace));
            }
        }
    })));
}
impl Default for Files {
    fn default() -> Self {
        let fs = MemFs::new();
        let _ = fs.mkdir(b"/tmp", 0o1777);
        let caches = Arc::default();
        let lower: Arc<dyn FileSystem> = Arc::new(fs);
        let dev_names = device_names(None);
        let devpts = Arc::default();
        let proc_super = Arc::default();
        let shmem_charges = paludarium_mmu::ShmemCharges::default();
        let aux_clocks = Arc::default();
        let (first_mounts, sys, dev_super, mqueue_device) = first_table(
            &lower,
            None,
            &dev_names,
            &devpts,
            &proc_super,
            &shmem_charges,
            &aux_clocks,
        );
        let readiness = Arc::default();
        released_to_notifiers(&first_mounts, &caches, &readiness);
        let files = Self {
            readiness,
            terminal_size: None,
            network: None,
            unix: Arc::default(),
            devpts,
            dev_nodes: Arc::default(),
            mqueue_root: crate::mqueue::Queues::default(),
            mqueue_device,
            proc_nodes: Arc::default(),
            dev_names: paludarium_vfs::GeneratedBacking(dev_names),
            proc_super,
            dev_super,
            shmem_charges,
            aux_clocks,
            sys,
            space: Arc::new(Mutex::new(Space::new(
                lower,
                Arc::clone(&first_mounts),
                &caches,
            ))),
            first_mounts,
            fds: Arc::new(Mutex::new(BTreeMap::new())),
            table: Arc::new(Table::new()),
            reserved: Arc::default(),
            slots: Arc::new(AtomicU32::new(Slots::FIRST)),
            nr_open: Arc::new(AtomicU32::new(crate::sysctl::NR_OPEN)),
            protected_symlinks: Arc::default(),
            fs_struct: Arc::new(Mutex::new(FsStruct {
                cwd: b"/".to_vec(),
                removed: None,
                failfs: InFailfs::default(),
                cwd_task: None,
                root_task: None,
                root: None,
                left: Lefts::default(),
                on: OnMounts::default(),
            })),
            fs_holds: Arc::default(),
            entering: Arc::default(),
            umask: Arc::new(AtomicU32::new(0o022)),
            sharers: Arc::default(),
            caches,
            host: None,
            opener: Opener::default(),
            jumps: std::cell::RefCell::default(),
            jumped_to: std::cell::RefCell::default(),
            led: std::cell::RefCell::default(),
            starts: Starts::default(),
            link_counts: std::cell::RefCell::default(),
        };
        let unique = files.machine_fs().mount_unique(b"/");
        files.fs_struct().on = OnMounts {
            cwd: unique,
            root: unique,
        };
        files.caches.add_fs_struct(files.view());
        files
    }
}
/// A root other than the machine's: the directory, a resolved path from the
/// machine's root, and the filesystem as a process there sees it.
#[derive(Clone)]
pub(crate) struct Root {
    path: Vec<u8>,
    fs: Arc<dyn FileSystem>,
    /// Whether it is the directory found from a start, on the mount that
    /// [`OnMounts`] tells, and not what its path leads to.
    from_start: bool,
    /// The directory, by its device and its inode.
    key: Option<(u64, u64)>,
    /// Whether the directory was removed, with what keeps it.
    removed: Option<Option<paludarium_vfs::KeptFile>>,
}
impl Root {
    /// The root at `place`, as `machine` shows it: none for the machine's own
    /// by its path, `EINVAL` where the filesystem cannot keep to one.
    fn at(machine: &Arc<dyn FileSystem>, place: Route) -> Result<Option<Self>, Errno> {
        let from_start = place.keeps_start();
        if place == b"/" && !from_start {
            return Ok(None);
        }
        let walks = Walks::new(Arc::clone(machine));
        let key = walks.metadata_on(&place, false).ok();
        let kept = || walks.at(&place).file_itself(&place, false);
        let removed = place.is_removed().then(kept);
        let fs = walks.rooted(&place);
        Ok(Some(Self {
            key: key.map(|(stat, device)| (device, stat.inode)),
            removed,
            fs: fs.ok_or(Errno::EINVAL)?,
            path: place.into_shown(),
            from_start,
        }))
    }
    /// The place of the last root, now at `path`, once a change moved it or its
    /// mount: on the mount `on`, as before, where it was found from a start and
    /// that mount still has it, else its path.
    fn moved(
        last: Option<&Self>,
        on: Option<u64>,
        there: &paludarium_vfs::NamespacedFs,
        path: Vec<u8>,
    ) -> Route {
        // A removed one is found by its number.
        let removed = last.filter(|root| root.removed.is_some());
        if let Some((_, inode)) = removed.and_then(|root| root.key)
            && let Some(place) = on.and_then(|on| Walks::of(there).removed(on, &path, inode))
        {
            return place;
        }
        let mount = last
            .filter(|root| root.from_start)
            .and_then(|_| there.mount_above(on?, &path));
        match mount {
            Some(mount) => Route::on(mount, path),
            None => Route::from_root(path),
        }
    }
}
/// The mount a working directory or a root left, once a rename through
/// another mount moved it out of the root of the mount it was entered
/// through, which Linux's `d_path` then names `/` and from which `..` is
/// `ENOENT` (`path_connected`), until a rename brings it back: where the
/// mount is, and where another mount shows the mount's root, under which
/// it is at the mount again. Its path goes on where another mount shows
/// it, if one does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Left {
    point: Vec<u8>,
    root: Option<Vec<u8>>,
}
/// Where failfs, Linux master's file system on which every operation
/// fails (`EOPNOTSUPP`), holds the working directory, which
/// `fchdir(FD_FAILFS_ROOT)` puts there (cdf930a00949), and the root,
/// which `fchroot(FD_FAILFS_ROOT)` puts there. No path leads there, so
/// the working directory's path is not used meanwhile, and a root there
/// is `/` seen through [`paludarium_vfs::FileSystem::failfs_rooted`].
#[derive(Clone, Copy, Default)]
struct InFailfs {
    cwd: bool,
    root: bool,
}
/// The mounts the working directory and the root left ([`Left`]).
#[derive(Clone, Default)]
struct Lefts {
    cwd: Option<Left>,
    root: Option<Left>,
}
/// The working directory and the root of the tasks that share them, with what
/// goes with each: Linux's `fs_struct`, under one lock. Nothing is looked up
/// with it locked but where a comment says so, and a root that a change takes
/// out is dropped after.
struct FsStruct {
    /// The working directory, a path from the machine's root.
    cwd: Vec<u8>,
    /// Whether the working directory was removed: no name is found in it, nor
    /// made there, whatever has its path by now. With what keeps the directory
    /// itself, where its file system keeps one ([`Walks::removed`]).
    removed: Option<Option<paludarium_vfs::KeptFile>>,
    /// Whether the working directory or the root is failfs's ([`InFailfs`]).
    failfs: InFailfs,
    /// The task of a working directory in its `/proc` directory, as the
    /// dentry `fs->pwd` holds keeps its `struct pid`, so that nothing is
    /// found from it once the task is gone, even when its ID is handed out
    /// again.
    cwd_task: Option<crate::proc::Held>,
    /// The task of a root in its `/proc` directory, as `cwd_task` is the
    /// working directory's: `fs->root` holds its `struct pid` too.
    root_task: Option<crate::proc::Held>,
    /// The root `chroot` gave, `None` for the machine's: Linux's `fs->root`.
    root: Option<Root>,
    /// The mounts the working directory and the root left ([`Left`]).
    left: Lefts,
    /// The mounts the working directory and the root are on ([`OnMounts`]).
    on: OnMounts,
}
impl FsStruct {
    /// Out of which mount the directory at `path` is that becomes the working
    /// directory or the root, while that is `root`: with `out` given, a
    /// descriptor's, of the one that its own place left, as Linux's mark follows the
    /// dentry and not the path. Else one below the working directory or the root is
    /// where that is, as a walk from there stays on its mount.
    fn left_at(&self, path: &[u8], root: &[u8], out: Option<Option<Left>>) -> Option<Left> {
        match out {
            Some(Some(out)) => return Some(out),
            None if below(path, &self.cwd).is_some() && self.left.cwd.is_some() => {
                return self.left.cwd.clone();
            }
            _ => {}
        }
        let root = below(path, root).and(self.left.root.as_ref());
        root.cloned()
    }
}
/// What the working directory and the root keep in use, apart from
/// [`FsStruct`] as a task that exits lets go of its share of these alone, and
/// under a lock of their own: one that a change takes out is dropped with it
/// unlocked.
#[derive(Default)]
struct FsHolds {
    /// The working directory's hold on its file, as `fs->pwd` holds its
    /// dentry.
    home: Option<crate::page_cache::Hold>,
    /// What keeps the root's mount in use.
    root_pin: Option<paludarium_vfs::MountPin>,
}
/// The unique IDs of the mounts the working directory and the root are
/// on, taken where each was set, as Linux's `fs->pwd` and `fs->root` keep
/// the mount with the directory: a mount put on top of one later does not
/// change it, nor does a move of the mount. `None` where nothing told.
#[derive(Clone, Copy, Default)]
struct OnMounts {
    cwd: Option<u64>,
    root: Option<u64>,
}
/// The mounts a process sees ([`FilesView::mount_view`]).
pub(crate) struct MountView {
    /// The filesystem of its mount namespace, from its root.
    pub(crate) fs: Arc<dyn FileSystem>,
    /// Its root, a path from the machine's.
    pub(crate) root: Vec<u8>,
    /// The namespace's mounts.
    pub(crate) table: Arc<paludarium_vfs::MountTable>,
}

/// What another process's `/proc/<pid>` shows of a process's files: its
/// current directory, root, mounts, umask and descriptor table, as long as
/// they last.
#[derive(Clone, Default)]
pub(crate) struct FilesView {
    /// The working directory and the root with what goes with each.
    fs_struct: std::sync::Weak<Mutex<FsStruct>>,
    /// The holds of the root and the working directory on their mounts,
    /// which a move of them takes along ([`Files::relocate`]).
    fs_holds: std::sync::Weak<Mutex<FsHolds>>,
    /// Held while the working directory changes with what goes with it.
    entering: std::sync::Weak<Mutex<()>>,
    space: std::sync::Weak<Mutex<Space>>,
    umask: std::sync::Weak<AtomicU32>,
    fds: std::sync::Weak<Mutex<BTreeMap<u32, Descriptor>>>,
    /// The number of its table, the owner of the POSIX record locks set
    /// through it.
    table: u64,
}
impl FilesView {
    /// What `read` takes from the working directory and the root, of one
    /// moment. `None` once the process has ended.
    fn read<T>(&self, read: impl FnOnce(&FsStruct) -> T) -> Option<T> {
        let fs = self.fs_struct.upgrade()?;
        let fs = fs.lock().unwrap_or_else(PoisonError::into_inner);
        Some(read(&fs))
    }
    /// The directory `key` was removed, which `kept` keeps: a root there is found
    /// by its number from now on.
    fn root_removed(&self, key: (u64, u64), kept: Option<&paludarium_vfs::KeptFile>) {
        let (Some(space), Some(cell)) = (self.space.upgrade(), self.fs_struct.upgrade()) else {
            return;
        };
        let machine = {
            let space = space.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(&space.machine)
        };
        let mut fs = cell.lock().unwrap_or_else(PoisonError::into_inner);
        let on = fs.on.root;
        let Some(root) = fs.root.as_mut().filter(|root| root.key == Some(key)) else {
            return;
        };
        root.removed = Some(kept.cloned());
        let walks = Walks::new(Arc::clone(&machine));
        let place = on.and_then(|on| walks.removed(on, &root.path, key.1));
        let new = place.and_then(|place| Root::at(&machine, place).ok().flatten());
        let last = new.map(|new| std::mem::replace(root, new));
        // The last one is let go of with nothing locked.
        drop(fs);
        drop(last);
    }
    /// Whether the working directory it shows is still there.
    pub(crate) fn alive(&self) -> bool {
        self.fs_struct.strong_count() > 0
    }
    /// Whose descriptors these are, as [`Holder::of`] tells this
    /// process's: the file system its root sees.
    /// `None` once the process has ended.
    pub(crate) fn holder(&self) -> Option<Holder> {
        let space = self.space.upgrade()?;
        let root = self.read(|fs| fs.root.as_ref().map(|root| Arc::clone(&root.fs)))?;
        let fs = match root {
            Some(fs) => fs,
            None => Arc::clone(&space.lock().unwrap_or_else(PoisonError::into_inner).machine),
        };
        Some(Holder { fs })
    }
    /// Whether the working directory, or with `root` the root, left its
    /// mount ([`Left`]).
    pub(crate) fn left(&self, root: bool) -> bool {
        self.read(|fs| {
            if root {
                fs.left.root.is_some()
            } else {
                fs.left.cwd.is_some()
            }
        })
        .unwrap_or(false)
    }
    /// Whether the working directory was removed.
    pub(crate) fn cwd_removed(&self) -> bool {
        self.read(|fs| fs.removed.is_some()).unwrap_or(false)
    }
    /// The root, where it was removed: by its device and its inode.
    pub(crate) fn removed_root(&self) -> Option<(u64, u64)> {
        let removed = |root: &Root| root.key.filter(|_| root.removed.is_some());
        self.read(|fs| fs.root.as_ref().and_then(removed))?
    }
    /// Whether the working directory is in failfs ([`InFailfs`]).
    pub(crate) fn cwd_in_failfs(&self) -> bool {
        self.read(|fs| fs.failfs.cwd).unwrap_or(false)
    }
    /// Whether the root is failfs's ([`InFailfs`]), which no mount of a
    /// namespace moves.
    pub(crate) fn root_in_failfs(&self) -> bool {
        self.read(|fs| fs.failfs.root).unwrap_or(false)
    }
    pub(crate) fn cwd(&self) -> Option<Vec<u8>> {
        self.read(|fs| fs.cwd.clone())
    }
    /// The unique ID of the mount that the working directory, or with `root`
    /// the root, is on, if that directory is at `path` still: both of one
    /// moment. None where another directory is there by now, or nothing told
    /// its mount.
    pub(crate) fn on_mount_at(&self, root: bool, path: &[u8]) -> Option<u64> {
        self.read(|fs| {
            if root {
                let now = fs.root.as_ref().map_or(&b"/"[..], |root| &root.path[..]);
                fs.on.root.filter(|_| now == path)
            } else {
                fs.on.cwd.filter(|_| fs.cwd == path)
            }
        })
        .flatten()
    }
    /// The file that the working directory holds.
    fn cwd_held(&self) -> Option<(u64, u64)> {
        let holds = self.fs_holds.upgrade()?;
        let holds = holds.lock().unwrap_or_else(PoisonError::into_inner);
        holds.home.as_ref().map(crate::page_cache::Hold::key)
    }
    /// The unique IDs of the mounts the root and the working directory are
    /// on ([`OnMounts`]).
    fn on_mounts(&self) -> (Option<u64>, Option<u64>) {
        self.read(|fs| (fs.on.root, fs.on.cwd))
            .unwrap_or((None, None))
    }
    /// The root, a path from the machine's root (`/` unless `chroot`
    /// moved it).
    pub(crate) fn root(&self) -> Option<Vec<u8>> {
        self.read(|fs| (fs.root.as_ref()).map_or_else(|| b"/".to_vec(), |root| root.path.clone()))
    }
    /// The filesystem of its mount namespace and its root in it, for
    /// `/proc/<pid>/mountinfo` and `mounts`, which an open keeps to list
    /// the mounts of at each read as that root sees them (Linux's
    /// `mounts_open_common` takes the `mnt_namespace` and the root).
    pub(crate) fn mount_view(&self) -> Option<MountView> {
        let space = self.space.upgrade()?;
        let root = self.read(|fs| fs.root.clone())?;
        let space = space.lock().unwrap_or_else(PoisonError::into_inner);
        let table = Arc::clone(space.namespaced.table());
        let (fs, root) = match root {
            Some(root) => (root.fs, root.path),
            None => (Arc::clone(&space.machine), b"/".to_vec()),
        };
        Some(MountView { fs, root, table })
    }
    pub(crate) fn umask(&self) -> u32 {
        self.umask
            .upgrade()
            .map_or(0o022, |umask| umask.load(Ordering::SeqCst))
    }
    /// What tells the descriptor table apart, while it lives (Linux's
    /// `files_struct` for `kcmp`).
    pub(crate) fn table(&self) -> Option<usize> {
        let fds = self.fds.upgrade()?;
        Some(Arc::as_ptr(&fds) as *const () as usize)
    }
    /// What tells the working directory and umask apart, which `CLONE_FS`
    /// shares, while they live (Linux's `fs_struct`).
    pub(crate) fn fs(&self) -> Option<usize> {
        let umask = self.umask.upgrade()?;
        Some(Arc::as_ptr(&umask) as *const () as usize)
    }
    /// The open file description of descriptor `fd`, `O_PATH` ones included
    /// (Linux's `fget_task`).
    pub(crate) fn file(&self, fd: u32) -> Option<Arc<dyn FileHandle>> {
        let fds = self.fds.upgrade()?;
        let fds = fds.lock().unwrap_or_else(PoisonError::into_inner);
        fds.get(&fd).map(|descriptor| Arc::clone(&descriptor.file))
    }
    /// Descriptor `fd`, which `pidfd_getfd` copies with its open file
    /// description and path.
    pub(crate) fn descriptor(&self, fd: u32) -> Option<Descriptor> {
        let fds = self.fds.upgrade()?;
        let fds = fds.lock().unwrap_or_else(PoisonError::into_inner);
        fds.get(&fd).cloned()
    }
    /// The table of its descriptors and the table's number, while the process
    /// is there.
    pub(crate) fn fd_table(&self) -> Option<FdTable> {
        Some((self.fds.upgrade()?, self.table))
    }
    /// The open descriptors by number, which `/proc/<pid>/fd` lists.
    pub(crate) fn all(&self) -> Vec<(u32, Descriptor)> {
        self.fds.upgrade().map_or_else(Vec::new, |fds| {
            fds.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(&n, d)| (n, d.clone()))
                .collect()
        })
    }
    /// How many descriptors are open.
    pub(crate) fn open_count(&self) -> usize {
        self.fds.upgrade().map_or(0, |fds| {
            fds.lock().unwrap_or_else(PoisonError::into_inner).len()
        })
    }
    /// One past the highest open descriptor.
    pub(crate) fn descriptors(&self) -> usize {
        self.fds.upgrade().map_or(0, |fds| {
            fds.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys()
                .next_back()
                .map_or(0, |&fd| fd as usize + 1)
        })
    }
}
/// What change [`Files::relocate`] follows the roots and working
/// directories through.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relocation {
    /// A mount moved (`move_mount`, `MS_MOVE`): each keeps its hold on the
    /// mount it was on, wherever that now is, as a move leaves Linux's
    /// `path` on its mount: one under a mount moved on top or beneath stays
    /// on its own, and one in the moved mount goes along on it.
    Move,
    /// `pivot_root`: each is held on the mount now at its place, as
    /// `chroot_fs_refs` puts the old root's users on the new root, though
    /// `/` stays `/`.
    Pivot,
    /// `umount2` with `MNT_DETACH`: each on a mount that goes is held on
    /// the mount at its new place, the one it was on, now alone apart from
    /// the namespace, as Linux's `path`s stay on the mounts the unmount
    /// takes away; the others stay as they are.
    Detach,
}
/// The processes on a mount table ([`Files::users_of`]): the root and then
/// the working directory of each, from the machine's root, and the unique
/// IDs of the mounts those are on.
struct TableUsers {
    views: Vec<FilesView>,
    paths: Vec<Vec<u8>>,
    on: Vec<Option<u64>>,
    /// Whether each is in the kernel's own `/proc` or `/dev`, which stay where they
    /// are whatever becomes of the root.
    stays: Vec<bool>,
}
impl FilesView {
    /// The working directory is where it was, on the mount that is there once the one
    /// it was on went.
    fn cwd_stays(&self) {
        let (Some(space), Some(cell)) = (self.space.upgrade(), self.fs_struct.upgrade()) else {
            return;
        };
        let machine = {
            let space = space.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(&space.machine)
        };
        let mut fs = cell.lock().unwrap_or_else(PoisonError::into_inner);
        fs.on.cwd = machine.mount_unique(&fs.cwd);
    }
    /// Puts the root at `root` and the working directory at `cwd`, both
    /// from the machine's root, as the working directory is kept (a path
    /// from the machine's root, under the root or not), with their holds on
    /// the mounts there as `how` says.
    fn relocate(
        &self,
        caches: &Arc<crate::page_cache::PageCaches>,
        root: Vec<u8>,
        cwd: &[u8],
        how: Relocation,
    ) {
        let (Some(space), Some(cell), Some(entering)) = (
            self.space.upgrade(),
            self.fs_struct.upgrade(),
            self.entering.upgrade(),
        ) else {
            return;
        };
        let locked = || cell.lock().unwrap_or_else(PoisonError::into_inner);
        // A call of another thread reads the working directory and the mount
        // it is on together ([`Files::current_cwd`]).
        let _entering = entering.lock().unwrap_or_else(PoisonError::into_inner);
        let (machine, there) = {
            let space = space.lock().unwrap_or_else(PoisonError::into_inner);
            (Arc::clone(&space.machine), Arc::clone(&space.namespaced))
        };
        // One found from a start stays on its mount, unless that is elsewhere:
        // `pivot_root` puts the old root's users on the new one.
        let root = {
            let fs = locked();
            Root::moved(fs.root.as_ref(), fs.on.root, &there, root)
        };
        let Ok(new) = Root::at(&machine, root.clone()) else {
            return;
        };
        // A move leaves each on the mount it was on, which its hold names
        // already; its new path may not, as the topmost mount there can be
        // another (one moved beneath).
        let stays = how == Relocation::Move;
        // Failfs's root is on no mount of the namespace, which keeps it.
        let failfs_root = self.root_in_failfs();
        let root_mount = || Walks::new(Arc::clone(&machine)).held_mount(&root, true);
        let root_on = (how == Relocation::Pivot && !failfs_root)
            .then(|| root_mount().map(|mount| mount.unique()))
            .flatten();
        let holds = self.fs_holds.upgrade().filter(|_| !stays);
        if let Some(holds) = holds.as_ref().filter(|_| !failfs_root) {
            let pin = root_mount().map(|mount| mount.pin());
            let mut holds = holds.lock().unwrap_or_else(PoisonError::into_inner);
            let last = std::mem::replace(&mut holds.root_pin, pin);
            drop(holds);
            drop(last);
        }
        if !failfs_root {
            let last = std::mem::replace(&mut locked().root, new);
            drop(last);
        }
        // `pivot_root` puts the old root's users on the new root's mount; anything
        // else leaves each on the mount it was on, which is above it still.
        let on_cwd = {
            let on_top = (how == Relocation::Pivot).then(|| machine.mount_unique(cwd));
            let fs = locked();
            let old_root = fs.on.cwd == fs.on.root && fs.cwd == *cwd;
            let stays = |on: &u64| !old_root && there.mount_above(*on, cwd).is_some();
            match on_top {
                Some(on_top) => fs.on.cwd.filter(stays).or(on_top),
                None => fs.on.cwd,
            }
        };
        if let Some(holds) = &holds {
            // Below what covers it since, on its own mount.
            let fs = Walks::new(Arc::clone(&machine));
            let covered = on_cwd.and_then(|on| fs.covered(on, cwd));
            let hold = match &covered {
                Some(place) => caches.hold(&*fs.at(place), cwd),
                None => caches.hold(&*machine, cwd),
            };
            let mut holds = holds.lock().unwrap_or_else(PoisonError::into_inner);
            let last = std::mem::replace(&mut holds.home, hold);
            drop(holds);
            drop(last);
        }
        // Read together.
        let mut fs = locked();
        fs.cwd = cwd.to_vec();
        fs.on.cwd = on_cwd;
        if how == Relocation::Pivot {
            fs.on.root = root_on;
        }
    }
}
impl Files {
    /// Moves the roots and working directories of every process on this
    /// mount namespace's table, as the change `place` makes moves their
    /// mounts (Linux's dentries go with a moved mount, and
    /// `chroot_fs_refs` puts the old root's users on the new one): `place`
    /// gets each root and then its working directory, from the machine's
    /// root, with the unique IDs of the mounts they are on ([`OnMounts`]),
    /// and gives back where they now are; `how` says what holds each keeps
    /// ([`Relocation`]).
    pub(crate) fn relocate(
        &self,
        how: Relocation,
        place: impl FnOnce(&[Vec<u8>], &[Option<u64>]) -> Result<Vec<Vec<u8>>, Errno>,
    ) -> Result<(), Errno> {
        let _moving = self.caches.moving_paths();
        self.caches.settle_places();
        let users = self.users_of(&self.mount_table());
        let there = self.namespaced();
        let points = || -> BTreeMap<u64, Vec<u8>> {
            let mounts = there.mounts().into_iter();
            mounts.map(|mount| (mount.unique, mount.path)).collect()
        };
        let before = (how != Relocation::Detach).then(points);
        // The root that `pivot_root` takes away, whose users go to the new one.
        let old_root = (how == Relocation::Pivot).then(|| (self.root(), self.view().on_mounts().0));
        let mut placed = place(&users.paths, &users.on)?;
        // A move takes along those on a mount that moves, whatever is on top
        // of the directory each is in.
        if let Some(before) = before {
            let now = points();
            let known = users.paths.iter().zip(&users.on).zip(&mut placed);
            for ((path, on), placed) in known {
                let leaves = |(root, mount): &(Vec<u8>, _)| root == path && mount == on;
                if let Some(on) = on
                    && !old_root.as_ref().is_some_and(leaves)
                    && let (Some(was), Some(now)) = (before.get(on), now.get(on))
                    && let Some(rest) = below(path, was.trim_suffix(b"/"))
                {
                    *placed = under(now, rest.trim_suffix(b"/"));
                }
            }
            let mut before = before;
            let moved = now.into_iter().filter_map(|(on, now)| {
                let was = before.remove(&on).filter(|was| *was != now)?;
                Some((on, (was, now)))
            });
            self.descriptors_go_along(&moved.collect());
        }
        self.put(&users, &placed, how);
        Ok(())
    }
    /// Takes the paths of every process's descriptors along with the mounts that
    /// `moved` ([`crate::page_cache::PageCaches::mounts_moved`]).
    fn descriptors_go_along(&self, moved: &BTreeMap<u64, (Vec<u8>, Vec<u8>)>) {
        if !moved.is_empty() {
            self.caches.mounts_moved(moved);
            self.descriptors_at_places();
        }
    }
    /// Gives each process's descriptors the paths that their open files have, once
    /// mounts moved or went.
    fn descriptors_at_places(&self) {
        for view in self.caches.fs_structs() {
            let Some(fds) = view.fds.upgrade() else {
                continue;
            };
            let there = view.space.upgrade().map(|space| {
                let space = space.lock().unwrap_or_else(PoisonError::into_inner);
                Arc::clone(&space.namespaced)
            });
            let mut fds = fds.lock().unwrap_or_else(PoisonError::into_inner);
            for d in fds.values_mut() {
                if let Some(now) = shown_by_kept(d, || there.clone()) {
                    d.shown = Some(now);
                }
                let place = d.file.mount_place();
                let place = place.and_then(|at| at.downcast::<crate::page_cache::Dentry>().ok());
                if let Some(place) = place {
                    d.path = place.path();
                }
            }
        }
    }
    /// Takes away the mounts `gone` of other namespaces, which were on a
    /// file that is now removed or replaced
    /// ([`paludarium_vfs::NamespacedFs::mounts_elsewhere`]): each process on
    /// one stays there, as with `MNT_DETACH`. The caller holds
    /// [`crate::page_cache::PageCaches::moving_paths`].
    fn detach_mounts(&self, gone: Vec<(paludarium_vfs::NamespacedFs, u64)>) {
        for (there, id) in gone {
            // One that was on another of them went with it.
            let _ = self.detach_on(&there, id, false);
        }
    }
    /// `umount2`'s last step: takes away the mount `id` of this mount
    /// namespace, at once with `detach`. What it is now is asked under the
    /// lock that a `pivot_root` and a move take, held until it is gone, as
    /// they may have made it the root, or another, since the caller found it
    /// (`EINVAL` if it went, or took over the root's lock).
    pub(crate) fn take_away(&self, id: u64, detach: bool) -> Result<(), Errno> {
        let _moving = self.caches.moving_paths();
        self.caches.settle_places();
        let there = self.namespaced();
        let now = there.target_attached(id).ok_or(Errno::EINVAL)?;
        if now.locked {
            return Err(Errno::EINVAL);
        }
        if now.namespace_root {
            return self.detach_root(&there, id, detach);
        }
        if now.boot {
            return Err(EBUSY);
        }
        if detach {
            self.detach_on(&there, id, true)
        } else {
            there.umount(id, false)
        }
    }
    /// `MNT_DETACH` of the mount `id` in the namespace of `there`: what is
    /// open on a mount that goes, and each process on one, stays on it, now
    /// alone. With no `propagates` it goes as the removal of the file it is
    /// on takes it ([`paludarium_vfs::NamespacedFs::leaving`]). The caller
    /// holds [`crate::page_cache::PageCaches::moving_paths`].
    fn detach_on(
        &self,
        there: &paludarium_vfs::NamespacedFs,
        id: u64,
        propagates: bool,
    ) -> Result<(), Errno> {
        let departure = there.leaving(id, propagates);
        self.caches.detaching(departure, |departure| {
            let (users, staying): (Vec<_>, Vec<_>) = (departure.tables.iter())
                .map(|leaving| {
                    let users = self.users_of(leaving.table());
                    let staying = leaving.staying(&users.paths, &users.on);
                    (users, staying)
                })
                .unzip();
            let placed: Vec<_> = staying.iter().map(|stay| stay.placed.clone()).collect();
            // The mounts the processes are on, until they are at their
            // places.
            let kept = there.umount_keeping(departure, staying)?;
            for (users, placed) in users.iter().zip(&placed) {
                self.put(users, placed, Relocation::Detach);
            }
            drop(kept);
            Ok(())
        })?;
        self.descriptors_at_places();
        Ok(())
    }
    /// Takes the root `id` of this mount namespace, that of `there`, off the
    /// nullfs below ([`paludarium_vfs::NamespacedFs::detach_root`]), with
    /// each process on it, as [`Self::detach_on`] another mount; the caller
    /// holds [`crate::page_cache::PageCaches::moving_paths`].
    fn detach_root(
        &self,
        there: &paludarium_vfs::NamespacedFs,
        id: u64,
        detach: bool,
    ) -> Result<(), Errno> {
        // It propagates nowhere, as `detach_root` takes this table's alone.
        self.caches.detaching(there.leaving(id, false), |_| {
            let users = self.users_of(there.table());
            let (placed, kept) = there.detach_root(id, detach, &users.paths, &users.on)?;
            self.put(&users, &placed, Relocation::Detach);
            drop(kept);
            Ok(())
        })?;
        self.descriptors_at_places();
        Ok(())
    }
    /// The processes on `table`, with where their roots and working
    /// directories are.
    fn users_of(&self, table: &Arc<paludarium_vfs::MountTable>) -> TableUsers {
        let mut views = self.caches.fs_structs();
        let mut seen = BTreeSet::new();
        views.retain(|v| {
            v.space.upgrade().is_some_and(|space| {
                Arc::ptr_eq(
                    space
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .namespaced
                        .table(),
                    table,
                )
            }) && seen.insert(v.fs_struct.as_ptr().addr())
        });
        let mut paths = Vec::with_capacity(views.len() * 2);
        let mut mounts = Vec::with_capacity(views.len() * 2);
        for v in &views {
            paths.push(v.root().unwrap_or_else(|| b"/".to_vec()));
            paths.push(v.cwd().unwrap_or_else(|| b"/".to_vec()));
            let (root, cwd) = v.on_mounts();
            mounts.extend([root, cwd]);
        }
        let stays = views.iter().zip(paths.chunks(2)).flat_map(|(v, pair)| {
            let there = v.space.upgrade().map(|space| {
                let space = space.lock().unwrap_or_else(PoisonError::into_inner);
                Arc::clone(&space.namespaced)
            });
            (pair.iter())
                .map(|path| {
                    Generated::of(path).kernels()
                        && there
                            .as_ref()
                            .is_some_and(|there| there.on_kernel_own(path))
                })
                .collect::<Vec<_>>()
        });
        let stays = stays.collect();
        TableUsers {
            views,
            paths,
            on: mounts,
            stays,
        }
    }
    /// Puts the root and then the working directory of each of `users` at
    /// `placed`, as `how` says, but for one that stays where it is.
    fn put(&self, users: &TableUsers, placed: &[Vec<u8>], how: Relocation) {
        let placed = (users.paths.iter().zip(placed).zip(&users.stays))
            .map(|((was, placed), stays)| if *stays { was.clone() } else { placed.clone() });
        let placed: Vec<Vec<u8>> = placed.collect();
        let was = users.paths.chunks(2).zip(users.stays.chunks(2));
        for ((v, pair), (was, stays)) in users.views.iter().zip(placed.chunks(2)).zip(was) {
            // An unmount leaves alone those not on a mount it takes.
            if how == Relocation::Detach && pair == was {
                if let [_, true] = stays {
                    v.cwd_stays();
                }
                continue;
            }
            if let [root, cwd] = pair {
                v.relocate(&self.caches, root.clone(), cwd, how);
            }
        }
        self.starts_changed();
    }
    /// The roots and working directories of every process, this one too,
    /// that a rename of `old` to `new` (both swapped if `exchange`) moves,
    /// found before it: Linux's `d_move` moves the dentry each `fs_struct`
    /// holds, whoever renames it. One under either name moves, and so does
    /// one, in this mount namespace or another, under a path at which a
    /// mount there shows that name's file (a bind mount of it or of a
    /// directory above it, or the mount at another place), out of that
    /// mount if the new name is not under its root ([`Left`]). The caller
    /// holds
    /// [`crate::page_cache::PageCaches::moving_paths`] until
    /// [`Renaming::apply`] has moved them, once the rename is made.
    pub(crate) fn renaming(&self, old: &Route, new: &Route, exchange: bool) -> Renaming {
        let ours = self.namespaced();
        let key = |fs: &dyn FileSystem, path: &[u8]| {
            let (stat, device) = fs.metadata_on(path, false).ok()?;
            Some((device, stat.inode))
        };
        // Each name that moves, where it goes, its file, and where that is
        // in its file system and where it goes there.
        let names: Vec<_> = std::iter::once((old, new))
            .chain(exchange.then_some((new, old)))
            .map(|(from, to)| (from, to, self.key_of(from), ours.places_of_rename(from, to)))
            .collect();
        let mut views = Vec::new();
        for view in self.caches.fs_structs() {
            let (Some(space), Some(root), Some(cwd), Some(left)) = (
                view.space.upgrade(),
                view.root(),
                view.cwd(),
                view.read(|fs| fs.left.clone()),
            ) else {
                continue;
            };
            let (theirs, namespaced) = {
                let space = space.lock().unwrap_or_else(PoisonError::into_inner);
                (Arc::clone(&space.machine), Arc::clone(&space.namespaced))
            };
            let mut moves = Vec::new();
            for (from, to, at, places) in &names {
                let first = moves.len();
                if let (Some(at), Some((place, to))) = (at, places) {
                    let showings = namespaced.showings(place, to).into_iter();
                    moves.extend(showings.map(|showing| Move {
                        // There, or under a mount on it, which goes along.
                        visible: key(&*theirs, &showing.path).as_ref() == Some(at)
                            || (namespaced.place_of(&showing.path)).is_ok_and(|p| p.is(place)),
                        from: showing.path,
                        to: showing.shown,
                        mounts: Some(showing.mounts),
                    }));
                }
                // By the text of the names where they tell no place. The new one
                // may be spelled with `..`, `.` or a link in it, so what the
                // mounts show comes first.
                if Arc::ptr_eq(namespaced.table(), ours.table())
                    && !moves[first..].iter().any(|shown| **from == shown.from)
                {
                    moves.push(Move {
                        from: from.to_vec(),
                        to: paludarium_vfs::Shown::At(to.to_vec()),
                        mounts: None,
                        visible: true,
                    });
                }
            }
            // Those that move one of them, or where another mount shows the
            // root of a mount one of them left.
            let roots = [&left.cwd, &left.root]
                .into_iter()
                .filter_map(|left| left.as_ref()?.root.as_ref());
            let paths: Vec<&[u8]> = [&root[..], &cwd[..]]
                .into_iter()
                .chain(roots.map(|root| &root[..]))
                .collect();
            moves.retain(|taken| paths.iter().any(|p| below(p, &taken.from).is_some()));
            if !moves.is_empty() {
                views.push((view, moves));
            }
        }
        Renaming { views }
    }
    /// The file at `path`, a link itself, as a hold knows it.
    fn key_of(&self, path: &Route) -> Option<(u64, u64)> {
        let (stat, device) = self.fs().metadata_on(path, false).ok()?;
        Some((device, stat.inode))
    }
    /// The file at `path`, as a hold knows it, if it is a directory.
    fn directory_key(&self, path: &Route) -> Option<(u64, u64)> {
        let (stat, device) = self.fs().metadata_on(path, false).ok()?;
        (stat.mode & 0o170_000 == 0o040_000).then_some((device, stat.inode))
    }
    /// The directory at `path`, if it is one, which is about to be removed: as a
    /// hold knows it, and what keeps it once it has no name.
    fn directory_going(&self, path: &Route) -> Option<RemovedDirectory> {
        let key = self.directory_key(path)?;
        Some((key, self.fs().at(path).file_itself(path, false)))
    }
    /// The directory `key` was removed, by `rmdir` or a rename onto it: each
    /// process, in whatever mount namespace, whose working directory or root it is
    /// keeps it ([`FsStruct::removed`], [`Root::removed`]). The caller holds
    /// [`crate::page_cache::PageCaches::moving_paths`] since it found the key.
    fn directory_removed(&self, directory: Option<RemovedDirectory>) {
        let Some((key, kept)) = directory else { return };
        for view in self.caches.fs_structs() {
            let held = view.fs_holds.upgrade().is_some_and(|holds| {
                let holds = holds.lock().unwrap_or_else(PoisonError::into_inner);
                holds.home.as_ref().is_some_and(|home| home.key() == key)
            });
            if held && let Some(cell) = view.fs_struct.upgrade() {
                let mut fs = cell.lock().unwrap_or_else(PoisonError::into_inner);
                fs.removed = Some(kept.clone());
            }
            view.root_removed(key, kept.as_ref());
        }
        self.starts_changed();
    }
    /// This process's files as [`FilesView`] shows them to others.
    pub(crate) fn view(&self) -> FilesView {
        FilesView {
            fs_struct: Arc::downgrade(&self.fs_struct),
            fs_holds: Arc::downgrade(&self.fs_holds),
            entering: Arc::downgrade(&self.entering),
            space: Arc::downgrade(&self.space),
            umask: Arc::downgrade(&self.umask),
            fds: Arc::downgrade(&self.fds),
            table: self.table.0,
        }
    }
    /// What [`Self::view`] holds, to tell when it changes.
    pub(crate) fn identity(&self) -> [usize; 3] {
        [
            Arc::as_ptr(&self.fs_struct).addr(),
            Arc::as_ptr(&self.umask).addr(),
            Arc::as_ptr(&self.fds).addr(),
        ]
    }
    /// Uses `fs`, keeping its files in step with their page caches.
    /// The root goes back to the machine's, as a view of the old
    /// filesystem would keep showing it.
    /// Its mounts are the first mount namespace's.
    pub(crate) fn set_file_system(&mut self, fs: Arc<dyn FileSystem>) {
        let dev_names = device_names(self.host.as_ref());
        self.proc_super = Arc::default();
        let (table, sys, dev_super, mqueue_device) = first_table(
            &fs,
            self.host.as_ref(),
            &dev_names,
            &self.devpts,
            &self.proc_super,
            &self.shmem_charges,
            &self.aux_clocks,
        );
        self.sys = sys;
        self.dev_super = dev_super;
        self.mqueue_device = mqueue_device;
        self.dev_names = paludarium_vfs::GeneratedBacking(dev_names);
        let old = std::mem::replace(&mut self.first_mounts, table);
        released_to_notifiers(&self.first_mounts, &self.caches, &self.readiness);
        // The first namespace goes on with the new table: the old one, as it
        // goes, tells fanotify of nothing and does not end the namespace.
        old.set_mount_hook(None);
        self.caches
            .notify
            .fan
            .mount_namespace_ended(u64::from(crate::namespaces::FIRST_MOUNT_INODE));
        *self.space.lock().unwrap_or_else(PoisonError::into_inner) =
            Space::new(fs, Arc::clone(&self.first_mounts), &self.caches);
        self.put_root(None);
        self.put_root_pin(None);
    }
    /// The filesystem as this process sees it: from its root.
    pub(crate) fn fs(&self) -> Walks {
        Walks::new(match self.current_root() {
            Some(root) => root.fs,
            None => self.machine_fs(),
        })
    }
    /// The root of the running call's paths ([`Starts`]), none for the
    /// machine's.
    fn current_root(&self) -> Option<Root> {
        let now = || {
            let (root, on) = {
                let fs = self.fs_struct();
                (fs.root.clone(), fs.on.root)
            };
            if root.as_ref().is_some_and(|root| root.from_start) {
                return root;
            }
            let machine = self.machine_fs();
            let path = root.as_ref().map_or(&b"/"[..], |root| &root.path);
            let Some(mount) = on.and_then(|on| machine.covered(on, path)) else {
                return root;
            };
            let below = Root::at(&machine, Route::on(mount, path.to_vec()));
            below.ok().flatten().or(root)
        };
        if !self.starts.running {
            return now();
        }
        self.starts
            .root
            .borrow_mut()
            .get_or_insert_with(now)
            .clone()
    }
    /// The working directory the running call's paths start from
    /// ([`Starts`]).
    fn current_cwd(&self) -> Cwd {
        if let Some(cwd) = &*self.starts.cwd.borrow() {
            return cwd.clone();
        }
        let cwd = {
            // All of one moment: what changes them holds this lock, a
            // `pivot_root` too ([`FilesView::relocate`]).
            let _entering = self.entering();
            let fs = self.fs_struct();
            Cwd {
                path: fs.cwd.clone(),
                removed: fs.removed.is_some(),
                on: fs.on.cwd,
                left: fs.left.cwd.clone(),
                task: fs.cwd_task.clone(),
                in_failfs: fs.failfs.cwd,
            }
        };
        if self.starts.running {
            *self.starts.cwd.borrow_mut() = Some(cwd.clone());
        }
        cwd
    }
    /// The open file the running call's paths start from by descriptor `dir`
    /// ([`Starts`]).
    pub(crate) fn starting_descriptor(&self, dir: u64) -> Result<Box<Descriptor>, Errno> {
        // The kernel takes the low 32 bits of the register.
        let number = u64::from(dir as u32);
        let mut taken = self.starts.descriptors.borrow_mut();
        if let Some((_, d)) = taken.iter().find(|(n, _)| *n == number) {
            // As [`Self::descriptor`] enters it.
            crate::proc_mounts::enter(d.proc_view.clone());
            return Ok(d.clone());
        }
        // Not held for the call ([`Self::hold`]): Linux's walk lets go of the
        // file as it starts (`path_init`).
        let d = Box::new(self.unheld(dir)?);
        if self.starts.running {
            taken.push((number, d.clone()));
        }
        Ok(d)
    }
    /// The running call changed its working directory or root: what is left
    /// of it starts from the new one.
    fn starts_changed(&self) {
        self.starts.cwd.borrow_mut().take();
        self.starts.root.borrow_mut().take();
        self.starts.root_left.borrow_mut().take();
    }
    /// The mount the root of the running call's paths left ([`Starts`]).
    fn root_left(&self) -> Option<Left> {
        let now = || self.fs_struct().left.root.clone();
        if !self.starts.running {
            return now();
        }
        self.starts
            .root_left
            .borrow_mut()
            .get_or_insert_with(now)
            .clone()
    }
    /// Lets go of the files the running call's paths started from, before it
    /// waits: another thread may close them.
    pub(crate) fn let_go_of_starts(&self) {
        self.starts.descriptors.borrow_mut().clear();
    }
    fn machine_fs(&self) -> Arc<dyn FileSystem> {
        Arc::clone(
            &self
                .space
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .machine,
        )
    }
    /// The machine's filesystem through the mount table, from the machine's
    /// root, which `mount` and `umount2` change.
    pub(crate) fn namespaced(&self) -> Arc<paludarium_vfs::NamespacedFs> {
        Arc::clone(
            &self
                .space
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .namespaced,
        )
    }
    /// Whether a mount of files the kernel generates is `nosymfollow`,
    /// read without taking the namespace along.
    fn generated_nosymfollow(&self) -> bool {
        self.space
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .namespaced
            .generated_nosymfollow()
    }
    /// The mount table the root and working directory are in.
    pub(crate) fn mount_table(&self) -> Arc<paludarium_vfs::MountTable> {
        Arc::clone(self.namespaced().table())
    }
    /// The machine's filesystem through another namespace's `table`, from
    /// the machine's root, as `statmount` reads it.
    pub(crate) fn namespaced_for(
        &self,
        table: Arc<paludarium_vfs::MountTable>,
    ) -> Arc<paludarium_vfs::NamespacedFs> {
        let lower = Arc::clone(
            &self
                .space
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lower,
        );
        Arc::new(paludarium_vfs::NamespacedFs::new(lower, table))
    }
    /// The first mount namespace's table.
    pub(crate) fn first_mounts(&self) -> &Arc<paludarium_vfs::MountTable> {
        &self.first_mounts
    }
    /// Sees the filesystem through `table`, a new empty mount namespace's
    /// ([`crate::namespaces::CLONE_EMPTY_MNTNS`]): the root and the working
    /// directory become its root, as `copy_mnt_ns` sets `fs->root` and
    /// `fs->pwd`, which takes the process out of a `chroot` too.
    pub(crate) fn set_empty_mount_table(&self, table: Arc<paludarium_vfs::MountTable>) {
        self.put_root(None);
        self.put_root_pin(None);
        self.set_root_task(None);
        self.fs_struct().left = Lefts::default();
        self.fs_struct().cwd = b"/".to_vec();
        self.fs_struct().failfs = InFailfs::default();
        self.starts_changed();
        self.set_mount_table(table);
    }
    /// Sees the filesystem through `table`, for every task that shares the
    /// working directory: the root and the working directory stay at their
    /// paths, now on that table's mounts, as `copy_mnt_ns` and
    /// `mntns_install` move `fs->root` and `fs->pwd`. A root found from a start
    /// is on the copy of its mount.
    pub(crate) fn set_mount_table(&self, table: Arc<paludarium_vfs::MountTable>) {
        let _setting = self.caches.setting_path();
        let _entering = self.entering();
        // Each stays out of the copy of the mount it left.
        let left = self.fs_struct().left.clone();
        {
            let mut space = self.space.lock().unwrap_or_else(PoisonError::into_inner);
            let lower = Arc::clone(&space.lower);
            *space = Space::new(lower, Arc::clone(&table), &self.caches);
        }
        let there = self.namespaced();
        let root = {
            let fs = self.fs_struct();
            let copy = fs.on.root.and_then(|on| table.copy_of(on));
            let on = copy.map(|copy| copy.unique());
            let path = (fs.root.as_ref()).map_or_else(|| b"/".to_vec(), |root| root.path.clone());
            Root::moved(fs.root.as_ref(), on, &there, path)
        };
        if self.root_in_failfs() {
            // Failfs's root stays, seen now through the new table's mounts.
            let _ = self.enter_failfs_root();
        } else if root == b"/" && !root.keeps_start() {
            // By its path, as any other is set below.
            self.put_root(None);
            let machine = self.machine_fs();
            let on = machine.mount_unique(&root);
            self.fs_struct().on.root = on;
            // One that a `chroot` to it holds is now the copy's. The mount is
            // looked up with the holds locked, as nothing else may set the
            // root's between the look and the change.
            let mut holds = self.fs_holds();
            if holds.root_pin.is_some() {
                let copy = machine.held_mount(&root, true).map(|mount| mount.pin());
                let last = std::mem::replace(&mut holds.root_pin, copy);
                drop(holds);
                drop(last);
            }
        } else {
            let _ = self.set_root_back(root, None);
        }
        let cwd = self.fs_struct().cwd.clone();
        // One in failfs stays there: failfs is in no mount namespace.
        if !self.cwd_in_failfs() {
            let on = self.fs_struct().on.cwd;
            let copy = on.and_then(|on| table.copy_of(on));
            let held = self
                .fs_holds()
                .home
                .as_ref()
                .map(crate::page_cache::Hold::copy);
            let removed = self.fs_struct().removed.clone();
            self.change_directory(Route::from_root(cwd));
            self.fs_struct().removed = removed;
            // On the copy of the mount it was on, whatever covers that: the
            // same file, which now keeps that copy in use.
            if let Some(copy) = copy {
                self.fs_struct().on.cwd = Some(copy.unique());
                let held = held.map(|held| held.on_mount(copy));
                let last = std::mem::replace(&mut self.fs_holds().home, held);
                drop(last);
            }
        }
        self.fs_struct().left = left;
    }
    /// Where the walk of `path`, as the current call read it, goes on from
    /// a magic link on the way (`/proc/self/fd/3/name`): the length of the
    /// part the link led to, whose directories above it Linux's walk does
    /// not search, as it jumps to the file itself (`nd_jump_link`). None
    /// when the call also read the same path with no such link, which only
    /// the text tells apart: both are then walked from where they begin.
    pub(crate) fn jumped(&self, path: &[u8]) -> Option<usize> {
        let mut landed = None;
        for (_, at) in self.jumps.borrow().iter().filter(|(p, _)| p == path) {
            landed = Some((*at)?);
        }
        landed
    }
    /// The place of `path` from the directory that a magic link on the way led
    /// to ([`Self::jumped`]), where that is below what covers it since.
    fn jumped_below(&self, path: &[u8]) -> Option<Route> {
        if self.jumped_to.borrow().is_empty() {
            return None;
        }
        let landed = self.jumped(path)?;
        let place = self.led_to(&path[..landed]);
        (place.keeps_start()).then(|| place.followed_by(&path[landed..]))
    }
    /// The directory at `path` that a magic link of the call's led to, on its mount
    /// where that is below what covers it since.
    pub(crate) fn led_to(&self, path: &[u8]) -> Route {
        let led = self.jumped_to.borrow();
        let below = led.iter().rev().find(|(text, _)| text == path);
        below.map_or_else(|| Route::from_root(path), |(_, place)| place.clone())
    }
    /// The path by which the rest of the call finds `led`, where the walk of a mount's
    /// path ended. One below what covers it since has a path that none the call read
    /// has, as those begin with one slash, and no other such one.
    fn named_led(&self, led: mount_walk::Led) -> Vec<u8> {
        let name = match led {
            mount_walk::Led::Named(name) => name,
            mount_walk::Led::Below(place) => {
                let mut led = self.jumped_to.borrow_mut();
                let mut name = vec![b'/'; led.len() + 1];
                name.extend_from_slice(&place);
                led.push((name.clone(), place));
                name
            }
        };
        self.jumps
            .borrow_mut()
            .push((name.clone(), Some(name.len())));
        name
    }
    /// A walk of the call is at `path`, `landed` of it a magic link's target.
    fn jumps_to(&self, path: &Route, landed: Option<usize>) {
        if let Some(landed) = landed.filter(|_| path.keeps_start()) {
            let led = path.prefix(landed);
            self.jumped_to.borrow_mut().push((led.to_vec(), led));
        }
        self.jumps.borrow_mut().push((path.to_vec(), landed));
    }
    /// How many links the walk to `path`, as the current call read it,
    /// followed on the way through `/proc` and `/dev`: 0 when it went
    /// through none.
    pub(crate) fn links_used(&self, path: &[u8]) -> usize {
        self.link_counts
            .borrow()
            .iter()
            .rev()
            .find(|(p, _)| p == path)
            .map_or(0, |(_, n)| *n)
    }
    /// Records that the walk to `path` followed `links` links.
    fn used_links(&self, path: &[u8], links: usize) {
        let mut counts = self.link_counts.borrow_mut();
        // A call that walks there again (`mount`) counts its links anew.
        counts.retain(|(p, _)| p != path);
        if links > 0 {
            counts.push((path.to_vec(), links));
        }
    }
    /// Puts a slash after `path`, unless it has one, and tells of it what is
    /// told of the walk to `path` ([`Self::jumped`], [`Self::links_used`]).
    fn end_in_slash(&self, path: &mut Route) {
        if path.ends_with(b"/") {
            return;
        }
        let (landed, links) = (self.jumped(path), self.links_used(path));
        path.end_in_slash();
        if landed.is_some() {
            self.jumps.borrow_mut().push((path.to_vec(), landed));
        }
        if links > 0 {
            self.used_links(path, links);
        }
    }
    /// Forgets the paths the last call read ([`Self::jumped`]).
    pub(crate) fn call_begins(&mut self) {
        self.jumps.get_mut().clear();
        self.jumped_to.get_mut().clear();
        self.led.get_mut().clear();
        self.link_counts.get_mut().clear();
        self.starts = Starts {
            running: true,
            ..Starts::default()
        };
    }
    /// Lets go of what the call's paths started from ([`Starts`]).
    pub(crate) fn call_ends(&mut self) {
        self.call_begins();
        self.starts = Starts::default();
    }
    /// [`Self::call_begins`] for a request of an io_uring, one of many that a
    /// call may run: what the call knows of its own paths is set aside, for
    /// [`Self::request_ends`].
    pub(crate) fn request_begins(&mut self) -> CallWalks {
        let aside = CallWalks {
            jumps: self.jumps.take(),
            jumped_to: self.jumped_to.take(),
            link_counts: self.link_counts.take(),
            led: self.led.take(),
            starts: std::mem::take(&mut self.starts),
        };
        self.call_begins();
        aside
    }
    /// The request ended: the call goes on with its own paths.
    pub(crate) fn request_ends(&mut self, aside: CallWalks) {
        *self.jumps.get_mut() = aside.jumps;
        *self.jumped_to.get_mut() = aside.jumped_to;
        *self.link_counts.get_mut() = aside.link_counts;
        *self.led.get_mut() = aside.led;
        self.starts = aside.starts;
    }
    /// The process's root, a resolved path from the machine's root: `/`
    /// unless `chroot` moved it.
    pub(crate) fn root(&self) -> Vec<u8> {
        self.current_root()
            .map_or_else(|| b"/".to_vec(), |root| root.path)
    }
    /// [`Self::root`] as the place its absolute paths start in: on its mount
    /// where it was found from a start ([`Self::set_root_back`]), else its
    /// path.
    pub(crate) fn root_place(&self) -> Route {
        self.current_root().map_or_else(
            || Route::from_root("/"),
            |root| Walks::of(&*root.fs).root_place(),
        )
    }
    /// `path`, from the machine's root, as a path from the process's root:
    /// `None` when it is not under the root.
    pub(crate) fn seen_from_root(&self, path: &[u8]) -> Option<Vec<u8>> {
        seen_from(&self.root(), path)
    }
    /// Keeps the other tasks that share the working directory and the root
    /// from setting or copying either: taken after
    /// [`crate::page_cache::PageCaches::setting_path`], which keeps renames
    /// from moving them, and with nothing looked up meanwhile that can wait
    /// for the guest.
    fn entering(&self) -> std::sync::MutexGuard<'_, ()> {
        self.entering.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Makes `root` the root, alone: the last one is let go of with nothing
    /// locked.
    fn put_root(&self, root: Option<Root>) {
        let last = std::mem::replace(&mut self.fs_struct().root, root);
        drop(last);
    }
    /// Keeps the root's mount in use by `pin`, alone: the last hold is let go
    /// of with nothing locked.
    fn put_root_pin(&self, pin: Option<paludarium_vfs::MountPin>) {
        let last = std::mem::replace(&mut self.fs_holds().root_pin, pin);
        drop(last);
    }
    /// The holds of the working directory and the root, locked ([`FsHolds`]).
    fn fs_holds(&self) -> std::sync::MutexGuard<'_, FsHolds> {
        self.fs_holds.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The working directory and the root, locked ([`FsStruct`]).
    fn fs_struct(&self) -> std::sync::MutexGuard<'_, FsStruct> {
        self.fs_struct
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// The unique number of the mount that the root keeps in use.
    #[cfg(test)]
    pub(crate) fn root_keeps(&self) -> Option<u64> {
        let holds = self.fs_holds();
        holds
            .root_pin
            .as_ref()
            .map(paludarium_vfs::MountPin::unique)
    }
    /// Makes the directory at the resolved place `root` the root, for every task
    /// that shares it (`set_fs_root`); `EINVAL` where the filesystem cannot keep
    /// to one. With `left` the root is another one now, out of the mount that
    /// [`FsStruct::left_at`] tells of with what that gives, or in its own
    /// ([`Left`]), which is seen together with the new root. One that keeps the start of its
    /// walk is the directory found from there, on its mount, and paths from it
    /// start in that one; any other is its path.
    fn set_root_back(&self, root: Route, left: Option<Option<Option<Left>>>) -> Result<(), Errno> {
        let machine = Walks::new(self.machine_fs());
        let held = machine.held_mount(&root, true);
        let pin = held.as_ref().map(paludarium_vfs::HeldMount::pin);
        self.fs_struct().on.root = held.as_ref().map(paludarium_vfs::HeldMount::unique);
        let root = match held {
            Some(on) if root.keeps_start() && !root.is_removed() => {
                Route::on(on, root.into_shown())
            }
            _ => root,
        };
        let (shown, was) = (root.shown().to_vec(), self.root());
        let root = Root::at(&self.machine_fs(), root)?;
        let last = {
            let mut fs = self.fs_struct();
            if let Some(out) = left {
                fs.left.root = fs.left_at(&shown, &was, out);
            }
            std::mem::replace(&mut fs.root, root)
        };
        drop(last);
        self.starts_changed();
        self.put_root_pin(pin);
        self.fs_struct().failfs.root = false;
        Ok(())
    }
    /// Makes failfs's root the root, for every task that shares it, as
    /// `fchroot(FD_FAILFS_ROOT)` does ([`InFailfs`]): `/` through a view
    /// of the filesystem where a link's absolute target is `EOPNOTSUPP`,
    /// on no mount of the namespace.
    fn enter_failfs_root(&self) -> Result<(), Errno> {
        let fs = self.machine_fs().failfs_rooted().ok_or(Errno::EINVAL)?;
        self.fs_struct().on.root = None;
        self.put_root(Some(Root {
            path: b"/".to_vec(),
            fs,
            from_start: false,
            key: None,
            removed: None,
        }));
        self.starts_changed();
        self.put_root_pin(None);
        self.fs_struct().left.root = None;
        self.fs_struct().failfs.root = true;
        self.set_root_task(None);
        Ok(())
    }
    /// Whether the root is failfs's ([`InFailfs`]).
    pub(crate) fn root_in_failfs(&self) -> bool {
        self.fs_struct().failfs.root
    }
    pub(crate) fn set_current_directory(&mut self, path: &[u8]) -> Result<(), Errno> {
        let caches = Arc::clone(&self.caches);
        let _setting = caches.setting_path();
        let path = paludarium_vfs::normalize_path(path)?;
        if self.fs().metadata(&Route::from_root(&path[..]), true)?.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        let _entering = self.entering();
        self.change_directory(Route::from_root(path));
        Ok(())
    }
    /// Makes the directory at `path` the working directory, holding its
    /// file instead of the last one (`set_fs_pwd`): out of the mount the
    /// last one or the root left if it is under that one ([`Left`]), as
    /// a walk from there stays on that mount.
    fn change_directory(&self, path: Route) {
        self.change_directory_out(path, None, None);
    }
    /// [`Self::change_directory`], or with `out` given, `fchdir`'s to the
    /// directory of a descriptor: out of the root of the mount the
    /// descriptor's own place left, if it did, as Linux's mark follows the
    /// dentry and not the path. One that did not stays out only under a
    /// root that left a mount. It is on the mount of unique ID `on`, the
    /// descriptor's, if given, else on the one that is there now.
    fn change_directory_out(&self, path: Route, out: Option<Option<Left>>, on: Option<u64>) {
        let home = self.caches.hold(&*self.fs().at(&path), &path);
        let machine = Walks::new(self.machine_fs());
        let mount = on.or_else(|| machine.held_mount(&path, true).map(|on| on.unique()));
        let itself = || self.fs().at(&path).file_itself(&path, false);
        let removed = path.is_removed().then(itself);
        let path = path.into_shown();
        let root = self.root();
        let mut locked = self.fs_struct();
        let fs = &mut *locked;
        fs.left.cwd = fs.left_at(&path, &root, out);
        fs.cwd = path;
        fs.removed = removed;
        self.starts_changed();
        fs.failfs.cwd = false;
        fs.on.cwd = mount;
        drop(locked);
        let last = std::mem::replace(&mut self.fs_holds().home, home);
        drop(last);
    }
    /// [`Self::change_directory_out`] with the directory's task
    /// ([`Self::set_cwd_task`]), as `chdir` and `fchdir` do.
    fn enter_directory(
        &self,
        path: Route,
        out: Option<Option<Left>>,
        on: Option<u64>,
        task: Option<crate::proc::Held>,
    ) {
        let _entering = self.entering();
        self.change_directory_out(path, out, on);
        self.set_cwd_task(task);
    }
    /// Makes failfs's root the working directory, for every task that
    /// shares it, as `fchdir(FD_FAILFS_ROOT)` does: the last one's file,
    /// task and mount are let go of ([`InFailfs`]).
    fn enter_failfs_cwd(&self) {
        let _entering = self.entering();
        let mut fs = self.fs_struct();
        fs.left.cwd = None;
        self.starts_changed();
        fs.removed = None;
        fs.failfs.cwd = true;
        fs.on.cwd = None;
        drop(fs);
        let last = self.fs_holds().home.take();
        drop(last);
        self.set_cwd_task(None);
    }
    /// Whether the working directory is in failfs ([`InFailfs`]).
    pub(crate) fn cwd_in_failfs(&self) -> bool {
        self.fs_struct().failfs.cwd
    }
    /// The working directory, a path from the machine's root, for a call
    /// that takes it as its file (`AT_EMPTY_PATH` with `AT_FDCWD`):
    /// `EOPNOTSUPP` in failfs, where every operation fails.
    pub(crate) fn cwd_path(&self) -> Result<Route, Errno> {
        self.cwd_place().map(|(cwd, _)| cwd)
    }
    /// [`Self::cwd_path`] as a call that names the working directory itself
    /// reaches it: a directory the kernel generates by its own path, through
    /// the mount that shows it ([`Self::through_generated`]).
    fn cwd_reached(&self) -> Result<Route, Errno> {
        Ok(self.reached_at(self.cwd_path()?))
    }
    /// [`Self::cwd_reached`] of `cwd`, which was the working directory.
    fn reached_at(&self, cwd: Route) -> Route {
        self.through_generated(&cwd, false)
            .map_or(cwd, |(file, _)| file)
    }
    /// [`Self::cwd_path`] with the unique ID of the mount it is on
    /// ([`OnMounts`]), of one moment: another thread that shares both may
    /// change them.
    pub(crate) fn cwd_place(&self) -> Result<(Route, Option<u64>), Errno> {
        let cwd = self.current_cwd();
        if cwd.in_failfs {
            return Err(Errno::EOPNOTSUPP);
        }
        let (on, removed) = (cwd.on, cwd.removed);
        let at = self.cwd_start(cwd);
        if removed && !at.is_removed() {
            return Err(Errno::ENOENT);
        }
        Ok((at, on))
    }
    /// Whether a walk from `dir`, a descriptor or `AT_FDCWD`, starts elsewhere
    /// than in the directory that is held as it: a relative path from there is
    /// walked by the path of the directory, and that path leads to another
    /// file by now, or to none, as where a mount covers it since
    /// (`docs/guide/limitations.md`). So what such a walk tells of the
    /// directory's own names is not to be relied on. It walks that path to
    /// tell, each time it is asked: nothing is kept.
    ///
    /// False where `dir` is no directory to start a walk in, and where the
    /// open file does not tell the device it is on, as a descriptor of a
    /// directory the kernel makes (`/proc`, `/dev`): of those a cover is not
    /// told. Nor is it told of a working directory whose hold was taken by
    /// its path when a mount covered that already (`fchdir` to a covered
    /// descriptor, a `pivot_root` since): the cover is what is held then. The
    /// path and the hold of the working directory are read one after the
    /// other, so a `chdir` of a thread that shares them may come between.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "for the calls that tell of a name before its lookup"
        )
    )]
    pub(crate) fn start_lost(&self, dir: u64) -> bool {
        // One that left its mount goes by its path too, for a plain name.
        let (held, start) = match self.walk_from(dir) {
            Ok(WalkFrom::Cwd(cwd)) => {
                let held = self.fs_holds().home.as_ref().map(|home| home.key());
                (held, self.cwd_start(*cwd))
            }
            Ok(WalkFrom::Descriptor(d)) => {
                let held = (d.file.stat().ok())
                    .filter(|stat| stat.mode & 0o170_000 == 0o040_000)
                    .and_then(|stat| Some((d.file.mount_device()?, stat.inode)));
                (held, walk_start_of(&self.fs(), &d, walk_base(&d)))
            }
            Err(_) => return false,
        };
        let Some(held) = held else {
            return false;
        };
        let found = self.fs().metadata_on(&start, true);
        !found.is_ok_and(|(stat, device)| (device, stat.inode) == held)
    }
    /// The file the working directory holds.
    #[cfg(test)]
    pub(crate) fn held_home(&self) -> Option<(u64, u64)> {
        let holds = self.fs_holds();
        holds.home.as_ref().map(crate::page_cache::Hold::key)
    }
    /// What the mappings of the ELF interpreter at `path` keep: a hold on
    /// its file, as each of Linux's mappings holds its file (`vm_file`).
    pub(crate) fn interpreter_keep(&self, path: &Route) -> Option<paludarium_loader::Keep> {
        let hold = self.caches.hold(&*self.fs().at(path), path)?;
        Some(Arc::new(hold))
    }
    /// Keeps `task` as the task of the working directory, which is in its
    /// `/proc` directory, or none.
    fn set_cwd_task(&self, task: Option<crate::proc::Held>) {
        let last = std::mem::replace(&mut self.fs_struct().cwd_task, task);
        drop(last);
    }
    /// Whether the working directory is in the `/proc` directory of a task
    /// that is gone.
    fn cwd_task_gone(&self) -> bool {
        let task = self.fs_struct().cwd_task.clone();
        task.as_ref().is_some_and(crate::proc::Held::gone)
    }
    /// Keeps `task` as the task of the root, which is in its `/proc`
    /// directory, or none.
    fn set_root_task(&self, task: Option<crate::proc::Held>) {
        let last = std::mem::replace(&mut self.fs_struct().root_task, task);
        drop(last);
    }
    /// The task of the root, which is in its `/proc` directory, or none.
    fn root_task(&self) -> Option<crate::proc::Held> {
        self.fs_struct().root_task.clone()
    }
    /// Whether the working directory was removed, or is the `/proc` directory
    /// of a process or a thread that is gone ([`unlinked_with_task`]):
    /// `getcwd` finds it unlinked (`ENOENT`).
    fn cwd_unlinked(&self) -> bool {
        if self.fs_struct().removed.is_some() {
            return true;
        }
        if !self.cwd_task_gone() {
            return false;
        }
        let cwd = self.fs_struct().cwd.clone();
        below_task(&cwd).is_some_and(|below| unlinked_with_task(&below))
    }
    /// Whether the root is the `/proc` directory of a task that is gone.
    fn root_task_gone(&self) -> bool {
        let task = self.root_task();
        task.as_ref().is_some_and(crate::proc::Held::gone)
    }
    /// Lets go of the working directory, as an exiting task's `exit_fs`
    /// does: the last task sharing it ends its hold on the directory.
    pub(crate) fn release_home(&mut self) {
        self.fs_holds = Arc::default();
    }
    /// An exiting task's `exit_task_namespaces`: it no longer sees the
    /// files through its mount namespace's table, which the tasks that
    /// share its working directory keep; it is left the first one's.
    pub(crate) fn leave_mount_namespace(&mut self) {
        let lower = Arc::clone(
            &self
                .space
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lower,
        );
        self.space = Arc::new(Mutex::new(Space::new(
            lower,
            Arc::clone(&self.first_mounts),
            &self.caches,
        )));
    }
    /// Detaches this worker's table reference without closing a table still
    /// shared by live CLONE_FILES siblings; the last task to let go gets the
    /// files the table held (`put_files_struct`), deciding that with the
    /// release itself so that two tasks ending together cannot both miss it.
    /// That last task also gets the table's number, whose record locks then
    /// go (`locks_remove_posix` of each file `close_files` closes). The files
    /// are in the order Linux closes them, from the highest descriptor down.
    pub(crate) fn release_descriptors(&mut self) -> (Option<u64>, Vec<Descriptor>) {
        let fds = std::mem::replace(&mut self.fds, Arc::new(Mutex::new(BTreeMap::new())));
        let table = std::mem::replace(&mut self.table, Arc::new(Table::new()));
        self.reserved = Arc::default();
        Arc::into_inner(fds).map_or_else(
            || (None, Vec::new()),
            |fds| {
                let descriptors = fds
                    .into_inner()
                    .unwrap_or_else(PoisonError::into_inner)
                    .into_values()
                    .rev()
                    .collect();
                (Some(table.0), descriptors)
            },
        )
    }
    /// The number of this task's descriptor table, which owns the POSIX
    /// record locks set through it.
    pub(crate) fn table(&self) -> u64 {
        self.table.0
    }
    /// The table itself, for a record lock to go once no task uses it.
    pub(crate) fn table_token(&self) -> std::sync::Weak<Table> {
        Arc::downgrade(&self.table)
    }
    pub(crate) fn umask(&self) -> u32 {
        self.umask.load(Ordering::SeqCst)
    }
    /// Whether descriptor `fd` is open and closes on exec.
    pub(crate) fn is_cloexec(&self, fd: u64) -> bool {
        u32::try_from(fd).is_ok_and(|fd| {
            self.fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&fd)
                .is_some_and(|d| d.cloexec)
        })
    }
    pub(crate) fn exec_path(&self, path: Vec<u8>) -> Result<Route, Errno> {
        self.path((-100i32) as u64, path)
    }
    /// Takes out the descriptors marked close-on-exec, for exec to close,
    /// when no other task shares this table; one that does keeps the files
    /// open in it, as Linux's `unshare_files` gives exec a copy first. They
    /// are in the order to close them, from the highest descriptor down.
    pub(crate) fn take_close_on_exec(&self) -> Vec<Descriptor> {
        if Arc::strong_count(&self.fds) != 1 {
            return Vec::new();
        }
        let mut closed: Vec<_> = self
            .fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extract_if(.., |_, descriptor| descriptor.cloexec)
            .map(|(_, descriptor)| descriptor)
            .collect();
        closed.reverse();
        closed
    }
    /// The table exec goes on with: its own copy of a shared one
    /// ([`Self::unshared`]), without the descriptors marked close-on-exec.
    pub(crate) fn for_exec(&self) -> Result<Self, Errno> {
        let child = self.unshared(false, None)?;
        child
            .fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, descriptor| !descriptor.cloexec);
        Ok(child)
    }
    pub(crate) fn install(
        &mut self,
        file: Arc<dyn FileHandle>,
        cloexec: bool,
        limit: u64,
    ) -> Result<u32, Errno> {
        self.allocate(
            Descriptor {
                shown: None,
                proc_view: None,
                keeps: None,
                told: None,
                opener: None,
                mount_namespace: None,
                file,
                path: Vec::new(),
                cloexec,
                opened: None,
                listed: Arc::default(),
                landlock: crate::landlock::FS,
            },
            0,
            limit,
        )
    }
    /// Installs `file`, opened at `path` as an open by path makes it (a
    /// descriptor a fanotify event gives).
    pub(crate) fn install_at(
        &mut self,
        file: Arc<dyn FileHandle>,
        path: Vec<u8>,
        cloexec: bool,
        limit: u64,
    ) -> Result<u32, Errno> {
        self.allocate(
            Descriptor {
                shown: None,
                proc_view: None,
                keeps: None,
                told: None,
                opener: None,
                mount_namespace: None,
                file,
                path,
                cloexec,
                opened: Some(0),
                listed: Arc::default(),
                landlock: crate::landlock::FS,
            },
            0,
            limit,
        )
    }
    /// Takes descriptor `fd` out again, as a read that installed it and then
    /// failed does (`put_unused_fd`).
    pub(crate) fn uninstall(&mut self, fd: u32) {
        let closed = self
            .fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&fd);
        drop(closed);
    }
    /// Takes the lowest free number below `limit` (EMFILE otherwise) before
    /// a call such as open has any effect, as Linux's get_unused_fd_flags;
    /// [`Self::fill`] or [`Self::unreserve`] ends the reservation.
    pub(crate) fn reserve(&self, limit: u64) -> Result<u32, Errno> {
        let fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        let mut reserved = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        let n = lowest_free(&fds, &reserved, 0, limit)?;
        self.make_room(n)?;
        reserved.insert(n);
        Ok(n)
    }
    pub(crate) fn fill(&self, n: u32, d: Descriptor) {
        let d = self.stamped(d);
        let mut fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        fds.insert(n, d);
        self.unreserve(n);
    }
    /// `d`, with the keyrings of the thread these files are and their mount
    /// namespace if it is a new open file description
    /// ([`Descriptor::opener`], [`Descriptor::mount_namespace`]); a copy of
    /// one keeps its opener's.
    pub(crate) fn stamped(&self, mut d: Descriptor) -> Descriptor {
        if d.opener.is_none() {
            d.opener = Some(self.opener.keyrings());
        }
        if d.mount_namespace.is_none() {
            d.mount_namespace = Some(self.namespaced().table().namespace_id());
        }
        d
    }
    pub(crate) fn unreserve(&self, n: u32) {
        self.reserved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&n);
    }
    /// Makes room for number `n`, which must be below the RLIMIT_NOFILE soft
    /// limit, as dup2 does before it looks at the descriptor it copies: the
    /// table grows ([`Slots`]), or `EMFILE`.
    pub(crate) fn room_for(&self, n: u32) -> Result<(), Errno> {
        let _fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        self.make_room(n)
    }
    /// Makes room for number `n` with `fds` locked: one the table has no
    /// room for grows it ([`Slots`]), and `EMFILE` when `fs.nr_open` keeps
    /// it from growing that far.
    fn make_room(&self, n: u32) -> Result<(), Errno> {
        if n < self.slots.load(Ordering::SeqCst) {
            return Ok(());
        }
        let nr_open = self.nr_open.load(Ordering::SeqCst);
        if n >= nr_open {
            return Err(Errno::EMFILE);
        }
        self.slots
            .store(Slots::holding(n + 1, nr_open)?, Ordering::SeqCst);
        Ok(())
    }
    /// The room a copy of this table starts with: enough for its highest
    /// number in use (open, or taken by an unfinished open), counted in
    /// steps of [`Slots::FIRST`], and grown as a table grows ([`Slots`]).
    /// The numbers `range` closes do not count, as the copy `close_range`
    /// makes leaves them behind. `EMFILE` when `fs.nr_open` is now too low
    /// for that room.
    fn copy_slots(&self, range: Option<&CloseRange>) -> Result<u32, Errno> {
        let fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        let reserved = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        let last = fds
            .iter()
            .map(|(&n, d)| (n, d.cloexec))
            .chain(reserved.iter().map(|&n| (n, false)))
            .filter(|&(n, cloexec)| range.is_none_or(|r| !r.selects(n, cloexec)))
            .map(|(n, _)| n)
            .max();
        let Some(last) = last else {
            return Ok(Slots::FIRST);
        };
        let step = u64::from(Slots::FIRST);
        let wanted =
            u32::try_from((u64::from(last) / step + 1) * step).map_err(|_| Errno::EMFILE)?;
        if wanted <= Slots::FIRST {
            return Ok(Slots::FIRST);
        }
        Slots::holding(wanted, self.nr_open.load(Ordering::SeqCst))
    }
    /// Puts `d` at `n`, as dup2 does, and returns what was there for the
    /// caller to close; EBUSY when an unfinished open of another thread has
    /// taken `n`, as in Linux. `n` must be below the RLIMIT_NOFILE soft
    /// limit; one the table has no room for grows it, or is `EMFILE`
    /// ([`Self::room_for`]).
    pub(crate) fn replace(&self, n: u32, d: Descriptor) -> Result<Option<Descriptor>, Errno> {
        let d = self.stamped(d);
        let mut fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        self.make_room(n)?;
        let reserved = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        if reserved.contains(&n) {
            return Err(EBUSY);
        }
        Ok(fds.insert(n, d))
    }
    pub fn with_host(host: Arc<dyn paludarium_host::Host>) -> Self {
        let mut files = Self {
            host: Some(Arc::clone(&host)),
            ..Self::default()
        };
        let lower = Arc::clone(
            &files
                .space
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lower,
        );
        files.set_file_system(lower);
        for channel in 0..3 {
            files
                .fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    channel,
                    Descriptor {
                        shown: None,
                        proc_view: None,
                        keeps: None,
                        told: None,
                        // Opened before the session, by credentials that
                        // hold none of its keyrings.
                        opener: Some(crate::keys::Keyrings::default()),
                        mount_namespace: None,
                        file: Arc::new(StandardFile::new(&host, channel)),
                        path: Vec::new(),
                        cloexec: false,
                        opened: None,
                        listed: Arc::default(),
                        landlock: crate::landlock::FS,
                    },
                );
        }
        files
    }
    pub(crate) fn stdio_channel(&self, fd: u64) -> Result<Option<u32>, Errno> {
        Ok(self.descriptor(fd)?.file.stdio_channel())
    }
    pub fn uses_original_stdio(&self, fd: u64) -> bool {
        self.descriptor(fd)
            .ok()
            .and_then(|d| d.file.stdio_channel())
            == Some(fd as u32)
    }
    /// Gives `d` the lowest free number from `min`, which must be below the
    /// RLIMIT_NOFILE soft limit `limit` (EMFILE).
    pub(crate) fn allocate(&mut self, d: Descriptor, min: u32, limit: u64) -> Result<u32, Errno> {
        let d = self.stamped(d);
        let mut fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        let reserved = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        let n = lowest_free(&fds, &reserved, min, limit)?;
        self.make_room(n)?;
        fds.insert(n, d);
        Ok(n)
    }
    /// Sets or clears `FD_CLOEXEC` of descriptor `fd`, as `F_SETFD`, `FIOCLEX`
    /// and `FIONCLEX` do.
    pub(crate) fn set_cloexec(&self, fd: u64, cloexec: bool) -> Result<(), Errno> {
        self.fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&(fd as u32))
            .ok_or(Errno::EBADF)?
            .cloexec = cloexec;
        Ok(())
    }
    /// Descriptor `fd`'s open file description, when another task or
    /// holder can reach it now: this table is shared (`CLONE_FILES`), or
    /// something else keeps the description (another descriptor, another
    /// table, a registration). Linux's `file_needs_f_pos_lock` asks the same
    /// of `f_ref`, as `fdget` takes no reference from an unshared table.
    /// Linux also locks a directory that nothing else can reach (one with
    /// `iterate_shared`); that lock, which no one else can ask for, is left
    /// out here.
    pub(crate) fn shared_description(&self, fd: u64) -> Option<Arc<dyn FileHandle>> {
        let fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        let file = &fds.get(&(fd as u32))?.file;
        (Arc::strong_count(&self.fds) > 1 || Arc::strong_count(file) > 1).then(|| Arc::clone(file))
    }
    /// Descriptor `fd`, from the low 32 bits of the register only, as Linux's
    /// `fget` takes an `unsigned int`: a caller may leave the upper half dirty.
    /// A call on one opened through a proc file system `mount` made takes
    /// that file system's view ([`crate::proc_mounts`]).
    pub(crate) fn descriptor(&self, fd: u64) -> Result<Descriptor, Errno> {
        let d = self.unheld(fd)?;
        self.hold(fd, &d);
        Ok(d)
    }
    /// [`Self::descriptor`] for a call that does not keep the file until it
    /// ends ([`Self::hold`]).
    pub(crate) fn unheld(&self, fd: u64) -> Result<Descriptor, Errno> {
        let mut d = self
            .fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(fd as u32))
            .cloned()
            .ok_or(Errno::EBADF)?;
        crate::proc_mounts::enter(d.proc_view.clone());
        if let Some(now) = shown_by_kept(&d, || Some(self.namespaced())) {
            d.shown = Some(now);
        }
        // Its mount is the one it was opened through, with the flags that
        // has now.
        if let Some(shown) = d
            .shown
            .as_ref()
            .filter(|_| Generated::of(&d.path).kernels())
        {
            use crate::proc_mounts::Through;
            // By the mount it keeps, wherever that is by now; one that
            // keeps none by the mount at its place.
            let place = shown.clone();
            let through = match d.keeps.clone() {
                Some(pin) => Through::Kept { pin, place },
                None => Through::Place(place),
            };
            crate::proc_mounts::reach(&d.path, through);
        }
        Ok(d)
    }
    /// Whether another thread or process may close a descriptor here while a
    /// call uses it: it has the same table.
    pub(crate) fn table_shared(&self) -> bool {
        Arc::strong_count(&self.fds) > 1
    }
    /// Keeps `d` for the running system call, if it is one that
    /// [`crate::made_events::Holding::of_call`] lists, where another thread may
    /// close `fd` meanwhile, as `fdget` takes a reference then: its watches
    /// hear of the close once the call is done with it. Of another file a path
    /// opened, a FIFO as well, only while anything watches. Of one that is not
    /// kept the call's own event goes to the file `fd` is as it ends.
    fn hold(&self, fd: u64, d: &Descriptor) {
        if (d.told.is_some() || !d.path.is_empty() && self.caches.notify.watching())
            && self.table_shared()
        {
            crate::made_events::hold(fd as u32, d);
        } else if self.caches.notify.watching() {
            crate::made_events::replaced(fd as u32);
        }
    }
    /// The file of descriptor `fd`, as [`Self::descriptor`] finds it, for a
    /// call that asks for nothing else of it.
    fn file_of(&self, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
        let fds = self.fds.lock().unwrap_or_else(PoisonError::into_inner);
        let d = fds.get(&(fd as u32)).ok_or(Errno::EBADF)?;
        if d.shown.is_some() {
            drop(fds);
            return Ok(self.descriptor(fd)?.file);
        }
        self.hold(fd, d);
        let (file, view) = (Arc::clone(&d.file), d.proc_view.clone());
        drop(fds);
        crate::proc_mounts::enter(view);
        Ok(file)
    }
    /// Makes descriptor `fd` keep the detached mount `pin` keeps, as
    /// `fsmount`'s descriptor keeps its mount ([`Descriptor::keeps`]).
    pub(crate) fn keep_mount(&self, fd: u32, pin: paludarium_vfs::MountPin) {
        if let Some(d) = self
            .fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&fd)
        {
            d.keeps = Some(Arc::new(pin));
        }
    }
    /// The path, from the machine's root, that `p` names from `dir` (a
    /// descriptor or `AT_FDCWD`): an absolute one starts at the process's
    /// root ([`Self::root`]). Under a root other than the machine's, a path
    /// whose `..` would leave the root as written stops there, as Linux's
    /// walk does at `fs->root`, so no check of the text sees a name above it.
    /// A path into a bind mount of a file the kernel generates is that
    /// file's own path ([`Self::through_generated`]), its last link not
    /// followed.
    pub(crate) fn path(&self, dir: u64, p: Vec<u8>) -> Result<Route, Errno> {
        Ok(self.reached_by(self.named(dir, p)?))
    }
    /// [`Self::path`] of `p` as [`Self::named`] gave it.
    fn reached_by(&self, p: Route) -> Route {
        match self.through_generated(&p, false) {
            // A slash after its name goes on to what a link leads to.
            Some((mut file, _)) if p.ends_with(b"/") && !file.ends_with(b"/") => {
                file.end_in_slash();
                file
            }
            Some((file, _)) => file,
            None => p,
        }
    }
    /// What keeps the changes of the node of `/dev` or of a devpts that the
    /// kernel has at `path`: [`Self::dev_nodes`], or for the directory and
    /// the `ptmx` of a devpts `mount` made, that file system's own (none
    /// that stays for one that is gone).
    pub(crate) fn nodes_of(&self, path: &[u8]) -> Arc<crate::devices::Changes> {
        match crate::devices::pts_made(path) {
            None => Arc::clone(&self.dev_nodes),
            Some(_) => crate::pty::Devpts::at(&self.devpts, path)
                .map(|pts| pts.nodes(&self.dev_nodes))
                .unwrap_or_default(),
        }
    }
    /// Where the kernel finds the file at `p`, a path from the machine's
    /// root (its last link followed with `follow`), when a bind mount
    /// shows a file it generates there: that file's own path (`/dev/null`
    /// for a file it was bound onto) and the place that names it, none
    /// for any other path.
    pub(crate) fn through_generated(&self, p: &Route, follow: bool) -> Option<(Route, Vec<u8>)> {
        if in_proc(p) && crate::proc_mounts::own_paths() {
            return None;
        }
        let (namespaced, root) = (self.namespaced(), self.root_place());
        let mut at = namespaced.generated_in(&root, p, follow)?;
        if held_by_mount(&at) {
            return None;
        }
        // A walk through a proc file system `mount` made shows its view.
        enter_view(&at);
        // What is mounted on an entry of the caller's own directory covers
        // it by way of `self` and `thread-self` too.
        if let Some(own) = own_place(&at.file, &at.place)
            && let Some(covering) =
                namespaced.generated_in(&root, &on_its_mount(&namespaced, p, &at, own), follow)
            && covering.mount != at.mount
        {
            at = covering;
            enter_view(&at);
        }
        reach_through(&at);
        // One that is not the kernel's, as a directory root made in `/dev`, below
        // what covers it since.
        let (start, _) = p.parted();
        let kept = (start.starts_on() == Some(at.unique) && at.file == at.place)
            .then(|| below(&at.place, &start).map(|rest| rest.trim_prefix(b"/").to_vec()))
            .flatten()
            .filter(|_| !Generated::of(&at.file).kernels());
        let file = match kept {
            Some(rest) if rest.is_empty() => start,
            Some(rest) => start.join(&rest),
            None => Route::from_root(at.file),
        };
        Some((file, at.place))
    }
    /// The mount flags ([`paludarium_vfs::mount_flags`]) of the mount the
    /// running call reached the kernel's `file` through, and whether it is
    /// read-only: the kernel's own for a file no other was noted for, which
    /// a remount may have changed since start-up.
    pub(crate) fn generated_flags(&self, file: &[u8]) -> Option<(u32, paludarium_vfs::ReadOnly)> {
        let Some(through) = crate::proc_mounts::reached(file) else {
            let (_, base, _) = generated_mount(file)?;
            let own = self.namespaced().kernels_own_flags(base);
            return own.map(|(flags, read_only, _)| (flags, read_only));
        };
        match through {
            crate::proc_mounts::Through::Mount {
                flags, read_only, ..
            } => Some((flags, read_only)),
            crate::proc_mounts::Through::Place(place) => self
                .namespaced()
                .generated_in(&self.root_place(), &Route::from_root(place), false)
                .map(|at| (at.flags, at.read_only)),
            crate::proc_mounts::Through::Kept { pin, .. } => {
                let mount = pin.mount();
                Some((mount.flags(), mount.read_only()))
            }
        }
    }
    /// [`Self::path`] as written, a bind mount's place itself and not the
    /// file it shows: the name an unlink or a rename takes away, which a
    /// mount on it keeps (`EBUSY`). One that goes up from a link of a `/proc`
    /// mounted at another place (`/tmp/proc/self/cwd/..`) is where
    /// [`named_from`] found the walk to lead, and `ENOENT` before it looked:
    /// its text names another file.
    pub(crate) fn named(&self, dir: u64, p: Vec<u8>) -> Result<Route, Errno> {
        let root = self.root_place();
        let joined = self.joined(&root, dir, p)?;
        let joined = self
            .up_from_links(&root, joined)
            .map_err(|_| Errno::ENOENT)?;
        Ok(self.kept_in(&root, joined))
    }
    /// `joined` where its `..` stops at `root`.
    fn kept_in(&self, root: &[u8], joined: Route) -> Route {
        if root == b"/" {
            return joined;
        }
        match paludarium_vfs::normalize_in(root, &joined) {
            Ok(kept) if paludarium_vfs::normalize_path(&joined).ok() != Some(kept.clone()) => {
                self.climbed(root, &joined)
            }
            _ => joined,
        }
    }
    /// `p`, a path from the machine's root, with what is known of where it goes
    /// up from links of a `/proc` mounted at another place ([`Self::led`]); an
    /// error with the path so far where that is not known.
    fn up_from_links(&self, root: &Route, mut p: Route) -> Result<Route, Route> {
        for _ in 0..=40 {
            if !goes_up_anywhere(&p) {
                return Ok(p);
            }
            let led = self.led.borrow();
            let unknown = self.namespaced().goes_up_from_a_link(root, &p);
            // From where such a way led, one may go on by the kernel's own `/proc`.
            if !unknown && led.is_empty() {
                return Ok(p);
            }
            let known = led.iter().find_map(|(read, led)| {
                let rest = p.strip_prefix(&read[..])?;
                (rest.is_empty() && !led.is_empty() || rest.first() == Some(&b'/'))
                    .then(|| led.clone().followed_by(rest))
            });
            p = match known {
                Some(known) => known,
                None if unknown => return Err(p),
                None => return Ok(p),
            };
        }
        Err(p)
    }
    /// `named`, a path from the machine's root ([`named_from`]), for a call
    /// that makes or removes the last name: when a symbolic link on the way
    /// to it leads into `/dev` or `/proc`
    /// ([`into_generated`], the last name's own link not followed), the
    /// name in the generated directory it leads to, as Linux's walk to the
    /// parent follows each link on the way, so the call finds there what it
    /// finds by that directory's own path. (The file system's `/dev`, which
    /// holds the mount of `/dev/shm`, is not what such a link reaches.)
    fn parent_linked(&self, named: Route) -> Route {
        if Generated::of(&named).kernels() {
            return named;
        }
        if let Some(linked) = into_generated(&self.fs(), &named, false) {
            return linked;
        }
        self.parent_through_generated(&named).unwrap_or(named)
    }
    /// `named` with its directory in a bind mount of a directory the
    /// kernel generates (`/dev` bound onto `/tmp/d`) as that directory's own
    /// path, its last name (and trailing slashes) kept: a name made,
    /// removed or renamed there is one of the kernel's directory, as on
    /// Linux, where the bind mount shows the same file system. None for a
    /// name elsewhere, and for the mount's place itself, whose directory
    /// is not in it.
    fn parent_through_generated(&self, named: &Route) -> Option<Route> {
        let (file, held) = self.name_in_generated(named)?;
        (!held).then_some(file)
    }
    /// `named` as [`Self::parent_through_generated`] gives it, and whether
    /// it is a name in `/dev` that is no node of the kernel's, on a mount
    /// whose file system holds them, where it is made, removed or renamed.
    fn name_in_generated(&self, named: &Route) -> Option<(Route, bool)> {
        let end = named.iter().rposition(|&b| b != b'/')? + 1;
        let slash = named[..end].iter().rposition(|&b| b == b'/')?;
        let parent = &named.prefix(slash.max(1));
        let backed = self
            .namespaced()
            .generated_in(&self.root_place(), parent, true)
            .is_some_and(|at| at.backed);
        let (file, _) = self.through_generated(parent, true)?;
        let file = file.followed_by(&named[slash..]);
        let end = file.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
        let held = backed && dev_held(&file[..end]);
        Some((file, held))
    }
    /// `named`, the other name of a rename or a link than `other`: beside a
    /// node of the kernel's in `/dev`, its path in `/dev` too when it is in
    /// another mount of it, so that the two are seen in one directory.
    fn beside_a_node(&self, named: &Route, other: &[u8]) -> Route {
        if crate::devices::entry(other).is_some()
            && let Some((file, true)) = self.name_in_generated(named)
        {
            return file;
        }
        named.clone()
    }
    /// The path `joined`, whose `..` would leave `root` as written, with
    /// everything up to its last `..` walked as Linux walks it: a `..`
    /// after a symbolic link goes up from the link's target, and one at
    /// the root stays. A walk that ends early (a name that is not there or
    /// is no directory, too many links) gives a path that ends at the same
    /// name, for the call's own lookup to report, after the permissions on
    /// the way.
    fn climbed(&self, root: &[u8], joined: &Route) -> Route {
        const DIRECTORY: u32 = 0o040000;
        const SYMLINK: u32 = 0o120000;
        let names = |path: &[u8]| -> std::collections::VecDeque<Vec<u8>> {
            path.split(|&b| b == b'/')
                .filter(|part| !part.is_empty())
                .map(<[u8]>::to_vec)
                .collect()
        };
        let fs = self.fs();
        let (mut at, rest) = joined.parted();
        let mut left = names(rest);
        let mut ups = left.iter().filter(|part| *part == b"..").count();
        // Of a link's target, how many names are still to be walked.
        let mut linked = 0_usize;
        let mut links = 0;
        while ups > 0 || linked > 0 {
            let Some(part) = left.pop_front() else {
                break;
            };
            let written = linked == 0;
            linked = linked.saturating_sub(1);
            let up = part == b"..";
            if up && written {
                ups -= 1;
            }
            // A generated root (`/dev/pts`, `/proc/sys`) has no place in the
            // file system; it and the directories above it are directories,
            // as `chroot` found it to be one.
            let above_root = |at: &[u8]| {
                at == b"/"
                    || root
                        .strip_prefix(at)
                        .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
            };
            if above_root(&at)
                || fs
                    .metadata(&at, false)
                    .is_ok_and(|stat| stat.mode & 0o170000 == DIRECTORY)
            {
                if up {
                    // At the root it stays, and where the walk started there goes
                    // on into what covers it since.
                    let next = match at == root {
                        true => fs.into_cover(&at),
                        false => fs.up(&at),
                    };
                    at = next.unwrap_or(at);
                    continue;
                }
                if part == b"." {
                    continue;
                }
                let next = at.join(&part);
                if above_root(&next) {
                    at = next;
                    continue;
                }
                match fs.metadata(&next, false) {
                    Ok(stat) if stat.mode & 0o170000 == SYMLINK && links < 40 => {
                        links += 1;
                        if let Ok(target) = fs.follow_link(&next)
                            && !target.is_empty()
                        {
                            if target[0] == b'/' {
                                at = self.root_place();
                            }
                            let target = names(&target);
                            linked += target.len();
                            for part in target.into_iter().rev() {
                                left.push_front(part);
                            }
                            continue;
                        }
                    }
                    Ok(stat) if stat.mode & 0o170000 != SYMLINK => {
                        at = next;
                        continue;
                    }
                    // A file the kernel generates, below the root: the
                    // walk goes on to it, and the call's lookup finds it.
                    Err(_) if Generated::of(&next).made() => {
                        at = next;
                        continue;
                    }
                    _ => {}
                }
                at = next;
            }
            // A file the kernel generates has no place in the file system
            // to look at here: the rest is left to the call's own lookup,
            // which asks each name on the way to be a directory, but for a
            // `..` that would leave the root.
            if Generated::of(&at).made() {
                left.push_front(part);
                let mut depth = at.strip_prefix(root).map_or(0, |below| {
                    below
                        .split(|&b| b == b'/')
                        .filter(|n| !n.is_empty())
                        .count()
                });
                left.retain(|part| match &part[..] {
                    b".." if depth == 0 => false,
                    b".." => {
                        depth -= 1;
                        true
                    }
                    b"." => true,
                    _ => {
                        depth += 1;
                        true
                    }
                });
                break;
            }
            // The walk ends here: nothing below is a name to go up from.
            left.retain(|part| part != b"..");
            at = at.followed_by(b"/.");
            break;
        }
        let mut path = left.iter().fold(at, |at, part| at.join(part));
        if !left.is_empty() && joined.last() == Some(&b'/') {
            path.end_in_slash();
        }
        path
    }
    /// Where the path `p` from `dir` ends when it starts at a directory of
    /// a task that is gone (the root for an absolute one) and names
    /// nothing but `.` and `..`: a directory of that task ([`GoneEnd`]),
    /// none for any other path. An empty `p` is the directory `dir` itself.
    /// Errors are the walk's ([`walk_gone`]).
    pub(crate) fn gone_end(&self, dir: u64, p: &[u8]) -> Result<Option<GoneEnd>, Errno> {
        let names = || p.split(|&b| b == b'/').filter(|name| !name.is_empty());
        if names().any(|name| name != b"." && name != b"..") {
            return Ok(None);
        }
        let root = self.root();
        // The mount the working directory or the root is on.
        let mut started = None;
        let (at, task, at_root) = if p.first() == Some(&b'/') {
            if root == b"/" {
                return Ok(None);
            }
            // All of one moment, as [`Self::current_cwd`] takes it.
            let _entering = self.entering();
            let fs = self.fs_struct();
            // The call keeps its root through another thread's `chroot`, whose
            // mount that is not.
            if fs.root.as_ref().is_some_and(|now| now.path == root) {
                started = fs.on.root;
            }
            drop(fs);
            (root.clone(), self.root_task(), true)
        } else if p.is_empty() || dir as i32 != -100 {
            let Ok(d) = self.starting_descriptor(dir) else {
                return Ok(None);
            };
            let task = d
                .file
                .as_any()
                .and_then(|any| any.downcast_ref::<crate::proc::OwnDirectory>())
                .and_then(|directory| directory.task().cloned());
            let at = d.shown.unwrap_or(d.path);
            let at_root = at == root;
            (at, task, at_root)
        } else {
            let Cwd { path, task, on, .. } = self.current_cwd();
            started = on;
            let at_root = path == root;
            (path, task, at_root)
        };
        let Some(task) = task.filter(crate::proc::Held::gone) else {
            return Ok(None);
        };
        // Its proc file system is the call's, as a descriptor's is.
        if let Some(place) = started.and_then(|on| self.namespaced().generated_on(on, &at)) {
            enter_view(&place);
        }
        let Some(mut below) = below_task(&at) else {
            return Ok(None);
        };
        let depth = gone_depth(&below, p, at_root)?;
        // Its path, `at`'s with as many names taken off as the walk went
        // up; above `thread-self`, by the IDs the directory kept.
        let mut path = paludarium_vfs::normalize_path(&at).map_err(|_| Errno::ENOENT)?;
        if depth < 2 && below.get(1).is_some_and(|name| name == b"thread-self") {
            let (pid, _) = task.ids();
            path = format!("/proc/{pid}").into_bytes();
            if depth == 1 {
                path.extend_from_slice(b"/task");
            }
        } else {
            for _ in depth..below.len() {
                let last = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
                path.truncate(last);
            }
        }
        below.truncate(depth);
        Ok(Some(GoneEnd { below, task, path }))
    }
    fn joined(&self, root: &[u8], dir: u64, p: Vec<u8>) -> Result<Route, Errno> {
        let from = if matches!(p.first(), None | Some(b'/')) {
            None
        } else {
            Some(self.walk_from(dir)?)
        };
        self.joined_from(root, from, p)
    }
    /// What `dir` is to the running call ([`Starts`]).
    fn walk_from(&self, dir: u64) -> Result<WalkFrom, Errno> {
        if dir as i32 != -100 {
            return self.starting_descriptor(dir).map(WalkFrom::Descriptor);
        }
        let cwd = self.current_cwd();
        // Failfs's root refuses every lookup, `.` and `..` too.
        if cwd.in_failfs {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(WalkFrom::Cwd(Box::new(cwd)))
    }
    /// [`Self::joined`] from what its `dir` was: none for an absolute `p`.
    fn joined_from(&self, root: &[u8], from: Option<WalkFrom>, p: Vec<u8>) -> Result<Route, Errno> {
        if p.is_empty() {
            return Err(Errno::ENOENT);
        }
        crate::page_cache::walking_from_out(None);
        // A name in a directory of a task that is gone, one
        // [`walk_gone`] does not know, is not there (`proc_pident_lookup`),
        // though `..` still leads out of it.
        let named = p
            .split(|&b| b == b'/')
            .find(|name| !name.is_empty() && *name != b".")
            .is_some_and(|name| name != b"..");
        let root_left = self.root_left();
        if p.first() == Some(&b'/') {
            // Failfs's root refuses every lookup, `/` itself too.
            if self.root_in_failfs() {
                return Err(Errno::EOPNOTSUPP);
            }
            // From a root out of its mount, a link's absolute target starts
            // there again.
            if root_left.is_some() {
                walk_out(&*self.machine_fs(), root, root, &p, true)?;
            }
            if let Some(place) = self.jumped_below(&p) {
                return Ok(place);
            }
            let at = self.root_place();
            if root == b"/" && !at.keeps_start() {
                return Ok(Route::from_root(p));
            }
            if at.is_removed() {
                return self.from_removed(at, &p).map(|(at, _)| at);
            }
            if self.root_task_gone() {
                walk_gone(self.root_task().as_ref(), root, &p, true)?;
            }
            let start = p.iter().position(|&b| b != b'/').unwrap_or(p.len());
            let rest = &p[start..];
            return Ok(if rest.is_empty() { at } else { at.join(rest) });
        }
        let base = match from.ok_or(Errno::ENOENT)? {
            WalkFrom::Cwd(place) => {
                let cwd = &place.path[..];
                // A removed one has no name in it any more. What goes up from
                // one whose file system does not keep it goes by its path.
                if place.removed
                    && p.split(|&b| b == b'/')
                        .find(|name| !name.is_empty() && *name != b".")
                        .is_some_and(|name| name != b"..")
                {
                    return Err(Errno::ENOENT);
                }
                if place.task.as_ref().is_some_and(crate::proc::Held::gone) {
                    walk_gone_or(place.task.as_ref(), cwd, &p, cwd == root, named)?;
                }
                if let Some(out) = &place.left {
                    if let OutWalk::Leaves(p) = walk_out(&*self.machine_fs(), root, cwd, &p, false)?
                    {
                        return self.joined_from(root, None, p);
                    }
                    // Below a root that left the same mount, `d_path` reaches
                    // the root first and names the file from it.
                    let from_root = root_left
                        .as_ref()
                        .is_some_and(|left| left.point == out.point)
                        && below(cwd, root).is_some();
                    if !from_root {
                        crate::page_cache::walking_from_out(Some(crate::page_cache::OutStart {
                            from: cwd.to_vec(),
                            point: out.point.clone(),
                            root: out.root.clone(),
                        }));
                    }
                }
                self.cwd_start(*place)
            }
            WalkFrom::Descriptor(d) => {
                // A directory of a task that is gone is one still, though its
                // `getattr` may fail (`fd`'s, `ENOENT`).
                if !proc_task_gone(&d) && d.file.stat()?.mode & 0o170000 != 0o040000 {
                    return Err(Errno::ENOTDIR);
                }
                if proc_task_gone(&d) {
                    let at = d.shown.as_deref().unwrap_or(&d.path);
                    let task = d
                        .file
                        .as_any()
                        .and_then(|any| any.downcast_ref::<crate::proc::OwnDirectory>())
                        .and_then(crate::proc::OwnDirectory::task);
                    // Below its process's by its path in `/proc`, whatever mount
                    // it was opened through.
                    walk_gone_or(task, &d.path, &p, at == root, named)?;
                }
                if !shows_its_devpts(self, &d) {
                    return Err(Errno::ENOENT);
                }
                let left = d.file.left_mount();
                // One opened through a mount of a generated directory goes on
                // from where that mount shows it, through the mount again.
                let base = walk_base(&d);
                if let Some((point, mount_root)) = left {
                    if let OutWalk::Leaves(p) =
                        walk_out(&*self.machine_fs(), root, &base, &p, false)?
                    {
                        return self.joined_from(root, None, p);
                    }
                    crate::page_cache::walking_from_out(Some(crate::page_cache::OutStart {
                        from: base.clone(),
                        point,
                        root: mount_root,
                    }));
                }
                walk_start_of(&self.fs(), &d, base)
            }
        };
        if base.is_removed() {
            return self.from_removed(base, &p).map(|(at, _)| at);
        }
        Ok(base.join(&p))
    }
    /// The path `p` from the removed directory `at`, which has no name in it: that
    /// directory itself, or from the one it was in, by the length of the path of
    /// which that is.
    fn from_removed(&self, mut at: Route, p: &[u8]) -> Result<(Route, usize), Errno> {
        let (fs, root) = (self.fs(), self.root_place());
        let mut rest = p;
        while at.is_removed() {
            let name = rest.iter().position(|&b| b != b'/').unwrap_or(rest.len());
            rest = &rest[name..];
            let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
            match &rest[..end] {
                b"" => break,
                b"." => {}
                b".." if at == root => {}
                b".." => at = fs.up(&at).ok_or(Errno::ENOENT)?,
                _ => return Err(Errno::ENOENT),
            }
            rest = &rest[end..];
        }
        let name = rest.iter().position(|&b| b != b'/').unwrap_or(rest.len());
        let rest = &rest[name..];
        let length = at.len();
        Ok((if rest.is_empty() { at } else { at.join(rest) }, length))
    }
    /// Where the working directory of one moment is: below what covers it since
    /// on the mount it is on.
    fn cwd_start(&self, cwd: Cwd) -> Route {
        let held = || self.fs_holds().home.as_ref().map(|home| home.key());
        let fs = self.fs();
        if cwd.removed
            && let Some(at) = removed_at(&fs, cwd.on, &cwd.path, held)
        {
            return at;
        }
        let below = cwd.on.and_then(|on| covered(&fs, on, &cwd.path, held));
        below.unwrap_or_else(|| Route::from_root(cwd.path))
    }
    /// The file a core dump goes to: `core` in the working directory, made
    /// afresh with mode 0600 less the umask, as Linux's `do_coredump` removes
    /// an old one and opens it with `O_CREAT | O_EXCL | O_NOFOLLOW`, each
    /// with the permissions of `creds`, whose filesystem IDs then own it.
    pub(crate) fn create_core(
        &self,
        creds: &crate::credentials::Credentials,
    ) -> Result<Arc<dyn paludarium_host::FileHandle>, Errno> {
        const AT_FDCWD: u64 = -100i64 as u64;
        const FLAGS: u32 = 0o1 | 0o100 | 0o200 | 0o400000;
        let path = self.path(AT_FDCWD, b"core".to_vec())?;
        if crate::permissions::delete(self, creds, AT_FDCWD, b"core", false).is_ok() {
            let _ = self.fs().unlink(&path, false);
        }
        crate::permissions::open(self, creds, AT_FDCWD, b"core", FLAGS, None, None)?;
        let new = creds.makes(0o600 & !self.umask());
        self.fs().open_as(&path, FLAGS, new)
    }
    /// Whether another thread shares the working directory and umask
    /// (`CLONE_FS`), as Linux's `fs_struct` counts its users: one that reads
    /// them from outside ([`FilesView`]) is not one.
    pub(crate) fn shares_fs(&self) -> bool {
        Arc::strong_count(&self.sharers) > 1
    }
    /// Whether the root is not the mount namespace's, as Linux's
    /// `current_chrooted` finds it.
    pub(crate) fn chrooted(&self) -> bool {
        let root = {
            let fs = self.fs_struct();
            if fs.left.root.is_some() {
                return true;
            }
            fs.root.clone()
        };
        // Failfs's root is a `Root` of `/` ([`Self::enter_failfs_root`]), as is
        // one found from a start there, which is the namespace's unless
        // something is mounted on it.
        root.is_some_and(|root| {
            let place = Walks::of(&*root.fs).root_place();
            !(place == b"/" && place.keeps_start())
                || Walks::new(self.machine_fs()).into_cover(&place).is_some()
        })
    }
    /// Entering a mount namespace: the working directory is its root, as
    /// Linux's `mntns_install` sets it.
    pub(crate) fn enter_root(&self) {
        let _setting = self.caches.setting_path();
        let _entering = self.entering();
        self.put_root(None);
        self.starts_changed();
        self.fs_struct().failfs.root = false;
        self.put_root_pin(None);
        self.fs_struct().left.root = None;
        self.change_directory(Route::from_root("/"));
        self.set_cwd_task(None);
        self.set_root_task(None);
    }
    /// This task's own copy of the descriptor table, as `unshare_fd` gives
    /// one (for `unshare(CLONE_FILES)`, `CLOSE_RANGE_UNSHARE` and exec): of a
    /// table no other task shares, the same table, with its record locks, as
    /// Linux copies only a shared one. With `share_fs` the working directory
    /// stays shared. A copy has room as [`Self::copy_slots`] gives it, less
    /// the numbers `range` closes, and is `EMFILE` when `fs.nr_open`
    /// no longer lets a table hold the numbers in use.
    pub(crate) fn unshared(
        &self,
        share_fs: bool,
        range: Option<&CloseRange>,
    ) -> Result<Self, Errno> {
        if Arc::strong_count(&self.fds) == 1 {
            let mut copy = self.cloned(Some(self.slots.load(Ordering::SeqCst)), share_fs);
            copy.table = Arc::clone(&self.table);
            return Ok(copy);
        }
        let slots = self.copy_slots(range)?;
        Ok(self.cloned(Some(slots), share_fs))
    }
    /// The table and file-system state of a new task: these, with
    /// `share_files` and `share_fs`, or copies, as `clone` gives them
    /// (`EMFILE` as [`Self::unshared`] gives it).
    pub(crate) fn for_clone(&self, share_files: bool, share_fs: bool) -> Result<Self, Errno> {
        let slots = if share_files {
            None
        } else {
            Some(self.copy_slots(None)?)
        };
        Ok(self.cloned(slots, share_fs))
    }
    /// A copy of this with a descriptor table of its own with room for
    /// `slots` numbers, or this table for none, and with `share_fs` the same
    /// file-system state.
    fn cloned(&self, slots: Option<u32>, share_fs: bool) -> Self {
        let mut child = self.clone();
        if let Some(slots) = slots {
            child.slots = Arc::new(AtomicU32::new(slots));
            child.table = Arc::new(Table::new());
            child.fds = Arc::new(Mutex::new(
                self.fds
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ));
            child.reserved = Arc::default();
        }
        if !share_fs {
            let _setting = self.caches.setting_path();
            let _entering = self.entering();
            child.entering = Arc::default();
            child.fs_struct = Arc::new(Mutex::new({
                let fs = self.fs_struct();
                FsStruct {
                    cwd: fs.cwd.clone(),
                    removed: fs.removed.clone(),
                    failfs: fs.failfs,
                    cwd_task: fs.cwd_task.clone(),
                    root_task: fs.root_task.clone(),
                    root: fs.root.clone(),
                    left: fs.left.clone(),
                    on: fs.on,
                }
            }));
            child.fs_holds = Arc::new(Mutex::new({
                let holds = self.fs_holds();
                FsHolds {
                    home: holds.home.as_ref().map(crate::page_cache::Hold::copy),
                    root_pin: holds.root_pin.clone(),
                }
            }));
            child.umask = Arc::new(AtomicU32::new(self.umask.load(Ordering::SeqCst)));
            child.sharers = Arc::default();
            child.space = Arc::new(Mutex::new(
                self.space
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ));
            self.caches.add_fs_struct(child.view());
        }
        child
    }
}
/// The number of a descriptor table, which no other table has had.
#[derive(Debug)]
pub(crate) struct Table(u64);
/// The process whose descriptor a `/proc` file shows, this one or another
/// (Linux's task of the `fd` or `fdinfo` entry): a path the descriptor
/// holds is found in the file system its root sees.
pub(crate) struct Holder {
    fs: Arc<dyn FileSystem>,
}
impl Holder {
    /// This process.
    pub(crate) fn of(c: &Context<'_>) -> Self {
        Self {
            fs: Arc::clone(c.files.fs().whole()),
        }
    }
    /// The device of the file `d` holds ([`descriptor_device`]).
    pub(crate) fn device(&self, d: &Descriptor) -> u64 {
        descriptor_device_in(&*self.fs, d)
    }
}
impl Table {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}
/// How much room a descriptor table has, as Linux sizes one: room for
/// [`Self::FIRST`] numbers at first; past them, for the least power of two
/// that holds the numbers wanted, but never for more than `fs.nr_open`, cut
/// back to a multiple of [`Self::FIRST`] there, nor for more than fit
/// `INT_MAX` bytes of 8-byte pointers. A number past what may be had is
/// `EMFILE`.
struct Slots;
impl Slots {
    /// A table's room at first (`NR_OPEN_DEFAULT`, `BITS_PER_LONG`), and
    /// the step a table's room keeps to.
    const FIRST: u32 = 64;
    /// The room of a table that must hold `wanted` numbers, with
    /// `fs.nr_open` at `nr_open`.
    fn holding(wanted: u32, nr_open: u32) -> Result<u32, Errno> {
        let mut slots = wanted.checked_next_power_of_two().ok_or(Errno::EMFILE)?;
        if slots > nr_open {
            slots = nr_open - nr_open % Self::FIRST;
            if slots < wanted {
                return Err(Errno::EMFILE);
            }
        }
        if slots > i32::MAX as u32 / 8 {
            return Err(Errno::EMFILE);
        }
        Ok(slots)
    }
}
/// The lowest number from `min` with no descriptor or reservation, which
/// must be below the RLIMIT_NOFILE soft limit `limit` (EMFILE), as in Linux's
/// alloc_fd.
fn lowest_free(
    fds: &BTreeMap<u32, Descriptor>,
    reserved: &BTreeSet<u32>,
    min: u32,
    limit: u64,
) -> Result<u32, Errno> {
    let mut n = min;
    while fds.contains_key(&n) || reserved.contains(&n) {
        n = n.checked_add(1).ok_or(Errno::EMFILE)?;
    }
    if u64::from(n) < limit {
        Ok(n)
    } else {
        Err(Errno::EMFILE)
    }
}
/// Opens the path at guest address `name` as Linux's `file_open_name` does
/// for a call that keeps no descriptor (`swapon`, `swapoff`): with the
/// checks of an open, after which the file is closed again.
pub(crate) fn open_name(
    c: &mut Context<'_>,
    name: u64,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let raw = path(c, name)?;
    let fd = open_at(c, (-100i32) as u64, raw, u64::from(flags), 0, 0)?;
    let closed = c
        .files
        .fds
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&(fd as u32))
        .ok_or(Errno::EBADF)?;
    crate::record_locks::closed(c, &closed);
    crate::mqueue::closed(c, &closed);
    crate::dnotify::closed(c, &closed);
    Ok(closed.file)
}
/// The status of what the path at guest address `name` names, its links
/// followed, as Linux's `kern_path` with `LOOKUP_FOLLOW` finds it.
pub(crate) fn named_at(c: &Context<'_>, name: u64) -> Result<FileStat, Errno> {
    let raw = path(c, name)?;
    let p = c.files.path((-100i32) as u64, raw)?;
    Ok(named(c, &p, true)?.0)
}
/// `p` with one slash where it has more in a row, as Linux's walk
/// (`link_path_walk`) passes over them alike: the names the kernel makes in
/// `/proc` and `/dev` are found by their paths here.
pub(crate) fn single_slashes(mut p: Vec<u8>) -> Vec<u8> {
    p.dedup_by(|next, before| *next == b'/' && *before == b'/');
    p
}
/// The path at `addr`, with a link in `/proc/self/fd` (or `/proc/self/cwd`,
/// `/proc/self/exe`, `/dev/fd`) before its last component taken to where it
/// leads ([`through_magic_links`]).
pub(crate) fn path(c: &Context<'_>, addr: u64) -> Result<Vec<u8>, Errno> {
    path_read(c, string(c, addr)?)
}
/// [`path`] of `p`, which was read before.
fn path_read(c: &Context<'_>, p: Vec<u8>) -> Result<Vec<u8>, Errno> {
    let p = single_slashes(p);
    no_generated_link_followed(c, AT_FDCWD, &p, false)?;
    // As the text it is: from the root where it is absolute.
    through_magic_links(c, Route::from_root(p)).map(Route::into_shown)
}
/// [`path`] for a call that changes mounts, of `raw` from `dir`, its last
/// link followed with `follow`: where it leads when a link of `/proc` on
/// the way jumps to a file ([`mount_walk::led`]), which names the mount
/// that file is on.
pub(crate) fn mount_name(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
) -> Result<Vec<u8>, Errno> {
    mount_name_in(c, dir, raw, (follow, false)).map_err(|e| e.errno(c))
}
/// [`mount_name`], of a directory alone where `directory` says so
/// (`LOOKUP_DIRECTORY`), as far as a link of `/proc` leads there.
fn mount_name_in(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    (follow, directory): (bool, bool),
) -> Result<Vec<u8>, mount_walk::Unled> {
    let raw = single_slashes(raw);
    let Some(led) = mount_walk::led(c, dir, &raw, (follow, directory))? else {
        return Ok(path_read(c, raw)?);
    };
    // The walk went on from where the link led, and searched the rest.
    Ok(c.files.named_led(led))
}
/// [`mount_name`] for a call that takes the mount whose root `raw` is, which
/// a removed program is not ([`names_removed`]).
pub(crate) fn mounted_name(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
) -> Result<Vec<u8>, Errno> {
    mount_name(c, dir, raw.clone(), follow).map_err(|e| {
        if mount_walk::to_removed(c, dir, &single_slashes(raw), follow) {
            Errno::EINVAL
        } else {
            e
        }
    })
}
/// Whether the path at `ptr` from `dir`, its links followed, leads by a link
/// of `/proc` to a file that is no directory, in whichever mount namespace.
pub(crate) fn leads_to_file(c: &Context<'_>, dir: u64, ptr: u64) -> bool {
    let refused = |raw| mount_walk::led(c, dir, &single_slashes(raw), (true, true)).err();
    matches!(
        string(c, ptr).ok().and_then(refused),
        Some(mount_walk::Unled::Fails(Errno::ENOTDIR))
    )
}
/// Whether the path at `ptr` from `dir` leads, by a process's `exe` link, to
/// a program that is removed, which [`mount_name`] refuses with `ENOENT`, as
/// a mount there or a bind of it is refused. A call that looks for a mount's
/// root finds a file there that is none (`EINVAL`).
pub(crate) fn names_removed(c: &Context<'_>, dir: u64, ptr: u64, follow: bool) -> bool {
    string(c, ptr).is_ok_and(|raw| mount_walk::to_removed(c, dir, &single_slashes(raw), follow))
}
/// Whether [`names_removed`] is of a directory, which a descriptor holds on a
/// mount that was unmounted.
pub(crate) fn names_left(c: &Context<'_>, dir: u64, ptr: u64, follow: bool) -> bool {
    string(c, ptr).is_ok_and(|raw| mount_walk::to_left(c, dir, &single_slashes(raw), follow))
}
/// [`mount_name`] of the path at `ptr`, its last link followed.
fn mount_name_at(c: &Context<'_>, ptr: u64) -> Result<Vec<u8>, Errno> {
    mount_name(c, AT_FDCWD, string(c, ptr)?, true)
}
/// [`path`] for a call that makes or removes the last name (or, for
/// `rename`, takes it away): only the magic links before it are jumped
/// through. A trailing slash does not make the last name one to go on
/// from, as Linux's walk to the parent leaves it to the call's own lookup,
/// which finds the link itself there (`EEXIST`, `EISDIR`, `ENOTDIR`).
fn name_path(c: &Context<'_>, addr: u64) -> Result<Vec<u8>, Errno> {
    through_to_name(c, string(c, addr)?)
}
/// [`name_path`] of the path `p`.
fn through_to_name(c: &Context<'_>, p: Vec<u8>) -> Result<Vec<u8>, Errno> {
    let p = single_slashes(p);
    no_generated_link_followed(c, AT_FDCWD, &p, false)?;
    through_to_name_by(c, p, through_magic_links)
}
/// `p` with the links before its last name followed as `follow` follows them.
fn through_to_name_by(
    c: &Context<'_>,
    p: Vec<u8>,
    follow: fn(&Context<'_>, Route) -> Result<Route, Errno>,
) -> Result<Vec<u8>, Errno> {
    let end = p
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(p.len(), |at| at + 1);
    let through = follow(c, Route::from_root(&p[..end]))?.into_shown();
    let landed = c.files.jumped(&through);
    // A link of `/dev` on the way (`/dev/fd/3`) is followed too, so the
    // name is one of the directory it leads to (`/proc/self/fd`); under a
    // root of its own, `/dev` is whatever that root holds.
    let mut through = if c.files.root() == b"/" {
        crate::devices::through_link(&through).unwrap_or(through)
    } else {
        through
    };
    through.extend_from_slice(&p[end..]);
    // The walk goes on from where a magic link led, as [`path`]'s does.
    c.files.jumps.borrow_mut().push((through.clone(), landed));
    Ok(through)
}
/// [`path`], or [`name_path`] for an open that may make the file
/// (`O_CREAT`, which `O_PATH` drops).
fn open_path_at(c: &Context<'_>, addr: u64, flags: u64, reserve: bool) -> Result<Vec<u8>, Errno> {
    const O_CREAT: u64 = 0o100;
    let p = string(c, addr)?;
    let p = if flags & (O_CREAT | u64::from(O_PATH)) == O_CREAT {
        through_to_name(c, p)
    } else {
        path_read(c, p)
    };
    none_free_first(c, reserve, p)
}
/// Path `p` with each magic link it goes through, a link in a process's
/// `fd` directory, its `cwd` or `exe`, which Linux's walk (`nd_jump_link`)
/// does not read but jumps to the file of, replaced by that file's path: a
/// directory a descriptor holds by the path that names it now (it may have
/// been renamed), a removed one is ENOENT, and a file that is not a
/// directory ENOTDIR. A link the path ends in is left to the call, which
/// may not follow it.
fn through_magic_links(c: &Context<'_>, p: Route) -> Result<Route, Errno> {
    // Under a root of its own, `/proc` and `/dev` are whatever the root
    // holds: no proc filesystem is mounted there.
    if p.first() == Some(&b'/') && c.files.root() != b"/" {
        // No link led to it, whatever another path of the call is.
        c.files.jumps.borrow_mut().push((p.to_vec(), None));
        return Ok(p);
    }
    through_links_of(c, p)
}
/// [`through_magic_links`] of `p`, a path from the machine's root.
fn through_links_of(c: &Context<'_>, mut p: Route) -> Result<Route, Errno> {
    // How much of `p` the last link led to.
    let mut landed = None;
    // The links followed on the way, as Linux counts each one.
    let mut links = 0;
    let done = |p: Route, landed: Option<usize>, links: usize| {
        c.files.jumps_to(&p, landed);
        c.files.used_links(&p, links);
        Ok(p)
    };
    for _ in 0..40 {
        if !p.starts_with(b"/proc/") && !p.starts_with(b"/dev/") {
            return done(p, landed, links);
        }
        let jump = (1..p.len()).filter(|&i| p[i] == b'/').find_map(|i| {
            let mut followed = 1; // The magic link itself.
            let prefix = match crate::devices::through_link(&p[..i]) {
                Some(linked) => {
                    followed += 1;
                    linked
                }
                None => p[..i].to_vec(),
            };
            let prefix = match crate::devices::entry(&prefix) {
                Some(crate::devices::Entry::Link(target)) => {
                    followed += 1;
                    target.to_vec()
                }
                _ => prefix,
            };
            if prefix.starts_with(b"/proc/self/") || prefix.starts_with(b"/proc/thread-self/") {
                followed += 1;
            }
            magic_link_directory(c, &prefix).map(|target| (target, i, followed))
        });
        let Some((target, at, followed)) = jump else {
            return done(p, landed, links);
        };
        links += followed;
        if links > 40 {
            return Err(Errno(40)); // ELOOP
        }
        // The rest goes on from the directory itself: the root's own `/`
        // is the separator, so no `//` hides the names after it.
        let next = target?;
        if next.is_removed() {
            let (on, length) = c.files.from_removed(next, &p[at..])?;
            (p, landed) = (on, Some(length));
            continue;
        }
        landed = Some(next.len());
        let rest = if next.ends_with(b"/") {
            &p[at + 1..]
        } else {
            &p[at..]
        };
        p = next.followed_by(rest);
    }
    Err(Errno(40)) // ELOOP
}
/// `ELOOP` for a walk of `raw` from `dir` that follows a link the kernel
/// makes (`/proc/self`, `/dev/fd`, a process's magic links) on a
/// `nosymfollow` mount: one on the way, and the last one with `follow` or a
/// trailing slash, as Linux's `pick_link` refuses a link by its own mount.
/// A symbolic link elsewhere that leads there is followed first, as the
/// walk follows it; what the walk fails at is left for the call to find.
fn no_generated_link_followed(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    follow: bool,
) -> Result<(), Errno> {
    const LINK: u32 = 0o120000;
    if !c.files.generated_nosymfollow() {
        return Ok(());
    }
    let namespaced = c.files.namespaced();
    let Ok(p) = c.files.named(dir, raw.to_vec()) else {
        return Ok(());
    };
    let follow = follow || raw.last() == Some(&b'/');
    let root = c.files.root_place();
    // Where each name ends.
    let ends: Vec<usize> = (1..=p.len())
        .filter(|&i| p[i - 1] != b'/' && (i == p.len() || p[i] == b'/'))
        .collect();
    let view = crate::proc_mounts::current();
    let refused = ends.iter().enumerate().any(|(n, &end)| {
        if n + 1 == ends.len() && !follow {
            return false;
        }
        // The file a walk reached there, where a symbolic link on the way
        // into `/proc` or `/dev` led ([`into_generated`]).
        let named = p.prefix(end);
        let reached = into_generated(&c.files.fs(), &named, true).unwrap_or(named);
        let at = generated_mount_at(&namespaced, &root, &reached);
        let Some(at) = at.filter(|at| at.flags & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0)
        else {
            return false;
        };
        crate::proc_mounts::enter(crate::proc_mounts::View::of(at.instance, at.kept.as_ref()));
        let link = generated_stat(c, &Route::from_root(&at.file[..]), false)
            .ok()
            .flatten()
            .is_some_and(|(stat, ..)| stat.mode & 0o170000 == LINK);
        crate::proc_mounts::restore(view.clone());
        link
    });
    if refused {
        return Err(Errno(40)); // ELOOP
    }
    Ok(())
}
/// [`no_generated_link_followed`] again for a way that goes up from a link of a
/// `/proc` mounted at another place, once [`named_from`] has found where to: on
/// from there it may come to a link that a mount refuses.
fn no_led_link_followed(c: &Context<'_>, dir: u64, raw: &[u8], follow: bool) -> Result<(), Errno> {
    if c.files.led.borrow().is_empty() {
        return Ok(());
    }
    no_generated_link_followed(c, dir, raw, follow)
}
/// Where the names of `p` end that come before the last and that its walk looks
/// up, and where the directory ends that it starts in.
fn names_from_start(p: &Route) -> impl DoubleEndedIterator<Item = usize> + '_ {
    let start = p.parted().0.len();
    (start..p.len()).filter(|&i| p[i] == b'/')
}
/// The mount a walk of `p` finds a file the kernel makes on, and the file:
/// below the kernel's own `/proc` and `/dev`, which show none of their
/// names to a walk, the names after the last place it found.
fn generated_mount_at(
    namespaced: &paludarium_vfs::NamespacedFs,
    root: &Route,
    p: &Route,
) -> Option<paludarium_vfs::GeneratedAt> {
    if let Some(at) = namespaced.generated_mount_in(root, p, true) {
        return Some(at);
    }
    let (at, rest) = names_from_start(p).rev().find_map(|i| {
        let at = namespaced.generated_mount_in(root, &p.prefix(i), true)?;
        Some((at, &p[i..]))
    })?;
    let dots = rest
        .split(|&b| b == b'/')
        .any(|name| name == b"." || name == b"..");
    (!dots).then(|| paludarium_vfs::GeneratedAt {
        file: [&at.file[..], rest].concat(),
        ..at
    })
}
/// The path a walk from the directory of `d` goes on from. One opened through
/// a mount of a generated directory goes on from where that mount shows it,
/// through the mount again.
fn walk_base(d: &Descriptor) -> Vec<u8> {
    (d.shown.clone())
        .or_else(|| d.file.guest_path_hint())
        .unwrap_or_else(|| d.path.clone())
}
/// Where the directory of `d` is for a walk from it: at `base`
/// ([`walk_base`]), below what covers it since on the mount it was opened on.
fn walk_start_of<F: OfFiles>(fs: &Walks<F>, d: &Descriptor, base: Vec<u8>) -> Route {
    let held = || Some((d.file.mount_device()?, d.file.stat().ok()?.inode));
    let on = opened_on(d);
    if let Some(at) = removed_place(fs, d) {
        return at;
    }
    let below = on.and_then(|on| covered(fs, on, &base, held));
    below.unwrap_or_else(|| Route::from_root(base))
}
/// The place of the file of `d` at the path it was opened by: below what covers
/// that since on its mount.
fn descriptor_at(files: &Files, d: &Descriptor) -> Route {
    let held = || Some((d.file.mount_device()?, d.file.stat().ok()?.inode));
    let below = opened_on(d).and_then(|on| covered_file(&files.fs(), on, &d.path, held));
    below.unwrap_or_else(|| Route::from_root(&d.path[..]))
}
/// The removed directory that was at `path` on the mount of unique ID `on`, which
/// `held` names by its device and its inode, as the start of a walk: none where its
/// file system does not keep it.
fn removed_at<F: OfFiles>(
    fs: &Walks<F>,
    on: Option<u64>,
    path: &[u8],
    held: impl FnOnce() -> Option<(u64, u64)>,
) -> Option<Route> {
    let held = held()?;
    let at = fs.removed(on?, path, held.1)?;
    leads_to(fs, &at, held).then_some(at)
}
/// The removed working directory (`cwd`) or root of `files`, a process's, at `path`
/// on the mount of unique ID `on`: none for one that is not removed.
fn removed_of<F: OfFiles>(
    fs: &Walks<F>,
    files: &FilesView,
    cwd: bool,
    (on, path): (u64, &[u8]),
) -> Option<Route> {
    let held = || match cwd {
        true => files.cwd_held().filter(|_| files.cwd_removed()),
        false => files.removed_root(),
    };
    removed_at(fs, Some(on), path, held)
}
/// [`removed_at`] of the directory of `d`, once it is removed.
fn removed_place<F: OfFiles>(fs: &Walks<F>, d: &Descriptor) -> Option<Route> {
    let held = || Some((d.file.mount_device()?, d.file.stat().ok()?.inode));
    removed_at(fs, opened_on(d), &walk_base(d), held).filter(|_| unlinked(d))
}
/// Whether the name that the file of `d` was opened by was taken away.
fn unlinked(d: &Descriptor) -> bool {
    let place = d.file.mount_place();
    let dentry = place.and_then(|place| place.downcast::<crate::page_cache::Dentry>().ok());
    dentry.is_some_and(|dentry| dentry.unlinked())
}
/// The unique ID of the mount that the file of `d` was opened on, which it is on
/// wherever that mount is now.
fn opened_on(d: &Descriptor) -> Option<u64> {
    let place = d.file.mount_place()?;
    let dentry = place.downcast_ref::<crate::page_cache::Dentry>()?;
    Some(dentry.mount.unique())
}
/// The directory at the resolved path `path` on the mount of unique ID `on`, which
/// another mount covers since, as the start of a walk, where the file `held` names
/// is there: its device and its inode. None where no mount covers it, and where
/// another file has the path by now.
fn covered<F: OfFiles>(
    fs: &Walks<F>,
    on: u64,
    path: &[u8],
    held: impl FnOnce() -> Option<(u64, u64)>,
) -> Option<Route> {
    let place = fs.covered(on, &paludarium_vfs::normalize_path(path).ok()?)?;
    leads_to(fs, &place, held()?).then_some(place)
}
/// [`covered`] of a file as a name in the directory that holds it, where that is
/// covered too: whoever watches that directory hears of the file.
fn covered_file<F: OfFiles>(
    fs: &Walks<F>,
    on: u64,
    path: &[u8],
    held: impl FnOnce() -> Option<(u64, u64)>,
) -> Option<Route> {
    let path = &paludarium_vfs::normalize_path(path).ok()?;
    let own = fs.covered(on, path)?;
    let held = held()?;
    let end = path.iter().rposition(|&b| b == b'/')?;
    let holder = fs.covered(on, &path[..end.max(1)]);
    let named = holder.map(|holder| holder.join(&path[end + 1..]));
    let places = named.into_iter().chain([own]);
    places.into_iter().find(|place| leads_to(fs, place, held))
}
/// Whether the file at `place`, no link followed, is the one of `held`.
fn leads_to<F: OfFiles>(fs: &Walks<F>, place: &Route, held: (u64, u64)) -> bool {
    let found = fs.metadata_on(place, false);
    found.is_ok_and(|(stat, device)| (device, stat.inode) == held)
}
/// The path a walk that follows a link in `/proc` to `target` goes on
/// at: none for failfs's root, which refuses the jump (`EOPNOTSUPP`, its
/// `d_weak_revalidate`).
fn jumped_to(target: Vec<u8>) -> Result<Route, Errno> {
    if target == FAILFS_NAME {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(Route::from_root(target))
}
/// Where the `cwd`, `root` or `exe` link of this process's own leads, whose text
/// is `target`: the working directory and the root on their mounts, whatever
/// covers them since.
fn own_led(c: &Context<'_>, entry: crate::proc::OwnEntry, target: Vec<u8>) -> Result<Route, Errno> {
    let led = jumped_to(target)?;
    let place = match entry {
        // One that was removed too, by its path.
        crate::proc::OwnEntry::Cwd => c.files.cwd_start(c.files.current_cwd()),
        crate::proc::OwnEntry::Root => c.files.root_place(),
        _ => return Ok(led),
    };
    // Another thread may have changed either since its text was read.
    Ok(if place == led.shown() { place } else { led })
}
/// Whether `path` is a link of a process that leads to a file of whatever
/// file system by no descriptor: `cwd`, `root` or one of `map_files`.
fn leads_elsewhere(c: &Context<'_>, path: &[u8]) -> bool {
    use crate::proc::{OwnEntry, TaskEntry};
    match own_entry(c, path) {
        Some(entry) => matches!(entry, OwnEntry::Cwd | OwnEntry::Root),
        None => task_path(c, path).is_some_and(|path| {
            matches!(
                path.entry,
                TaskEntry::Cwd | TaskEntry::Root | TaskEntry::MappedFile(..)
            )
        }),
    }
}
/// The directory magic link `path` leads to, for [`through_magic_links`],
/// or `None` when `path` is not one.
fn magic_link_directory(c: &Context<'_>, path: &[u8]) -> Option<Result<Route, Errno>> {
    const ENOTDIR: Errno = Errno::ENOTDIR;
    match own_entry(c, path) {
        Some(crate::proc::OwnEntry::Descriptor(n)) => {
            Some(own_followed(c, n).and_then(|d| descriptor_directory(c, &d)))
        }
        Some(
            entry @ (crate::proc::OwnEntry::Cwd
            | crate::proc::OwnEntry::Root
            | crate::proc::OwnEntry::Exe),
        ) => {
            let target = own_link(c, entry)?;
            Some(if entry == crate::proc::OwnEntry::Exe {
                Err(ENOTDIR)
            } else {
                own_led(c, entry, target)
            })
        }
        _ => {
            let task_path = task_path(c, path)?;
            match task_path.entry {
                // Another task's descriptor, for a reader that may look at
                // it, as Linux's `proc_fd_link` jumps to its file.
                crate::proc::TaskEntry::Descriptor(n) => Some((|| {
                    let task = tasks::find(c, &task_path)?;
                    tasks::check(c, &task, task_path.entry)?;
                    let d = tasks::descriptor(&task, n).ok_or(Errno::ENOENT)?;
                    descriptor_directory(c, &d)
                })()),
                crate::proc::TaskEntry::Exe
                | crate::proc::TaskEntry::Cwd
                | crate::proc::TaskEntry::Root => Some((|| {
                    let task = tasks::find(c, &task_path)?;
                    tasks::check(c, &task, task_path.entry)?;
                    let target = tasks::link(&task, task_path.entry).ok_or(Errno::ENOENT)??;
                    if task_path.entry == crate::proc::TaskEntry::Exe {
                        return Err(ENOTDIR);
                    }
                    jumped_to(target).map(|led| tasks::place(c, &task, task_path.entry, led))
                })()),
                _ => None,
            }
        }
    }
}
/// Where the mount that `d` keeps shows its file now, for a file that the kernel
/// makes and that was opened through another mount than its own, or is of a
/// devpts `mount` or `fsopen` made: the mount may have a place since the open, or
/// another (`move_mount`), or be unmounted. Read from the mount each time; none for
/// any other file, and while the caller's namespace has no such mount,
/// where [`Descriptor::shown`] stays what the open noted.
fn shown_by_kept(
    d: &Descriptor,
    there: impl FnOnce() -> Option<Arc<paludarium_vfs::NamespacedFs>>,
) -> Option<Vec<u8>> {
    if d.shown.is_none() {
        crate::devices::pts_made(&d.path)?;
    }
    let on = d.keeps.as_ref()?.unique();
    let root = there()?.generated_root_on(on)?;
    let below = crate::permissions::trimmed(&d.path).strip_prefix(&root.file[..])?;
    match below {
        [] => Some(root.place),
        [b'/', ..] if root.place == b"/" => Some(below.to_vec()),
        [b'/', ..] => Some([&root.place[..], below].concat()),
        _ => None,
    }
}
/// The directory descriptor `d` holds, which a path going on through its
/// link goes on in: by the path that names it now, `ENOENT` once it is
/// removed, and `ENOTDIR` for a file that is not a directory.
fn descriptor_directory(c: &Context<'_>, d: &Descriptor) -> Result<Route, Errno> {
    let stat = d.file.stat()?;
    if stat.mode & 0o170000 != 0o040000 || d.file.as_any().is_some_and(|v| v.is::<LinkPath>()) {
        return Err(Errno::ENOTDIR);
    }
    // One that another mount than the kernel's own shows goes on at that mount, as
    // the kernel's own may be elsewhere by now.
    // One of a devpts `mount` or `fsopen` made goes on where an `openat` from it does
    // ([`walk_base`]): at the place its mount shows it, which finds its
    // files on that mount again.
    // The place is the one its mount shows now, for another task's
    // descriptor too; one whose mount the caller's namespace does not show
    // goes on by the kernel's own name, with no place.
    if crate::devices::pts_made(&d.path).is_some() {
        let mut now = d.clone();
        if let Some(shown) = shown_by_kept(d, || Some(c.files.namespaced())) {
            now.shown = Some(shown);
        }
        if shows_its_devpts(c.files, &now) {
            return Ok(Route::from_root(walk_base(&now)));
        }
    } else if let Some(shown) = shown_by_kept(d, || Some(c.files.namespaced())) {
        return Ok(Route::from_root(shown));
    }
    let path = Route::from_root(d.file.guest_path_hint().unwrap_or_else(|| d.path.clone()));
    if let Some(removed) = removed_place(&c.files.fs(), d) {
        return Ok(removed);
    }
    // Below what covers it since, as a walk from the descriptor itself.
    let held = || Some((d.file.mount_device()?, stat.inode));
    if let Some(below) = opened_on(d).and_then(|on| covered(&c.files.fs(), on, &path, held)) {
        return Ok(below);
    }
    // The path still names the directory, or it was removed.
    let named = generated(&path)
        || c.files
            .fs()
            .metadata(&path, true)
            .is_ok_and(|now| now.inode == stat.inode);
    if named { Ok(path) } else { Err(Errno::ENOENT) }
}
thread_local! {
    static NAMES: std::cell::RefCell<Vec<(u64, Vec<u8>)>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}
/// Runs `f`, in which the strings at the addresses `names` has are those
/// read before: an io_uring request reads its names as it is prepared, and
/// runs later.
pub(crate) fn with_names<T>(names: &[(u64, Vec<u8>)], f: impl FnOnce() -> T) -> T {
    struct Restore(Vec<(u64, Vec<u8>)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            NAMES.with(|read| read.replace(std::mem::take(&mut self.0)));
        }
    }
    let _restore = Restore(NAMES.with(|read| read.replace(names.to_vec())));
    f()
}
fn read_before(addr: u64) -> Option<Vec<u8>> {
    NAMES.with(|read| {
        let read = read.borrow();
        read.iter()
            .find(|(at, _)| *at == addr)
            .map(|(_, name)| name.clone())
    })
}
/// The `size` bytes at `addr` read before: a name or path read there with
/// that length holds the same bytes.
fn read_before_sized(addr: u64, size: u64) -> Option<Vec<u8>> {
    NAMES.with(|read| {
        let read = read.borrow();
        read.iter()
            .find(|(at, bytes)| *at == addr && bytes.len() as u64 == size)
            .map(|(_, bytes)| bytes.clone())
    })
}
/// The NUL-terminated string at `addr`, of at most 4096 bytes.
pub(crate) fn string(c: &Context<'_>, addr: u64) -> Result<Vec<u8>, Errno> {
    if addr == 0 {
        return Err(Errno::EFAULT);
    }
    if let Some(name) = read_before(addr) {
        return Ok(name);
    }
    let mut b = Vec::new();
    for i in 0..4096 {
        let mut v = [0];
        c.mem
            .read(GuestAddr(addr.checked_add(i).ok_or(Errno::EFAULT)?), &mut v)
            .map_err(|_| Errno::EFAULT)?;
        if v[0] == 0 {
            return Ok(b);
        }
        b.push(v[0]);
    }
    Err(Errno::ENAMETOOLONG)
}
/// `p`, a path from the machine's root, taken through the magic links
/// ([`through_links_of`]) before its first `.` or `..`. A name before a `..` is still to be looked up, so a link
/// after one is left as it is.
fn through_links_before_dots(c: &Context<'_>, p: Route) -> Result<Route, Errno> {
    let mut at = 0;
    let dot = p.split(|&b| b == b'/').find_map(|name| {
        let start = at;
        at += name.len() + 1;
        matches!(name, b"." | b"..").then_some(start)
    });
    let Some(dot) = dot.filter(|&dot| dot > 0) else {
        return through_links_of(c, p);
    };
    let through = through_links_of(c, p.prefix(dot))?;
    let landed = c.files.jumped(&through);
    let links = c.files.links_used(&through);
    let through = through.followed_by(&p[dot..]);
    c.files.jumps.borrow_mut().push((through.to_vec(), landed));
    c.files.used_links(&through, links);
    Ok(through)
}
/// `p`, a path into `/proc` or `/dev`, taken through its magic links and its
/// dots from left to right, as the walk comes to them, with how many links it
/// followed. The mounts in `/dev` are searched with `credentials` for each dot.
fn through_links_and_dots(
    c: &Context<'_>,
    credentials: &crate::credentials::Credentials,
    mut p: Route,
) -> Result<(Route, usize), Errno> {
    let mut links = 0;
    loop {
        p = through_links_before_dots(c, p)?;
        links += c.files.links_used(&p);
        let mut at = 0;
        let dot = p.split(|&b| b == b'/').find_map(|name| {
            at += name.len() + 1;
            matches!(name, b"." | b"..").then_some(at - 1)
        });
        let Some(end) = dot.filter(|_| c.files.jumped(&p).is_none()) else {
            break;
        };
        // One dot, whose directory may come to another link.
        let next = generated_dots_as(c, &p.prefix(end), Some(credentials))?;
        if next == p[..end] {
            break;
        }
        // The rest starts with the slash that parts it from the directory.
        p = match p[end..].strip_prefix(b"/") {
            Some(rest) => next.join(rest),
            None => next,
        };
    }
    // What a link led to may be `/dev`, or hold dots that go back there.
    let dotted = generated_dots_as(c, &p, Some(credentials))?;
    if dotted != p {
        p = through_links_of(c, dotted)?;
        links += c.files.links_used(&p);
    }
    Ok((p, links))
}
/// `p`, the path the relative `raw` names, taken through the magic links
/// on the way ([`through_magic_links`]) when it goes up and into `/proc` or
/// `/dev` (`../proc/self/cwd/f`), or starts there from a directory
/// (`proc/self/fd/3/f` from `/`): [`path`] only finds them in a path that
/// starts at the root, and Linux's walk jumps through them from wherever
/// it began.
fn relative_through_magic_links(c: &Context<'_>, raw: &[u8], p: Route) -> Result<Route, Errno> {
    let dotted = generated_dots(c, &p)?;
    if !dotted.starts_with(b"/proc/") && !dotted.starts_with(b"/dev/") {
        // The dots led out of `/proc` or `/dev` again, or it never came there.
        return Ok(match crate::permissions::last_is_name(raw) {
            true => dotted,
            false => p,
        });
    }
    // One that a mount of the kernel's files led to is not the text itself.
    if raw.first() == Some(&b'/') && p == *raw && c.files.root() == b"/" {
        // It was taken through its links as it was read, but for one with a dot
        // before a link.
        return Ok(past_dots(c, &p, dotted)?.unwrap_or(p));
    }
    through_links_of(c, dotted)
}
/// Where `p`, which its dots lead to `dotted` in `/proc` or `/dev`, goes on once a
/// link after them leads out: none where no link does, or there are no dots.
fn past_dots(c: &Context<'_>, p: &Route, dotted: Route) -> Result<Option<Route>, Errno> {
    if dotted == *p {
        return Ok(None);
    }
    led_past(c, &dotted)
}
/// Where the last link of `p` leads when that is past a magic link of a
/// `/proc` that a mount shows at another place (`/tmp/proc/self/fd/3/f`):
/// none for any other path.
fn last_link_past_magic(c: &Context<'_>, p: &Route) -> Result<Option<Route>, Errno> {
    if crate::proc_mounts::reached(p).is_some() {
        return Ok(None);
    }
    let Some((file, _)) = c.files.through_generated(p, true) else {
        return Ok(None);
    };
    led_past(c, &file)
}
/// Where `file`, a path of the kernel's own `/proc` or `/dev`, goes on once a
/// magic link on its way leads out of them: none where no link does.
fn led_past(c: &Context<'_>, file: &Route) -> Result<Option<Route>, Errno> {
    let through = through_links_of(c, file.clone())?;
    Ok((through != *file).then_some(through))
}
/// [`Files::parent_linked`] for a call that makes or removes the
/// last name, with a relative `raw` that goes up and into `/proc` or `/dev`
/// (`../proc/self/cwd/d`), or starts there from a directory, or a path that
/// a symbolic link leads there (`/tmp/l/self/cwd/d` with `/tmp/l` leading
/// to `/proc`), taken through the magic links before that name as
/// [`name_path`] takes an absolute one ([`through_to_name`]).
fn named_parent_through(c: &Context<'_>, dir: u64, raw: Vec<u8>) -> Result<Route, Errno> {
    let found = parent_named_through(c, dir, raw.clone());
    let found = searched_first(c, dir, &raw, found)?;
    // A relative way is asked of here alone, from where it starts.
    no_generated_link_followed(c, dir, &raw, false)?;
    Ok(found)
}
/// Whether a name of `p` may be `..`.
fn goes_up_anywhere(p: &[u8]) -> bool {
    p.windows(3).any(|names| names == b"/..")
}
/// [`Files::named`], also of a path that goes up from a link of a `/proc`
/// mounted at another place (`/tmp/proc/self/cwd/../name`): by where the walk
/// that asks for the permissions goes on ([`led_by_magic_links`]), so that the
/// call takes the very file that was checked. The rest of the call then finds
/// such a path there too ([`Files::led`]).
fn named_from(c: &Context<'_>, dir: u64, raw: &[u8]) -> Result<Route, Errno> {
    let root = c.files.root_place();
    let mut p = c.files.joined(&root, dir, raw.to_vec())?;
    // As [`Files::named`] finds a path that goes up from nowhere.
    if !goes_up_anywhere(&p) && c.files.led.borrow().is_empty() {
        return Ok(c.files.kept_in(&root, p));
    }
    let namespaced = c.files.namespaced();
    if !namespaced.shows_generated() {
        return c.files.named(dir, raw.to_vec());
    }
    for _ in 0..40 {
        p = match c.files.up_from_links(&root, p) {
            Ok(p) => match led_by_own_links(c, &p)? {
                Some(led) => {
                    c.files.led.borrow_mut().push(led);
                    p
                }
                None => return c.files.named(dir, raw.to_vec()),
            },
            Err(p) => p,
        };
        if !namespaced.goes_up_from_a_link(&root, &p) {
            continue;
        }
        // The first name on the way that a mount shows a file of the kernel's at.
        let shown = names_from_start(&p).find_map(|i| {
            let at = namespaced.generated_in(&root, &p.prefix(i), true)?;
            Some((at, i))
        });
        let (at, end) = shown.ok_or(Errno::ENOENT)?;
        if at.flags & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0
            && link_before_a_dot(c, &at, &p[end..])
        {
            return Err(Errno(40)); // ELOOP
        }
        let place = on_its_mount(&namespaced, &p.prefix(end), &at, at.place.clone());
        let (path, led) = led_by_magic_links(c, &place, &p[end..])?.ok_or(Errno::ENOENT)?;
        // After a link to `/`, the slash is the one before the next name.
        let to_root = led == 1 && path.get(1).is_some_and(|&b| b != b'/');
        let led = if to_root { 0 } else { led };
        let read = p[..p.len() - (path.len() - led)].to_vec();
        let led = path.prefix(led);
        c.files.led.borrow_mut().push((read, led));
    }
    Err(Errno(40)) // ELOOP
}
/// The start of a path and where it leads ([`Files::led`]).
type LedWay = (Vec<u8>, Route);
/// For [`named_from`], once the way led on to `p`: where the names before the first
/// `.` or `..` lead when that is past a link of the kernel's own `/proc`
/// (`/proc/self/cwd/a/..`), with those names. A way that comes to that `/proc` by a
/// `..` (`/tmp/../proc/self/cwd/a/..`) leads there first.
fn led_by_own_links(c: &Context<'_>, p: &Route) -> Result<Option<LedWay>, Errno> {
    if c.files.led.borrow().is_empty() || c.files.root() != b"/" {
        return Ok(None);
    }
    let Some((dot, end)) = first_dot(p) else {
        return Ok(None);
    };
    if !in_proc(p) {
        // What the dots cannot be told of is left for the call to find.
        return Ok((end + 1..=p.len())
            .filter(|&i| i == p.len() || p[i] == b'/')
            .find_map(|i| {
                let at = generated_dots(c, &p.prefix(i)).ok()?;
                (at != p[..i] && in_proc(&at)).then(|| (p[..i].to_vec(), at))
            }));
    }
    let before = &p[..dot];
    let read = c.files.jumps.borrow().len();
    let led = past_magic_link(c, before.to_vec());
    c.files.jumps.borrow_mut().truncate(read);
    let Some((led, _)) = led? else {
        return Ok(None);
    };
    let at = generated_mount_at(&c.files.namespaced(), &c.files.root_place(), &p.prefix(dot));
    if at.is_some_and(|at| at.flags & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0) {
        return Err(Errno(40)); // ELOOP
    }
    Ok(Some((before.to_vec(), led)))
}
/// Whether a walk from the kernel's file that is at `at` on through `rest` comes
/// to a link, of `at`'s mount then, before the first `.` or `..`.
fn link_before_a_dot(c: &Context<'_>, at: &paludarium_vfs::GeneratedAt, rest: &[u8]) -> bool {
    let whole = [&at.file[..], rest].concat();
    let end = first_dot(&whole).map_or(whole.len(), |(start, _)| start);
    let view = crate::proc_mounts::View::of(at.instance, at.kept.as_ref());
    crate::proc_mounts::viewing(view, || {
        (at.file.len()..=end)
            .filter(|&i| i == end || whole[i] == b'/')
            .any(|i| {
                generated_stat(c, &Route::from_root(&whole[..i]), false)
                    .ok()
                    .flatten()
                    .is_some_and(|(stat, ..)| stat.mode & 0o170000 == 0o120000)
            })
    })
}
/// [`Files::path`] of what [`named_from`] finds.
fn path_from(c: &Context<'_>, dir: u64, raw: &[u8]) -> Result<Route, Errno> {
    Ok(c.files.reached_by(named_from(c, dir, raw)?))
}
/// `found`, what a call's lookup of `raw` gave; for an error, `EACCES` if the
/// walk that asks for the permissions on the way comes to that first, as what
/// is in a directory the caller may not search is not told.
fn searched_first<T>(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    found: Result<T, Errno>,
) -> Result<T, Errno> {
    searched_first_as(c, &c.process.credentials, dir, raw, found)
}
/// [`searched_first`] with the credentials `creds`.
fn searched_first_as<T>(
    c: &Context<'_>,
    creds: &crate::credentials::Credentials,
    dir: u64,
    raw: &[u8],
    found: Result<T, Errno>,
) -> Result<T, Errno> {
    if found.is_err()
        && let Err(Errno::EACCES) = crate::permissions::search(c, creds, dir, raw, false)
    {
        return Err(Errno::EACCES);
    }
    found
}
/// The `error` of an open with `flags`, or `EACCES` where a directory that the
/// caller may not search comes before it.
fn denied_first(c: &Context<'_>, dir: u64, raw: &[u8], flags: u32, error: Errno) -> Errno {
    match crate::permissions::search_to_open(c, &c.process.credentials, dir, raw, flags) {
        Err(Errno::EACCES) => Errno::EACCES,
        _ => error,
    }
}
/// What an open's lookup `found`; for an error, `EMFILE` if the open is to
/// `reserve` a descriptor and none is free, as that is told before the walk is.
pub(crate) fn none_free_first<T>(
    c: &Context<'_>,
    reserve: bool,
    found: Result<T, Errno>,
) -> Result<T, Errno> {
    if found.is_err() && reserve {
        let fd = c.files.reserve(c.group.nofile())?;
        c.files.unreserve(fd);
    }
    found
}
/// [`named_parent_through`], with the error the lookup itself comes to.
fn parent_named_through(c: &Context<'_>, dir: u64, raw: Vec<u8>) -> Result<Route, Errno> {
    let relative = raw.first() != Some(&b'/');
    let named = named_from(c, dir, &raw)?;
    let p = c.files.parent_linked(named.clone());
    let dotted = generated_dots(c, &p)?;
    if !dotted.starts_with(b"/proc/") && !dotted.starts_with(b"/dev/") {
        // The dots led out of `/proc` or `/dev` again, or it never came there.
        return Ok(match crate::permissions::last_is_name(&raw) {
            true => dotted,
            false => p,
        });
    }
    // An absolute way was taken through its links as it was read; where it goes
    // on from a link of a mounted `/proc`, those after that are still to go.
    if !relative && p == named && named == raw && past_dots(c, &p, dotted.clone())?.is_none() {
        return Ok(p);
    }
    // The caller asks whether the mounts let those links be followed.
    let through = through_to_name_by(c, dotted.into_shown(), through_links_of)?;
    let below = c.files.jumped_below(&through);
    Ok(below.unwrap_or_else(|| Route::from_root(through)))
}
/// `EOPNOTSUPP` for a walk of `p` that follows a link in `/dev` from
/// failfs's root: each one's target is absolute, and starts again at a
/// root that refuses every lookup.
fn no_dev_link_from_failfs(c: &Context<'_>, p: &Route, follow: bool) -> Result<(), Errno> {
    if c.files.root_in_failfs() {
        let named = generated_dots(c, p)?;
        if dev_followed(&named, follow) != named {
            return Err(Errno::EOPNOTSUPP);
        }
    }
    Ok(())
}
/// The path `raw` names from `dir`, and what Linux's walk to it found with
/// the thread's credentials, after its search permission checks
/// ([`crate::permissions::search`]).
fn lookup(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
) -> Result<(Route, crate::permissions::Found), Errno> {
    no_generated_link_followed(c, dir, &raw, follow)?;
    let p = path_from(c, dir, &raw);
    let p = p.and_then(|p| relative_through_magic_links(c, &raw, p));
    let p = searched_first(c, dir, &raw, p)?;
    no_led_link_followed(c, dir, &raw, follow)?;
    no_dev_link_from_failfs(c, &p, follow)?;
    jumped_links_within_limit(c, &p, follow)?;
    crate::permissions::may_follow_links(c.files, &c.process.credentials, dir, &raw, follow)?;
    let p = match follow {
        // One that a mount of it led to already is the file's own path.
        true if crate::proc_mounts::reached(&p).is_none() => {
            let shown = c.files.through_generated(&p, true);
            let p = shown.map_or(Ok(p), |(file, _)| through_links_of(c, file));
            searched_first(c, dir, &raw, p)?
        }
        _ => p,
    };
    let p = generated_dots(c, &p)
        .and_then(|p| generated_directories_on_the_way(c, &p, true).map(|()| p));
    let p = searched_first(c, dir, &raw, p)?;
    let found = crate::permissions::search(c, &c.process.credentials, dir, &raw, follow)?;
    Ok((p, found))
}
/// [`lookup`], going on at the generated path when a symbolic link on the
/// way leads into `/dev` or `/proc` ([`linked_generated_path`]), for the
/// calls that take the path no further themselves when the file system has
/// no file there. It looks the path up on the file system once more, so
/// the calls that `stat` paths often find their own way there after their
/// own lookup failed.
fn lookup_linked(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
) -> Result<(Route, crate::permissions::Found), Errno> {
    let (p, found) = lookup(c, dir, raw, follow)?;
    Ok((linked_generated_path(c, p, follow)?, found))
}
/// [`lookup_linked`] of the path at `ptr`.
fn looked_up_linked(
    c: &Context<'_>,
    dir: u64,
    ptr: u64,
    follow: bool,
) -> Result<(Route, crate::permissions::Found), Errno> {
    lookup_linked(c, dir, path(c, ptr)?, follow)
}
/// `p`, or, when the file system has no file there because a symbolic link
/// on the way leads into `/dev` or `/proc` ([`generated_target`]), the
/// generated path it leads to, so that a call goes on there as it does
/// for that path.
fn linked_generated_path(c: &Context<'_>, p: Route, follow: bool) -> Result<Route, Errno> {
    // `/dev/fd/3` is `/proc/self/fd/3`, whether that link is followed or not.
    let p = crate::devices::through_link(&p).map_or(p, Route::from_root);
    if Generated::of(&p).kernels() {
        return Ok(p);
    }
    let Err(error) = c.files.fs().metadata(&p, follow) else {
        return Ok(p);
    };
    match generated_target(c, &p, follow, error) {
        Ok(target) => Ok(target),
        Err(e) if e == error => Ok(p),
        Err(e) => Err(e),
    }
}
/// The `stat` of the file at `p`, one in `/dev` or `/proc` the kernel's own.
fn path_stat(c: &Context<'_>, p: &Route, follow: bool) -> Result<FileStat, Errno> {
    if Generated::of(p).kernels()
        && let Some((stat, ..)) = generated_stat(c, p, follow)?
    {
        return Ok(stat);
    }
    c.files.fs().metadata(p, follow)
}
/// Where `p` leads through the links in `/dev` on its way (its last one
/// only with `follow`), as `/dev/fd` leads to `/proc/self/fd`.
fn dev_followed(p: &Route, follow: bool) -> Route {
    let mut target = p.clone();
    while let Some(next) =
        crate::devices::through_link(&target).or_else(|| match crate::devices::entry(&target) {
            Some(crate::devices::Entry::Link(next)) if follow => Some(next.to_vec()),
            _ => None,
        })
    {
        target = Route::from_root(next);
    }
    target
}
/// `truncate`'s checks ([`crate::permissions::truncate`]) of the generated
/// file at `p`, of `stat`; a file of `/proc/sys` asks its own permission
/// instead of its mode's, which refuses root one without a write bit, an
/// `opened` one as it was opened.
fn truncate_permission(
    c: &Context<'_>,
    p: &Route,
    opened: Option<&Descriptor>,
    stat: &FileStat,
    writable: impl FnOnce() -> Result<(), Errno>,
) -> Result<(), Errno> {
    let creds = &c.process.credentials;
    let setting = match opened {
        Some(d) => crate::sysctl::opened_gone(&*d.file).is_some(),
        None => crate::sysctl::entry(c, p).is_some(),
    };
    if setting && stat.mode & 0o170000 == 0o100000 {
        writable()?;
        return kernels_permission(c, p, opened, stat, crate::permissions::MAY_WRITE);
    }
    crate::permissions::truncate(creds, stat, writable)
}
/// What `truncate` of the generated file at `p` to `len` gives, once
/// `changed` says it may: any size its file system could hold is taken and
/// changes nothing. That is `/proc`: of `/dev`'s files none is regular, so
/// `changed` has refused them.
fn truncate_generated(
    c: &mut Context<'_>,
    p: &Route,
    opened: Option<&Descriptor>,
    len: u64,
    changed: Result<u64, Errno>,
) -> Result<u64, Errno> {
    changed?;
    let size = match opened {
        Some(d) => d.file.stat()?.size,
        None => path_stat(c, p, true)?.size,
    };
    size_within_limit(c, size, len)?;
    if len > size && len > PROC_MOST_BYTES {
        return Err(Errno(27)); // EFBIG
    }
    Ok(0)
}
/// `inode_newsize_ok`'s limit: a file of `size` bytes does not grow to
/// `len` past `RLIMIT_FSIZE`, which raises `SIGXFSZ` (`EFBIG`).
fn size_within_limit(c: &mut Context<'_>, size: u64, len: u64) -> Result<(), Errno> {
    if len > c.group.fsize() && size < len {
        crate::signals::file_too_large(c);
        return Err(Errno(27));
    }
    Ok(())
}
/// Opens the file at `p` for `truncate`, its permission asked. sysfs has
/// files no open takes to write, but whose size `truncate` may ask to
/// change; its directories are `EISDIR`.
fn open_to_truncate(c: &Context<'_>, p: &Route) -> Result<Arc<dyn FileHandle>, Errno> {
    let fs = c.files.fs();
    let of_sysfs = fs
        .statfs(p)
        .is_ok_and(|stats| stats.kind == crate::sysfs::SYSFS_MAGIC);
    let file = fs.open(p, u32::from(!of_sysfs), 0)?;
    if file.stat()?.mode & 0o170000 == DIRECTORY {
        return Err(Errno::EISDIR);
    }
    Ok(file)
}
/// What a path call changes of a file it does not open.
#[derive(Clone, Copy)]
enum Change {
    /// `chmod`'s new mode.
    Mode(u32),
    /// `chown`'s owner and group, as kernel IDs; `None` leaves one as it is.
    Owner(Option<u32>, Option<u32>),
    /// `utimensat`'s times: both now (`touch`) or not, and the modification
    /// time it sets (`None` leaves it).
    Times { touch: bool, mtime: Option<i128> },
    /// `truncate`'s new size.
    Size,
}
/// The change `change` of `p` when it is a file the kernel generates in
/// `/dev` or `/proc` (none otherwise), as Linux's `notify_change` makes it
/// there: the call's own checks against the file's `stat`, then the file
/// system's `setattr`. Procfs refuses a new mode of a process's file
/// (`proc_setattr`) and a new mode or owner of a sysctl's
/// (`proc_sys_setattr`) with `EPERM`. A slave in `/dev/pts` keeps a new
/// mode, owner and modification time; a size and the times and owner a process's file takes again
/// at its next lookup (`pid_revalidate`) leave nothing to keep. `/proc`
/// itself, its links, its system-wide files and those in `/proc/net` keep
/// what is changed ([`crate::proc_nodes`]). Any other new mode or owner is `EPERM`: no
/// other file here keeps one.
fn change_generated(
    c: &Context<'_>,
    p: &Route,
    follow: bool,
    change: Change,
) -> Option<Result<u64, Errno>> {
    Generated::of(p)
        .kernels()
        .then(|| change_generated_file(c, p, follow, None, change))
}
/// [`change_generated`] of a generated `p`, on the mount `opened` was opened
/// on for a change by that descriptor.
fn change_generated_file(
    c: &Context<'_>,
    p: &Route,
    follow: bool,
    opened: Option<&Descriptor>,
    change: Change,
) -> Result<u64, Errno> {
    // A name too long is `ENAMETOOLONG` before any lookup.
    paludarium_vfs::normalize_path(p)?;
    // A slash after a link's name goes on to the directory it leads to.
    let follow = follow || p.ends_with(b"/");
    // An open file tells whose it is, of the namespaces it was opened in.
    let stat = match opened {
        // An `fd` whose task is gone has an inode still, though no `stat`.
        Some(d) => descriptor_stat(c, d).or_else(|_| d.file.stat())?,
        None => generated_stat(c, p, follow)?.ok_or(Errno::ENOENT)?.0,
    };
    let creds = &c.process.credentials;
    let want_write = || match opened {
        Some(d) => crate::permissions::want_write_opened(c.files, d),
        None => crate::permissions::want_write(c.files, p, follow).map(|()| None),
    };
    // `truncate` asks for its mount once it knows the file's type.
    let _writes = match change {
        Change::Size => None,
        _ => want_write()?,
    };
    let target = dev_followed(p, follow);
    let slave = match crate::devices::entry(&target) {
        Some(crate::devices::Entry::Slave(number)) => number,
        _ => None,
    };
    // One of devtmpfs's own nodes, whose inode keeps what is changed.
    let node = crate::devices::entry(&target).filter(|&entry| crate::devices::changeable(entry));
    // `/proc/self` and `/proc/thread-self` not followed are procfs's own
    // links, not a process's files.
    let own_link = !follow && matches!(&target[..], b"/proc/self" | b"/proc/thread-self");
    // `/proc/net` and `/proc/mounts` followed lead to a process's.
    let leads = follow
        && matches!(
            crate::permissions::trimmed(&target),
            b"/proc/net" | b"/proc/mounts"
        );
    let entry = dentry(c, &target).filter(|_| !own_link);
    let task = leads || entry.is_some();
    // The directory of a process or a thread is immutable.
    let fixed = match change {
        Change::Mode(_) => true,
        Change::Owner(uid, gid) => uid.is_some() || gid.is_some(),
        // Both times left out ask nothing before this.
        Change::Times { .. } => true,
        Change::Size => false,
    };
    if fixed && entry.is_some_and(|(.., rest)| rest.is_empty()) {
        return Err(Errno::EPERM);
    }
    let sysctl = crate::sysctl::entry(c, &target).is_some();
    let net = tasks::net_nodes(c, &target);
    let kept = net.is_some() || crate::proc_nodes::kept(&target, !follow);
    let keep = |new| match &net {
        Some((nodes, name)) => nodes.change(name, new),
        None => crate::proc_nodes::change(c.files, &target, !follow, new),
    };
    match change {
        Change::Mode(mode) => {
            if stat.mode & 0o170000 == 0o120000 {
                return Err(Errno::EOPNOTSUPP);
            }
            if !kept && (task || sysctl) {
                return Err(Errno::EPERM);
            }
            let mode = crate::permissions::chmod(creds, &stat, mode)?;
            if kept {
                keep(crate::proc_nodes::Changed {
                    mode: Some(mode),
                    ..Default::default()
                });
            } else if let Some(number) = slave {
                crate::pty::set_slave(c, &target, number, Some(mode), None, None, None)?;
            } else if let Some(entry) = node {
                c.files
                    .nodes_of(&target)
                    .change(entry, Some(mode), None, None, None);
            } else if (mode ^ stat.mode) & 0o7777 != 0 {
                return Err(Errno::EPERM);
            }
        }
        Change::Owner(uid, gid) => {
            if sysctl && (uid.is_some() || gid.is_some()) {
                return Err(Errno::EPERM);
            }
            let keeps_sgid = crate::permissions::chown(creds, &stat, uid, gid)?;
            let stays =
                uid.is_none_or(|uid| uid == stat.uid) && gid.is_none_or(|gid| gid == stat.gid);
            if kept {
                keep(crate::proc_nodes::Changed {
                    mode: mode_after_chown(stat.mode, keeps_sgid),
                    uid,
                    gid,
                    mtime_ns: None,
                });
            } else if let Some(number) = slave {
                crate::pty::set_slave(c, &target, number, None, uid, gid, None)?;
            } else if let Some(entry) = node {
                let nodes = c.files.nodes_of(&target);
                nodes.change(entry, None, uid, gid, None);
                if stat.mode & 0o170000 != 0o040000 {
                    let _ = nodes.with_xattrs(entry, &mut |map| {
                        crate::kept_xattrs::remove(map, crate::permissions::CAPS);
                    });
                }
            } else if !task && !stays {
                return Err(Errno::EPERM);
            }
        }
        Change::Times { touch, mtime } => {
            kernels_times(c, &target, opened, &stat, touch)?;
            if let Some(entry) = node {
                c.files
                    .nodes_of(&target)
                    .change(entry, None, None, None, mtime);
            } else if let Some(number) = slave {
                crate::pty::set_slave(c, &target, number, None, None, None, mtime)?;
            } else if opened
                .and_then(|d| crate::sysctl::opened_gone(&*d.file))
                .map_or(sysctl || !target.starts_with(b"/proc/sys/"), |gone| !gone)
                && crate::proc_nodes::times_kept(&target, !follow)
            {
                keep(crate::proc_nodes::Changed {
                    mtime_ns: mtime,
                    ..Default::default()
                });
            }
        }
        Change::Size => truncate_permission(c, p, opened, &stat, || want_write().map(drop))?,
    }
    Ok(0)
}
/// [`lookup`] of the place `raw` names, a bind mount's own and not the
/// file it shows, as `mount` and `umount2` find a mount
/// ([`Files::named`]).
fn lookup_named(c: &Context<'_>, dir: u64, raw: Vec<u8>, follow: bool) -> Result<Route, Errno> {
    no_generated_link_followed(c, dir, &raw, follow)?;
    let p = named_from(c, dir, &raw);
    let p = p.and_then(|p| relative_through_magic_links(c, &raw, p));
    let p = searched_first(c, dir, &raw, p)?;
    no_led_link_followed(c, dir, &raw, follow)?;
    jumped_links_within_limit(c, &p, follow)?;
    let credentials = &c.process.credentials;
    crate::permissions::may_follow_links(c.files, credentials, dir, &raw, follow)?;
    crate::permissions::search(c, credentials, dir, &raw, follow)?;
    Ok(p)
}
/// [`lookup_named`], going on at the file of `/proc` or `/dev` that a
/// symbolic link leads to ([`linked_generated_path`]), and `ENOTDIR` for one
/// that is no directory with a slash after its name.
fn lookup_mount(c: &Context<'_>, dir: u64, raw: Vec<u8>, follow: bool) -> Result<Route, Errno> {
    let p = lookup_named(c, dir, raw, follow)?;
    let name = &p.prefix(crate::permissions::trimmed(&p).len());
    if !Generated::of(name).kernels() {
        return linked_generated_path(c, p, follow);
    }
    if name.len() < p.len()
        && let Ok(Some((stat, ..))) = generated_stat(c, name, true)
    {
        if stat.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        // `/dev/fd/` is the directory the link leads to.
        if crate::devices::entry(name).is_some() {
            return Ok(dev_followed(&p.prefix(name.len()), true));
        }
    }
    Ok(p)
}
/// The target of `mount` or `umount2` at `ptr`, as `user_path_at` finds it
/// (search permission on the way, then the file; its last link followed
/// with `follow`, as `LOOKUP_FOLLOW`): its resolved path, from the machine's
/// root or from a directory below what covers it since, or none for `/proc` and
/// `/dev`, which the kernel generates and no mount holds.
pub(crate) fn mount_target(
    c: &Context<'_>,
    ptr: u64,
    follow: bool,
) -> Result<Option<Route>, Errno> {
    let raw = mount_name(c, AT_FDCWD, string(c, ptr)?, follow)?;
    mount_path(c, raw, follow)
}
/// `statfs`'s `ST_NOSUID`, `ST_NODEV` and `ST_NOEXEC`: the mount flags
/// [`mount_says`] asks of.
pub(crate) const ST_NOSUID: u64 = 0x2;
pub(crate) const ST_NODEV: u64 = 0x4;
pub(crate) const ST_NOEXEC: u64 = 0x8;
/// `statfs`'s `ST_RELATIME`.
const ST_RELATIME: u64 = 0x1000;
/// Whether the mount of the file at `path`, its links followed, has the
/// `statfs` flag `flag` (`MNT_NOEXEC` for `path_noexec`, `MNT_NODEV` for
/// `may_open_dev`, `MNT_NOSUID` for `mnt_may_suid`). A file the kernel
/// generates is on the mount Linux has there ([`generated_mount`]), all of
/// them `noexec` (so `mmap` with `PROT_EXEC` of `/dev/zero` is `EPERM`, and
/// `access` with `X_OK` `EACCES`); their `nosuid` refuses nothing, as no
/// file there has a set-ID bit, and is left out. The callers give a link's target, so a file
/// reached through `/proc/self/fd` or `/proc/self/exe` is on its own mount.
pub(crate) fn mount_says(files: &Files, path: &Route, flag: u64) -> bool {
    if path.is_empty() {
        return false;
    }
    if generated(path) {
        // A device on a mount `nodev` was put on opens for nobody.
        if flag == ST_NODEV {
            return files
                .generated_flags(path)
                .is_some_and(|(flags, _)| flags & paludarium_vfs::mount_flags::NODEV != 0);
        }
        return flag == ST_NOEXEC
            && generated_mount(path)
                .is_some_and(|(_, _, flags)| flags & paludarium_vfs::mount_flags::NOEXEC != 0);
    }
    files.fs().statfs_flags(path) & flag != 0
}
/// `path_noexec` of the file `file` holds, which is at `path`: of the mount
/// it was opened on, wherever that is now, or for one that does not know its
/// mount, or one of the kernel's own files, of the one at `path`
/// ([`mount_says`]). A queue's file system runs nothing, wherever it is.
pub(crate) fn runs_nothing(files: &Files, file: &dyn FileHandle, path: &Route) -> bool {
    if crate::mqueue::is_queue(file) {
        return true;
    }
    match file.mount_flags().filter(|_| !generated(path)) {
        Some(flags) => flags & paludarium_vfs::mount_flags::NOEXEC != 0,
        None => mount_says(files, path, ST_NOEXEC),
    }
}
/// [`mount_target`] of a directory, its links followed (`LOOKUP_FOLLOW |
/// LOOKUP_DIRECTORY`, `ENOTDIR` for another file).
pub(crate) fn mount_directory(c: &Context<'_>, ptr: u64) -> Result<MountDirectory, Errno> {
    let raw = match mount_name_in(c, AT_FDCWD, string(c, ptr)?, (true, true)) {
        Ok(raw) => raw,
        Err(mount_walk::Unled::Elsewhere { shared }) => {
            return Ok(MountDirectory::Elsewhere { shared });
        }
        Err(mount_walk::Unled::Fails(e)) => return Err(e),
    };
    let found = mount_path(c, raw.clone(), true)?;
    let directory = match &found {
        Some(p) => mounts_directory(c, p)?,
        None => c.files.fs().metadata(&Route::from_root(raw), true)?.mode & 0o170000 == 0o040000,
    };
    if !directory {
        return Err(Errno::ENOTDIR);
    }
    Ok(found.map_or(MountDirectory::Generated, MountDirectory::Here))
}
/// A directory `pivot_root` is given.
pub(crate) enum MountDirectory {
    /// Its resolved path ([`mount_target`]).
    Here(Route),
    /// One of the kernel's own that is on no mount to change.
    Generated,
    /// One in another mount namespace, on a `shared` mount or not.
    Elsewhere { shared: bool },
}
/// The namespace whose file `d` holds.
fn held_namespace(d: &Descriptor) -> Option<&Arc<crate::namespaces::Namespace>> {
    let file = d
        .file
        .as_any()?
        .downcast_ref::<crate::namespaces::NamespaceFile>()?;
    Some(&file.namespace)
}
/// The namespace whose file is at the generated path `p`: the one a mount
/// shows there, or with `follow` the one a task's link in `ns` leads to.
fn namespace_at(
    c: &Context<'_>,
    p: &[u8],
    follow: bool,
) -> Result<Option<Arc<crate::namespaces::Namespace>>, Errno> {
    if p.starts_with(crate::namespaces::MOUNTED) {
        return Ok(c.group.namespaces(c.tid).mounted_at(p));
    }
    match task_path(c, p) {
        Some(path) if follow && let crate::proc::TaskEntry::Namespace(entry) = path.entry => {
            let task = tasks::find(c, &path)?;
            tasks::check(c, &task, path.entry)?;
            tasks::namespace(&task, entry)
                .map(Some)
                .ok_or(Errno::ENOENT)
        }
        _ => Ok(None),
    }
}
/// What a bind mount, or `open_tree`'s copy, of the file the kernel
/// generates at `raw` from `dir` shows, in `/dev` or `/proc`, its links
/// followed (`/proc/self` to the caller's own directory), the last one with
/// `follow`; an empty `raw` names `dir` itself, as for [`mount_at`]: its
/// file system (procfs, devpts, mqueue or devtmpfs, with the flags Linux
/// mounts each with), its path there and its `stat`; `ENOENT` for one that
/// is not there. A descriptor's link to a file no path names, and a link
/// itself, are not supported (`EOPNOTSUPP`).
pub(crate) fn generated_source(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
) -> Result<paludarium_vfs::GeneratedSource, Errno> {
    let here = (-100i32) as u64;
    let (dir, raw) = match (raw.is_empty(), dir as i32 == -100) {
        (false, _) => (dir, raw),
        (true, true) => (here, b".".to_vec()),
        (true, false) => {
            let d = *c.files.starting_descriptor(dir)?;
            if let Some(namespace) = held_namespace(&d) {
                return Ok(namespace.mounted());
            }
            (here, d.path)
        }
    };
    let follow = follow || raw.ends_with(b"/");
    let p = lookup(c, dir, raw, follow)?.0;
    let p = match followed(c, &p, follow)? {
        Some(Followed::Path { path, .. }) => path,
        Some(Followed::File(d)) => {
            let namespace = held_namespace(&d).ok_or(Errno::EOPNOTSUPP)?;
            return Ok(namespace.mounted());
        }
        None => p,
    };
    let p = p.normalized()?;
    if let Some(namespace) = namespace_at(c, &p, follow)? {
        return Ok(namespace.mounted());
    }
    if !follow
        && generated_stat(c, &p, false)?.is_some_and(|(stat, ..)| stat.mode & 0o170000 == 0o120000)
    {
        return Err(Errno::EOPNOTSUPP);
    }
    let p = Route::from_root(own_proc(c, &p));
    let (stat, device, _) = generated_stat(c, &p, true)?.ok_or(Errno::ENOENT)?;
    let under = |base: &[u8]| {
        p.strip_prefix(base)
            .filter(|rest| rest.is_empty() || rest[0] == b'/')
            .map(|rest| {
                if rest.is_empty() {
                    b"/".to_vec()
                } else {
                    rest.to_vec()
                }
            })
    };
    let (kind, base, flags) = generated_mount(&p).ok_or(Errno::ENOENT)?;
    // A file of a proc file system `mount` made is of that file system.
    let view = crate::proc_mounts::current().filter(|_| kind == "proc");
    Ok(paludarium_vfs::GeneratedSource {
        kind,
        options: "",
        device: view.as_ref().map_or(device, |view| view.device),
        base: base.to_vec(),
        path: under(base).unwrap_or_default(),
        stat,
        flags,
        shallow: false,
        mount_namespace: None,
        // A devpts `mount` made is the file system of its device, as its
        // first mount has it ([`devpts_root`]).
        instance: match &view {
            Some(view) => view.device,
            None if kind == "devpts" => {
                crate::pty::Devpts::at(&c.files.devpts, &p).map_or(0, |devpts| devpts.device())
            }
            None => 0,
        },
        kept: match view {
            Some(view) => Some(view.kept_again()),
            None if kind == "proc" => Some(crate::proc_mounts::Super::kept(&c.files.proc_super)),
            None if kind == "devpts" => {
                let devpts = crate::pty::Devpts::at(&c.files.devpts, &p).ok_or(Errno::ENOENT)?;
                Some(crate::pty::Devpts::kept(&devpts))
            }
            None if kind == "devtmpfs" => Some(crate::mounts::DevSuper::kept(&c.files.dev_super)),
            None => None,
        },
        // The names in `/dev` that are not the kernel's nodes are there too.
        backing: (p == b"/dev").then(|| dev_backing(c)),
    })
}
/// Whether `file`, a path from the machine's root, is a name in `/dev`
/// the kernel does not make, nor one in a directory it makes there: one
/// root added, or none yet.
fn dev_added(file: &[u8]) -> bool {
    let Some(name) = file.strip_prefix(b"/dev/") else {
        return false;
    };
    let dir = match name.iter().rposition(|&b| b == b'/') {
        Some(i) => &file[..5 + i],
        None => b"/dev",
    };
    crate::devices::entry(file).is_none()
        && (dir == b"/dev" || crate::devices::entry(dir).is_none())
}
/// Whether `file`, a path from the machine's root, is one of
/// [`DEV_MOUNT_POINTS`] in `/dev` or below it, which devtmpfs has as plain
/// directories where nothing is mounted on them.
fn dev_mount_point(file: &[u8]) -> bool {
    file.strip_prefix(b"/dev/").is_some_and(|name| {
        let first = name.split(|&b| b == b'/').next().unwrap_or_default();
        DEV_MOUNT_POINTS.iter().any(|dir| dir.as_bytes() == first)
    })
}
/// Whether `file`, a path from the machine's root of a file on a mount of
/// devtmpfs that is not the kernel's own `/dev`, is no node of the
/// kernel's: devtmpfs's file system holds it ([`Files::dev_names`]).
fn dev_held(file: &[u8]) -> bool {
    dev_added(file) || dev_mount_point(file)
}
/// Whether the file system of the mount `at` is on holds the file there, so
/// that a walk finds it in the mount, and the kernel has none by its path: a
/// name in `/dev` that is no node of the kernel's, where the file system
/// holds those, and each of a sysfs.
fn held_by_mount(at: &paludarium_vfs::GeneratedAt) -> bool {
    at.backed && dev_held(&at.file) || at.file == b"/sys" || at.file.starts_with(b"/sys/")
}
/// Takes the proc file system of the mount `at` is on, if it is one `mount`
/// made, as the running call's.
fn enter_view(at: &paludarium_vfs::GeneratedAt) {
    crate::proc_mounts::enter(crate::proc_mounts::View::of(at.instance, at.kept.as_ref()));
}
/// Notes that the running call reached the kernel's file at `at` through the
/// mount it is on.
fn reach_through(at: &paludarium_vfs::GeneratedAt) {
    crate::proc_mounts::reach(
        &at.file,
        crate::proc_mounts::Through::Mount {
            unique: at.unique,
            flags: at.flags,
            read_only: at.read_only,
            common: at.common,
            kind: at.kind,
            place: at.place.clone(),
        },
    );
}
/// What a mount of devtmpfs away from the kernel's own `/dev` has behind
/// it.
fn dev_backing(c: &Context<'_>) -> paludarium_vfs::GeneratedBacking {
    paludarium_vfs::GeneratedBacking(Arc::new(DevNames(c.files.dev_names.clone())))
}
/// The names of the kernel's own devtmpfs as another mount of it holds
/// them ([`Files::dev_names`]): those that are not the kernel's nodes, with
/// the nodes as the stand-ins a walk goes through, which the kernel then
/// finds by their paths.
struct DevNames(paludarium_vfs::GeneratedBacking);
impl DevNames {
    /// The file system the names are in.
    fn fs(&self) -> &dyn FileSystem {
        &*self.0.0
    }
}
impl HostFs for DevNames {
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        self.fs().open_as(path, flags, new)
    }
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno> {
        if !dev_held(&[b"/dev", path].concat()) {
            return Ok(FileStat {
                mode: 0o040_555,
                links: 2,
                ..FileStat::default()
            });
        }
        self.fs().metadata(path, follow)
    }
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno> {
        self.fs().mkdir_as(path, new)
    }
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno> {
        self.fs().unlink(path, directory)
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.fs().link(old, new)
    }
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno> {
        self.fs().symlink_as(target, path, new)
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.fs().readlink(path)
    }
    fn follow_link(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.fs().follow_link(path)
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.fs().rename(old, new)
    }
    fn rename_with(&self, old: &[u8], new: &[u8], flags: u32) -> Result<(), Errno> {
        self.fs().rename_with(old, new, flags)
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<paludarium_host::DirectoryEntry>, Errno> {
        self.fs().read_dir(path)
    }
    fn statfs(&self, path: &[u8]) -> Result<paludarium_host::FsStats, Errno> {
        self.fs().statfs(path)
    }
    fn make_socket(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        self.fs().make_socket(path, new)
    }
    fn make_fifo(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        self.fs().make_fifo(path, new)
    }
    fn tmpfile(&self, dir: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        self.fs().tmpfile(dir, flags, new)
    }
    fn link_file(&self, file: &dyn FileHandle, new: &[u8]) -> Result<(), Errno> {
        self.fs().link_file(file, new)
    }
    fn with_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        self.fs().with_xattrs(path, follow, f)
    }
    fn with_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.fs().with_attributes(path, follow, f)
    }
    fn change_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        self.fs().change_xattrs(path, follow, f)
    }
    fn change_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.fs().change_attributes(path, follow, f)
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        self.fs().set_mode(path, mode)
    }
    fn set_owner(
        &self,
        path: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        self.fs().set_owner(path, follow, uid, gid)
    }
    fn set_times(
        &self,
        path: &[u8],
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        self.fs().set_times(path, follow, atime, mtime)
    }
}
impl FileSystem for DevNames {
    fn file_itself(&self, path: &[u8], follow: bool) -> Option<paludarium_vfs::KeptFile> {
        self.fs().file_itself(path, follow)
    }
}
/// The root of the kernel's own devtmpfs as a new mount of it shows it
/// (`devtmpfs_get_tree`, which mounts the one superblock again), mounted
/// with the flags `flags` ([`paludarium_vfs::mount_flags`]): its names, as a
/// bind of `/dev` shows them, and none of the mounts on them.
pub(crate) fn devtmpfs_root(
    c: &Context<'_>,
    flags: u32,
) -> Result<paludarium_vfs::GeneratedSource, Errno> {
    let (stat, device, _) =
        generated_stat(c, &Route::from_root("/dev"), true)?.ok_or(Errno::ENOENT)?;
    Ok(paludarium_vfs::GeneratedSource {
        kind: "devtmpfs",
        options: "",
        device,
        base: b"/dev".to_vec(),
        path: b"/".to_vec(),
        stat,
        flags,
        shallow: false,
        mount_namespace: None,
        instance: 0,
        kept: Some(crate::mounts::DevSuper::kept(&c.files.dev_super)),
        // The one superblock, so the names root added are there too.
        backing: Some(dev_backing(c)),
    })
}
/// The root of the new devpts `devpts` (`devpts_fill_super`), mounted with
/// the flags `flags` ([`paludarium_vfs::mount_flags`]): the kernel has its
/// files below [`crate::pty::Devpts::root`], and it is the file system of
/// the devpts's device.
pub(crate) fn devpts_root(
    c: &Context<'_>,
    flags: u32,
    devpts: &Arc<crate::pty::Devpts>,
) -> paludarium_vfs::GeneratedSource {
    let nodes = devpts.nodes(&c.files.dev_nodes);
    paludarium_vfs::GeneratedSource {
        kind: "devpts",
        options: "",
        device: 0,
        base: devpts.root(),
        path: b"/".to_vec(),
        stat: nodes.stat(crate::devices::Entry::Pts),
        flags,
        shallow: false,
        mount_namespace: None,
        instance: devpts.device(),
        kept: Some(crate::pty::Devpts::kept(devpts)),
        backing: None,
    }
}
/// The root of a new proc file system (`proc_fill_super`): the files of
/// the kernel's own `/proc`, with its `stat` and device, mounted with the
/// flags `flags` ([`paludarium_vfs::mount_flags`]), showing PID namespace
/// `pid` with `options` ([`crate::proc_mounts::Options`]).
pub(crate) fn proc_root(
    c: &Context<'_>,
    flags: u32,
    pid: &Arc<crate::namespaces::Namespace>,
    options: crate::proc_mounts::Options,
) -> Result<paludarium_vfs::GeneratedSource, Errno> {
    let (stat, device, _) =
        generated_stat(c, &Route::from_root("/proc"), true)?.ok_or(Errno::ENOENT)?;
    Ok(paludarium_vfs::GeneratedSource {
        kind: "proc",
        options: "",
        device,
        base: b"/proc".to_vec(),
        path: b"/".to_vec(),
        stat,
        flags,
        shallow: false,
        mount_namespace: None,
        // The device and the instance the mount gives it.
        instance: 0,
        kept: Some(crate::proc_mounts::View::kept(pid, options)),
        backing: None,
    })
}
/// Whether the path at `ptr`, its last link followed with `follow`, names
/// the kernel's own `/proc`, which a proc file system may be mounted on
/// and unmounted from, unlike the files below it.
pub(crate) fn names_proc(c: &Context<'_>, ptr: u64, follow: bool) -> Result<bool, Errno> {
    let raw = mount_name(c, AT_FDCWD, string(c, ptr)?, follow)?;
    names_proc_at(c, AT_FDCWD, raw, follow, false)
}
/// [`names_proc`] of the path `raw` from the directory `dir` (a
/// descriptor or `AT_FDCWD`). An empty path with `empty` names `dir`
/// itself, as [`mount_at`] takes it: the working directory for
/// `AT_FDCWD`, else the place the descriptor was opened through.
pub(crate) fn names_proc_at(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
    empty: bool,
) -> Result<bool, Errno> {
    if raw.is_empty() && !empty {
        return Ok(false);
    }
    let p = place_at(c, dir, raw, follow)?;
    Ok(paludarium_vfs::normalize_path(&p).is_ok_and(|p| Generated::of(&p) == Generated::ProcRoot))
}
/// The place [`names_proc_at`] looks at: `raw` from `dir`, or `dir` itself
/// for an empty one.
fn place_at(c: &Context<'_>, dir: u64, raw: Vec<u8>, follow: bool) -> Result<Route, Errno> {
    if raw.is_empty() {
        if dir as i32 == -100 {
            return place_at(c, dir, b".".to_vec(), false);
        }
        return Ok(own_place_of(c, *c.files.starting_descriptor(dir)?));
    }
    let p = lookup_mount(c, dir, raw, follow)?;
    Ok(match followed(c, &p, follow)? {
        Some(Followed::Path { path, .. }) => path,
        Some(Followed::File(d)) => Route::from_root(d.path),
        None => p,
    })
}
/// Whether the path at `ptr`, its last link followed, names `/dev` itself,
/// the kernel's own devtmpfs, which a remount reconfigures.
pub(crate) fn names_dev(c: &Context<'_>, ptr: u64) -> Result<bool, Errno> {
    let raw = mount_name_at(c, ptr)?;
    if raw.is_empty() {
        return Ok(false);
    }
    let p = place_at(c, (-100i32) as u64, raw, true)?;
    Ok(paludarium_vfs::normalize_path(&p).is_ok_and(|p| Generated::of(&p) == Generated::DevRoot))
}
/// Whether the mount point [`mount_at`] found (`found`) for `raw` from
/// `dir` is an entry of a process's `fd`, `fdinfo`, `map_files` or `net`,
/// none of them a directory, on which nothing can be mounted
/// ([`crate::proc::takes_no_mount`]): in the kernel's own `/proc`, in a
/// proc file system mounted elsewhere, or shown by a bind mount. So can
/// nothing be on a mount that `MNT_DETACH` took and that is only held, or on
/// the root of a bind mount whose source was removed.
pub(crate) fn takes_no_mount(
    c: &Context<'_>,
    found: Option<&Route>,
    (dir, raw): (u64, Vec<u8>),
    follow: bool,
) -> Result<bool, Errno> {
    Ok(match found {
        Some(found) => {
            let namespaced = c.files.namespaced().starting_in(found);
            namespaced.on_unmounted(found)
                || namespaced.on_removed_root(found, follow).is_some()
                || namespaced
                    .generated_in(&c.files.root_place(), found, false)
                    .is_some_and(|at| crate::proc::takes_no_mount(&at.file))
        }
        None => crate::proc::takes_no_mount(&place_at(c, dir, raw, follow)?),
    })
}
/// The mount of the kernel's own that holds the normalized path `p`, as
/// Linux mounts each: its type, where it is, and its flags
/// ([`paludarium_vfs::mount_flags`]), `/proc` and `/dev/mqueue` `nosuid`,
/// `nodev`, `noexec` and `relatime`, `/dev/pts` `nosuid`, `noexec` and
/// `relatime`, and `/dev` (a devtmpfs) `nosuid`, `noexec` and `relatime`,
/// as systemd mounts it.
fn generated_mount(p: &[u8]) -> Option<(&'static str, &[u8], u32)> {
    use paludarium_vfs::mount_flags as mnt;
    let quiet = mnt::NOSUID | mnt::NOEXEC | mnt::RELATIME;
    // A devpts `mount` made is no mount of the kernel's own: its root, and
    // the flags a mount has that was given none.
    if let Some((_, rest)) = crate::devices::pts_made(p) {
        return Some(("devpts", &p[..p.len() - rest.len()], mnt::RELATIME));
    }
    [
        ("proc", &b"/proc"[..], quiet | mnt::NODEV),
        ("devpts", b"/dev/pts", quiet),
        ("mqueue", b"/dev/mqueue", quiet | mnt::NODEV),
        ("devtmpfs", b"/dev", quiet),
    ]
    .into_iter()
    .find(|(_, base, _)| {
        p.strip_prefix(*base)
            .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
    })
}
/// `ENOENT` for a path at `ptr`, its last link followed, that would name a
/// file the kernel makes and names none.
pub(crate) fn generated_there(c: &Context<'_>, ptr: u64) -> Result<(), Errno> {
    let p = place_at(c, (-100i32) as u64, mount_name_at(c, ptr)?, true)?;
    generated_stat(c, &p, true)?
        .map(|_| ())
        .ok_or(Errno::ENOENT)
}
/// Whether the path at `ptr`, its last link followed, names the node
/// `entry` where the kernel has it, not in another mount of it.
pub(crate) fn names_node(
    c: &Context<'_>,
    ptr: u64,
    entry: crate::devices::Entry,
) -> Result<bool, Errno> {
    names_node_at(
        c,
        ((-100i32) as u64, mount_name_at(c, ptr)?),
        (true, false),
        entry,
    )
}
/// [`names_node`] of the path `raw` from `dir`, as [`names_proc_at`] takes
/// them, its last link followed with `follow`.
pub(crate) fn names_node_at(
    c: &Context<'_>,
    (dir, raw): (u64, Vec<u8>),
    (follow, empty): (bool, bool),
    entry: crate::devices::Entry,
) -> Result<bool, Errno> {
    if raw.is_empty() && !empty {
        return Ok(false);
    }
    let p = place_at(c, dir, raw, follow)?;
    Ok(paludarium_vfs::normalize_path(&p).is_ok_and(|p| crate::devices::entry(&p) == Some(entry)))
}
/// The normalized path `p` with `/proc/self`, `/proc/thread-self`,
/// `/proc/net` and `/proc/mounts` taken as the links they are, to the
/// caller's own directories and files; the last two are not in a `/proc`
/// that has only the processes.
fn own_proc(c: &Context<'_>, p: &[u8]) -> Vec<u8> {
    let of_process = p.starts_with(b"/proc/net") || p.starts_with(b"/proc/mounts");
    if of_process && outside_subset(c, p) {
        return p.to_vec();
    }
    numbered(c, p).unwrap_or_else(|| p.to_vec())
}
/// [`own_proc`] of a path that is there; none for one that goes by way of
/// none of the links.
fn numbered(c: &Context<'_>, p: &[u8]) -> Option<Vec<u8>> {
    let below = p.strip_prefix(b"/proc/")?;
    let (name, rest) = below.split_at(below.iter().position(|&b| b == b'/').unwrap_or(below.len()));
    let thread = match name {
        b"self" | b"net" | b"mounts" => false,
        b"thread-self" => true,
        _ => return None,
    };
    let pid = own_number(c).ok()?;
    let tid = shown_number(c.tid).filter(|&tid| tid != 0)?;
    let mut path = format!("/proc/{pid}").into_bytes();
    if thread {
        path.extend_from_slice(format!("/task/{tid}").as_bytes());
    } else if name != b"self" {
        path.push(b'/');
        path.extend_from_slice(name);
    }
    path.extend_from_slice(rest);
    Some(path)
}
/// Whether `file` is one of the links at the top of `/proc` that lead to the
/// process that follows them.
fn leads_to_reader(file: &[u8]) -> bool {
    matches!(
        file,
        b"/proc/self" | b"/proc/thread-self" | b"/proc/net" | b"/proc/mounts"
    )
}
/// The path a descriptor keeps of `file`, which an open of `path` gave: by
/// way of `self` it is the opener's, under its number, as Linux's
/// descriptor holds the dentry, whoever has the descriptor later. One of
/// the links there opened itself stays the link it is.
fn kept_path(c: &Context<'_>, file: &dyn FileHandle, path: Vec<u8>) -> Vec<u8> {
    // Only in `/proc`, whose names the walk has followed.
    let path = match path.windows(2).any(|two| two == b"//") {
        true => paludarium_vfs::normalize_path(&path)
            .ok()
            .filter(|plain| in_proc(plain))
            .unwrap_or(path),
        false => path,
    };
    let link = || file.as_any().is_some_and(|v| v.is::<LinkPath>());
    if leads_to_reader(&path) && link() {
        return path;
    }
    numbered(c, &path).unwrap_or(path)
}
/// The place, under the caller's own numbers, of the kernel's `file` that a
/// mount shows at `place`, when that names it by way of `self` or
/// `thread-self`: `/tmp/p/<pid>/comm` for `/tmp/p/self/comm`.
fn own_place(file: &[u8], place: &[u8]) -> Option<Vec<u8>> {
    let below = file.strip_prefix(b"/proc/")?;
    let base = place.strip_suffix(below)?;
    let (pid, tid) = crate::proc::caller();
    let number = |id| shown_number(id).filter(|&n| n != 0);
    let (own, rest) = if let Some(rest) = below.strip_prefix(b"self/") {
        (number(pid)?.to_string(), rest)
    } else {
        let rest = below.strip_prefix(b"thread-self/")?;
        (format!("{}/task/{}", number(pid)?, number(tid)?), rest)
    };
    Some([base, own.as_bytes(), b"/", rest].concat())
}
/// The path `place` in the mount that a walk of `p` found `at` on: from that
/// mount's root where `p` has a start, as the mount may be covered since, else by
/// its text.
fn on_its_mount(
    namespaced: &paludarium_vfs::NamespacedFs,
    p: &Route,
    at: &paludarium_vfs::GeneratedAt,
    place: Vec<u8>,
) -> Route {
    let from_its_root = || {
        let root = namespaced.generated_root_on(at.unique)?.place;
        let rest = place.strip_prefix(&root[..])?;
        let on = namespaced.mount_above(at.unique, &root)?;
        Some(Route::on(on, root).join(rest))
    };
    (p.keeps_start().then(from_its_root).flatten()).unwrap_or_else(|| Route::from_root(&place[..]))
}
/// [`Files::through_generated`], with `/proc/self` and `/proc/thread-self`
/// on the way followed ([`own_proc`]), as Linux's walk follows them: the
/// generated file's path, and its place, through the bind mount while it
/// is still below the mount's source (`/tmp/p/<pid>` for `/tmp/p/self`
/// with `/proc` bound on `/tmp/p`), else where the link leads.
pub(crate) fn generated_place(
    c: &Context<'_>,
    p: &Route,
    follow: bool,
) -> Option<(Route, Vec<u8>)> {
    let (file, shown) = c.files.through_generated(p, follow)?;
    // A last link not followed stays the link it is.
    if !follow && leads_to_reader(&file) {
        return Some((file, shown));
    }
    let real = Route::from_root(own_proc(c, &file));
    if real == file {
        return Some((file, shown));
    }
    // The call goes on by the number, through the same mount.
    if let Some(through) = crate::proc_mounts::reached(&file) {
        crate::proc_mounts::reach(&real, through);
    }
    // At its own place, through no bind mount.
    if file == shown {
        return Some((real.clone(), real.into_shown()));
    }
    // The names the two share at their ends are the path below the
    // mount's root, so what is before them is the source and the place.
    let parts = |p: &[u8]| -> Vec<Vec<u8>> {
        p.split(|b| *b == b'/')
            .filter(|n| !n.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    };
    let (a, b) = (parts(&file), parts(&shown));
    let common = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let join = |names: &[Vec<u8>]| -> Vec<u8> {
        let mut out = Vec::new();
        for n in names {
            out.push(b'/');
            out.extend_from_slice(n);
        }
        if out.is_empty() {
            out.push(b'/');
        }
        out
    };
    let (source, place) = (join(&a[..a.len() - common]), join(&b[..b.len() - common]));
    let below = if source == b"/" {
        Some(&real[..])
    } else {
        real.strip_prefix(&source[..])
            .filter(|rest| rest.is_empty() || rest[0] == b'/')
    };
    let shown = match below {
        Some(rest) if place == b"/" && !rest.is_empty() => rest.to_vec(),
        Some(rest) => [&place[..], rest].concat(),
        None => real.to_vec(),
    };
    Some((real, shown))
}
/// [`mount_target`] of the path `raw`, as `kern_path` finds a bind mount's
/// source.
pub(crate) fn mount_path(
    c: &Context<'_>,
    raw: Vec<u8>,
    follow: bool,
) -> Result<Option<Route>, Errno> {
    mount_path_in(c, (-100i32) as u64, raw, follow)
}
/// [`mount_path`] of `raw` from the directory `dir` names, or with `empty`
/// (`AT_EMPTY_PATH`) of an empty `raw` the file `dir` names itself, its
/// last link not followed (`ENOENT` for an empty one without it).
pub(crate) fn mount_at(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
    empty: bool,
) -> Result<Option<Route>, Errno> {
    if !raw.is_empty() {
        return mount_path_in(c, dir, raw, follow);
    }
    if !empty {
        return Err(Errno::ENOENT);
    }
    if dir as i32 == -100 {
        return mount_path_in(c, dir, b".".to_vec(), false);
    }
    // One opened through a mount of a generated file names that mount,
    // where it is (`fsmount`'s own, a bind's).
    let d = *c.files.starting_descriptor(dir)?;
    if !shows_its_devpts(c.files, &d) {
        return Err(Errno::ENOENT);
    }
    // No walk leads there: not from a root of the process's own, which may not hold
    // it, as it does not hold a detached tree.
    mount_place(c, own_place_of(c, d), false)
}
/// Where the file of `d` is for a call that takes the descriptor itself: at the
/// place it was opened through, below what covers it since on its mount.
fn own_place_of(c: &Context<'_>, d: Descriptor) -> Route {
    let text = d.shown.clone().unwrap_or_else(|| d.path.clone());
    let place = descriptor_place(c.files, d).ok().flatten();
    place
        .filter(Route::keeps_start)
        .unwrap_or_else(|| Route::from_root(text))
}
/// Whether the file of descriptor `fd` is on one of the kernel's internal
/// mounts ([`Internal`]), which are in no mount namespace: a pipe, a memfd or
/// a namespace file, but not one opened through a bind mount of it.
pub(crate) fn on_internal_mount(c: &Context<'_>, fd: u64) -> Result<bool, Errno> {
    let d = *c.files.starting_descriptor(fd)?;
    let device = descriptor_device(c, &d);
    Ok(d.shown.is_none() && Internal::ALL.iter().any(|at| at.device() == device))
}
/// Where the file the kernel generates is that the path `p` leads to (its
/// last link followed with `follow`) in a mount of `/proc` or `/dev`, or of
/// a file in them, that `mount` made; none for any other path, and for a
/// file that is not there `ENOENT`.
fn in_a_mount(c: &Context<'_>, p: &Route, follow: bool) -> Result<Option<Route>, Errno> {
    let root = c.files.root_place();
    let namespaced = c.files.namespaced();
    let shown = namespaced.generated_in(&root, p, follow);
    let Some(at) = shown.filter(|at| !at.kernel_own) else {
        return Ok(None);
    };
    let Some((file, place)) = generated_place(c, p, follow) else {
        return Ok(None);
    };
    // A name in `/dev/shm`, or one root made in `/dev`, is no file of the
    // kernel's.
    if !Generated::of(&file).kernels() {
        return Ok(None);
    }
    generated_stat(c, &file, follow)?.ok_or(Errno::ENOENT)?;
    Ok(Some(on_its_mount(&namespaced, p, &at, place)))
}
/// The mount table, told the types of those of the resolved `paths` that
/// are files the kernel generates ([`paludarium_vfs::NamespacedFs::telling`]).
pub(crate) fn telling_types(c: &Context<'_>, paths: &[&Route]) -> paludarium_vfs::NamespacedFs {
    let namespaced = c.files.namespaced();
    let root = c.files.root_place();
    let types = paths.iter().filter_map(|path| {
        let at = namespaced
            .generated_in(&root, path, true)
            .filter(|at| !at.kernel_own)?;
        let view = crate::proc_mounts::View::of(at.instance, at.kept.as_ref());
        let stat = crate::proc_mounts::viewing(view, || {
            generated_stat(c, &Route::from_root(&at.file[..]), false)
        })
        .ok()
        .flatten()?
        .0;
        Some((at.unique, path.to_vec(), stat.mode & 0o170000 == 0o040000))
    });
    namespaced.telling(types.collect())
}
/// Whether the resolved `path` of a mount's source or target is a directory,
/// of a file the kernel generates too.
pub(crate) fn mounts_directory(c: &Context<'_>, path: &Route) -> Result<bool, Errno> {
    telling_types(c, &[path]).directory(path)
}
/// `EOPNOTSUPP` for a mount of `source` (none for a new tmpfs) on the
/// resolved `target` where the kernel finds each file by its path, in
/// `/proc` or `/dev`: there only a mount of a file the kernel generates is
/// seen.
pub(crate) fn seen_where_mounted(
    c: &Context<'_>,
    source: Option<&Route>,
    target: &Route,
) -> Result<(), Errno> {
    let generates = |path: &Route| {
        c.files
            .namespaced()
            .generated_in(&c.files.root_place(), path, true)
            .is_some()
    };
    if Generated::of(target).made() && !source.is_some_and(generates) {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}
fn mount_path_in(
    c: &Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    follow: bool,
) -> Result<Option<Route>, Errno> {
    let p = lookup_mount(c, dir, raw, follow)?;
    mount_place(c, p, follow)
}
/// [`mount_path_in`] of the place `p` its lookup found.
fn mount_place(c: &Context<'_>, p: Route, follow: bool) -> Result<Option<Route>, Errno> {
    let p = match descriptor_shown(c, &p, follow)? {
        Some(shown) => Route::from_root(shown),
        None => match followed(c, &p, follow)? {
            Some(Followed::Path { path, .. }) => path,
            Some(Followed::File(d)) => Route::from_root(d.path),
            None => p,
        },
    };
    // A file the kernel generates, in a mount of it that `mount` made: the
    // mount's names are the kernel's to find.
    if let Some(place) = in_a_mount(c, &p, follow)? {
        return Ok(Some(place));
    }
    if generated(&p) || paludarium_vfs::normalize_path(&p).is_ok_and(|p| Generated::of(&p).root()) {
        // A name that is not there is no file of the kernel's.
        let name = &p.prefix(crate::permissions::trimmed(&p).len());
        if Generated::of(name).kernels() {
            generated_stat(c, name, follow)?.ok_or(Errno::ENOENT)?;
        }
        return Ok(None);
    }
    c.files.fs().metadata(&p, follow)?;
    let resolved = if follow {
        resolved(c.files, &p)
    } else if p.keeps_start() {
        resolved_but_last(c.files, &p)
    } else {
        let p = Route::from_root(paludarium_vfs::normalize_in(&c.files.root(), &p)?);
        match p.iter().rposition(|&b| b == b'/') {
            Some(at) if p.len() > 1 => {
                let directory = resolved(c.files, &p.prefix(at.max(1)));
                directory.map(|d| d.join(&p[at + 1..]))
            }
            _ => Some(p),
        }
    };
    resolved.map(Some).ok_or(Errno::ENOENT)
}
/// [`resolved`] of `p`, whose last name stays as it is, a link too.
fn resolved_but_last(files: &Files, p: &Route) -> Option<Route> {
    let named = p.prefix(crate::permissions::trimmed(p).len());
    let (start, rest) = named.parted();
    let at = start.len() + rest.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
    match &named[at..] {
        b"" | b"." | b".." => resolved(files, &named),
        name => Some(resolved(files, &named.prefix(at))?.join(name)),
    }
}
/// `name` in directory `dir`.
fn child_of(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = dir.to_vec();
    if out != b"/" {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}
/// What `readlink` reads at the resolved `p`: the link the kernel generates
/// there, or the file system's.
fn read_link(c: &mut Context<'_>, p: Route) -> Result<Vec<u8>, Errno> {
    // `/proc/self` is a link to this process's directory, and each
    // entry of its `fd` to a descriptor's file.
    let p = generated_dots(c, &p)?;
    let p = crate::devices::through_link(&p).map_or(p, Route::from_root);
    if outside_subset(c, &p) {
        return Err(Errno::ENOENT);
    }
    generated_directories_on_the_way(c, &p, true)?;
    Ok(if p == b"/proc/self" {
        // Its number where the reader's `/proc` shows it; none outside the
        // PID namespace of a proc file system `mount` made.
        own_number(c)?.to_string().into_bytes()
    } else if let Some(path) = task_path(c, &p) {
        let task = tasks::find(c, &path)?;
        match tasks::link(&task, path.entry) {
            // Only a link is checked: another file is `EINVAL`.
            Some(target) => {
                tasks::check(c, &task, path.entry)?;
                let (left, removed) = (
                    tasks::left(&task, path.entry),
                    tasks::removed(&task, path.entry),
                );
                deleted(link_name(c, target?, left), removed)
            }
            None if path.entry == crate::proc::TaskEntry::Missing => {
                return Err(Errno::ENOENT);
            }
            None => return Err(Errno::EINVAL),
        }
    } else if let Some(entry) = crate::devices::entry(&p) {
        let crate::devices::Entry::Link(target) = entry else {
            return Err(Errno::EINVAL);
        };
        target.to_vec()
    } else if let Some(entry) = own_entry(c, &p) {
        if let Some(target) = own_link(c, entry) {
            deleted(
                link_name(c, target, own_left(c, entry)),
                own_removed(c, entry),
            )
        } else {
            let crate::proc::OwnEntry::Descriptor(n) = entry else {
                return Err(Errno::EINVAL);
            };
            let d = c
                .files
                .starting_descriptor(u64::from(n))
                .map_err(|_| Errno::ENOENT)?;
            from_reader(c, link_target(&Holder::of(c), &d)?)
        }
    } else {
        // Another file the kernel generates is no link (`EINVAL`), as
        // `do_readlinkat` finds, and one that is not there `ENOENT`.
        if Generated::of(&p).kernels() {
            match generated_stat(c, &p, false)? {
                None => return Err(Errno::ENOENT),
                Some((stat, ..)) if stat.mode & 0o170000 != 0o120000 => {
                    return Err(Errno::EINVAL);
                }
                Some(_) => {}
            }
        }
        // A link on the way to a link the kernel generates.
        match c.files.fs().readlink(&p) {
            Err(e) => return read_link(c, generated_target(c, &p, false, e)?),
            Ok(b) => b,
        }
    })
}
/// [`lookup`] of the path at `ptr`.
fn looked_up(
    c: &Context<'_>,
    dir: u64,
    ptr: u64,
    follow: bool,
) -> Result<(Route, crate::permissions::Found), Errno> {
    lookup(c, dir, path(c, ptr)?, follow)
}
/// The file `inotify_add_watch` watches, as Linux's `inotify_find_inode`
/// finds it: what the path at `ptr` names (the last symbolic link itself
/// without `follow`), a directory with `directory` (ENOTDIR), and one the
/// caller may read (EACCES); by its device and inode, with its file
/// system (`f_type`) and whether it is a directory.
pub(crate) fn watched(
    c: &Context<'_>,
    ptr: u64,
    follow: bool,
    directory: bool,
) -> Result<(crate::page_cache::Key, u64, bool), Errno> {
    let (p, _) = looked_up(c, (-100i32) as u64, ptr, follow)?;
    let ((stat, device, kind), asked) = found(c, &p, follow)?;
    let is_directory = stat.mode & 0o170000 == 0o040000;
    if directory && !is_directory {
        return Err(Errno::ENOTDIR);
    }
    may_watch(c, &stat, &asked)?;
    // `asked` goes whole at the end: it may hold the last of the file, whose
    // close is told by its status.
    let told = asked.held.as_ref().and_then(|d| d.told.as_ref());
    let device = told.map_or(device, |told| told.watched_by_link());
    Ok(((device, stat.inode), kind, is_directory))
}
/// What [`named`] gives.
type Named = (FileStat, u64, u64);
/// What the permission to watch a file is asked of ([`may_watch`]): what the
/// one lookup that gave its status found, as another would see what changed
/// meanwhile, or start from the proc file system the first one ended in.
pub(crate) struct Asked {
    /// What the task of a file a path named answers ([`task_entered`]).
    entered: Result<(), Errno>,
    /// The own path of a file the kernel makes, and of any that a descriptor
    /// given holds; empty for any other.
    path: Vec<u8>,
    /// The proc file system that path is of.
    view: Option<Arc<crate::proc_mounts::View>>,
    /// The open file found: any that a descriptor given holds, and one the
    /// kernel makes that the link of a descriptor leads to.
    held: Option<Descriptor>,
}
impl Asked {
    /// Of the file `d` holds, whose proc file system the call goes on in.
    fn of(d: Descriptor) -> Self {
        enter_own(&d);
        Self {
            entered: Ok(()),
            path: d.path.clone(),
            view: crate::proc_mounts::current(),
            held: Some(d),
        }
    }
}
/// [`named`], and what the permission to watch it is asked of. A descriptor's
/// link to a file the kernel makes leads to the open file, whatever its path
/// names by now.
fn found(c: &Context<'_>, p: &Route, follow: bool) -> Result<(Named, Asked), Errno> {
    let linked = match follow {
        true => linked_descriptor(c, p)?,
        false => None,
    };
    if let Some(d) = linked {
        enter_own(&d);
        if (d.told.is_none() || crate::mqueue::is_its(&*d.file)) && !is_namespace(&d) {
            // An ordinary file, or one that its mode alone decides for.
            let asked = Asked {
                entered: Ok(()),
                path: Vec::new(),
                view: crate::proc_mounts::current(),
                held: None,
            };
            return Ok((named_through(c, descriptor_followed(c.files, d)?)?, asked));
        }
        let stat = match is_namespace(&d) || gone_directory(&d).is_some() {
            true => d.file.stat()?,
            false => descriptor_stat(c, &d)?,
        };
        let named = (stat, descriptor_device(c, &d), descriptor_kind(c, &d)?);
        return Ok((named, Asked::of(d)));
    }
    let mut entered = Ok(());
    let (named, path) = match generated_stat_entered(c, p, follow, Some(&mut entered))? {
        // A last link not followed stays the link it is, and asks no task.
        Some((stat, device, _)) if !follow && leads_to_reader(p) => {
            entered = Ok(());
            ((stat, device, path_kind(c, p, follow)), p.to_vec())
        }
        Some((stat, device, _)) => ((stat, device, path_kind(c, p, follow)), own_proc(c, p)),
        None => match c.files.fs().metadata(p, follow) {
            // A link on the way to a file the kernel generates.
            Err(e) => return found(c, &generated_target(c, p, follow, e)?, follow),
            Ok(stat) => (
                (stat, watched_device(c, p, follow), path_kind(c, p, follow)),
                Vec::new(),
            ),
        },
    };
    let asked = Asked {
        entered,
        path,
        view: crate::proc_mounts::current(),
        held: None,
    };
    Ok((named, asked))
}
/// Whether the caller may watch or mark the file of `stat` (`path_permission`),
/// as for reading it: of what the lookup that gave `stat` found.
pub(crate) fn may_watch(c: &Context<'_>, stat: &FileStat, asked: &Asked) -> Result<(), Errno> {
    let held = asked.held.as_ref();
    crate::proc_mounts::viewing(asked.view.clone(), || {
        if let Some(d) = held {
            if let Some(end) = gone_directory(d) {
                return end.permission(c, stat, 4);
            }
            if let Some(asked) = held_task_permission(c, d)
                && asked?
            {
                return Ok(());
            }
        }
        asked.entered?;
        kernels_permission(c, &asked.path, held, stat, crate::permissions::MAY_READ)
    })
}
/// What the file of a task's directory that `d` holds asks of its task before
/// its mode is looked at, whatever its name leads to by now: none for one
/// that asks nothing, and whether the mode does not count: `fd` and
/// `map_files` are always the process's own to read (`proc_fd_permission`).
fn held_task_permission(c: &Context<'_>, d: &Descriptor) -> Option<Result<bool, Errno>> {
    use crate::proc::TaskEntry;
    if leads_to_reader(&d.path) {
        // The link itself (`O_PATH` with `O_NOFOLLOW`), which is no task's.
        return None;
    }
    let mut path = crate::proc::task_path(&d.path, c.process.pid, c.tid, true)?;
    match path.entry {
        TaskEntry::DescriptorInfo(_) | TaskEntry::DescriptorInfos | TaskEntry::Threads => {}
        TaskEntry::Directory if path.tid.is_none() => {}
        TaskEntry::Comm if path.tid.is_some() => {}
        TaskEntry::Descriptors | TaskEntry::MappedFiles => {}
        _ => return None,
    }
    const ESRCH: Errno = Errno(3);
    if held_inode(d).is_some_and(|inode| inode.task_gone(c.processes)) {
        return Some(Err(ESRCH));
    }
    // Its path has the numbers of its own proc file system.
    if let Some(view) = crate::proc_mounts::current() {
        let (pid, tid) = (view.task(path.pid), path.tid.map(|tid| view.task(tid)));
        let (Some(pid), false) = (pid, tid == Some(None)) else {
            return Some(Err(ESRCH));
        };
        (path.pid, path.tid) = (pid, tid.flatten());
    }
    if matches!(path.entry, TaskEntry::Descriptors | TaskEntry::MappedFiles) {
        // The number may be that of a thread.
        let own =
            path.pid == c.process.pid || c.processes.thread_leader(path.pid) == Some(c.process.pid);
        return Some(Ok(own));
    }
    let asked = tasks::held_permission(c, &path).unwrap_or(Err(ESRCH));
    Some(asked.map(|()| false))
}
/// What `fanotify_mark` marks (`fanotify_find_path`): the file the path at
/// `ptr` names from `dir` (the last symbolic link itself without `follow`, a
/// directory with `directory`), or the file of descriptor `dir` itself for
/// no path; by its device and inode, with its status and file system.
pub(crate) struct Marked {
    pub(crate) key: crate::page_cache::Key,
    pub(crate) stat: FileStat,
    pub(crate) kind: u64,
    /// The ID of the mount it is in, by the path that named it (or the
    /// descriptor's).
    pub(crate) mount: u64,
    /// What its permission is asked of ([`may_watch`]).
    pub(crate) asked: Asked,
}
pub(crate) fn marked(
    c: &Context<'_>,
    dir: u64,
    ptr: u64,
    follow: bool,
    directory: bool,
) -> Result<Marked, Errno> {
    let ((stat, device, kind), path, mount, asked) = if ptr == 0 {
        let d = *c.files.starting_descriptor(dir)?;
        if d.file.flags() & O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        let stat = d.file.stat()?;
        if directory && stat.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        let device = descriptor_device(c, &d);
        let mount = d.file.mount_held();
        let found = (stat, device, descriptor_kind(c, &d)?);
        let path = descriptor_at(c.files, &d);
        (found, path, mount, Asked::of(d))
    } else {
        let (p, _) = looked_up(c, dir, ptr, follow || directory)?;
        let (found, asked) = found(c, &p, follow || directory)?;
        if directory && found.0.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        match &asked.held {
            Some(d) => {
                let path = descriptor_at(c.files, d);
                (found, path, d.file.mount_held(), asked)
            }
            None => (found, p, None, asked),
        }
    };
    Ok(Marked {
        key: (device, stat.inode),
        mount: mount_id(c, device, stat.mode, &path, mount),
        stat,
        kind,
        asked,
    })
}
/// The device of the file `path` names, by the mount it is in once its
/// links are resolved, as the changes inotify hears of name it.
fn watched_device(c: &Context<'_>, path: &Route, follow: bool) -> u64 {
    let place = if follow {
        resolved(c.files, path)
    } else {
        path.iter().rposition(|&b| b == b'/').and_then(|at| {
            let directory = resolved(c.files, &path.prefix(at.max(1)))?;
            Some(directory.join(&path[at + 1..]))
        })
    };
    match place {
        Some(place) => device_at(c, &place, false),
        None => device_at(c, path, follow),
    }
}
/// `faccessat2(dirfd, path, mode, flags)`: with the real IDs, as Linux's
/// `access_override_creds` gives them, or the filesystem ones with
/// `AT_EACCESS`; root may read and write anything, and execute a directory
/// or a file with an execute bit. The whole call runs with them, so that the
/// way to the file and `/proc`'s own checks go by the same ones.
fn access(c: &mut Context<'_>, dir: u64, ptr: u64, mode: u64, flags: u64) -> Result<u64, Errno> {
    const AT_EACCESS: u64 = 0x200;
    if mode & !7 != 0 || flags & !(AT_SYMLINK_NOFOLLOW | AT_EACCESS | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & AT_EACCESS != 0 {
        return may_access(c, dir, ptr, mode, flags);
    }
    let checked = c.process.credentials.for_access();
    let own = std::mem::replace(&mut c.process.credentials, checked);
    let answer = may_access(c, dir, ptr, mode, flags);
    c.process.credentials = own;
    answer
}
/// [`access`] with the credentials the thread has now.
fn may_access(c: &Context<'_>, dir: u64, ptr: u64, mode: u64, flags: u64) -> Result<u64, Errno> {
    let creds = &c.process.credentials;
    let raw = path(c, ptr)?;
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    // The descriptor asked about, by its number or through its link.
    let mut held = None;
    let (mut stat, at, follow) = if raw.is_empty() && flags & AT_EMPTY_PATH != 0 {
        if dir as i32 == -100 {
            let cwd = c.files.cwd_reached()?;
            (named(c, &cwd, true)?.0, cwd, true)
        } else {
            let d = *c.files.starting_descriptor(dir)?;
            let found = (descriptor_stat(c, &d)?, descriptor_at(c.files, &d), false);
            held = Some(d);
            found
        }
    } else {
        no_generated_link_followed(c, dir, &raw, follow)?;
        let p = path_from(c, dir, &raw);
        let p = p
            .and_then(|p| relative_through_magic_links(c, &raw, p))
            .and_then(|p| {
                let linked = match follow {
                    true => last_link_past_magic(c, &p)?,
                    false => None,
                };
                let p = linked.unwrap_or(p);
                // As [`lookup`] does with the dots the path ends in.
                match first_dot(&p) {
                    Some(_) => generated_dots(c, &p),
                    None => Ok(p),
                }
            });
        let p = searched_first_as(c, creds, dir, &raw, p)?;
        no_led_link_followed(c, dir, &raw, follow)?;
        jumped_links_within_limit(c, &p, follow)?;
        crate::permissions::may_follow_links(c.files, creds, dir, &raw, follow)?;
        crate::permissions::search(c, creds, dir, &raw, follow)?;
        // A link on the way to a generated file is checked there, on its
        // own mount.
        let (stat, p) = match generated_stat(c, &p, follow)? {
            Some((stat, ..)) => (stat, p),
            None => match c.files.fs().metadata(&p, follow) {
                Err(e) => {
                    let (stat, _, _, target) = linked_generated(c, creds, &p, follow, e)?;
                    (stat, target)
                }
                Ok(stat) => (stat, p),
            },
        };
        (stat, p, follow)
    };
    // Looked up once, as another thread may put another file there: what
    // follows asks the file this look gave, by its own status. One that has
    // none (its task is gone) is asked by the link, as before.
    let mut by_held = held.is_some();
    // A mapping's link to memory that is on no mount.
    let mut unmounted = false;
    if follow {
        held = linked_descriptor(c, &at)?;
        if let Some(now) = held.as_ref().and_then(|d| descriptor_stat(c, d).ok()) {
            stat = now;
            by_held = true;
        }
        // Only `X_OK` and `W_OK` ask the mount of a mapping's file, and its
        // mode with it: the range may be of another file than a moment ago.
        if held.is_none() && mode & 3 != 0 && Generated::of(&at).in_proc() {
            match mapped_link(c, &at)? {
                Some(d) if d.file.mount_flags().is_some() => {
                    stat = descriptor_stat(c, &d)?;
                    held = Some(d);
                    by_held = true;
                }
                // A memfd and shared memory are on no mount of a namespace:
                // none is asked, and the mode is this file's.
                Some(d) => {
                    stat = d.file.stat()?;
                    unmounted = true;
                }
                None => {}
            }
        }
    }
    // A program's `exe` link asks as before: its file is opened by its path
    // after the exec, so it may be on another mount than the program was run
    // from (`limitations.md`).
    let program = follow && leads_to_program(c, &at);
    // Executing a regular file on a `noexec` mount (`path_noexec`): the
    // mount of the file a link of `/proc` leads to, not `/proc`'s.
    if mode & 1 != 0 && stat.mode & 0o170000 == 0o100000 {
        let refused = match &held {
            Some(d) if program => {
                let mounted_at = match descriptor_followed(c.files, d.clone())? {
                    Followed::Path { path, .. } => path,
                    Followed::File(d) => Route::from_root(d.path),
                };
                mount_says(c.files, &mounted_at, ST_NOEXEC)
            }
            Some(d) => runs_nothing(c.files, &*d.file, &descriptor_at(c.files, d)),
            // Not `/proc`'s, which runs nothing.
            None if unmounted => false,
            None => mount_says(c.files, &at, ST_NOEXEC),
        };
        if refused {
            return Err(Errno::EACCES);
        }
    }
    // Writing on a read-only file system is refused before the mode is asked:
    // the superblock of the mount the file was opened on, where it knows.
    let superblock = match &held {
        Some(d) if mode & 2 != 0 && !program => crate::permissions::held_superblock_read_only(d),
        _ => None,
    };
    let kept = matches!(stat.mode & 0o170000, 0o100000 | 0o040000 | 0o120000);
    match superblock {
        Some(read_only) if read_only && kept => return Err(Errno(30)), // EROFS
        Some(_) => {}
        None if mode & 2 != 0 && !program && c.files.fs().any_read_only() => {
            let named = match held.clone() {
                Some(d) => Some(match descriptor_followed(c.files, d)? {
                    Followed::Path { path, .. } => path,
                    Followed::File(d) => Route::from_root(d.path),
                }),
                None => None,
            };
            let named = named.as_ref().unwrap_or(&at);
            crate::permissions::superblock_writable(c.files, named, follow, &stat)?;
        }
        None => {}
    }
    // A process's own directory asks its permission whatever the mode, an
    // existence check too.
    let directory = held.as_ref().filter(|d| {
        let any = d.file.as_any();
        any.is_some_and(|any| any.is::<crate::proc::OwnDirectory>()) && !proc_task_gone(d)
    });
    match directory {
        Some(d) => {
            crate::proc_mounts::viewing(d.proc_view.clone(), || task_directory_entered(c, &d.path))
        }
        None => task_directory_entered(c, &at),
    }?;
    // An open file of /proc/sys is of the namespaces it was opened in.
    let opened = held
        .as_ref()
        .and_then(|d| crate::sysctl::opened_permission(&d.file, creds, mode));
    let named = held.as_ref().map_or(at.shown(), |d| &d.path);
    match (opened, crate::sysctl::entry(c, named)) {
        (Some(allowed), _) => allowed?,
        (None, Some(entry)) => crate::sysctl::permission(c, entry, creds, mode)?,
        (None, None) => crate::permissions::permission(creds, &stat, mode as u32)?,
    }
    // "SuS v2 requires we report a read only fs too": writing a file that
    // is not special.
    if mode & 2 != 0 && matches!(stat.mode & 0o170000, 0o100000 | 0o040000 | 0o120000) {
        match held.as_ref().filter(|_| by_held && !program) {
            Some(d) => crate::permissions::may_write_opened(c.files, d)?,
            None => crate::permissions::want_write(c.files, &at, follow)?,
        }
    }
    Ok(0)
}
/// The file of the mapping that the link of `map_files` at `path` leads to,
/// for a caller that may follow it, to ask its mount: none for another path.
fn mapped_link(c: &Context<'_>, path: &[u8]) -> Result<Option<Descriptor>, Errno> {
    let Some(path) = task_path(c, path) else {
        return Ok(None);
    };
    let crate::proc::TaskEntry::MappedFile(start, end) = path.entry else {
        return Ok(None);
    };
    let task = tasks::find(c, &path)?;
    tasks::check(c, &task, path.entry)?;
    tasks::may_follow_mapped(c)?;
    // The mapping and its file of one look: a second one may find another
    // file there. Where there is none any more, the link's own answer stands.
    Ok(tasks::mapped_file_at(&task, start, end))
}
/// What `statfs` reports for a pipe, a socket, /proc or a terminal: an
/// empty pseudo filesystem of type `kind`, with the page as its block, as
/// Linux's `simple_statfs` gives whatever the superblock's block size.
fn pseudo_fs(kind: u64) -> paludarium_host::FsStats {
    paludarium_host::FsStats {
        kind,
        block_size: u64::from(BLOCK_SIZE),
        name_max: 255,
        ..Default::default()
    }
}
/// What `statfs` reports for `entry` of `/dev`: devpts's for `/dev/pts` and
/// what is in it, else that of `/dev`'s devtmpfs, a tmpfs, with its limits
/// and what its files take of them.
fn device_statfs(
    c: &Context<'_>,
    entry: crate::devices::Entry,
) -> Result<paludarium_host::FsStats, Errno> {
    use crate::devices::Entry;
    match entry {
        Entry::Pts | Entry::Slave(_) | Entry::Ptmx { devpts: true } => {
            Ok(pseudo_fs(DEVPTS_SUPER_MAGIC))
        }
        _ => c.files.dev_names.0.statfs(b"/"),
    }
}
/// What `fstatfs` reports for the file `d` holds: an empty pseudo
/// filesystem for a namespace file (nsfs), a /proc file (procfs), a
/// terminal (devpts), a pipe, a socket, a pidfd (pidfs) or another file of
/// no type (Linux's anonymous inodes), else the statistics of the
/// filesystem of the mount it was opened on, wherever that is now.
fn descriptor_statfs(c: &Context<'_>, d: &Descriptor) -> Result<paludarium_host::FsStats, Errno> {
    let on_mount = match &d.keeps {
        Some(pin) => Some(pin.mount().statfs()),
        None => d.file.mount_statfs(),
    };
    if let Some((Some(stats), _)) = on_mount {
        return Ok(stats);
    }
    match own_file_system(c, d, on_mount.is_some(), d.file.stat()?.mode) {
        // hugetlbfs's internal mount has no size limit, so its `statfs`
        // gives no counts, and the huge page as its block.
        Some(crate::memfd::HUGETLBFS_MAGIC) => Ok(paludarium_host::FsStats {
            block_size: crate::hugetlb::HUGE_PAGE,
            ..pseudo_fs(crate::memfd::HUGETLBFS_MAGIC)
        }),
        Some(kind) => Ok(pseudo_fs(kind)),
        None => match crate::devices::entry(&d.path) {
            Some(entry) => device_statfs(c, entry),
            None => unheld_statfs(c, d),
        },
    }
}
/// [`own_file_system`] of the kernel's file at `path`.
fn own_file_system_at(path: &[u8]) -> Option<u64> {
    use crate::devices::Entry;
    match crate::devices::entry(path) {
        Some(Entry::Pts | Entry::Slave(_) | Entry::Ptmx { devpts: true }) => {
            Some(DEVPTS_SUPER_MAGIC)
        }
        Some(Entry::Mqueue | Entry::Queue) => Some(MQUEUE_MAGIC),
        Some(_) => None,
        // A namespace's file too, whose nsfs has no attributes either.
        None => Some(PROC_SUPER_MAGIC),
    }
}
/// Whether the caller may use the file at `path`, which `stat` describes,
/// in the ways of `mask`: a setting of `/proc/sys` by its own rule
/// (`proc_sys_permission`), `opened` as it was opened and `ENOENT` for one
/// that is gone, a process's own `fd` that is `opened` always
/// (`proc_fd_permission`: that of the task it was opened for, whose number
/// another may have by now, which a path alone does not tell), and any other
/// by its mode.
fn kernels_permission(
    c: &Context<'_>,
    path: &[u8],
    opened: Option<&Descriptor>,
    stat: &FileStat,
    mask: u32,
) -> Result<(), Errno> {
    let creds = &c.process.credentials;
    let setting = opened
        .and_then(|d| crate::sysctl::opened_permission(&d.file, creds, u64::from(mask)))
        .or_else(|| {
            let entry = crate::sysctl::entry(c, path)?;
            Some(crate::sysctl::permission(c, entry, creds, u64::from(mask)))
        });
    if let Some(allowed) = setting {
        return allowed;
    }
    let pid = c.process.pid;
    let descriptors = crate::proc::dentry(path, pid, c.tid)
        .is_some_and(|(.., rest)| matches!(&rest[..], b"fd" | b"map_files"));
    let own = opened
        .and_then(|d| d.file.as_any())
        .and_then(crate::proc::task_inode)
        .is_some_and(|inode| inode.is_of(pid, c.processes));
    if descriptors && own {
        return Ok(());
    }
    crate::permissions::permission(creds, stat, mask)
}
/// [`crate::permissions::times`] of the file `d` holds.
fn opened_times(
    c: &Context<'_>,
    d: &Descriptor,
    stat: &FileStat,
    touch: bool,
) -> Result<(), Errno> {
    if in_proc(&d.path) {
        return kernels_times(c, &d.path, Some(d), stat, touch);
    }
    crate::permissions::times(&c.process.credentials, stat, touch)
}
/// [`crate::permissions::times`] of the kernel's file at `path`, whose mode
/// does not decide for all of them ([`kernels_permission`]).
fn kernels_times(
    c: &Context<'_>,
    path: &[u8],
    opened: Option<&Descriptor>,
    stat: &FileStat,
    touch: bool,
) -> Result<(), Errno> {
    let creds = &c.process.credentials;
    match crate::permissions::times(creds, stat, touch) {
        Err(Errno::EACCES) | Ok(())
            if touch && !crate::permissions::owner_or_capable(creds, stat) =>
        {
            kernels_permission(c, path, opened, stat, crate::permissions::MAY_WRITE)
        }
        asked => asked,
    }
}
/// The type (`f_type`) of the file system of the kernel's own that the file
/// `d` holds is on, or `None` for one of a mount and for a node of `/dev`'s
/// devtmpfs. `mounted` says that the file knows a mount it was opened on,
/// and `mode` is its status's.
fn own_file_system(c: &Context<'_>, d: &Descriptor, mounted: bool, mode: u32) -> Option<u64> {
    use crate::devices::Entry;
    if is_namespace(d) {
        return Some(NSFS_MAGIC);
    }
    if in_proc(&d.path) {
        return Some(PROC_SUPER_MAGIC);
    }
    if is_terminal(c, d) {
        return Some(DEVPTS_SUPER_MAGIC);
    }
    // As `/dev/mqueue/` too.
    if crate::mqueue::is_its(&*d.file) || crate::permissions::trimmed(&d.path) == b"/dev/mqueue" {
        return Some(MQUEUE_MAGIC);
    }
    match crate::devices::entry(&d.path) {
        Some(Entry::Pts | Entry::Slave(_) | Entry::Ptmx { devpts: true }) => {
            return Some(DEVPTS_SUPER_MAGIC);
        }
        Some(_) => return None,
        None => {}
    }
    let any = d.file.as_any();
    if let Some(memfd) = any.and_then(|v| v.downcast_ref::<crate::memfd::Memfd>()) {
        return Some(if memfd.is_secret() {
            crate::memfd::SECRETMEM_MAGIC
        } else if memfd.is_huge() {
            crate::memfd::HUGETLBFS_MAGIC
        } else {
            // shmem's internal mount, which has no limit either.
            paludarium_vfs::TMPFS_MAGIC
        });
    }
    if any.is_some_and(|v| v.is::<crate::processes::PidFd>()) {
        return Some(PID_FS_MAGIC);
    }
    match mode & 0o170000 {
        _ if mounted => None,
        0o010000 => Some(PIPEFS_MAGIC),
        0o140000 => Some(SOCKFS_MAGIC),
        0 => Some(ANON_INODE_FS_MAGIC),
        _ => None,
    }
}
/// What `fstatfs` reports for the file `d` holds, of a file system its mount
/// does not tell of, as the machine's own: what its path is on, while that is
/// still the same file system, else what a mount of it is on.
fn unheld_statfs(c: &Context<'_>, d: &Descriptor) -> Result<paludarium_host::FsStats, Errno> {
    let device = descriptor_device(c, d);
    let fs = c.files.fs();
    if fs.device(&descriptor_at(c.files, d)) == device
        && let Ok(stats) = fs.statfs(&descriptor_at(c.files, d))
    {
        return Ok(stats);
    }
    c.files.namespaced().statfs_on(device)
}
/// `statfs`'s `f_flags` for `path`, whose file system `stats` describes:
/// the mount's ([`paludarium_vfs::FileSystem::statfs_flags`]) for one a
/// mount here holds; for `/proc`, `/dev` and the mounts on it those of the
/// mount the call reached the file through, or of the kernel's own; and
/// `ST_VALID` alone for the kernel's internal mounts (pipes, sockets,
/// anonymous inodes, pidfs, secretmem, a queue `mq_open` opened), which
/// `kern_mount` makes with no flag. With `opened` it is the path of an open
/// file, which stays on its mount whatever is mounted over it.
fn mount_statfs_flags(
    c: &Context<'_>,
    stats: &paludarium_host::FsStats,
    path: &Route,
    opened: bool,
) -> u64 {
    let internal = [
        PID_FS_MAGIC,
        ANON_INODE_FS_MAGIC,
        crate::memfd::SECRETMEM_MAGIC,
        crate::memfd::HUGETLBFS_MAGIC,
    ]
    .contains(&stats.kind)
        || [PIPEFS_MAGIC, SOCKFS_MAGIC].contains(&stats.kind);
    if internal || !path.starts_with(b"/") {
        return 0x20;
    }
    let own = [PROC_SUPER_MAGIC, DEVPTS_SUPER_MAGIC, MQUEUE_MAGIC].contains(&stats.kind);
    let namespace = stats.kind == NSFS_MAGIC;
    if own || namespace || generated(path) {
        let Some((flags, read_only, common)) = generated_statfs(c, path, namespace, opened) else {
            return 0x20;
        };
        use paludarium_vfs::mount_flags as mnt;
        return [
            (mnt::NOSUID, ST_NOSUID),
            (mnt::NODEV, ST_NODEV),
            (mnt::NOEXEC, ST_NOEXEC),
            (mnt::RELATIME, ST_RELATIME),
            (mnt::NOATIME, 0x400),
            (mnt::NODIRATIME, 0x800),
        ]
        .into_iter()
        .filter(|(flag, _)| flags & flag != 0)
        .fold(
            0x20 | u64::from(read_only.mount) | common & paludarium_vfs::ST_OF_SUPERBLOCK,
            |out, (_, bit)| out | bit,
        );
    }
    c.files.fs().statfs_flags(path)
}
/// The flags of the mount the running call reached the kernel's `path`
/// through, or of the kernel's own that holds it: the mount's, whether it
/// or its superblock is read-only, and its superblock's others. A
/// `namespace` file is on a mount of its own (a bind of it) or on nsfs's
/// internal one (none), never on the proc mount its link is on. A path the
/// call went on to by a link or a `.` of the kernel's (`/dev/fd/.`) is on
/// the mount a walk of it finds; an `opened` file no mount was noted for is
/// on the kernel's own.
fn generated_statfs(
    c: &Context<'_>,
    path: &[u8],
    namespace: bool,
    opened: bool,
) -> Option<(u32, paludarium_vfs::ReadOnly, u64)> {
    use crate::proc_mounts::Through;
    let holds = |kind: &str| !namespace || kind == "nsfs";
    let on = |place: &[u8]| {
        let (root, place) = (c.files.root_place(), Route::from_root(place));
        generated_mount_at(&c.files.namespaced(), &root, &place)
            .filter(|at| holds(at.kind))
            .map(|at| (at.flags, at.read_only, at.common))
    };
    let through = match crate::proc_mounts::reached(path) {
        Some(Through::Mount {
            flags,
            read_only,
            common,
            kind,
            ..
        }) => holds(kind).then_some((flags, read_only, common)),
        Some(Through::Place(place)) => on(&place),
        // A namespace's file is asked for where it shows, which tells
        // whether a mount of nsfs has it.
        Some(Through::Kept { place, .. }) if namespace => on(&place),
        Some(Through::Kept { pin, .. }) => {
            let mount = pin.mount();
            Some((mount.flags(), mount.read_only(), mount.common()))
        }
        None if opened => None,
        None => on(path),
    };
    if through.is_some() || namespace {
        return through;
    }
    let (_, base, first) = generated_mount(path)?;
    let own = c.files.namespaced().kernels_own_flags(base);
    Some(own.unwrap_or((first, paludarium_vfs::ReadOnly::default(), 0)))
}
/// `fstatfs`'s `f_flags` for `d`, whose file system `stats` describes: a
/// memfd is on the kernel's own tmpfs mount, and any other file on the one it
/// was opened on, wherever that is now; [`mount_statfs_flags`] of its path
/// tells for one that does not know its mount.
fn descriptor_statfs_flags(
    c: &Context<'_>,
    d: &Descriptor,
    stats: &paludarium_host::FsStats,
) -> u64 {
    let memfd = d
        .file
        .as_any()
        .is_some_and(|v| v.is::<crate::memfd::Memfd>());
    if memfd {
        return 0x20;
    }
    if let Some(pin) = &d.keeps {
        return pin.mount().statfs().1;
    }
    match d.file.mount_statfs() {
        Some((stats, flags)) if stats.is_some() || !generated(&d.path) => flags,
        _ => mount_statfs_flags(c, stats, &descriptor_at(c.files, d), true),
    }
}
/// Linux's 120-byte `struct statfs` of the file system on `device`, with
/// `f_flags` and `f_fsid` [`crate::fanotify::fsid`]'s.
fn write_statfs(
    c: &Context<'_>,
    addr: u64,
    s: paludarium_host::FsStats,
    device: u64,
    flags: u64,
) -> Result<u64, Errno> {
    let fsid = crate::fanotify::fsid(c, device, s.kind);
    let fsid = u64::from(fsid[0]) | u64::from(fsid[1]) << 32;
    let mut b = [0u8; 120];
    for (i, v) in [
        s.kind,
        s.block_size,
        s.blocks,
        s.blocks_free,
        s.blocks_available,
        s.files,
        s.files_free,
        fsid,
        s.name_max,
        s.block_size, // f_frsize
        flags,
    ]
    .iter()
    .enumerate()
    {
        b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    output_struct(c, addr, &b)?;
    Ok(0)
}
/// `AT_FDCWD`, as the 64-bit register holds it.
const AT_FDCWD: u64 = -100i64 as u64;
const UTIME_NOW: u64 = (1 << 30) - 1;
const UTIME_OMIT: u64 = (1 << 30) - 2;
/// `utimensat(dirfd, path, times, flags)`, in the order Linux checks it.
fn utimensat(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let now = || c.host.clock(ClockId::Realtime).map(i128::from);
    // Setting both times to now (`ATTR_TOUCH`) needs less than any other
    // change of them (`ATTR_TIMES_SET`).
    let mut touch = true;
    let mut valid = true;
    let (atime, mtime) = if a[2] == 0 {
        let now = now()?;
        (Some(now), Some(now))
    } else {
        let mut raw = [0u8; 32];
        c.mem
            .read(GuestAddr(a[2]), &mut raw)
            .map_err(|_| Errno::EFAULT)?;
        let field =
            |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
        let mut times = [None, None];
        for (slot, i) in times.iter_mut().zip([0, 2]) {
            let (seconds, nanos) = (field(i) as i64, field(i + 1));
            touch &= nanos == UTIME_NOW;
            *slot = match nanos {
                UTIME_OMIT => None,
                UTIME_NOW => Some(now()?),
                0..1_000_000_000 => Some(i128::from(seconds) * 1_000_000_000 + i128::from(nanos)),
                // Told once the file is found (`vfs_utimes`).
                _ => {
                    valid = false;
                    None
                }
            };
        }
        // Linux: "Nothing to do, we must not even check the path."
        if valid && times == [None, None] {
            return Ok(0);
        }
        (times[0], times[1])
    };
    if !valid {
        times_refused(c, a)?;
        return Err(Errno::EINVAL);
    }
    set_times_at(c, a, atime, mtime, touch)
}
/// What `utimensat` changes: the file of a descriptor, or the one at a path,
/// with what the walk to it found.
enum Timed {
    Descriptor(Descriptor),
    Path(Route, crate::permissions::Found),
}
/// What `utimensat` with the arguments `a` changes, once its flags are ones
/// it knows. The path is read once, as another thread may change it. A null
/// one with a descriptor is `futimens`, which takes the descriptor as `fdget`
/// does, as an `O_PATH` one is not; an empty one with `AT_EMPTY_PATH` takes it
/// as a path, or the working directory for `AT_FDCWD`.
fn timed(c: &Context<'_>, a: [u64; 6]) -> Result<Timed, Errno> {
    if a[3] & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let from_cwd = a[0] as i32 == -100;
    if a[1] == 0 && !from_cwd {
        if a[3] != 0 {
            return Err(Errno::EINVAL);
        }
        return opened_descriptor(c, a[0]).map(Timed::Descriptor);
    }
    let raw = path(c, a[1])?;
    if raw.is_empty() && a[3] & AT_EMPTY_PATH != 0 {
        if !from_cwd {
            return c.files.descriptor(a[0]).map(Timed::Descriptor);
        }
        let cwd = c.files.cwd_reached()?;
        let stat = path_stat(c, &cwd, true)?;
        return Ok(Timed::Path(cwd, crate::permissions::Found::of(stat)));
    }
    let follow = a[3] & AT_SYMLINK_NOFOLLOW == 0;
    lookup_linked(c, a[0], raw, follow).map(|(path, found)| Timed::Path(path, found))
}
/// What `utimensat` with the arguments `a` tells of before a time that is
/// none: its flags, and the descriptor or the file it does not find.
fn times_refused(c: &Context<'_>, a: [u64; 6]) -> Result<(), Errno> {
    let follow = a[3] & AT_SYMLINK_NOFOLLOW == 0;
    let p = match timed(c, a)? {
        Timed::Descriptor(_) => return Ok(()),
        Timed::Path(p, _) => p,
    };
    if follow && linked_descriptor(c, &p)?.is_some() {
        return Ok(());
    }
    match reached(c, &p, false)? {
        Some(Followed::Path { path, follow }) => path_stat(c, &path, follow).map(|_| ()),
        Some(Followed::File(_)) => Ok(()),
        None => path_stat(c, &p, follow).map(|_| ()),
    }
}
/// Linux's `do_utimes`: the times of the file `a[1]` names from `a[0]`
/// with the flags `a[3]`, or of descriptor `a[0]` for no path.
fn set_times_at(
    c: &mut Context<'_>,
    a: [u64; 6],
    atime: Option<i128>,
    mtime: Option<i128>,
    touch: bool,
) -> Result<u64, Errno> {
    let follow = a[3] & AT_SYMLINK_NOFOLLOW == 0;
    let (p, found) = match timed(c, a)? {
        Timed::Path(path, found) => (path, found),
        Timed::Descriptor(d) => {
            if let Some(changed) = change_open(c, &d, Change::Times { touch, mtime }) {
                return changed;
            }
            let writes = crate::permissions::want_write_opened(c.files, &d)?;
            let stat = d.file.stat()?;
            opened_times(c, &d, &stat, touch)?;
            return set_descriptor_times(c, &d, &stat, [atime, mtime], writes.as_ref()).map(|()| 0);
        }
    };
    match reached_to_change(c, &p, follow, false)? {
        Some((Followed::Path { path, follow }, writes)) => {
            let change = Change::Times { touch, mtime };
            if let Some(changed) = change_generated(c, &path, follow, change) {
                return changed;
            }
            let stat = c.files.fs().metadata(&path, follow)?;
            if writes.is_none() {
                crate::permissions::want_write(c.files, &path, follow)?;
            }
            crate::permissions::times(&c.process.credentials, &stat, touch)?;
            let fs = c.files.fs().allowed_by(writes.as_ref());
            fs.set_times(&path, follow, atime, mtime)?;
            fifo_ends_take_times(c, &path, &stat, mtime);
            return Ok(0);
        }
        Some((Followed::File(d), _)) => {
            if let Some(changed) = change_open(c, &d, Change::Times { touch, mtime }) {
                return changed;
            }
            let writes = crate::permissions::want_write_opened(c.files, &d)?;
            let stat = d.file.stat()?;
            opened_times(c, &d, &stat, touch)?;
            return set_descriptor_times(c, &d, &stat, [atime, mtime], writes.as_ref()).map(|()| 0);
        }
        None => {}
    }
    if let Some(changed) = change_generated(c, &p, follow, Change::Times { touch, mtime }) {
        return changed;
    }
    crate::permissions::want_write(c.files, &p, follow)?;
    if let Some(stat) = found.file {
        crate::permissions::times(&c.process.credentials, &stat, touch)?;
    }
    c.files.fs().set_times(&p, follow, atime, mtime)?;
    if let Ok(stat) = c.files.fs().metadata(&p, follow) {
        fifo_ends_take_times(c, &p, &stat, mtime);
    }
    Ok(0)
}
/// The open ends of the FIFO at `path`, which `stat` describes, show the
/// modification time `mtime` its node now has.
fn fifo_ends_take_times(c: &Context<'_>, path: &Route, stat: &FileStat, mtime: Option<i128>) {
    if stat.mode & 0o170000 == 0o010000 {
        crate::fifo::set_times(c, (device(c, path), stat.inode), mtime);
    }
}
/// Whether `path`, where the FIFO `file` that `stat` describes was opened,
/// still names its node, which is then the open ends' inode on Linux: by the
/// device too, as another file system may be on that path by now.
fn fifo_named(c: &Context<'_>, file: &dyn FileHandle, path: &Route, stat: &FileStat) -> bool {
    stat.mode & 0o170000 == 0o010000
        && path.first() == Some(&b'/')
        && c.files
            .fs()
            .metadata(path, false)
            .is_ok_and(|now| now.inode == stat.inode)
        && file.mount_device().is_none_or(|own| own == device(c, path))
}
/// The node of the FIFO `file`, opened at `path`, takes the mode and owner
/// its open ends now have, while that path still names it (`fchmod`,
/// `fchown`). The ends have changed already, as one inode does on Linux, so
/// a node that cannot follow (its name removed meanwhile) leaves the call's
/// success as it is, as [`crate::fifo::set_attributes`] does the other way.
fn fifo_node_takes_attributes(c: &Context<'_>, file: &Arc<dyn FileHandle>, path: &Route) {
    let Ok(stat) = file.stat() else {
        return;
    };
    if !fifo_named(c, &**file, path, &stat) {
        return;
    }
    let fs = c.files.fs();
    let _ = fs.set_owner(path, false, Some(stat.uid), Some(stat.gid));
    let _ = fs.set_mode(path, stat.mode & 0o7777);
}
/// The open ends of the FIFO at `path` take the mode and owner its node now
/// has (`chmod`, `chown`).
fn fifo_ends_take_attributes(c: &Context<'_>, path: &Route, follow: bool) {
    if let Ok(stat) = c.files.fs().metadata(path, follow)
        && stat.mode & 0o170000 == 0o010000
    {
        crate::fifo::set_attributes(c, (device(c, path), stat.inode), &stat);
    }
}
/// Sets the times of `file`, which descriptor `d` holds and `stat`
/// describes. A FIFO opened by a name that still names it is its file's
/// inode on Linux, so its file's times change too, which a `stat` of the
/// name shows; its open ends keep their own copy. `writes`, of the mount it was
/// opened on, allows the change.
fn set_descriptor_times(
    c: &Context<'_>,
    d: &Descriptor,
    stat: &FileStat,
    [atime, mtime]: [Option<i128>; 2],
    writes: Option<&MountPin>,
) -> Result<(), Errno> {
    if let Some(inode) = d.file.as_any().and_then(crate::proc::task_inode) {
        return inode.change_mtime(mtime);
    }
    if fifo_named(c, &*d.file, &descriptor_at(c.files, d), stat) {
        c.files.fs().allowed_by(writes).set_times(
            &descriptor_at(c.files, d),
            false,
            atime,
            mtime,
        )?;
    }
    d.file.set_times(atime, mtime)
}
/// `futimesat(dirfd, path, times)` and `utimes(path, times)`, as Linux's
/// `do_futimesat`: two `struct timeval`s (`EFAULT`), each with fewer than a
/// million microseconds (`EINVAL`, which `UTIME_NOW` and `UTIME_OMIT` are
/// too), or none for now; then `do_utimes` with no flags, so a null path
/// with a descriptor sets that descriptor's times.
fn futimesat(c: &mut Context<'_>, dirfd: u64, path: u64, times: u64) -> Result<u64, Errno> {
    let (atime, mtime, touch) = if times == 0 {
        let now = i128::from(c.host.clock(ClockId::Realtime)?);
        (now, now, true)
    } else {
        let [a_seconds, a_micros, m_seconds, m_micros] =
            crate::syscalls::read_words::<4>(c.mem, times)?;
        if [a_micros, m_micros]
            .iter()
            .any(|&micros| micros >= 1_000_000)
        {
            return Err(Errno::EINVAL);
        }
        let at = |seconds: u64, micros: u64| {
            i128::from(seconds as i64) * 1_000_000_000 + i128::from(micros) * 1000
        };
        (at(a_seconds, a_micros), at(m_seconds, m_micros), false)
    };
    set_times_at(
        c,
        [dirfd, path, 0, 0, 0, 0],
        Some(atime),
        Some(mtime),
        touch,
    )
}
/// `utime(path, times)`: a `struct utimbuf` of whole seconds (`EFAULT`), or
/// none for now, then `do_utimes` from the working directory.
fn utime(c: &mut Context<'_>, path: u64, times: u64) -> Result<u64, Errno> {
    let (atime, mtime, touch) = if times == 0 {
        let now = i128::from(c.host.clock(ClockId::Realtime)?);
        (now, now, true)
    } else {
        let [access, modification] = crate::syscalls::read_words::<2>(c.mem, times)?;
        let at = |seconds: u64| i128::from(seconds as i64) * 1_000_000_000;
        (at(access), at(modification), false)
    };
    set_times_at(
        c,
        [AT_FDCWD, path, 0, 0, 0, 0],
        Some(atime),
        Some(mtime),
        touch,
    )
}
/// The owner and group of a `chown` call, as kernel IDs: -1 leaves one as
/// it is, and one the caller's user namespace does not map is `EINVAL`
/// (`chown_common`).
fn owner_ids(c: &Context<'_>, uid: u64, gid: u64) -> Result<(Option<u32>, Option<u32>), Errno> {
    let user = &c.process.credentials.user;
    let id = |id: u64, ids: crate::users::Ids| match id as u32 {
        u32::MAX => Ok(None),
        id => user.kernel_of(ids, id).map(Some).ok_or(Errno::EINVAL),
    };
    Ok((
        id(uid, crate::users::Ids::User)?,
        id(gid, crate::users::Ids::Group)?,
    ))
}
/// The mode a file of `mode` has after `chown`, when it changes: as Linux's
/// `chown_common`, a file that is not a directory loses its set-user-ID bit,
/// and its set-group-ID bit when group execution is set or the caller may
/// not keep it (`keeps_sgid`, [`crate::permissions::chown`]), even when the
/// owner and group stay.
fn mode_after_chown(mode: u32, keeps_sgid: bool) -> Option<u32> {
    if mode & 0o170000 == 0o040000 {
        return None;
    }
    let mut kept = mode & !0o4000;
    if mode & 0o010 != 0 || !keeps_sgid {
        kept &= !0o2000;
    }
    (kept != mode).then_some(kept & 0o7777)
}
/// `fchown(fd, owner, group)` of the descriptor `d`.
fn chown_file(c: &Context<'_>, d: &Descriptor, uid: u64, gid: u64) -> Result<u64, Errno> {
    let (file, path) = (&d.file, &descriptor_at(c.files, d));
    if crate::proc_nodes::kept(path, true) {
        let (uid, gid) = owner_ids(c, uid, gid)?;
        return change_generated_file(c, path, false, Some(d), Change::Owner(uid, gid));
    }
    let _writes = crate::permissions::want_write_opened(c.files, d)?;
    let stat = file.stat()?;
    let (uid, gid) = owner_ids(c, uid, gid)?;
    let keeps_sgid = crate::permissions::chown(&c.process.credentials, &stat, uid, gid)?;
    if let Some(inode) = file.as_any().and_then(crate::proc::task_inode) {
        return inode.change_owner(uid, gid).map(|()| 0);
    }
    match file.set_owner(uid, gid) {
        // One that keeps no owner has nothing to refuse of none.
        Err(Errno::EPERM) if uid.is_none() && gid.is_none() => {}
        set => set?,
    }
    if let Some(mode) = mode_after_chown(stat.mode, keeps_sgid) {
        file.set_mode(mode)?;
    }
    // `chown_common`'s ATTR_KILL_PRIV: a file that is not a directory loses
    // its file capabilities (`cap_inode_killpriv`).
    if stat.mode & 0o170000 != 0o040000 {
        let mut without = |map: &mut paludarium_host::Xattrs| {
            crate::kept_xattrs::remove(map, crate::permissions::CAPS);
        };
        // An open FIFO's are its node's.
        let _ = if fifo_named(c, &**file, path, &stat) {
            c.files.fs().with_xattrs(path, false, &mut without)
        } else {
            file.with_xattrs(&mut without)
        };
    }
    fifo_node_takes_attributes(c, file, path);
    Ok(0)
}
/// `chown` of `path`; with `follow` false (`lchown`) a final symbolic link
/// itself, which has no set-user-ID bit to lose. A link in `/proc/self/fd`
/// that it follows leads to the descriptor's file ([`Followed`]).
fn chown_path(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
    uid: u64,
    gid: u64,
) -> Result<u64, Errno> {
    match reached_to_change(c, path, follow, true)? {
        // One of the kernel's own may be a queue, which its path reaches.
        Some((Followed::Path { path, follow }, None)) => chown_path(c, &path, follow, uid, gid),
        Some((Followed::Path { path, follow }, writes)) => {
            chown_there(c, (&path, follow), writes, uid, gid)
        }
        Some((Followed::File(d), _)) => chown_file(c, &d, uid, gid),
        None => chown_there(c, (path, follow), None, uid, gid),
    }
}
/// [`chown_path`] of the file at the path itself. `writes`, of the mount of the
/// descriptor whose link led there, allows the change.
fn chown_there(
    c: &Context<'_>,
    (path, follow): (&Route, bool),
    writes: Option<MountPin>,
    uid: u64,
    gid: u64,
) -> Result<u64, Errno> {
    if Generated::of(path).kernels() {
        let (uid, gid) = owner_ids(c, uid, gid)?;
        return change_generated_file(c, path, follow, None, Change::Owner(uid, gid));
    }
    let stat = c.files.fs().metadata(path, follow)?;
    if writes.is_none() {
        crate::permissions::want_write(c.files, path, follow)?;
    }
    let (uid, gid) = owner_ids(c, uid, gid)?;
    let keeps_sgid = crate::permissions::chown(&c.process.credentials, &stat, uid, gid)?;
    let fs = c.files.fs();
    fs.set_owner(path, follow, uid, gid)?;
    if let Some(mode) = mode_after_chown(stat.mode, keeps_sgid) {
        fs.set_mode(path, mode)?;
    }
    fifo_ends_take_attributes(c, path, follow);
    if stat.mode & 0o170000 != 0o040000 {
        let _ = fs.with_xattrs(path, follow, &mut |map| {
            crate::kept_xattrs::remove(map, crate::permissions::CAPS);
        });
    }
    Ok(0)
}
/// `fchmodat2`, as Linux's `do_fchmodat`: `fchmodat` with flags.
/// `AT_SYMLINK_NOFOLLOW` gives a symbolic link `EOPNOTSUPP`, since its mode
/// cannot change, and `AT_EMPTY_PATH` changes the descriptor's file.
fn fchmodat2(c: &Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    if a[3] & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let raw = path(c, a[1])?;
    let (p, stat) = if raw.is_empty() && a[3] & AT_EMPTY_PATH != 0 {
        if a[0] as i32 != -100 {
            let d = c.files.descriptor(a[0])?;
            if let Some(changed) = change_open(c, &d, Change::Mode(a[2] as u32)) {
                return changed;
            }
            let _writes = crate::permissions::want_write_opened(c.files, &d)?;
            let stat = d.file.stat()?;
            // `chmod_common` finds that a link takes none before who asks.
            if stat.mode & 0o170000 == 0o120000 {
                return Err(Errno::EOPNOTSUPP);
            }
            let mode = crate::permissions::chmod(&c.process.credentials, &stat, a[2] as u32)?;
            d.file.set_mode(mode)?;
            fifo_node_takes_attributes(c, &d.file, &descriptor_at(c.files, &d));
            return Ok(0);
        }
        let cwd = c.files.cwd_reached()?;
        if let Some(changed) = change_generated(c, &cwd, true, Change::Mode(a[2] as u32)) {
            return changed;
        }
        let stat = c.files.fs().metadata(&cwd, true)?;
        (cwd, stat)
    } else {
        let follow = a[3] & AT_SYMLINK_NOFOLLOW == 0;
        let (p, _) = lookup_linked(c, a[0], raw, follow)?;
        if let Some(target) = reached_to_change(c, &p, follow, true)? {
            return chmod_followed(c, target, a[2] as u32);
        }
        if let Some(changed) = change_generated(c, &p, follow, Change::Mode(a[2] as u32)) {
            return changed;
        }
        // A link in `/proc` or `/dev` not followed is a symbolic link too.
        let stat = match generated_stat(c, &p, follow)? {
            Some((stat, ..)) => stat,
            None => c.files.fs().metadata(&p, follow)?,
        };
        (p, stat)
    };
    crate::permissions::want_write(c.files, &p, a[3] & AT_SYMLINK_NOFOLLOW == 0)?;
    if stat.mode & 0o170000 == 0o120000 {
        return Err(Errno::EOPNOTSUPP);
    }
    let mode = crate::permissions::chmod(&c.process.credentials, &stat, a[2] as u32)?;
    c.files.fs().set_mode(&p, mode)?;
    fifo_ends_take_attributes(c, &p, a[3] & AT_SYMLINK_NOFOLLOW == 0);
    Ok(0)
}
/// The file of descriptor `fd` for a call that takes it as Linux's `fdget`
/// does (`fchmod`, `fchown`, `futimens`, `ftruncate`): an `O_PATH` descriptor is
/// `EBADF`, as only path calls (`AT_EMPTY_PATH`, a link in `/proc/self/fd`)
/// reach its file.
fn io_descriptor(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    opened_descriptor(c, fd).map(|d| d.file)
}
/// [`io_descriptor`] with all the descriptor has: a call that needs more than
/// the file takes both by this one look, as Linux's `fdget` does, since
/// another thread may put another file on the number at any time.
fn opened_descriptor(c: &Context<'_>, fd: u64) -> Result<Descriptor, Errno> {
    let d = c.files.descriptor(fd)?;
    if d.file.flags() & O_PATH != 0 {
        return Err(Errno::EBADF);
    }
    Ok(d)
}
/// Whether the name `name`, or the directory it is in, is in `/proc` or
/// `/dev` by its path ([`Generated::of`], `/dev/shm` apart) or in a mount
/// that shows files the kernel makes, wherever that is
/// (`NamespacedFs::generated_in`).
fn among_the_kernels(c: &Context<'_>, name: &Route) -> bool {
    let by_path = |path: &Route| {
        let place = path.normalized().unwrap_or_else(|_| path.clone());
        !matches!(Generated::of(&place), Generated::Outside | Generated::Shm)
    };
    let (namespaced, root) = (c.files.namespaced(), c.files.root_place());
    let shown = |path: &Route| namespaced.generated_in(&root, path, true).is_some();
    let parent = name.parent();
    by_path(name) || by_path(&parent) || shown(name) || shown(&parent)
}
/// What `filename_create` says of the new name `raw` of a link, `new`
/// from `dir`, before the file to link has a say: a last name too long
/// (`ENAMETOOLONG`), a directory that is searched, there (`ENOENT`) and one
/// (`ENOTDIR`), a name not in use (`EEXIST`) that ends in no slash
/// (`ENOENT`), and a mount that is not read-only (`EROFS`). Of a name in
/// `/proc` or `/dev`, or in a mount that shows the kernel's files or covers
/// a name there ([`among_the_kernels`]), only [`new_name_free`] is asked, as
/// before there was this.
fn new_name_alone(c: &Context<'_>, dir: u64, raw: &[u8], new: &Route) -> Result<(), Errno> {
    let name = new.prefix(crate::permissions::trimmed(new).len());
    if among_the_kernels(c, &name) {
        return new_name_free(c, dir, raw, new);
    }
    crate::permissions::long_new_name(c, &c.process.credentials, dir, raw)?;
    new_name_free(c, dir, raw, new)?;
    parent_there(c, &name)?;
    crate::permissions::new_name(c.files, dir, raw, false)?;
    crate::permissions::want_write_new(c.files, dir, raw, false)
}
/// The checks `filename_create` makes of a new name before a link that
/// fails later: its directory is searched, and the name is not there.
fn new_name_free(c: &Context<'_>, dir: u64, raw: &[u8], new: &Route) -> Result<(), Errno> {
    crate::permissions::search(c, &c.process.credentials, dir, raw, false)?;
    if c.files.fs().metadata(new, false).is_ok() {
        return Err(Errno::EEXIST);
    }
    Ok(())
}
/// The name `new`, which the caller found to be one that can be made
/// ([`new_name_alone`]), for the open file of `d`, which has none. Asked in
/// this order: the same mount as the file's (`EXDEV`), Landlock's check of a
/// link to the new directory from the one the file was made in, a directory
/// the thread may write and search (`EACCES`), a file of status `stat` that may
/// change (`EPERM`), then its file system, which
/// gives a name only to a file `O_TMPFILE` made without `O_EXCL` (else
/// `ENOENT`).
fn link_unnamed(
    c: &Context<'_>,
    (d, stat): (&Descriptor, &FileStat),
    (new_dir, new_raw): (u64, &[u8]),
    new: &Route,
) -> Result<u64, Errno> {
    crate::permissions::want_write_new(c.files, new_dir, new_raw, false)?;
    let fs = c.files.fs();
    let on = (d.file.mount_held()).unwrap_or_else(|| mount_of_name(c, &descriptor_at(c.files, d)));
    if on != fs.mount_id(&new.parent()) {
        return Err(EXDEV);
    }
    let name = &new.prefix(crate::permissions::trimmed(new).len());
    parent_there(c, name)?;
    match fs.metadata(name, false) {
        Ok(_) => return Err(Errno::EEXIST),
        Err(Errno::ENOENT) if new_raw.last() != Some(&b'/') => {}
        Err(error) => return Err(error),
    }
    if c.process.credentials.landlock != Default::default() {
        // Where the walk of the name leads: a `..` in it may follow a symbolic
        // link, so none is taken off the text.
        let above = match name.normalized() {
            Ok(normal) if Generated::of(&normal).kernels() => Some(normal.parent()),
            _ => resolved(c.files, &name.parent()),
        };
        let last = name.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
        let named = above.ok_or(Errno::ENOENT)?.join(&name[last..]);
        // The file itself has no name there, which another may have.
        let old = descriptor_at(c.files, d);
        let itself = (descriptor_device(c, d), stat.inode);
        let object = |p: &Route| (*p == old).then_some(itself).or_else(|| identity(c, p));
        let link = crate::landlock::Move::Link;
        crate::landlock::moved_as(c, &object, link, (&old, stat), (&named, None))?;
    }
    crate::permissions::create(c, &c.process.credentials, new_dir, new_raw, false)?;
    attributes::unchangeable(stat)?;
    fs.link_file(&*d.file, new)?;
    Ok(0)
}
/// `link(old, new)` and `linkat(olddir, old, newdir, new, flags)`, as
/// Linux's `do_linkat`: `AT_SYMLINK_FOLLOW` follows a symbolic link the old
/// path ends in, and a link in `/proc/self/fd` to the descriptor's file, and
/// `AT_EMPTY_PATH` with an empty old path links the file `olddir` holds
/// (the working directory's, a directory, is EPERM). The old name is looked
/// up, the new one must not be there (EEXIST) and be on the same mount
/// (EXDEV), then `fs.protected_hardlinks` asks whose file it is
/// ([`crate::permissions::may_link`]), all before `may_create`. A file no
/// path names any more is ENOENT, as Linux's `vfs_link` finds it with no
/// links, after the checks of [`link_unnamed`] for a regular one, and a memfd, a pipe or a socket is on a filesystem of its own
/// (EXDEV).
fn link(c: &Context<'_>, n: u64, a: [u64; 6]) -> Result<u64, Errno> {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    let ((old_dir, old_ptr), (new_dir, new_ptr), flags) = if n == 86 {
        (((-100i32) as u64, a[0]), ((-100i32) as u64, a[1]), 0)
    } else {
        ((a[0], a[1]), (a[2], a[3]), a[4])
    };
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let follow = flags & AT_SYMLINK_FOLLOW != 0;
    let old_raw = path(c, old_ptr)?;
    if !(old_raw.is_empty() && flags & AT_EMPTY_PATH != 0) {
        let new_raw = name_path(c, new_ptr)?;
        let old_path = path_from(c, old_dir, &old_raw);
        let old_path = searched_first(c, old_dir, &old_raw, old_path)?;
        let old_name = queue_name(&old_path);
        // A file that is no queue and none of the kernel's in `/proc` or
        // `/dev`: the new name's own lookup answers for such a one only.
        let plain = old_name.is_none() && !generated(&old_path);
        // The old name is looked up before the new one.
        if plain && let Err(error) = queue_long(c, new_dir, &new_raw) {
            link_old_there(c, (old_dir, &old_raw, follow), old_name.as_deref())?;
            return Err(error);
        }
        let new_name = queue_name(&named_parent_through(c, new_dir, new_raw.clone())?);
        if old_name.is_some() || new_name.is_some() {
            // The old name is looked up before the new one's way is asked.
            if way_closed(c, new_dir, &new_raw) {
                link_old_there(c, (old_dir, &old_raw, follow), old_name.as_deref())?;
                return Err(Errno::EACCES);
            }
            return link_queue(
                c,
                (old_dir, old_raw, follow),
                (new_dir, &new_raw),
                (old_name, new_name),
                plain,
            );
        }
    }
    // A queue's descriptor is on its `mqueue` mount: `/dev/mqueue` for one
    // opened there, whose root has no `link`, else one mounted nowhere.
    if old_raw.is_empty() && flags & AT_EMPTY_PATH != 0 && old_dir as i32 != -100 {
        let d = *c.files.starting_descriptor(old_dir)?;
        if crate::mqueue::is_queue(&*d.file) {
            let new_raw = name_path(c, new_ptr)?;
            let new = linked_parent_through(c, new_dir, &new_raw)?;
            let name = queue_name(&new);
            match &name {
                Some(name) if crate::mqueue::mounted_there(c, name)? => {
                    return Err(Errno::EEXIST);
                }
                Some(_) => {}
                None => new_name_free(c, new_dir, &new_raw, &new)?,
            }
            if name.is_none() || queue_name(&d.path).is_none() {
                return Err(EXDEV);
            }
            crate::mqueue::may_change_root(c)?;
            return Err(Errno::EPERM);
        }
    }
    let target = if old_raw.is_empty() && flags & AT_EMPTY_PATH != 0 {
        if old_dir as i32 == -100 {
            Followed::Path {
                path: c.files.path(old_dir, b".".to_vec())?,
                follow: false,
            }
        } else {
            let d = *c.files.starting_descriptor(old_dir)?;
            // `LOOKUP_LINKAT_EMPTY`: a description opened with other
            // credentials than the thread's now (another thread's, a
            // parent's before `fork`, or its own before a change) links
            // only with `CAP_DAC_READ_SEARCH`.
            const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
            if d.opener
                .as_ref()
                .is_some_and(|opener| !opener.same(&c.files.opener.keyrings()))
                && !c.process.credentials.capable(CAP_DAC_READ_SEARCH)
            {
                return Err(Errno::ENOENT);
            }
            descriptor_followed(c.files, d)?
        }
    } else {
        let (old, _) = lookup_linked(c, old_dir, old_raw.clone(), follow)?;
        match followed(c, &old, follow)? {
            Some(target) => target,
            // A slash or a dot after a file, its link's own too.
            None if follow && c.files.fs().metadata(&old, true).err() == Some(Errno::ENOTDIR) => {
                return Err(Errno::ENOTDIR);
            }
            // A dangling symbolic link leads nowhere (ENOENT).
            None if follow => Followed::Path {
                path: looked_up_at(c.files, &old).ok_or_else(|| {
                    let failed = c.files.fs().metadata(&old, true).err();
                    failed.unwrap_or(Errno::ENOENT)
                })?,
                follow: false,
            },
            None => Followed::Path {
                path: old,
                follow: false,
            },
        }
    };
    let new_raw = name_path(c, new_ptr)?;
    let new = named_parent_through(c, new_dir, new_raw.clone())?;
    if let Followed::Path { path, .. } = &target
        && let Some(found) = generated_names::link_from(c, &old_raw, path, follow)
    {
        found?;
    }
    // The new name's way is searched once the old name is found.
    if way_closed(c, new_dir, &new_raw) {
        if let Followed::Path { path, .. } = &target
            && !generated(path)
        {
            c.files.fs().metadata(path, false)?;
        }
        return Err(Errno::EACCES);
    }
    let old = match target {
        Followed::Path { path, follow: true } => resolved(c.files, &path).unwrap_or(path),
        Followed::Path { path, .. } => path,
        // Not linkable: the new name is still looked up first.
        Followed::File(d) => {
            new_name_alone(c, new_dir, &new_raw, &new)?;
            let named = !d.path.is_empty()
                && d.file
                    .as_any()
                    .is_none_or(|v| !v.is::<crate::memfd::Memfd>());
            let on = || {
                (d.file.mount_held())
                    .unwrap_or_else(|| mount_of_name(c, &descriptor_at(c.files, &d)))
            };
            let new_name = &new.prefix(crate::permissions::trimmed(&new).len());
            if named && on() == mount_of_name(c, new_name) {
                let stat = d.file.stat()?;
                if c.processes.sysctls.protected_hardlinks() {
                    crate::permissions::may_link(&c.process.credentials, &stat)?;
                }
                // A regular file its descriptor's path no longer names,
                // which its file system may link by itself: one `O_TMPFILE`
                // made, named or not yet. One removed has no link left.
                if stat.mode & 0o170000 == 0o100000 {
                    return link_unnamed(c, (&d, &stat), (new_dir, &new_raw), &new);
                }
                // `vfs_link` asks the directory before it finds no link.
                let creds = &c.process.credentials;
                crate::permissions::create(c, creds, new_dir, &new_raw, false)?;
                return Err(Errno::ENOENT);
            }
            return Err(EXDEV);
        }
    };
    let new_seen = c.files.beside_a_node(&new, &old);
    if let Some(error) = generated_names::link_to(c, new_dir, &old, &new_raw, &new_seen) {
        return Err(error);
    }
    // A file of `/proc` or `/dev` (a link in `/proc/self/fd` not followed)
    // is on procfs or devtmpfs, which the new name is not.
    if generated(&old) {
        new_name_free(c, new_dir, &new_raw, &new)?;
        return Err(EXDEV);
    }
    crate::bpf_fs::lookup(c, &new)?;
    let source = c.files.fs().metadata(&old, false).ok();
    // `filename_create`'s ENAMETOOLONG, EEXIST and EROFS come before EXDEV.
    if source.is_some() {
        crate::permissions::long_new_name(c, &c.process.credentials, new_dir, &new_raw)?;
        crate::permissions::new_name(c.files, new_dir, &new_raw, false)?;
    }
    crate::permissions::want_write_new(c.files, new_dir, &new_raw, false)?;
    // `EXDEV`, which the link finds below, is another mount's, a bind mount
    // of the same files too. It comes after `filename_create`'s walk to the
    // new name, which is not there, and before `may_linkat`'s check, which
    // comes before `vfs_link`'s permission to write the directory.
    let new_name = &new.prefix(crate::permissions::trimmed(&new).len());
    let one_mount =
        c.files.fs().mount_id_at(&old, false) == c.files.fs().mount_id_at(new_name, false);
    let protected = c.processes.sysctls.protected_hardlinks();
    if let Some(source) = &source
        && (protected || !one_mount)
    {
        new_name_free(c, new_dir, &new_raw, new_name)?;
        parent_there(c, &new)?;
        if one_mount {
            crate::permissions::may_link(&c.process.credentials, source)?;
        }
    }
    if source.is_some() && one_mount {
        crate::permissions::create(c, &c.process.credentials, new_dir, &new_raw, false)?;
    }
    // Landlock's check (`hook_path_link`) of a new name on the same
    // filesystem, whatever the permission walk found.
    if c.process.credentials.landlock != Default::default()
        && one_mount
        && let (Some((old_path, Some(old_stat))), Some((new_path, None))) =
            (landlock_named(c, &old), landlock_named(c, &new))
    {
        let link = crate::landlock::Move::Link;
        crate::landlock::moved(c, link, (&old_path, &old_stat), (&new_path, None))?;
    }
    // `vfs_link`: no link to an append-only or immutable file (EPERM).
    if let Some(source) = &source
        && one_mount
    {
        attributes::unchangeable(source)?;
    }
    c.files.fs().link(&old, &new)?;
    Ok(0)
}
/// `getdents` and `getdents64(fd, buf, count)`: the directory's entries
/// from its position on, as many as fit in `count` bytes, as Linux's
/// `filldir` and `filldir64` write them (`EINVAL` when not even the first
/// fits). `old` writes the `linux_dirent` of `getdents`, whose `d_type` is
/// the last byte of each entry.
fn directory_entries(
    c: &mut Context<'_>,
    fd: u64,
    buf: u64,
    count: u32,
    old: bool,
) -> Result<u64, Errno> {
    let d = c.files.descriptor(fd)?;
    let stat = d.file.stat()?;
    if stat.mode & 0o170000 != 0o040000 {
        return Err(Errno::ENOTDIR);
    }
    // A removed directory lists nothing, not even `.` and `..` (`IS_DEADDIR`
    // in `iterate_dir`).
    if stat.links == 0 && !Generated::of(&d.path).kernels() {
        return Err(Errno::ENOENT);
    }
    // A task's directory lists nothing once the task is gone
    // (`proc_pident_readdir`), and its `net` is `EINVAL`, as without a
    // namespace below.
    if proc_task_gone(&d) {
        let net =
            below_task(&d.path).is_some_and(|below| below.last().is_some_and(|n| n == b"net"));
        return Err(if net { Errno::EINVAL } else { Errno::ENOENT });
    }
    let task = task_path(c, &d.path);
    let entries = match own_entry(c, &d.path) {
        _ if tasks::is_root(&d.path) => tasks::root_entries(c),
        _ if let Some(crate::sysctl::Entry::Directory(directory)) =
            crate::sysctl::entry(c, &d.path) =>
        {
            crate::sysctl::entries(c, directory)
        }
        _ if crate::proc::is_sysvipc(&d.path) => crate::proc::sysvipc_entries(),
        _ if let Some(path) = task => {
            let task = tasks::find(c, &path)?;
            // `proc_tgid_net_readdir`, of a task with no namespace left.
            if path.entry == crate::proc::TaskEntry::Net
                && tasks::namespace(&task, crate::namespaces::Entry::Net).is_none()
            {
                return Err(Errno::EINVAL);
            }
            let mut entries = tasks::entries(&task, path.entry);
            // `proc_map_files_readdir` asks `mm_access` after `.` and `..`,
            // at each call.
            if path.entry == crate::proc::TaskEntry::MappedFiles
                && let Err(error) = tasks::may_list_mapped(c, &task)
            {
                entries.truncate(2);
                if d.file.seek(0, 1)? >= 2 {
                    return Err(error);
                }
            }
            entries
        }
        Some(crate::proc::OwnEntry::Descriptors) => descriptor_entries(c, false),
        Some(crate::proc::OwnEntry::DescriptorInfos) => descriptor_entries(c, true),
        Some(crate::proc::OwnEntry::Directory) => own_entries(),
        _ if crate::devices::entry(&d.path) == Some(crate::devices::Entry::Directory) => {
            let mut entries =
                crate::devices::entries(c.files.fs().metadata(&Route::from_root("/"), true)?.inode);
            // With them the directories others are mounted on, then the names
            // root added.
            let held = c.files.dev_names.0.read_dir(b"/")?;
            let (points, added): (Vec<_>, Vec<_>) = held
                .into_iter()
                .filter(|entry| !matches!(&entry.name[..], b"." | b".."))
                .partition(|entry| dev_mount_point(&[b"/dev/", &entry.name[..]].concat()));
            entries.extend(points);
            entries[2..].sort_by(|a, b| a.name.cmp(&b.name));
            entries.extend(added);
            entries
        }
        _ if crate::devices::entry(&d.path) == Some(crate::devices::Entry::Mqueue) => {
            crate::mqueue::mounted_entries(c, crate::devices::directory_stat().inode)
        }
        _ if crate::devices::entry(&d.path) == Some(crate::devices::Entry::Pts) => {
            crate::pty::Devpts::at(&c.files.devpts, &d.path)
                .ok_or(Errno::ENOENT)?
                .entries(crate::devices::directory_stat().inode)
        }
        _ => c.files.fs().read_dir(&descriptor_at(c.files, &d))?,
    };
    // Asked for with the first entry, which the last call has none of.
    let numbers = std::cell::OnceCell::new();
    let position = d.file.seek(0, 1)? as usize;
    let mut listed = d.listed.lock().unwrap_or_else(PoisonError::into_inner);
    listed.seek(position, &entries);
    let mut returned = Vec::new();
    // Linux keeps the count in an `int`: one past `i32::MAX` is negative,
    // so no entry fits.
    let room = usize::try_from(count as i32).unwrap_or(0);
    // A `linux_dirent` has its name after 18 bytes and its type in its last
    // byte; a `linux_dirent64` has the type, then the name, after 18.
    let name_at = if old { 18 } else { 19 };
    // Each field is written whole or not at all (`unsafe_put_user`), in
    // `filldir`'s order: the previous entry's `d_off` (an entry's own
    // position until the next one rewrites it), then `d_ino`, `d_reclen`,
    // `d_type`, the name's NUL and the name; the padding is left as it was.
    // An entry that faults is not taken and ends the call: the entries
    // before it are what it gives, and with none it is EFAULT.
    let put = |at: u64, bytes: &[u8]| c.mem.write(GuestAddr(at), bytes).is_ok();
    let (mut used, mut previous, mut faulted) = (0, 0, false);
    for e in entries.iter().filter(|e| !listed.names.contains(&e.name)) {
        let size = (name_at + e.name.len() + 1 + usize::from(old)).div_ceil(8) * 8;
        if used + size > room {
            if returned.is_empty() {
                return Err(Errno::EINVAL);
            }
            break;
        }
        let at = buf.wrapping_add(used as u64);
        let before = at.wrapping_sub(previous as u64);
        let offset = (position + returned.len()) as u64;
        let kind_at = at.wrapping_add(if old { size as u64 - 1 } else { 18 });
        let name = at.wrapping_add(name_at as u64);
        let inode = numbers
            .get_or_init(|| ListedInodes::of(c, &d.path, stat.inode))
            .as_ref()
            .and_then(|numbers| numbers.get(c, &e.name))
            .unwrap_or(e.inode);
        let written = crate::sockets::access_ok(before, size + previous).is_ok()
            && put(before.wrapping_add(8), &offset.to_le_bytes())
            && put(at, &inode.to_le_bytes())
            && put(at.wrapping_add(16), &(size as u16).to_le_bytes())
            && put(kind_at, &[e.kind])
            && put(name.wrapping_add(e.name.len() as u64), &[0])
            && put_name(&put, name, &e.name);
        if !written {
            faulted = true;
            break;
        }
        returned.push(&e.name);
        used += size;
        previous = size;
    }
    if returned.is_empty() {
        return if faulted { Err(Errno::EFAULT) } else { Ok(0) };
    }
    d.file.seek(returned.len() as i64, 1)?;
    listed.returned(&returned);
    // The last entry's `d_off` is the position after it.
    let last = buf.wrapping_add((used - previous) as u64 + 8);
    if !put(last, &((position + returned.len()) as u64).to_le_bytes()) {
        return Err(Errno::EFAULT);
    }
    Ok(used as u64)
}
/// A directory entry's name, written as `unsafe_copy_to_user` writes it: 8
/// bytes at a time, then 4, 2 and 1, each whole or not at all.
fn put_name(put: &impl Fn(u64, &[u8]) -> bool, at: u64, name: &[u8]) -> bool {
    let mut done = 0;
    for width in [8, 4, 2, 1] {
        while name.len() - done >= width {
            if !put(at.wrapping_add(done as u64), &name[done..done + width]) {
                return false;
            }
            done += width;
        }
    }
    true
}
/// `ustat(dev, ubuf)`, as Linux's: the free blocks and inodes of the
/// filesystem whose device `dev` is, in the "new" encoding `stat`'s
/// `st_dev` has (`new_decode_dev`), else `EINVAL`.
///
/// The devices are the mounts' superblocks' (0:1 the root, as [`device`]
/// numbers them), as `user_get_super` finds them, each with the counts
/// `statfs` gives it. procfs, devpts and mqueue have none free
/// (`simple_statfs`). The internal file systems'
/// ([`Internal`]) are devices too, with none free, as their
/// `simple_statfs` and the `shmem_statfs` of a tmpfs of no limits give.
///
/// The 32-byte
/// `struct ustat` has an `int f_tfree`, which takes the count's low bits as
/// C's conversion does, and an `unsigned long f_tinode`; its names are
/// empty.
fn ustat(c: &Context<'_>, dev: u32, buf: u64) -> Result<u64, Errno> {
    let mut b = [0u8; 32];
    if !Internal::ALL.iter().any(|fs| fs.device() == u64::from(dev)) {
        let mounts = c.files.fs().mounts();
        let mount = mounts
            .iter()
            .find(|m| m.device == u64::from(dev))
            .ok_or(Errno::EINVAL)?;
        let stats = path_statfs(c, &Route::from_root(&mount.path[..]))?;
        b[0..4].copy_from_slice(&(stats.blocks_free as i32).to_le_bytes());
        b[8..16].copy_from_slice(&stats.files_free.to_le_bytes());
    }
    output_struct(c, buf, &b)?;
    Ok(0)
}
/// Whether `flock` knows a request, and `None` for one with `LOCK_MAND`,
/// whose locks Linux no longer has: it does nothing.
fn flock_request(request: u64) -> Option<bool> {
    (request & 32 == 0).then_some(matches!(request as u32 & !4, 1 | 2 | 8))
}
/// EBADF for a call that takes its descriptors as Linux's `fdget` does,
/// which refuses an `O_PATH` one: reads and writes, `lseek`, `flock`,
/// `getdents`, `sendfile` and `copy_file_range`, and `fcntl` but for the
/// commands `check_fcntl_cmd` lets through (duplicating, the descriptor
/// flags and `F_GETFL`). A descriptor that is not open is left to the call.
/// `splice`, `tee` and `vmsplice` refuse one themselves (`splice::file`),
/// after the checks Linux makes before `fdget`.
fn refuse_path_only(c: &Context<'_>, n: u64, a: [u64; 6]) -> Result<(), Errno> {
    let descriptors: &[u64] = match n {
        // read, readv, writev, pread64, pwrite64, preadv, pwritev, preadv2,
        // pwritev2, lseek, getdents, getdents64
        0 | 8 | 17 | 18 | 19 | 20 | 78 | 217 | 295 | 296 | 327 | 328 => &a[..1],
        // flock, which looks at its request first
        73 if flock_request(a[1]) == Some(true) => &a[..1],
        // sendfile(out, in), copy_file_range(in, _, out)
        40 => &a[..2],
        326 => &[a[0], a[2]],
        // F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_DUPFD_QUERY, F_DUPFD_CLOEXEC
        72 if !matches!(a[1] as u32, 0..=3 | 1027 | 1030) => &a[..1],
        _ => return Ok(()),
    };
    for &fd in descriptors {
        // The call's own lookup is the one it holds: another thread may put
        // another file at `fd` until then.
        if c.files
            .unheld(fd)
            .is_ok_and(|d| d.file.flags() & O_PATH != 0)
        {
            return Err(Errno::EBADF);
        }
    }
    Ok(())
}
/// `chmod` of the file a link in `/proc/self/fd` leads to, which the
/// descriptor's access does not limit: an `O_PATH` one's file changes too,
/// as glibc's `fchmodat` with `AT_SYMLINK_NOFOLLOW` has it. A symbolic link
/// has a mode that cannot change (`EOPNOTSUPP`, Linux's `notify_change`).
/// `writes`, of the mount of that descriptor, allows the change.
fn chmod_followed(
    c: &Context<'_>,
    (target, writes): (Followed, Option<MountPin>),
    mode: u32,
) -> Result<u64, Errno> {
    let creds = &c.process.credentials;
    match target {
        Followed::Path { path, follow } => {
            if let Some(changed) = change_generated(c, &path, follow, Change::Mode(mode)) {
                return changed;
            }
            let stat = c.files.fs().metadata(&path, follow)?;
            if writes.is_none() {
                crate::permissions::want_write(c.files, &path, follow)?;
            }
            if stat.mode & 0o170000 == 0o120000 {
                return Err(Errno::EOPNOTSUPP);
            }
            let mode = crate::permissions::chmod(creds, &stat, mode)?;
            c.files.fs().set_mode(&path, mode)?;
            fifo_ends_take_attributes(c, &path, follow);
            Ok(0)
        }
        Followed::File(d) => {
            if let Some(changed) = change_open(c, &d, Change::Mode(mode)) {
                return changed;
            }
            let _writes = crate::permissions::want_write_opened(c.files, &d)?;
            let mode = crate::permissions::chmod(creds, &d.file.stat()?, mode)?;
            d.file.set_mode(mode)?;
            fifo_node_takes_attributes(c, &d.file, &descriptor_at(c.files, &d));
            Ok(0)
        }
    }
}
/// `fchownat(dirfd, path, owner, group, flags)`, in `do_fchownat`'s order:
/// the flags (EINVAL), then the path; an empty one with `AT_EMPTY_PATH`
/// names `dirfd` itself, or the working directory.
fn fchownat(c: &Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    if a[4] & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let raw = path(c, a[1])?;
    if raw.is_empty() && a[4] & AT_EMPTY_PATH != 0 {
        if a[0] as i32 != -100 {
            let d = c.files.descriptor(a[0])?;
            return chown_file(c, &d, a[2], a[3]);
        }
        let cwd = c.files.cwd_reached()?;
        return chown_path(c, &cwd, true, a[2], a[3]);
    }
    let follow = a[4] & AT_SYMLINK_NOFOLLOW == 0;
    let (p, _) = lookup_linked(c, a[0], raw, follow)?;
    chown_path(c, &p, follow, a[2], a[3])
}
pub(crate) fn output(c: &Context<'_>, addr: u64, b: &[u8]) -> Result<(), Errno> {
    c.mem.write(GuestAddr(addr), b).map_err(|_| Errno::EFAULT)
}
/// A struct copied out whole, as Linux's `copy_to_user` copies one: the
/// bytes up to a page the caller may not write are written, then
/// `EFAULT` ([`crate::syscalls::copy_out`]).
pub(crate) fn output_struct(c: &Context<'_>, addr: u64, b: &[u8]) -> Result<(), Errno> {
    if c.copy_out(addr, b) < b.len() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}
/// Linux's largest single read or write (`MAX_RW_COUNT`).
pub(crate) const MAX_RW_COUNT: usize = 0x7fff_f000;
/// What Linux asks of a `read`, `write`, `pread64` or `pwrite64` of `count`
/// bytes at `at` between the access mode and the file's own operation: whether
/// `file` has the operation at all (`EINVAL`), whether all the bytes are in the
/// user half (`EFAULT`), before the count is cut to [`MAX_RW_COUNT`], then
/// `position`, for a file that has one ([`area`]). From here on the call has
/// reached the file ([`crate::io_accounting::reached`]).
fn verified(
    file: &Arc<dyn FileHandle>,
    write: bool,
    at: u64,
    count: u64,
    position: Option<u64>,
) -> Result<(), Errno> {
    let operations = file.operations();
    if !operations.has(write) {
        return Err(Errno::EINVAL);
    }
    crate::sockets::access_ok_u64(at, count)?;
    if let Some(position) = position {
        area(file, count, position)?;
    }
    crate::io_accounting::reached();
    if operations == paludarium_host::Operations::Refusing {
        return Err(Errno::EINVAL);
    }
    Ok(())
}
/// [`verified`] for a write at the file's position.
pub(crate) fn verified_write(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    at: u64,
    count: u64,
) -> Result<(), Errno> {
    verified(file, true, at, count, position_asked(c, file, count, 0))
}
/// Whether the kernel asks for the position of a write of `count` bytes with
/// `flags` before all else. A file that does not look for itself
/// ([`FileHandle::refuses_past_end`]) is always asked. For one that does, a
/// write that it refuses did nothing yet, so that it is asked for only where
/// something would come first: a part of the write, or a wait or an effect of
/// `flags`, of `RLIMIT_FSIZE` or of memory a `userfaultfd` fills. Memory that
/// cannot be read asks for it then ([`unsought`]).
///
/// Nothing remembers where the position is: a seek, an append, a read or
/// write and another process of the host all move it.
fn asks_position(c: &Context<'_>, file: &Arc<dyn FileHandle>, count: u64, flags: u32) -> bool {
    !file.refuses_past_end()
        || flags != 0
        || count > crate::syscalls::WRITE_CHUNK as u64
        || c.group.fsize() != u64::MAX
        || paludarium_mmu::userfault_ever_registered()
}
/// The file's position, if it has one and it is asked for
/// ([`asks_position`]).
fn position_asked(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    count: u64,
    flags: u32,
) -> Option<u64> {
    if asks_position(c, file, count, flags) {
        file.seek(0, 1).ok()
    } else {
        None
    }
}
/// The error of a write of `count` bytes that failed with `error` in its file:
/// `EINVAL`, uncounted, where that is for a position the kernel did not ask
/// for ([`unsought`]), as a host refuses one with this or `EFBIG`.
pub(crate) fn write_error(file: &Arc<dyn FileHandle>, count: u64, error: Errno) -> Errno {
    if !matches!(error, Errno::EINVAL | Errno(27)) {
        return error;
    }
    unsought(file, count).err().unwrap_or(error)
}
/// The [`area`] of a write that failed, or whose memory cannot be read, for a
/// file whose position was not asked for before ([`asks_position`]).
pub(crate) fn unsought(file: &Arc<dyn FileHandle>, count: u64) -> Result<(), Errno> {
    let Ok(position) = file.seek(0, 1) else {
        return Ok(());
    };
    // Refused before the file, so not counted.
    area(file, count, position).inspect_err(|_| crate::io_accounting::not_reached())
}
/// Whether `count` bytes from `offset` are positions `file` can have, as
/// Linux's `rw_verify_area` asks before every read and write: an end past the
/// largest is `EINVAL`. A file of unsigned offsets takes a negative position,
/// and an end past `i64::MAX`, unless the count would carry it past the last
/// byte (`EOVERFLOW`).
fn area(file: &Arc<dyn FileHandle>, count: u64, offset: u64) -> Result<(), Errno> {
    if (count as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    // Neither is negative, so the sum does not wrap.
    if (offset as i64) >= 0 && offset + count <= i64::MAX as u64 {
        return Ok(());
    }
    if !unsigned_offsets(file) {
        return Err(Errno::EINVAL);
    }
    if (offset as i64) < 0 && count >= offset.wrapping_neg() {
        return Err(Errno::EOVERFLOW);
    }
    Ok(())
}
/// The answer of `lseek` for a file whose own [`FileHandle::seek`] tells
/// something else: whether reads and writes at an offset work on it. An
/// eventfd, a timerfd and an epoll have no such offset, but stay at 0 wherever
/// they are sought to; a BPF map or program cannot be sought in.
fn seeks_nowhere(file: &dyn std::any::Any) -> Option<Result<u64, Errno>> {
    if file.is::<crate::events::EventCounter>()
        || file.is::<crate::timerfd::TimerFile>()
        || file.is::<crate::epoll::EpollInstance>()
    {
        Some(Ok(0))
    } else if file.is::<crate::bpf::MapFile>() || file.is::<crate::bpf_prog::ProgFile>() {
        Some(Err(Errno::ESPIPE))
    } else {
        None
    }
}
/// Whether the file can be sought in (`FMODE_LSEEK`), if only to stay where
/// it is.
fn can_seek(file: &Arc<dyn FileHandle>) -> bool {
    match file.as_any().and_then(seeks_nowhere) {
        Some(answer) => answer.is_ok(),
        None => file.seek(0, 1).is_ok(),
    }
}
/// Whether the file seeks (Linux's `noop_llseek`, or nowhere at all) but is
/// not opened with FMODE_PREAD or FMODE_PWRITE.
fn seeks_without_position(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|any| {
        any.is::<crate::signalfd::SignalFile>()
            || any.is::<crate::inotify::Instance>()
            || any.is::<crate::fanotify::Group>()
            || any.is::<crate::userfaultfd::UserfaultFile>()
            || any.is::<crate::bpf::MapFile>()
            || any.is::<crate::bpf_prog::ProgFile>()
    })
}
/// Whether the file takes a position though it does not seek: a pidfd and a
/// namespace file, which are opened with FMODE_PREAD and FMODE_PWRITE.
fn positioned_without_seek(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|any| {
        any.is::<crate::processes::PidFd>() || any.is::<crate::namespaces::NamespaceFile>()
    })
}
/// Whether `sendfile` is refused what it asks of the file, and if so whether
/// it is refused even no bytes when it sends to what is no pipe: so it is
/// from a pidfd, a namespace file and a secret memfd, and not from
/// `/proc/<pid>/clear_refs`, which refuses only once bytes are asked for.
fn gives_no_read(file: &Arc<dyn FileHandle>) -> Option<bool> {
    let any = file.as_any()?;
    if any.is::<crate::proc::ClearRefsFile>() {
        return Some(false);
    }
    let secret = any
        .downcast_ref::<crate::memfd::Memfd>()
        .is_some_and(crate::memfd::Memfd::is_secret);
    (secret || positioned_without_seek(file)).then_some(true)
}
/// The file a positioned read or write uses, checked in the order of Linux's
/// `ksys_pread64` and `ksys_pwrite64` since its 697f252a941c: the descriptor
/// (EBADF), a position past `i64::MAX`, a negative one, for a file other than
/// one of unsigned offsets (EINVAL), a file without a position such as a pipe
/// or socket (ESPIPE), then the access mode (EBADF). Linux 7.0 refuses the
/// negative position first, for every file.
fn positioned(
    c: &Context<'_>,
    fd: u64,
    offset: u64,
    write: bool,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = c.files.file_of(fd)?;
    if (offset as i64) < 0 && !unsigned_offsets(&file) {
        return Err(Errno::EINVAL);
    }
    if !positioned_without_seek(&file) {
        file.seek(0, 1).map_err(|_| Errno::ESPIPE)?;
    }
    if seeks_without_position(&file) {
        return Err(Errno::ESPIPE);
    }
    if write && opened_without_pwrite(&file) {
        return Err(Errno::ESPIPE);
    }
    if !(if write {
        file.opened_to_write()
    } else {
        file.opened_to_read()
    }) {
        return Err(Errno::EBADF);
    }
    // Neither has a read or a write.
    if positioned_without_seek(&file) {
        return Err(Errno::EINVAL);
    }
    Ok(file)
}
/// Whether the open took `FMODE_PWRITE` away from the file, as `seq_open`
/// does. One of `/sys` opened to write has it back.
fn opened_without_pwrite(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|any| {
        crate::seq::seq_opened(any)
            || any
                .downcast_ref::<crate::proc::GeneratedFile>()
                .is_some_and(crate::proc::GeneratedFile::seq_opened)
            || any
                .downcast_ref::<crate::sysfs::Opened>()
                .is_some_and(crate::sysfs::Opened::is_attribute)
                && !file.opened_to_write()
    })
}
/// Whether the file has a `write_iter` (and `splice_write`), which an aio
/// write, and `splice`, `sendfile` and `copy_file_range` into it need
/// (`EINVAL` without): of `/proc`'s files only those of `/proc/sys` have
/// one, the others at most a plain `write`, as an eventfd has.
pub(crate) fn has_write_iter(file: &dyn FileHandle) -> bool {
    // `/dev/full` has a plain write only.
    if crate::devices::is(file, crate::devices::Kind::Full) {
        return false;
    }
    !file.as_any().is_some_and(|any| {
        any.is::<crate::proc::GeneratedFile>()
            || any.is::<crate::proc::ClearRefsFile>()
            || any.is::<crate::proc::MemFile>()
            || any.is::<crate::proc::PagemapFile>()
            || any.is::<crate::events::EventCounter>()
            || crate::seq::is_file(any)
    })
}
/// Whether the file is an eventfd.
fn is_counter(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any()
        .is_some_and(|any| any.is::<crate::events::EventCounter>())
}
/// Writes `buffers`, at least one byte in all, to a file without a
/// `write_iter` ([`has_write_iter`]), from `at`, which it moves, or, with none,
/// from the file's position: each buffer is a write of its own, as Linux's
/// `do_loop_readv_writev` makes them. A write not taken whole ends it, and
/// so does one that fails, whose error counts only with nothing written. An
/// empty buffer is a write of no bytes when it is the first, and none after
/// another. Where the next one starts is the file's to say: most of
/// `/proc`'s move no position.
fn write_buffers(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    buffers: &[(u64, usize)],
    mut at: Option<&mut u64>,
) -> Result<u64, Errno> {
    let mut done = 0;
    for (index, buffer) in buffers.iter().enumerate() {
        if index > 0 && buffer.1 == 0 {
            continue;
        }
        let bytes = written_from(
            c,
            file,
            std::slice::from_ref(buffer),
            buffer.1,
            at.as_deref().copied(),
            0,
        );
        let written = bytes.and_then(|bytes| {
            bytes.write(c, |c, _, b| {
                let Some(offset) = &mut at else {
                    return write_io_with(c, file, b, false, false);
                };
                let (count, next) = write_from(file, **offset, b)?;
                **offset = next;
                Ok(count as u64)
            })
        });
        match written {
            Ok(count) => {
                done += count;
                if count != buffer.1 as u64 {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}
/// What the `write` of a file without a `write_iter` gives for `b` at
/// `offset`: the count, and the position it leaves.
fn write_from(file: &Arc<dyn FileHandle>, offset: u64, b: &[u8]) -> Result<(usize, u64), Errno> {
    if let Some(result) = file
        .as_any()
        .and_then(|any| crate::seq::write_from(any, offset, b))
    {
        return result;
    }
    let count = write_at(file, offset, b, None)?;
    let moved = if unsigned_offsets(file) { count } else { 0 };
    Ok((count, offset.wrapping_add(moved as u64)))
}
/// Whether the file's positions are unsigned (Linux's
/// `FOP_UNSIGNED_OFFSET`, `unsigned_offsets`): `/proc/<pid>/mem`'s, whose
/// positions are addresses.
fn unsigned_offsets(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any()
        .is_some_and(|file| file.is::<crate::proc::MemFile>())
}
/// Whether the file is one of `/proc` or `/sys` that takes writes: it stats as
/// a regular file, but its write is the kernel's own, which makes no
/// `generic_write_checks`.
fn made_by_kernel(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|any| {
        any.is::<crate::proc::GeneratedFile>()
            || any.is::<crate::proc::ClearRefsFile>()
            || any.is::<crate::proc::MemFile>()
            || any.is::<crate::proc::PagemapFile>()
            || any.is::<crate::sysfs::Opened>()
            || crate::sysctl::is_file(any)
            || crate::seq::is_file(any)
    })
}
/// The greatest size of a file of `/proc`, which sets no `s_maxbytes` of
/// its own.
const PROC_MOST_BYTES: u64 = i32::MAX as u64;
/// The greatest size a file [`made_by_kernel`] may be asked for: /proc sets
/// no `s_maxbytes` of its own, and /sys the greatest.
fn most_bytes(file: &Arc<dyn FileHandle>) -> u64 {
    let of_sys = |any: &dyn std::any::Any| any.is::<crate::sysfs::Opened>();
    if file.as_any().is_some_and(of_sys) {
        i64::MAX as u64
    } else {
        PROC_MOST_BYTES
    }
}
/// Where reads of a regular file stop: at its size, but for /proc's files,
/// which say 0 as Linux's do and end where their `read` does. A message
/// queue's stop no sooner than its state line can end, whatever size a
/// truncate gave the file.
fn read_limit(file: &Arc<dyn FileHandle>, metadata: &FileStat) -> u64 {
    if file.as_any().is_some_and(|file| {
        file.is::<crate::proc::PagemapFile>()
            || file.is::<crate::proc::MemFile>()
            || crate::sysctl::is_file(file)
            || crate::seq::is_file(file)
            || file.is::<crate::proc::GeneratedFile>()
    }) {
        u64::MAX
    } else if crate::mqueue::is_queue(&**file) {
        metadata.size.max(crate::mqueue::FILENT_SIZE as u64)
    } else {
        metadata.size
    }
}
/// The bytes to transfer for a request of `count` at `offset`: at most
/// `MAX_RW_COUNT`, and for a read of a regular file no more than it holds.
/// An end past the largest offset is EINVAL, and reading a directory EISDIR.
fn request(
    file: &Arc<dyn FileHandle>,
    count: u64,
    offset: u64,
    read: bool,
) -> Result<usize, Errno> {
    area(file, count, offset)?;
    amount(file, count, offset, read)
}
/// [`request`] once [`area`] has passed.
fn amount(file: &Arc<dyn FileHandle>, count: u64, offset: u64, read: bool) -> Result<usize, Errno> {
    // Cut first, as the count may not fit a `usize` (wasm32).
    let len = usize::try_from(count.min(MAX_RW_COUNT as u64)).map_err(|_| Errno::EINVAL)?;
    if !read {
        return Ok(len);
    }
    let metadata = file.stat()?;
    match metadata.mode & 0o170000 {
        0o040000 => Err(Errno::EISDIR),
        // Saturating, so a remainder past usize (wasm32) does not wrap.
        0o100000 => Ok(len.min(
            usize::try_from(read_limit(file, &metadata).saturating_sub(offset))
                .unwrap_or(usize::MAX),
        )),
        _ => Ok(len),
    }
}
#[cfg(test)]
thread_local! {
    /// The most bytes [`buffer`] was asked for, for the tests.
    pub(crate) static MOST_ROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
fn buffer(len: usize) -> Result<Vec<u8>, Errno> {
    #[cfg(test)]
    MOST_ROOM.set(MOST_ROOM.get().max(len));
    let mut b = Vec::new();
    b.try_reserve(len).map_err(|_| Errno::ENOMEM)?;
    b.resize(len, 0);
    Ok(b)
}
/// A positioned read; a file kind without `read_at` reads through its
/// position, which is then put back.
fn read_at(file: &Arc<dyn FileHandle>, offset: u64, b: &mut [u8]) -> Result<usize, Errno> {
    let any = file.as_any();
    if let Some(result) = any.and_then(|any| crate::seq::read_at(any, offset, b)) {
        return result;
    }
    match file.read_at(offset, b) {
        Err(e) if e == Errno::ENODEV => {
            let position = file.seek(0, 1)?;
            file.seek(offset as i64, 0)?;
            let result = file.read(b);
            file.seek(position as i64, 0)?;
            result
        }
        result => result,
    }
}
/// A positioned write by `writer`, falling back like [`read_at`]; a sysctl
/// checks its writer again there ([`crate::sysctl::write_as`]), and with
/// none only as it was opened.
pub(crate) fn write_at(
    file: &Arc<dyn FileHandle>,
    offset: u64,
    b: &[u8],
    writer: Option<&crate::credentials::Credentials>,
) -> Result<usize, Errno> {
    match file.write_at(offset, b) {
        Err(e) if e == Errno::ENODEV => {
            let position = file.seek(0, 1)?;
            file.seek(offset as i64, 0)?;
            let result = writer
                .and_then(|writer| {
                    crate::sysctl::write_as(file, b, writer).or_else(|| {
                        crate::sysfs::write(
                            &**file,
                            b,
                            writer.capable(crate::credentials::CAP_SYS_TIME),
                        )
                    })
                })
                .unwrap_or_else(|| file.write(b));
            file.seek(position as i64, 0)?;
            result
        }
        result => result,
    }
}
/// The bytes of a `len`-byte write at `offset` (the file's position when
/// `None`) that RLIMIT_FSIZE lets through, as Linux's generic_write_checks:
/// an O_APPEND file starts at its size whatever the offset, as its pwrite
/// appends; only regular files are limited, and a write starting at or past
/// the limit raises SIGXFSZ and fails with EFBIG.
fn size_limited(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    offset: Option<u64>,
    len: usize,
) -> Result<usize, Errno> {
    size_limited_by(c, file, len, |metadata| {
        Ok(match offset {
            _ if file.flags() & 0o2000 != 0 => metadata.size,
            Some(offset) => offset,
            None => file.seek(0, 1)?,
        })
    })
}
/// [`size_limited`] for a write that starts at `start` whatever the file's
/// `O_APPEND` (`RWF_NOAPPEND`).
fn size_limited_from(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    start: u64,
    len: usize,
) -> Result<usize, Errno> {
    size_limited_by(c, file, len, |_| Ok(start))
}
/// The bytes of a `len`-byte write of a regular file that RLIMIT_FSIZE lets
/// through from where `start` says it starts.
fn size_limited_by(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    len: usize,
    start: impl FnOnce(&FileStat) -> Result<u64, Errno>,
) -> Result<usize, Errno> {
    if c.group.fsize() == u64::MAX || len == 0 {
        return Ok(len);
    }
    let metadata = file.stat()?;
    // Only a regular file's size is limited, and not one the kernel makes.
    if metadata.mode & 0o170000 != 0o100000 || made_by_kernel(file) {
        return Ok(len);
    }
    let room = size_room(c, start(&metadata)?)?;
    Ok(len.min(usize::try_from(room).unwrap_or(usize::MAX)))
}
/// A positioned write with `RWF_NOAPPEND`: at `offset` even in an
/// `O_APPEND` file ([`FileHandle::write_at_unappended`]). A kind without it
/// writes as [`write_at`] does if it has no position to append at (a
/// device); a regular file of such a kind gives `EOPNOTSUPP` rather than
/// append.
fn write_at_unappended(
    file: &Arc<dyn FileHandle>,
    offset: u64,
    b: &[u8],
    writer: Option<&crate::credentials::Credentials>,
) -> Result<usize, Errno> {
    match file.write_at_unappended(offset, b) {
        Err(e) if e == Errno::ENODEV => {
            if file.stat()?.mode & S_IFMT == S_IFREG {
                return Err(Errno::EOPNOTSUPP);
            }
            write_at(file, offset, b, writer)
        }
        result => result,
    }
}
/// Whether a write with `flags` turns its file's `O_APPEND` off
/// (`RWF_NOAPPEND`, which clears `IOCB_APPEND`).
fn unappended(file: &Arc<dyn FileHandle>, flags: u32) -> bool {
    flags & RWF_NOAPPEND != 0 && file.flags() & O_APPEND != 0
}
/// The bytes RLIMIT_FSIZE lets a regular file take from `start`, as Linux's
/// generic_write_check_limits: from the limit on none, raising SIGXFSZ and
/// failing with EFBIG.
fn size_room(c: &mut Context<'_>, start: u64) -> Result<u64, Errno> {
    let room = limit_room(c, start);
    if room.is_err() {
        crate::signals::file_too_large(c);
    }
    room
}
/// [`size_room`] without the signal.
fn limit_room(c: &Context<'_>, start: u64) -> Result<u64, Errno> {
    match c.group.fsize() {
        u64::MAX => Ok(u64::MAX),
        limit if start >= limit => Err(Errno(27)),
        limit => Ok(limit - start),
    }
}
const REGULAR: u32 = 0o100000;
/// A new inode number for a file on no mount (a pipe, a socket or a memfd),
/// so that no two share one, as Linux numbers its pipefs, sockfs and tmpfs
/// inodes.
pub(crate) fn anonymous_inode() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
/// The status of an anonymous inode of its own, as Linux's
/// `anon_inode_create_getfile` makes for an io_uring or a userfaultfd
/// (`alloc_anon_inode`): a new number, mode 0600 with its file type hidden
/// (`anon_inode_getattr`), one link, and the maker's `fsuid` and `fsgid`.
pub(crate) fn own_anonymous_inode(creds: &crate::credentials::Credentials) -> FileStat {
    FileStat {
        inode: anonymous_inode(),
        mode: 0o600,
        links: 1,
        uid: creds.fsuid,
        gid: creds.fsgid,
        ..FileStat::default()
    }
}
const DIRECTORY: u32 = 0o040000;
/// A guest `loff_t *` argument: none when null, else its value (EFAULT).
fn offset_argument(c: &Context<'_>, at: u64) -> Result<Option<u64>, Errno> {
    if at == 0 {
        return Ok(None);
    }
    c.mem
        .read_u64(GuestAddr(at))
        .map(Some)
        .map_err(|_| Errno::EFAULT)
}
/// Copies up to `count` bytes from `input` at `from` to `output` at `to`, in
/// pieces, stopping early at the input's end or a short write. An error
/// after some bytes are copied ends the copy with their count, as Linux
/// reports it on the next call. The pieces show only where `F_SEAL_GROW`
/// refuses one: they are then Linux's, the 16 pages of the input that the
/// pipe inside `splice_direct_to_actor` holds.
fn copy_bytes(
    input: &Arc<dyn FileHandle>,
    from: u64,
    output: &Arc<dyn FileHandle>,
    to: u64,
    count: u64,
    writer: &crate::credentials::Credentials,
) -> Result<u64, Errno> {
    let mut piece = buffer(usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20))?;
    let pipefuls = crate::memfd::growth_sealed(output);
    let mut done = 0;
    while done < count {
        let mut want = usize::try_from(count - done).map_or(piece.len(), |n| n.min(piece.len()));
        if pipefuls {
            want = want.min(16 * 4096 - ((from + done) % 4096) as usize);
        }
        let copied = read_at(input, from + done, &mut piece[..want]).and_then(|read| {
            let written = locked(output, || {
                write_at(output, to + done, &piece[..read], Some(writer))
            })?;
            Ok((read, written))
        });
        let (read, written) = match copied {
            Ok(counts) => counts,
            Err(_) if done > 0 => break,
            Err(error) => return Err(error),
        };
        done += written as u64;
        if read == 0 || written < read {
            break;
        }
    }
    Ok(done)
}
/// `fallocate(fd, mode, offset, len)`, with the checks of Linux's
/// vfs_fallocate in order. Files behave as on tmpfs: plain allocation (which
/// may grow the file) allocates the pages of the range, `FALLOC_FL_KEEP_SIZE`
/// keeps the size, `FALLOC_FL_PUNCH_HOLE` frees the pages it covers, and the
/// other modes give `EOPNOTSUPP`.
fn fallocate(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let d = opened_descriptor(c, a[0])?;
    fallocate_open(c, &d, a[1] as u32, (a[2] as i64, a[3] as i64))
}
/// `vfs_fallocate` of the range from `offset` of `len` bytes.
pub(crate) fn fallocate_open(
    c: &mut Context<'_>,
    d: &Descriptor,
    mode: u32,
    (offset, len): (i64, i64),
) -> Result<u64, Errno> {
    const KEEP_SIZE: u32 = 0x01;
    const PUNCH_HOLE: u32 = 0x02;
    // PUNCH_HOLE, COLLAPSE_RANGE, ZERO_RANGE, INSERT_RANGE, UNSHARE_RANGE
    // and WRITE_ZEROES; plain allocation is no bit.
    const MODE_MASK: u32 = 0xfa;
    const EOPNOTSUPP: Errno = Errno(95);
    if offset < 0 || len <= 0 {
        return Err(Errno::EINVAL);
    }
    if mode & !(MODE_MASK | KEEP_SIZE) != 0 {
        return Err(EOPNOTSUPP);
    }
    match mode & MODE_MASK {
        // Allocation, UNSHARE_RANGE and ZERO_RANGE take KEEP_SIZE or not.
        0 | 0x40 | 0x10 => {}
        PUNCH_HOLE if mode & KEEP_SIZE != 0 => {}
        // COLLAPSE_RANGE, INSERT_RANGE and WRITE_ZEROES do not take it.
        0x08 | 0x20 | 0x80 if mode & KEEP_SIZE == 0 => {}
        _ => return Err(EOPNOTSUPP),
    }
    if !d.file.opened_to_write() {
        return Err(Errno::EBADF);
    }
    let stat = d.file.stat()?;
    // `vfs_fallocate`: an append-only file only preallocates, and an
    // immutable one not even that (EPERM), before the file's type.
    if (mode & !KEEP_SIZE != 0 && attributes::append_only(&stat)) || attributes::immutable(&stat) {
        return Err(Errno::EPERM);
    }
    match stat.mode & 0o170000 {
        0o010000 => return Err(Errno::ESPIPE),
        DIRECTORY => return Err(Errno::EISDIR),
        REGULAR => {}
        _ => return Err(Errno(19)), // ENODEV
    }
    let end = offset.checked_add(len).ok_or(Errno(27))? as u64; // EFBIG
    let memfd = d
        .file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>());
    let by_kernel = made_by_kernel(&d.file);
    if by_kernel && end > most_bytes(&d.file) {
        return Err(Errno(27)); // EFBIG
    }
    // A secret file has no `fallocate`, nor has one of /proc or /sys.
    if by_kernel || memfd.is_some_and(crate::memfd::Memfd::is_secret) {
        return Err(Errno::EOPNOTSUPP);
    }
    match mode & MODE_MASK {
        0 => {
            let grows = end > stat.size;
            // Going past RLIMIT_FSIZE raises SIGXFSZ (inode_newsize_ok); a
            // memfd, a tmpfs file, is checked even with KEEP_SIZE, as
            // shmem_fallocate checks it, and then its F_SEAL_GROW.
            if grows && (mode & KEEP_SIZE == 0 || memfd.is_some()) && end > c.group.fsize() {
                crate::signals::file_too_large(c);
                return Err(Errno(27));
            }
            if let Some(memfd) = memfd {
                memfd.check_allocate(end)?;
            }
            // The pages of the range are allocated, and count in st_blocks.
            locked(&d.file, || {
                d.file.allocate(offset as u64, len as u64)?;
                // One `IN_MODIFY` for the call ([`accessed`]), as Linux's
                // `vfs_fallocate` gives, whatever size it changes.
                if grows && mode & KEEP_SIZE == 0 {
                    crate::inotify::unnoticed(|| d.file.truncate(end))?;
                }
                Ok::<_, Errno>(())
            })?;
        }
        PUNCH_HOLE => locked(&d.file, || d.file.zero_range(offset as u64, len as u64))?,
        _ => return Err(EOPNOTSUPP),
    }
    let remove = || crate::permissions::remove_set_ids(&c.process.credentials, &*d.file);
    match crate::mqueue::is_queue(&*d.file) {
        // Linux refuses the call, and tells nothing ([`notify_moved`]).
        true => crate::inotify::unnoticed(remove),
        false => remove(),
    };
    Ok(0)
}
/// `fallocate` of `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` over
/// `[offset, offset + len)` of `file`, as `madvise(MADV_REMOVE)` asks
/// Linux's vfs_fallocate for it, with [`fallocate`]'s checks in its order.
pub(crate) fn punch_hole(
    credentials: &crate::credentials::Credentials,
    file: &Arc<dyn FileHandle>,
    offset: u64,
    len: u64,
) -> Result<(), Errno> {
    if !file.opened_to_write() {
        return Err(Errno::EBADF);
    }
    let stat = file.stat()?;
    if attributes::append_only(&stat) || attributes::immutable(&stat) {
        return Err(Errno::EPERM);
    }
    match stat.mode & 0o170000 {
        0o010000 => return Err(Errno::ESPIPE),
        DIRECTORY => return Err(Errno::EISDIR),
        REGULAR => {}
        _ => return Err(Errno(19)), // ENODEV
    }
    if offset
        .checked_add(len)
        .is_none_or(|end| end > i64::MAX as u64)
    {
        return Err(Errno(27)); // EFBIG
    }
    let memfd = file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>());
    if memfd.is_some_and(crate::memfd::Memfd::is_secret) {
        return Err(Errno::EOPNOTSUPP);
    }
    locked(file, || file.zero_range(offset, len))?;
    crate::permissions::remove_set_ids(credentials, &**file);
    Ok(())
}
/// The descriptors a `close_range` acts on.
pub(crate) struct CloseRange {
    numbers: std::ops::RangeInclusive<u32>,
    /// `CLOSE_RANGE_EXCEPT`: those outside `numbers` instead.
    except: bool,
    /// `CLOSE_RANGE_CLOEXEC_ONLY`: of them, only the close-on-exec ones.
    cloexec_only: bool,
}
impl CloseRange {
    /// Whether the descriptor `n`, close-on-exec or not, is one of them.
    fn selects(&self, n: u32, cloexec: bool) -> bool {
        self.numbers.contains(&n) != self.except && (cloexec || !self.cloexec_only)
    }
}
/// `close_range(first, last, flags)`, as Linux master's: the arguments are
/// `unsigned int`s, numbers with no open descriptor are skipped,
/// `CLOSE_RANGE_CLOEXEC` marks instead of closing, `CLOSE_RANGE_EXCEPT` and
/// `CLOSE_RANGE_CLOEXEC_ONLY` choose others ([`CloseRange`]), and
/// `CLOSE_RANGE_UNSHARE` first gives this thread its own copy of a shared
/// table.
fn close_range(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    const CLOSE_RANGE_UNSHARE: u32 = 2;
    const CLOSE_RANGE_CLOEXEC: u32 = 4;
    const CLOSE_RANGE_EXCEPT: u32 = 8;
    const CLOSE_RANGE_CLOEXEC_ONLY: u32 = 16;
    const FLAGS: u32 =
        CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_EXCEPT | CLOSE_RANGE_CLOEXEC_ONLY;
    let (first, last, flags) = (a[0] as u32, a[1] as u32, a[2] as u32);
    // To set the flag and to close by it are two different calls.
    let both = CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_CLOEXEC_ONLY;
    if flags & !FLAGS != 0 || flags & both == both || first > last {
        return Err(Errno::EINVAL);
    }
    let range = CloseRange {
        numbers: first..=last,
        except: flags & CLOSE_RANGE_EXCEPT != 0,
        cloexec_only: flags & CLOSE_RANGE_CLOEXEC_ONLY != 0,
    };
    // A copy needs no room for the numbers it closes, but keeps all for
    // `CLOSE_RANGE_CLOEXEC`.
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        let closes = (flags & CLOSE_RANGE_CLOEXEC == 0).then_some(&range);
        *c.files = c.files.unshared(true, closes)?;
    }
    let mut fds = c.files.fds.lock().unwrap_or_else(PoisonError::into_inner);
    if flags & CLOSE_RANGE_CLOEXEC != 0 {
        for (&n, descriptor) in fds.iter_mut() {
            descriptor.cloexec |= range.selects(n, false);
        }
        return Ok(0);
    }
    let closed = fds
        .extract_if(.., |&n, d| range.selects(n, d.cloexec))
        .collect::<Vec<_>>();
    // The closed files are released only after the table is unlocked, from
    // the highest descriptor down.
    drop(fds);
    for (_, descriptor) in closed.into_iter().rev() {
        crate::record_locks::closed(c, &descriptor);
        crate::mqueue::closed(c, &descriptor);
        crate::dnotify::closed(c, &descriptor);
        crate::inet::linger(c, &descriptor.file);
        crate::sockets::closing(&descriptor.file);
    }
    Ok(0)
}
/// `cachestat(fd, range, stat, flags)`, as Linux's: a descriptor `fdget`
/// takes (EBADF, also for `O_PATH`), a `struct cachestat_range` (`off`,
/// `len`; EFAULT), a file the caller may write or could open to (EPERM,
/// `can_do_cachestat`), no flags (EINVAL), then the `struct cachestat` of
/// the pages from `off` for `len` bytes, or to the end for 0. A file in
/// memory has its allocated pages cached, as tmpfs has them, none dirty or
/// under writeback (tmpfs tags none) or evicted (no swap); any other file
/// has none that the emulator keeps.
fn cachestat(c: &Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let file = io_descriptor(c, a[0])?;
    let [off, len] = crate::syscalls::read_words::<2>(c.mem, a[1])?;
    let creds = &c.process.credentials;
    if !file.opened_to_write() {
        let stat = file.stat()?;
        if !crate::permissions::owner_or_capable(creds, &stat)
            && crate::permissions::permission(creds, &stat, crate::permissions::MAY_WRITE).is_err()
        {
            return Err(Errno::EPERM);
        }
    }
    if a[3] != 0 {
        return Err(Errno::EINVAL);
    }
    let first = off >> 12;
    let last = if len == 0 {
        u64::MAX
    } else {
        off.wrapping_add(len).wrapping_sub(1) >> 12
    };
    let cached = file.cached_pages(first, last);
    let mut out = [0u8; 40];
    out[..8].copy_from_slice(&cached.to_le_bytes());
    output_struct(c, a[2], &out)?;
    Ok(0)
}
/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)`, with the
/// checks of Linux's generic_copy_file_checks and rw_verify_area in order.
fn copy_file_range(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let input = opened_descriptor(c, a[0])?;
    let output = opened_descriptor(c, a[2])?;
    // A file without a position (a pipe) is at 0, and fails as no regular file.
    let from = match offset_argument(c, a[1])? {
        Some(offset) => offset,
        None => input.file.seek(0, 1).unwrap_or(0),
    };
    let to = match offset_argument(c, a[3])? {
        Some(offset) => offset,
        None => output.file.seek(0, 1).unwrap_or(0),
    };
    if a[5] as u32 != 0 {
        return Err(Errno::EINVAL);
    }
    let copied = copy_range(c, (&input, from), (&output, to), a[4], true)?;
    if copied == 0 {
        return Ok(0);
    }
    // One that cannot be written does not keep the other from moving.
    let mut result = Ok(copied);
    for (pointer, file, start) in [(a[1], &input.file, from), (a[3], &output.file, to)] {
        let end = start + copied;
        let moved = if pointer != 0 {
            c.mem
                .write_u64(GuestAddr(pointer), end)
                .map_err(|_| Errno::EFAULT)
        } else {
            file.seek(end as i64, 0).map(|_| ())
        };
        if let Err(error) = moved {
            result = Err(error);
        }
    }
    result
}
/// `vfs_copy_file_range` of up to `count` bytes from one open file and
/// offset to another, with the checks of Linux's generic_copy_file_checks
/// and rw_verify_area in order: the bytes copied. No position moves.
/// `RLIMIT_FSIZE` raises its signal only if `signals`: a worker of io_uring's
/// gets it, not the thread.
pub(crate) fn copy_range(
    c: &mut Context<'_>,
    (input, from): (&Descriptor, u64),
    (output, to): (&Descriptor, u64),
    asked: u64,
    signals: bool,
) -> Result<u64, Errno> {
    let (source, target) = (input.file.stat()?, output.file.stat()?);
    if source.mode & 0o170000 == DIRECTORY || target.mode & 0o170000 == DIRECTORY {
        return Err(Errno::EISDIR);
    }
    if source.mode & 0o170000 != REGULAR || target.mode & 0o170000 != REGULAR {
        return Err(Errno::EINVAL);
    }
    if !input.file.opened_to_read()
        || !output.file.opened_to_write()
        || output.file.flags() & 0o2000 != 0
    {
        return Err(Errno::EBADF);
    }
    // Both files must be on one filesystem, and a message queue's file is
    // on one with only the queues.
    let same_mount = descriptor_device(c, input) == descriptor_device(c, output);
    let queues = [input, output].map(|d| crate::mqueue::is_queue(&*d.file));
    if !same_mount || queues == [true, false] {
        return Err(Errno(18));
    }
    // An immutable file is not written (`generic_copy_file_checks`).
    if attributes::immutable(&target) {
        return Err(Errno::EPERM);
    }
    // Offsets that wrap with the requested length, compared as unsigned (a
    // negative one wraps with a long enough request).
    if from.checked_add(asked).is_none() || to.checked_add(asked).is_none() {
        return Err(Errno::EOVERFLOW);
    }
    // `rw_verify_area` of the input, after `generic_copy_file_checks`.
    access_permission(c, &input.file)?;
    // Shortened to the input's end, then to what RLIMIT_FSIZE allows, which
    // is asked only if there is something to copy.
    let mut count = if (from as i64) >= 0 && from >= source.size {
        0
    } else {
        asked.min(source.size.wrapping_sub(from))
    };
    if count > 0 && (to as i64) >= 0 {
        count = count.min(if signals {
            size_room(c, to)?
        } else {
            limit_room(c, to)?
        });
        // Then the greatest size of a file (`generic_write_check_limits`),
        // before a negative offset of the input is refused.
        let greatest = if made_by_kernel(&output.file) {
            most_bytes(&output.file)
        } else {
            i64::MAX as u64
        };
        count = count.min(match greatest.saturating_sub(to) {
            0 => return Err(Errno(27)), // EFBIG
            room => room,
        });
    }
    if same_mount
        && source.inode == target.inode
        && to.wrapping_add(count) > from
        && to < from.wrapping_add(count)
    {
        return Err(Errno::EINVAL);
    }
    for start in [from, to] {
        if (start as i64) < 0
            || start
                .checked_add(count)
                .is_none_or(|end| end > i64::MAX as u64)
        {
            return Err(Errno::EINVAL);
        }
    }
    let count = count.min(MAX_RW_COUNT as u64);
    if count == 0 {
        return Ok(0);
    }
    // It goes as a splice, which one of `/proc` takes none of.
    let copied = if has_write_iter(&*output.file) {
        copy_bytes(
            &input.file,
            from,
            &output.file,
            to,
            count,
            &c.process.credentials,
        )
    } else {
        Err(Errno::EINVAL)
    };
    // It counts from here on, whatever becomes of it.
    crate::io_accounting::copied(*copied.as_ref().unwrap_or(&0));
    let copied = copied?;
    if copied > 0 {
        crate::permissions::after_write(&c.process.credentials, &*output.file);
    }
    Ok(copied)
}
/// `sendfile(out_fd, in_fd, offset, count)`, in the order of Linux's
/// do_sendfile: the input must be readable, and the output a writable file
/// without O_APPEND. Into a pipe goes what a `splice` of the input gives; to
/// any other file goes a regular file, or one that can be sought in and a
/// `splice` reads from (`/dev/zero`). Given an offset, the input's position
/// stays and the offset is written back, even after an error.
fn sendfile(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let offset = offset_argument(c, a[2])?;
    let result = send(c, a[0], a[1], offset, a[3]);
    if let Some(start) = offset {
        let moved = result.as_ref().map_or(0, |&(_, moved)| moved);
        c.mem
            .write_u64(GuestAddr(a[2]), start + moved)
            .map_err(|_| Errno::EFAULT)?;
    }
    result.map(|(sent, _)| sent)
}
/// How many bytes went, and by how many the input's position moves.
fn send(
    c: &mut Context<'_>,
    out: u64,
    fd: u64,
    offset: Option<u64>,
    count: u64,
) -> Result<(u64, u64), Errno> {
    let input = c.files.descriptor(fd)?.file;
    if !input.opened_to_read() {
        return Err(Errno::EBADF);
    }
    // An offset needs a file with a position (ESPIPE); without one, a pipe
    // input is at 0 and fails below as no regular file.
    let position = input.seek(0, 1);
    let from = match offset {
        Some(offset) if positioned_without_seek(&input) => offset,
        Some(_) if seeks_without_position(&input) => return Err(Errno::ESPIPE),
        Some(offset) => position.map(|_| offset).map_err(|_| Errno::ESPIPE)?,
        None => position.unwrap_or(0),
    };
    if (count as i64) < 0
        || (from as i64) < 0
        || from
            .checked_add(count)
            .is_none_or(|end| end > i64::MAX as u64)
    {
        return Err(Errno::EINVAL);
    }
    access_permission(c, &input)?;
    let count = count.min(MAX_RW_COUNT as u64);
    let output = c.files.descriptor(out)?.file;
    if !output.opened_to_write() {
        return Err(Errno::EBADF);
    }
    let pipe = crate::sockets::pipe(&output);
    // A file with no read to give, and a plain file, are refused first by
    // the greatest size of a file of /proc, which the output may be, and
    // the first of them too: bytes that would end past it are `EOVERFLOW`
    // from it on, and not counted, and are cut to it from before it.
    let no_read = gives_no_read(&input);
    // A plain file: a regular one that no kernel made. Asked only where
    // one of the two files is of the kernel, and where nothing is sent.
    let plain = |regular: bool| {
        no_read.is_none() && regular && !made_by_kernel(&input) && !crate::mqueue::is_queue(&*input)
    };
    let regular = || {
        input
            .stat()
            .is_ok_and(|source| source.mode & 0o170000 == REGULAR)
    };
    let most = [&input, &output]
        .into_iter()
        .filter(|file| made_by_kernel(file))
        .map(most_bytes)
        .min()
        .filter(|_| no_read.is_some() || plain(regular()));
    let count = match most {
        Some(most) if from.saturating_add(count) > most => {
            if from >= most {
                return Err(Errno::EOVERFLOW);
            }
            most - from
        }
        _ => count,
    };
    // do_splice_direct refuses O_APPEND; a pipe output does not use it.
    // It has both files by then, so the call counts, unless the bytes have
    // no room after the file's position, which is looked at before.
    let fits = || {
        let end = output.seek(0, 1).unwrap_or(0).checked_add(count);
        end.is_some_and(|end| end <= i64::MAX as u64)
    };
    if pipe.is_none() && output.flags() & 0o2000 != 0 {
        if fits() {
            crate::io_accounting::reached();
        }
        return Err(Errno::EINVAL);
    }
    // A pipe answers for its room and its readers though there is nothing
    // to move.
    let nothing = |c: &mut Context<'_>| match pipe {
        Some(to) => splice::room_for_a_file(c, &output, to).map(|()| (0, 0)),
        None => Ok((0, 0)),
    };
    // So it does before a file with no read to give is refused, which
    // counts. None of such a file is 0 to a pipe; to anything else only
    // where the file has a read to refuse.
    if let Some(at_all) = no_read {
        // Not counted either: bytes that what is no pipe has no room for
        // after its position.
        if pipe.is_none() {
            area(&output, count, output.seek(0, 1).unwrap_or(0))?;
        }
        nothing(c)?;
        if count == 0 && (pipe.is_some() || !at_all) {
            return Ok((0, 0));
        }
        crate::io_accounting::reached();
        return Err(Errno::EINVAL);
    }
    let source = input.stat()?;
    let other = source.mode & 0o170000 != REGULAR;
    if other {
        // The pipe answers for its room and its readers before the file.
        if let Some(to) = pipe {
            nothing(c)?;
            if count == 0 {
                return Ok((0, 0));
            }
            let at = (from, offset.is_some());
            crate::io_accounting::reached();
            let sent = splice::file_to_pipe(c, &input, at, &output, to, count)?;
            return Ok((sent, 0));
        }
        area(&output, count, output.seek(0, 1).unwrap_or(0))?;
        // `splice_direct_to_actor` refuses a stream, even no bytes of it.
        let refused =
            !can_seek(&input) || count > 0 && !(splice::gives(&input)? && splice::takes(&output)?);
        if refused {
            crate::io_accounting::reached();
            return Err(Errno::EINVAL);
        }
    }
    if count == 0 {
        return nothing(c);
    }
    // A message queue's file has only a plain read, which nothing splices:
    // a pipe answers first for its room and its readers
    // ([`splice::file_to_pipe`]), anything else not at all.
    let queue = crate::mqueue::is_queue(&*input);
    if queue && pipe.is_none() {
        // Linux has come to the file by now, and counts the call.
        crate::io_accounting::reached();
        return Err(Errno::EINVAL);
    }
    let limited = match queue || other {
        true => count,
        false => count.min(read_limit(&input, &source).saturating_sub(from)),
    };
    if limited == 0 {
        // Bytes asked of a plain file that has none there are refused, and
        // not counted, where what is no pipe has no room for them after
        // its position.
        if pipe.is_none() && plain(true) {
            area(&output, count, output.seek(0, 1).unwrap_or(0))?;
        }
        // The file is not looked at again after a wait for the pipe, nor
        // is its position touched: what it grew by meanwhile is not sent.
        return nothing(c);
    }
    let count = limited;
    if pipe.is_none() && !splice::takes(&output)? {
        crate::io_accounting::reached();
        return Err(Errno::EINVAL);
    }
    let sent = if let Some(to) = pipe {
        splice::file_to_pipe(c, &input, (from, true), &output, to, count)?
    } else if output.stat()?.mode & 0o170000 == REGULAR {
        let to = output.seek(0, 1)?;
        let count = count.min(size_room(c, to)?);
        let sent = copy_bytes(&input, from, &output, to, count, &c.process.credentials)?;
        if sent > 0 {
            crate::permissions::after_write(&c.process.credentials, &*output);
        }
        output.seek((to + sent) as i64, 0)?;
        sent
    } else {
        // Other files take 1 MiB pieces until a short write.
        let mut piece = buffer(usize::try_from(count).unwrap_or(usize::MAX).min(1 << 20))?;
        let mut sent = 0;
        while sent < count {
            let want = usize::try_from(count - sent).map_or(piece.len(), |n| n.min(piece.len()));
            let written = read_at(&input, from + sent, &mut piece[..want])
                .and_then(|read| Ok((read, write_io_spliced(c, &output, &piece[..read], false)?)));
            let (read, written) = match written {
                Ok(counts) => counts,
                Err(_) if sent > 0 => break,
                Err(error) => return Err(error),
            };
            sent += written;
            if read == 0 || written < read as u64 {
                break;
            }
        }
        sent
    };
    if other {
        return Ok((sent, 0));
    }
    if offset.is_none() {
        input.seek((from + sent) as i64, 0)?;
    }
    Ok((sent, sent))
}
/// The `struct iovec` array of readv, writev and their positioned forms, as
/// Linux's `import_iovec` reads it (see [`iovecs_checked`]), each buffer
/// then mapped for the transfer (EFAULT).
pub(crate) fn iovecs(
    c: &Context<'_>,
    at: u64,
    count: u64,
    write: bool,
) -> Result<Vec<(u64, usize)>, Errno> {
    iovecs_checked(c.mem, at, count, |base, length| {
        c.copy_checked(base, length, write)
    })
}
/// The two ends of a new pipe, as `create_pipe_files` makes them for
/// `pipe2` and io_uring's `IORING_OP_PIPE`: `O_NONBLOCK` on both, packets
/// with `O_DIRECT`, no larger to start than `fs.pipe-max-size` and the
/// caller's pipe page limits allow ([`crate::sockets::PipePages`]), owned
/// by the caller's file system IDs. There are no
/// watch queues, so a notification pipe (`O_NOTIFICATION_PIPE`) is `EINVAL`,
/// a limitation the guide lists.
pub(crate) fn new_pipe(c: &Context<'_>, flags: u32) -> Result<[Arc<dyn FileHandle>; 2], Errno> {
    const ENFILE: Errno = Errno(23);
    if flags & O_NOTIFICATION_PIPE != 0 {
        return Err(Errno::EINVAL);
    }
    let ends = crate::sockets::PipeEnd::pair(flags, Arc::clone(&c.files.readiness))?;
    let creds = &c.process.credentials;
    // No pipe past the hard page limit: `ENFILE`, as `create_pipe_files`.
    let maker = crate::sockets::PipeMaker::of(creds);
    ends[0]
        .start_within(
            c.processes.sysctls.pipe_max_size(),
            maker,
            &c.processes.sysctls.pipe_pages,
        )
        .map_err(|()| ENFILE)?;
    ends[0].set_owner(Some(creds.fsuid), Some(creds.fsgid))?;
    // It is made now, as Linux's `get_pipe_inode` stamps it.
    ends[0].set_times(None, crate::fifo::coarse_now(c.host))?;
    Ok(ends.map(|end| end as Arc<dyn FileHandle>))
}
/// The `count` entries of the `struct iovec` array at `at`, as
/// `iovec_from_user` reads them: none for no entries, more than
/// `UIO_MAXIOV` (1024) `EINVAL`, an array outside the user half or not
/// mapped `EFAULT`, and a negative length `EINVAL`, in order. The buffers
/// are not looked at.
pub(crate) fn iovec_entries(
    mem: &AddressSpace,
    at: u64,
    count: u64,
) -> Result<Vec<(u64, u64)>, Errno> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > 1024 {
        return Err(Errno::EINVAL);
    }
    crate::sockets::access_ok(at, (count * 16) as usize)?;
    (0..count)
        .map(|index| {
            let addr = at + index * 16;
            let base = mem.read_u64(GuestAddr(addr)).map_err(|_| Errno::EFAULT)?;
            let length = mem
                .read_u64(GuestAddr(addr + 8))
                .map_err(|_| Errno::EFAULT)?;
            if (length as i64) < 0 {
                return Err(Errno::EINVAL);
            }
            Ok((base, length))
        })
        .collect()
}
/// The `struct iovec` array at `at`, in Linux's `import_iovec` order: none
/// for no entries; more than 1024 are EINVAL; the array must lie in the user
/// half (EFAULT); then every entry is read (EFAULT) and a negative length is
/// EINVAL, in order, before any buffer is looked at; then each buffer is
/// `access_ok` (EFAULT), with its whole length when there are several and
/// cut to `MAX_RW_COUNT` first when there is one (`import_ubuf`), and the
/// lengths are cut so that the total is at most `MAX_RW_COUNT`. `check` then
/// looks at each cut buffer in turn.
pub(crate) fn iovecs_checked(
    mem: &AddressSpace,
    at: u64,
    count: u64,
    check: impl Fn(u64, usize) -> Result<(), Errno>,
) -> Result<Vec<(u64, usize)>, Errno> {
    let entries = iovec_entries(mem, at, count)?;
    // The lengths stay 64-bit until they are cut, as `usize` is 32 bits in
    // WebAssembly.
    let mut segments = Vec::with_capacity(entries.len());
    let mut total = 0usize;
    for (base, length) in entries {
        let cut = length.min((MAX_RW_COUNT - total) as u64);
        crate::sockets::access_ok_u64(base, if count == 1 { cut } else { length })?;
        let cut = cut as usize;
        total += cut;
        segments.push((base, cut));
    }
    for &(base, length) in &segments {
        check(base, length)?;
    }
    Ok(segments)
}
/// The memory an aio or io_uring transfer moves bytes to or from: the
/// program's, at the addresses of `segments` as they are mapped at the
/// time, or pieces of a registered buffer's pinned pages
/// ([`paludarium_mmu::Pinned`]), whatever maps them now: each piece is an
/// offset into the pages and a length, in order.
#[derive(Clone, Copy)]
pub(crate) enum Memory<'a> {
    Guest(&'a [(u64, usize)]),
    Pinned {
        pages: &'a paludarium_mmu::Pinned,
        pieces: &'a [(u64, usize)],
    },
}

impl Memory<'_> {
    pub(crate) fn total(&self) -> usize {
        match self {
            Memory::Guest(segments)
            | Memory::Pinned {
                pieces: segments, ..
            } => segments.iter().map(|&(_, length)| length).sum(),
        }
    }
    /// Checks that the first `len` bytes may be written (`EFAULT`), which
    /// pinned pages always may.
    fn writable_prefix(&self, c: &Context<'_>, len: usize) -> Result<(), Errno> {
        match self {
            Memory::Guest(segments) => writable_prefix(c, segments, len),
            Memory::Pinned { .. } => Ok(()),
        }
    }
    /// Stores `bytes` from its byte `at` on; whether all of them were.
    pub(crate) fn store(&self, mem: &AddressSpace, at: usize, bytes: &[u8]) -> bool {
        let mut done = 0;
        let all = match self {
            Memory::Guest(segments) => {
                crate::sockets::spans(segments, at, bytes.len()).all(|(to, n)| {
                    let piece = &bytes[done..done + n];
                    done += n;
                    mem.write(to, piece).is_ok()
                })
            }
            Memory::Pinned { pages, pieces } => {
                for (to, n) in crate::sockets::spans(pieces, at, bytes.len()) {
                    pages.write(to.0 as usize, &bytes[done..done + n]);
                    done += n;
                }
                true
            }
        };
        all && done == bytes.len()
    }
    /// Loads `bytes` from its byte `at` on; whether all of them were.
    pub(crate) fn load(&self, mem: &AddressSpace, at: usize, bytes: &mut [u8]) -> bool {
        let (mut done, len) = (0, bytes.len());
        let all = match self {
            Memory::Guest(segments) => crate::sockets::spans(segments, at, len).all(|(from, n)| {
                let piece = &mut bytes[done..done + n];
                done += n;
                mem.read(from, piece).is_ok()
            }),
            Memory::Pinned { pages, pieces } => {
                for (from, n) in crate::sockets::spans(pieces, at, len) {
                    pages.read(from.0 as usize, &mut bytes[done..done + n]);
                    done += n;
                }
                true
            }
        };
        all && done == len
    }
    /// How many of its bytes can be written before the first page that
    /// cannot: all of pinned pages.
    pub(crate) fn room(&self, c: &Context<'_>) -> usize {
        match self {
            Memory::Guest(segments) => crate::sockets::room_of(c, segments),
            Memory::Pinned { .. } => self.total(),
        }
    }
    /// Stores `bytes` from the start, up to the page that faults; returns
    /// how many it wrote.
    pub(crate) fn scatter_in_part(&self, c: &Context<'_>, bytes: &[u8]) -> usize {
        match self {
            Memory::Guest(segments) => crate::sockets::scatter_in_part(c, segments, bytes),
            Memory::Pinned { .. } => {
                let bytes = &bytes[..bytes.len().min(self.total())];
                self.store(c.mem, 0, bytes);
                bytes.len()
            }
        }
    }
    /// Stores `bytes` from the start.
    pub(crate) fn scatter(&self, c: &Context<'_>, bytes: &[u8]) -> Result<(), Errno> {
        match self {
            Memory::Guest(segments) => scatter(c, segments, bytes),
            Memory::Pinned { .. } => {
                let bytes = &bytes[..bytes.len().min(self.total())];
                self.store(c.mem, 0, bytes);
                Ok(())
            }
        }
    }
    /// Appends every byte to `bytes`.
    pub(crate) fn gather(&self, c: &Context<'_>, bytes: &mut Vec<u8>) -> Result<(), Errno> {
        bytes.try_reserve(self.total()).map_err(|_| Errno::ENOMEM)?;
        match self {
            Memory::Guest(segments) => {
                for &(base, length) in *segments {
                    let start = bytes.len();
                    bytes.resize(start + length, 0);
                    c.mem
                        .read(GuestAddr(base), &mut bytes[start..])
                        .map_err(|_| Errno::EFAULT)?;
                }
            }
            Memory::Pinned { .. } => {
                let start = bytes.len();
                bytes.resize(start + self.total(), 0);
                self.load(c.mem, 0, &mut bytes[start..]);
            }
        }
        Ok(())
    }
}

/// Copies `bytes` into the guest buffers of `segments`, in order.
pub(crate) fn scatter(
    c: &Context<'_>,
    segments: &[(u64, usize)],
    mut bytes: &[u8],
) -> Result<(), Errno> {
    for &(base, length) in segments {
        let (head, rest) = bytes.split_at(length.min(bytes.len()));
        output(c, base, head)?;
        bytes = rest;
    }
    Ok(())
}
/// How many of the `count` bytes of a write at `position` the plain `write`
/// of a file of `/proc` reads, or its error before it reads any; none for
/// any other file, `/proc/<pid>/mem` too, which reads them all.
fn proc_write_reads(
    file: &Arc<dyn FileHandle>,
    count: usize,
    position: u64,
) -> Option<Result<usize, Errno>> {
    let any = file.as_any()?;
    if any.is::<crate::proc::GeneratedFile>() {
        return Some(Ok(0));
    }
    if any.is::<crate::proc::ClearRefsFile>() {
        return Some(Ok(count.min(12)));
    }
    crate::seq::reads(any, count, position)
}
/// Whether a read of `file`, of `stat`, copies out up to the page that
/// faults, as `filemap_read` and `seq_read_iter` do for a regular file and
/// most of `/proc`'s, `cmdline` too: not `/proc`'s `mem`, `pagemap` and
/// `/proc/sys` files, which are copied out whole or not at all
/// ([`read_faulting`], as every other file's read into such buffers).
fn copies_in_part(file: &Arc<dyn FileHandle>, stat: &FileStat) -> bool {
    stat.mode & S_IFMT == S_IFREG
        && !file.as_any().is_some_and(|file| {
            file.is::<crate::proc::PagemapFile>()
                || file.is::<crate::proc::MemFile>()
                || crate::sysctl::is_file(file)
        })
}
/// Whether every byte of `segments` can be written, as [`iovecs`] checks.
fn writable(c: &Context<'_>, segments: &[(u64, usize)]) -> bool {
    segments
        .iter()
        .all(|&(base, length)| c.mem.check_write(GuestAddr(base), length).is_ok())
}
/// The `EFAULT` of a read whose `segments` [`writable`] refused and that
/// copies out whole or not at all: Linux's copy faults at the first page
/// that cannot be written, and that fault counts as the copy's.
fn unwritable(c: &Context<'_>, segments: &[(u64, usize)]) -> Errno {
    segments
        .iter()
        .find_map(|&(base, length)| c.copy_checked(base, length, true).err())
        .unwrap_or(Errno::EFAULT)
}
/// Where a read whose buffers cannot all be written takes its bytes.
#[derive(Clone, Copy)]
enum At {
    /// The file's position, without waiting if so (`RWF_NOWAIT`).
    Position(bool),
    /// An offset, which leaves the position.
    Offset(u64),
}
/// A read of `file`, none of those that [`copies_in_part`] tells of, into
/// `segments`, which `access_ok` has passed but not every page of which
/// can be written ([`writable`]). What has come decides whether it
/// reaches the page that faults, and what becomes of it then is the
/// file's; `vector` tells `readv` and `preadv` from `read` and `pread64`:
/// - `/dev/null` copies nothing;
/// - `/dev/zero`, `/dev/full` and the random devices give the bytes before
///   the page, `EFAULT` for none. `read_iter_zero`, which reads
///   `/dev/full` and the vectors of `/dev/zero`, tries again after a piece
///   of 4096 bytes cut short, and that faults too;
/// - a terminal hands its input over 64 bytes at a time
///   (`iterate_tty_read`): the read gives what it copied, and what is left
///   of the piece that faults is lost;
/// - a stream of the host's, which takes nothing back, is asked only for
///   what can be written;
/// - an inet, netlink or MCTP socket's read is its `recvmsg`
///   ([`crate::inet::read_in_part`], [`crate::netlink::read_in_part`],
///   [`crate::mctp::read_in_part`]);
/// - `/proc/<pid>/mem` and `pagemap` have no `read_iter`, so that a vector
///   reads a buffer at a time (`do_loop_readv_writev`);
/// - any other file copies out all it read or is `EFAULT`, its position as
///   it was.
fn read_faulting(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    from: At,
    vector: bool,
) -> Result<u64, Errno> {
    use crate::devices::{Device, Kind};
    /// `iterate_tty_read`'s buffer.
    const PIECE: usize = 64;
    let len = segments.iter().map(|&(_, length)| length).sum::<usize>();
    let room = crate::sockets::room_of(c, segments);
    let any = file.as_any();
    let is = |test: fn(&dyn std::any::Any) -> bool| any.is_some_and(test);
    let nowait = matches!(from, At::Position(true));
    if is(|any| any.is::<crate::netlink::NetlinkSocket>()) {
        return crate::netlink::read_in_part(c, file, segments, nowait);
    }
    if is(|any| any.is::<crate::mctp::MctpSocket>()) {
        return crate::mctp::read_in_part(c, file, segments, nowait);
    }
    if let Some(socket) = crate::inet::of(file) {
        return crate::inet::read_in_part(c, file, socket, segments, nowait);
    }
    if let Some(device) = any.and_then(|any| any.downcast_ref::<Device>()) {
        let kind = device.kind();
        let mut b = buffer(if kind == Kind::Null {
            0
        } else {
            len.min(room + 1)
        })?;
        let count = file.read(&mut b)?;
        let copied = crate::sockets::scatter_in_part(c, segments, &b[..count]);
        if copied < count {
            let again = kind == Kind::Full || kind == Kind::Zero && vector;
            if again && !copied.is_multiple_of(4096) {
                let _ = unwritable(c, segments);
            }
            if copied == 0 {
                return Err(Errno::EFAULT);
            }
        }
        return Ok(copied as u64);
    }
    if crate::pty::is_terminal(file) {
        let mut b = buffer(len.min((room / PIECE + 1) * PIECE))?;
        let count = read_waiting(c, file, &mut b, nowait)?;
        let copied = crate::sockets::scatter_in_part(c, segments, &b[..count]);
        if copied == 0 && count > 0 {
            return Err(Errno::EFAULT);
        }
        return Ok(copied as u64);
    }
    if matches!(file.stat()?.mode & S_IFMT, S_IFIFO | S_IFCHR) {
        if room == 0 {
            return Err(unwritable(c, segments));
        }
        let mut b = buffer(room)?;
        let count = read_from(c, file, from, &mut b)?;
        scatter(c, segments, &b[..count])?;
        return Ok(count as u64);
    }
    let memory = is(|any| any.is::<crate::proc::MemFile>());
    if vector && (memory || is(|any| any.is::<crate::proc::PagemapFile>())) {
        let mut done = 0;
        for &(base, length) in segments {
            let here = match from {
                At::Offset(offset) => At::Offset(offset.wrapping_add(done)),
                position => position,
            };
            match read_whole(c, file, &[(base, length)], here) {
                Ok(count) => {
                    done += count;
                    if count < length as u64 {
                        break;
                    }
                }
                Err(e) if done == 0 => return Err(e),
                Err(e) => {
                    // `mem_rw` leaves the position after the pages it
                    // copied, and the buffers before keep the call from
                    // failing, which would forget it.
                    if memory && e == Errno::EFAULT && matches!(from, At::Position(_)) {
                        let copied = crate::inotify::writable(c, base, length);
                        let _ = file.seek((copied / 4096 * 4096) as i64, 1);
                    }
                    break;
                }
            }
        }
        return Ok(done);
    }
    read_whole(c, file, segments, from)
}
/// Reads `file` into `b` from where `from` says.
fn read_from(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    from: At,
    b: &mut [u8],
) -> Result<usize, Errno> {
    match from {
        At::Position(nowait) => read_waiting(c, file, b, nowait),
        At::Offset(offset) => read_at(file, offset, b),
    }
}
/// A read of `file` that copies out to `segments` all it read or is
/// `EFAULT`, its position as it was and the bytes before the page that
/// faults written.
fn read_whole(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    from: At,
) -> Result<u64, Errno> {
    let mut b = buffer(segments.iter().map(|&(_, length)| length).sum())?;
    let count = read_from(c, file, from, &mut b)?;
    if crate::sockets::scatter_in_part(c, segments, &b[..count]) < count {
        if matches!(from, At::Position(_)) {
            let _ = file.seek(-(count as i64), 1);
        }
        return Err(Errno::EFAULT);
    }
    Ok(count as u64)
}
/// Whether a read of `file` longer than a [`PIECE`] goes a piece at a
/// time ([`read_to`]): a stored regular file's, as Linux's `filemap_read`
/// copies a batch of folios at a time, and the memory devices', as
/// `read_iter_zero` copies a page and `get_random_bytes_user` a block at a
/// time. `/proc`'s regular files ([`read_limit`]) and every other file
/// read at once, as a second read of one could wait or give something else.
fn reads_in_pieces(file: &Arc<dyn FileHandle>) -> bool {
    use crate::devices::{Device, Kind};
    if let Some(device) = file.as_any().and_then(|any| any.downcast_ref::<Device>()) {
        return device.kind() != Kind::Null;
    }
    file.stat()
        .is_ok_and(|stat| stat.mode & S_IFMT == S_IFREG && read_limit(file, &stat) == stat.size)
}
#[cfg(test)]
thread_local! {
    /// The longest buffer the last [`read_to`] read into.
    pub(crate) static READ_BUFFER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// How many bytes [`read_page`] reads: an allocator gives fewer quickly.
const PAGE_READ: std::ops::RangeInclusive<usize> = 1025..=4096;
/// [`read_to`] of [`PAGE_READ`] bytes, which takes no memory from the
/// allocator for them.
#[inline(never)]
fn read_page(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    memory: Memory<'_>,
    len: usize,
    from: At,
) -> Result<u64, Errno> {
    #[cfg(test)]
    {
        READ_BUFFER.set(len);
        MOST_ROOM.set(MOST_ROOM.get().max(len));
    }
    let mut room = [0; *PAGE_READ.end()];
    let count = read_from(c, file, from, &mut room[..len])?;
    memory.scatter(c, &room[..count])?;
    Ok(count as u64)
}
/// A read of `len` bytes of `file`, from where `from` says, into `memory`,
/// whose first `len` bytes can be written. One longer than a [`PIECE`] of
/// a file that [`reads_in_pieces`] reads a piece at a time into one buffer
/// and stores each before the next: a short piece ends it, and an error
/// after a piece is the count before it, as Linux's `filemap_read` returns
/// `already_read`. A piece that cannot all be stored after all ends it
/// there, what it read past that back to the file's position. Any other
/// read is one, into a buffer of `len`.
fn read_to(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    memory: Memory<'_>,
    len: usize,
    from: At,
) -> Result<u64, Errno> {
    if PAGE_READ.contains(&len) {
        return read_page(c, file, memory, len, from);
    }
    if len <= PIECE || !reads_in_pieces(file) {
        let mut b = buffer(len)?;
        #[cfg(test)]
        READ_BUFFER.set(len);
        let count = read_from(c, file, from, &mut b)?;
        memory.scatter(c, &b[..count])?;
        return Ok(count as u64);
    }
    let mut piece = buffer(PIECE)?;
    #[cfg(test)]
    READ_BUFFER.set(PIECE);
    let mut done = 0;
    while done < len {
        let length = (len - done).min(PIECE);
        let here = match from {
            At::Offset(offset) => At::Offset(offset + done as u64),
            position => position,
        };
        let count = match read_from(c, file, here, &mut piece[..length]) {
            Ok(count) => count,
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        };
        let stored = store_in_part(c, memory, done, &piece[..count]);
        done += stored;
        if stored < count {
            if matches!(from, At::Position(_)) {
                let _ = file.seek(-((count - stored) as i64), 1);
            }
            if done == 0 {
                return Err(Errno::EFAULT);
            }
            break;
        }
        if count < length {
            break;
        }
    }
    Ok(done as u64)
}
/// Stores `bytes` from byte `at` of `memory` on, up to the page that
/// faults; how many it stored. Pinned pages always store.
fn store_in_part(c: &Context<'_>, memory: Memory<'_>, at: usize, bytes: &[u8]) -> usize {
    if memory.store(c.mem, at, bytes) {
        return bytes.len();
    }
    let Memory::Guest(segments) = memory else {
        return bytes.len();
    };
    let mut done = 0;
    for (to, n) in crate::sockets::spans(segments, at, bytes.len()) {
        let copied = c.copy_out(to.0, &bytes[done..done + n]);
        done += copied;
        if copied < n {
            break;
        }
    }
    done
}
/// The bytes a write of `file` takes from `segments`, at most `len`. A
/// regular file ([`copies_in_part`]) takes those before the first page
/// that cannot be read, as Linux's `generic_perform_write` copies until
/// its copy comes up short: the fault in of what is left then fails, and
/// counts the one `page-faults` ([`Context::copy_checked`]); with none
/// before it, the write is `EFAULT`. A write that starts past the end,
/// at `at` (the file's position for `None`), first faults in its first
/// page's worth as Linux master does (76e1b20670b5, a fix for stable), and
/// counts a second when the copy stops within it; one that appends, by
/// `O_APPEND` (but for `RWF_NOAPPEND` among `flags`) or `RWF_APPEND`,
/// starts at the end. The seals of a memfd refuse a write before its copy
/// faults, though after that first fault in. `/dev/null`, `/dev/zero` and
/// `/dev/full` read none of `segments`, so they get `len` zeros in their
/// place (`write_null`, `write_full`); `/dev/random` and `/dev/urandom`
/// take the bytes before that page, as `write_pool_user` copies block by
/// block, with one `page-faults`, and `EFAULT` with none. A TCP socket
/// takes the whole pieces before the one that faults
/// ([`crate::inet::sent_before_fault`]). Any other file's write is
/// `EFAULT` when a byte of `segments` cannot be read.
fn written_from<'s>(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &'s [(u64, usize)],
    len: usize,
    at: Option<u64>,
    flags: u32,
) -> Result<Written<'s>, Errno> {
    // A datagram or packet socket checks a send's length before it copies
    // a byte of it (`unix_dgram_sendmsg`, `netlink_sendmsg`).
    if let Some(socket) = crate::sockets::endpoint(file) {
        socket.check_datagram_send(len)?;
    }
    crate::netlink::check_write(c, file, len)?;
    // An eventfd refuses all but 8 bytes, wherever they are.
    if !matches!(len, 0 | 8) && is_counter(file) {
        return Err(Errno::EINVAL);
    }
    let appends =
        flags & RWF_APPEND != 0 || (file.flags() & O_APPEND != 0 && flags & RWF_NOAPPEND == 0);
    let asked = asks_position(c, file, len as u64, flags);
    let mut len = len;
    if appends && len > 0 && asked {
        len = below_the_end(c, file, len)?;
    }
    // Only what is taken: even a check of the rest may wait (`userfaultfd`).
    let whole = |len: usize, readable: &dyn Fn(GuestAddr, usize) -> bool| {
        let mut left = len;
        segments.iter().all(|&(base, length)| {
            let here = length.min(left);
            left -= here;
            readable(GuestAddr(base), here)
        })
    };
    let ready = whole(len, &|at, length| c.mem.readable_now(at, length));
    if !ready {
        let (nosignal, dontwait) = (flags & RWF_NOSIGNAL != 0, flags & RWF_NOWAIT != 0);
        crate::sockets::before_memory(c, file, len, nosignal, dontwait)?;
    }
    let mut take = len;
    if !ready && !whole(len, &|at, length| c.mem.check_read(at, length).is_ok()) {
        // What an ordinary write leaves to its file comes before the memory.
        if !asked {
            if at.is_none() {
                unsought(file, len as u64)?;
            }
            if appends && len > 0 {
                len = below_the_end(c, file, len)?;
                take = len;
            }
        }
        let faulted = |c: &Context<'_>| {
            segments
                .iter()
                .find_map(|&(base, length)| c.copy_checked(base, length, false).err())
                .unwrap_or(Errno::EFAULT)
        };
        let mut readable = 0;
        for &(base, length) in segments {
            let here = crate::inotify::readable(c, base, length);
            readable += here;
            if here < length || readable >= len {
                break;
            }
        }
        // `/dev/null` and `/dev/zero` take every byte without looking at
        // one, and `/dev/full` refuses them all (`ENOSPC`) the same way;
        // the random devices mix in those before the page that faults.
        if let Some(device) = file
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::devices::Device>())
        {
            use crate::devices::Kind;
            match device.kind() {
                Kind::Null | Kind::Zero | Kind::Full => return Ok(Written::zeros(len)),
                Kind::Random | Kind::Urandom => {
                    let error = faulted(c);
                    if readable == 0 {
                        return Err(error);
                    }
                    take = readable.min(len);
                }
            }
        } else if let Some(socket) = crate::inet::of(file).filter(|s| s.is_stream()) {
            // TCP sends the pieces before the one that faults.
            take = socket.sent_before_fault(&c.process.fragment, readable.min(len), len);
            let error = faulted(c);
            if take == 0 {
                return Err(error);
            }
        } else {
            // One of `/proc` reads what its operation needs of it, or fails.
            let position = at.or_else(|| file.seek(0, 1).ok()).unwrap_or(0);
            if let Some(needed) = proc_write_reads(file, len, position) {
                for &(base, length) in segments {
                    crate::sockets::access_ok_u64(base, length as u64)?;
                }
                let needed = needed?;
                if readable < needed {
                    return Err(faulted(c));
                }
                // One byte more tells the write there are more, whatever
                // they are, without room for them all.
                let mut bytes = buffer(len.min(needed + 1))?;
                gather_from(c, segments, 0, &mut bytes[..needed])?;
                return Ok(Written {
                    from: Source::Read(bytes),
                    len,
                    lock: None,
                });
            }
            let stat = file.stat()?;
            if !copies_in_part(file, &stat) {
                return Err(faulted(c));
            }
            let start = if appends {
                None
            } else {
                at.or_else(|| file.seek(0, 1).ok())
            }
            .unwrap_or(stat.size);
            if readable > 0 || start <= stat.size {
                take = crate::memfd::admitted(file, start, len)?;
            }
            if readable < take {
                let error = faulted(c);
                if readable == 0 {
                    return Err(error);
                }
                // Past the end: the fault in before the copy stopped there too.
                if start > stat.size && readable < (4096 - start % 4096) as usize {
                    let _ = faulted(c);
                }
                take = readable;
            }
        }
    }
    // The memory devices take what they are given unread, whatever it is.
    if file
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::devices::Device>())
        .is_some_and(|device| {
            use crate::devices::Kind;
            matches!(device.kind(), Kind::Null | Kind::Zero | Kind::Full)
        })
    {
        return Ok(Written::zeros(take));
    }
    Ok(Written {
        from: Source::Guest(segments),
        len: take,
        lock: file.write_lock(),
    })
}
/// How much of a `len`-byte append to a regular file fits below the limit of
/// `RLIMIT_FSIZE`, which raises `SIGXFSZ`, and then the largest size, `EFBIG`
/// when nothing does; all of it for any other file.
fn below_the_end(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    len: usize,
) -> Result<usize, Errno> {
    let stat = file.stat()?;
    if stat.mode & S_IFMT != S_IFREG || made_by_kernel(file) {
        return Ok(len);
    }
    let len = size_limited_from(c, file, stat.size, len)?;
    match (i64::MAX as u64).saturating_sub(stat.size) {
        0 => Err(Errno(27)), // EFBIG
        room => Ok(len.min(usize::try_from(room).unwrap_or(usize::MAX))),
    }
}
/// The most bytes of a write gathered at once where the file takes them a
/// piece at a time, as Linux copies a page or a folio at a time: a write
/// as long as `MAX_RW_COUNT` needs no memory of its own size.
const PIECE: usize = 1 << 20;
/// What a write takes ([`written_from`]): `len` bytes, from the guest's
/// memory, or zeros for a file that reads none of them.
pub(crate) struct Written<'s> {
    from: Source<'s>,
    len: usize,
    /// For a regular file, the lock that keeps the write whole while it
    /// goes a piece at a time ([`FileHandle::write_lock`]).
    lock: Option<Arc<std::sync::Mutex<()>>>,
}
enum Source<'s> {
    /// The guest's buffers, of which the first `len` bytes are taken.
    Guest(&'s [(u64, usize)]),
    /// `len` bytes that no file reads: `/dev/null`, `/dev/zero` and
    /// `/dev/full` (`write_null`, `write_full`) count them unread.
    Zeros,
    /// io_uring's registered buffers, whose pages are pinned.
    Pinned(Memory<'s>),
    /// The bytes their file reads, read already, and a zero for those it
    /// does not, if there are any: a write that takes these takes all.
    Read(Vec<u8>),
}
impl<'s> Written<'s> {
    fn zeros(len: usize) -> Self {
        Self {
            from: Source::Zeros,
            len,
            lock: None,
        }
    }
    /// The bytes of registered buffers, `memory`, for `file`: a regular
    /// file's are written under its write lock, a [`PIECE`] at a time, as
    /// Linux's `write_iter` copies a `bvec` iterator.
    fn pinned(file: &Arc<dyn FileHandle>, memory: Memory<'s>) -> Self {
        Self {
            len: memory.total(),
            from: Source::Pinned(memory),
            lock: file.write_lock(),
        }
    }
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The first `len` bytes, at most, of these.
    fn cut(mut self, len: usize) -> Self {
        self.len = self.len.min(len);
        self
    }
    /// These bytes, given to `write` with how many are written before
    /// them. Zeros, and a regular file's bytes under its write lock, go a
    /// [`PIECE`] at a time, the count of the pieces written: a short one
    /// ends the write, and an error after a piece is the count before it,
    /// as in Linux's `generic_perform_write`. Any other bytes go at once,
    /// gathered, as one write.
    fn write(
        &self,
        c: &mut Context<'_>,
        write: impl FnMut(&mut Context<'_>, usize, &[u8]) -> Result<u64, Errno>,
    ) -> Result<u64, Errno> {
        let _whole = hold(self.lock.as_deref());
        self.write_held(c, write)
    }
    /// [`Self::write`] by a caller that holds the file's write lock already
    /// ([`hold_writes`]).
    fn write_held(
        &self,
        c: &mut Context<'_>,
        mut write: impl FnMut(&mut Context<'_>, usize, &[u8]) -> Result<u64, Errno>,
    ) -> Result<u64, Errno> {
        let from = match &self.from {
            Source::Guest(segments) if self.lock.is_none() => {
                let mut bytes = buffer(self.len)?;
                gather_from(c, segments, 0, &mut bytes)?;
                return write(c, 0, &bytes);
            }
            Source::Pinned(memory) if self.lock.is_none() => {
                let mut bytes = buffer(self.len)?;
                memory.load(c.mem, 0, &mut bytes);
                return write(c, 0, &bytes);
            }
            Source::Read(bytes) => {
                let bytes = &bytes[..bytes.len().min(self.len)];
                let count = write(c, 0, bytes)?;
                let whole = count == bytes.len() as u64;
                return Ok(if whole { self.len as u64 } else { count });
            }
            Source::Guest(segments) => Some(Memory::Guest(segments)),
            Source::Pinned(memory) => Some(*memory),
            Source::Zeros => None,
        };
        write_in_pieces(
            c,
            None,
            self.len,
            |c, done, piece| match from {
                Some(Memory::Guest(segments)) => gather_from(c, segments, done, piece),
                // Pinned pages always load.
                Some(memory) => {
                    memory.load(c.mem, done, piece);
                    Ok(())
                }
                None => Ok(()),
            },
            write,
        )
    }
}
/// Holds `lock`, if any, until the guard it gives goes.
fn hold(lock: Option<&Mutex<()>>) -> Option<std::sync::MutexGuard<'_, ()>> {
    lock.map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner))
}
/// `file`'s write lock, for a write that holds it from before it finds
/// where it starts and how long it may be: Linux's `generic_write_checks`
/// finds the end for `IOCB_APPEND` and the `RLIMIT_FSIZE` limit under
/// `i_rwsem`, so no other write moves the end in between. Its guard is
/// [`hold`]'s.
fn hold_writes(file: &Arc<dyn FileHandle>) -> Option<Arc<Mutex<()>>> {
    file.write_lock()
}
/// [`hold`] for a write with the `RWF_*` `flags`: one with `RWF_NOWAIT` does
/// not wait for another write to end (`EAGAIN`).
fn hold_unless_nowait(
    lock: Option<&Mutex<()>>,
    flags: u32,
) -> Result<Option<std::sync::MutexGuard<'_, ()>>, Errno> {
    use std::sync::TryLockError;
    if flags & RWF_NOWAIT == 0 {
        return Ok(hold(lock));
    }
    lock.map(|lock| match lock.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => Err(Errno::EAGAIN),
    })
    .transpose()
}
/// A write of `len` bytes a [`PIECE`] at a time, holding `lock` throughout:
/// `fill` puts the bytes from `done` in, and `write` writes them. A short
/// piece ends it, and an error after a piece is the count before it, as in
/// Linux's `generic_perform_write`.
pub(crate) fn write_in_pieces<T: ?Sized>(
    state: &mut T,
    lock: Option<&Mutex<()>>,
    len: usize,
    mut fill: impl FnMut(&mut T, usize, &mut [u8]) -> Result<(), Errno>,
    mut write: impl FnMut(&mut T, usize, &[u8]) -> Result<u64, Errno>,
) -> Result<u64, Errno> {
    let _whole = hold(lock);
    let mut piece = buffer(len.min(PIECE))?;
    let mut done = 0;
    loop {
        let length = (len - done).min(PIECE);
        let piece = &mut piece[..length];
        let result = fill(state, done, piece).and_then(|()| write(state, done, piece));
        let written = match result {
            Ok(written) => written as usize,
            Err(_) if done > 0 => return Ok(done as u64),
            Err(e) => return Err(e),
        };
        done += written;
        if written < length || done == len {
            return Ok(done as u64);
        }
    }
}
/// `change` of `file` under its write lock (Linux's `inode_lock`), so that
/// it never lands between two pieces of a write ([`write_in_pieces`]).
pub(crate) fn locked<R>(file: &Arc<dyn FileHandle>, change: impl FnOnce() -> R) -> R {
    let lock = file.write_lock();
    let _held = lock
        .as_deref()
        .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));
    change()
}
/// Fills `bytes` from `segments`, read as one run, from `from` bytes in.
/// An empty buffer among them (musl's stdio writes with one) ends nothing.
fn gather_from(
    c: &Context<'_>,
    segments: &[(u64, usize)],
    mut from: usize,
    bytes: &mut [u8],
) -> Result<(), Errno> {
    let mut filled = 0;
    for &(base, length) in segments {
        if filled == bytes.len() {
            break;
        }
        if from >= length {
            from -= length;
            continue;
        }
        let here = (length - from).min(bytes.len() - filled);
        c.mem
            .read(
                GuestAddr(base + from as u64),
                &mut bytes[filled..filled + here],
            )
            .map_err(|_| Errno::EFAULT)?;
        filled += here;
        from = 0;
    }
    Ok(())
}
/// How many bytes of `segments`, in order, can be written before the first
/// page that cannot, as far as `copy_to_user` gets.
fn writable_part(c: &Context<'_>, segments: &[(u64, usize)]) -> usize {
    const PAGE: u64 = 4096;
    let mut total = 0;
    for &(base, length) in segments {
        let mut done = 0;
        while done < length {
            let Some(here) = base.checked_add(done as u64) else {
                return total + done;
            };
            let step = ((PAGE - here % PAGE) as usize).min(length - done);
            if c.mem.check_write(GuestAddr(here), step).is_err() {
                return total + done;
            }
            done += step;
        }
        total += length;
    }
    total
}
/// The bytes for a read of `file` into `segments` that copies out in part
/// ([`copies_in_part`]), at most `len`: as many as can be written. When
/// none can, a file whose size bounds `len` has some left (`EFAULT`, with
/// nothing read); one of size 0 in `/proc` reads one, to learn whether it
/// has any left, as a read at its end is 0, not `EFAULT`, and so does a
/// message queue's, whose line ends before where its reads stop
/// ([`read_limit`]).
fn partial_read_len(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    len: usize,
) -> Result<usize, Errno> {
    match writable_part(c, segments).min(len) {
        0 if len == 0 => Ok(0),
        0 if !file.as_any().is_some_and(|file| {
            crate::seq::is_file(file)
                || file.is::<crate::proc::GeneratedFile>()
                || file.is::<crate::mqueue::QueueFile>()
        }) =>
        {
            Err(Errno::EFAULT)
        }
        0 => Ok(1),
        room => Ok(room),
    }
}
/// Copies `bytes`, which a read of `file` took, into `segments` up to the
/// page that faults, as `copy_to_user` does. What is not copied goes back
/// to the file, with `rewind`, for the next read: a seq file keeps it, and
/// any other file's position moves back by it. `EFAULT` when nothing was
/// copied of something read.
fn copy_out_read(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    bytes: &[u8],
    rewind: bool,
) -> Result<u64, Errno> {
    let mut copied = 0;
    for &(base, length) in segments {
        let head = &bytes[copied..bytes.len().min(copied + length)];
        let done = c.copy_out(base, head);
        copied += done;
        if done < head.len() || copied == bytes.len() {
            break;
        }
    }
    let left = bytes.len() - copied;
    if rewind
        && left > 0
        && !file
            .as_any()
            .is_some_and(|any| crate::seq::give_back(any, left))
    {
        let _ = file.seek(-(left as i64), 1);
    }
    if copied == 0 && !bytes.is_empty() {
        return Err(Errno::EFAULT);
    }
    Ok(copied as u64)
}
/// `preadv2`'s and `pwritev2`'s flags (`RWF_*`). `RWF_HIPRI` (0x1), which
/// polls for a direct transfer, changes nothing for these buffered ones.
const RWF_HIPRI: u32 = 0x1;
const RWF_DSYNC: u32 = 0x2;
const RWF_SYNC: u32 = 0x4;
const RWF_NOWAIT: u32 = 0x8;
const RWF_APPEND: u32 = 0x10;
const RWF_NOAPPEND: u32 = 0x20;
const RWF_ATOMIC: u32 = 0x40;
const RWF_DONTCACHE: u32 = 0x80;
const RWF_NOSIGNAL: u32 = 0x100;
const RWF_SUPPORTED: u32 = 0x1ff;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFSOCK: u32 = 0o140000;
const S_IFIFO: u32 = 0o010000;
const S_IFCHR: u32 = 0o020000;
pub(crate) const O_APPEND: u32 = 0o2000;

/// What a regular file's file system takes, as Linux master's: `RWF_NOWAIT`
/// (`FMODE_NOWAIT`), a buffered write with it, and `RWF_DONTCACHE`
/// (`FOP_DONTCACHE`).
#[derive(Clone, Copy)]
struct FileSystemFlags {
    nowait: bool,
    nowait_write: bool,
    dontcache: bool,
}

/// [`FileSystemFlags`] by the file's file system ([`FileHandle::file_system`]):
/// ext4 takes NOWAIT but refuses it for a buffered write
/// (`ext4_buffered_write_iter`) and takes DONTCACHE; xfs takes all three;
/// btrfs and f2fs NOWAIT, for writes too, and not DONTCACHE; tmpfs (and
/// shmem, a memfd's), overlayfs, the files the kernel makes and every other
/// file system none. A host file system Linux has no number for (macOS's,
/// Windows') is taken as ext4.
fn file_system_flags(file: &Arc<dyn FileHandle>) -> FileSystemFlags {
    const EXT4_SUPER_MAGIC: u64 = 0xef53;
    const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    const F2FS_SUPER_MAGIC: u64 = 0xf2f5_2010;
    let (nowait, nowait_write, dontcache) = match file.file_system() {
        Some(0 | EXT4_SUPER_MAGIC) => (true, false, true),
        Some(XFS_SUPER_MAGIC) => (true, true, true),
        Some(BTRFS_SUPER_MAGIC | F2FS_SUPER_MAGIC) => (true, true, false),
        _ => (false, false, false),
    };
    FileSystemFlags {
        nowait,
        nowait_write,
        dontcache,
    }
}

/// Whether a buffered write of `file` refuses `RWF_NOWAIT` (`EOPNOTSUPP`), as
/// ext4's `ext4_buffered_write_iter` does: a regular file whose file system
/// does not write without waiting.
fn refuses_nowait_write(file: &Arc<dyn FileHandle>, flags: u32) -> Result<bool, Errno> {
    Ok(flags & RWF_NOWAIT != 0
        && file.stat()?.mode & S_IFMT == S_IFREG
        && !file_system_flags(file).nowait_write)
}

/// The `RWF_*` flags of a transfer with bytes to move, checked as Linux's
/// `kiocb_set_rw_flags` checks them ([`kiocb_rw_flags`]), after the vector
/// and the range, and then as the file system's buffered write checks
/// `RWF_NOWAIT` ([`refuses_nowait_write`]).
fn rw_flags(file: &Arc<dyn FileHandle>, flags: u32, write: bool) -> Result<u32, Errno> {
    let flags = kiocb_rw_flags(file, flags)?;
    if write && refuses_nowait_write(file, flags)? {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(flags)
}

/// Linux's `kiocb_set_rw_flags`: unknown flags are `EOPNOTSUPP`, and
/// `RWF_APPEND` with `RWF_NOAPPEND` `EINVAL`. `RWF_NOWAIT` needs a file
/// opened with `FMODE_NOWAIT`: a regular file of a file system that has it
/// ([`file_system_flags`]), a pipe, a socket, an eventfd, a signalfd, a
/// timerfd, or `/dev/null`, `/dev/zero`, `/dev/random` and `/dev/urandom`
/// (`mm/char-mem.c`). No file can write atomically
/// (`FMODE_CAN_ATOMIC_WRITE`). `RWF_DONTCACHE` needs a regular file of a
/// file system with `FOP_DONTCACHE`. `RWF_NOSIGNAL` is taken by any file (a
/// write to a pipe or socket with no reader then raises no `SIGPIPE`).
/// `RWF_NOAPPEND` turns an `O_APPEND` file's append off for the transfer,
/// read or write, but not an append-only file's (`EPERM`).
pub(crate) fn kiocb_rw_flags(file: &Arc<dyn FileHandle>, flags: u32) -> Result<u32, Errno> {
    if flags == 0 {
        return Ok(0);
    }
    if flags & !RWF_SUPPORTED != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    if flags & RWF_APPEND != 0 && flags & RWF_NOAPPEND != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = file.stat()?.mode & S_IFMT;
    if flags & RWF_NOWAIT != 0 {
        use crate::devices::{Device, Kind};
        let any = file.as_any();
        let nowait = if kind == S_IFREG {
            file_system_flags(file).nowait
        } else {
            kind == S_IFIFO
                || kind == S_IFSOCK
                || any.is_some_and(|any| {
                    any.is::<crate::events::EventCounter>()
                        || any.is::<crate::signalfd::SignalFile>()
                        || any.is::<crate::timerfd::TimerFile>()
                        || any.downcast_ref::<Device>().is_some_and(|device| {
                            matches!(
                                device.kind(),
                                Kind::Null | Kind::Zero | Kind::Random | Kind::Urandom
                            )
                        })
                })
        };
        if !nowait {
            return Err(Errno::EOPNOTSUPP);
        }
    }
    if flags & RWF_ATOMIC != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    if flags & RWF_DONTCACHE != 0 && (kind != S_IFREG || !file_system_flags(file).dontcache) {
        return Err(Errno::EOPNOTSUPP);
    }
    if unappended(file, flags) && attributes::append_only(&file.stat()?) {
        return Err(Errno::EPERM);
    }
    Ok(flags)
}

/// Whether an aio transfer of `file` is at its offset: a file with a
/// position that `pread` and `pwrite` take (Linux's `FMODE_PREAD`), not a
/// pipe, socket or terminal, a signalfd or an inotify instance, which read
/// and write as a stream whatever the offset.
pub(crate) fn aio_positioned(file: &Arc<dyn FileHandle>) -> bool {
    file.seek(0, 1).is_ok()
        && !file.as_any().is_some_and(|any| {
            any.is::<crate::signalfd::SignalFile>() || any.is::<crate::inotify::Instance>()
        })
}

/// An aio read or write of `segments` at `offset` with the `RWF_*` `flags`,
/// once `io_submit` has checked it (`aio_read`, `aio_write`): what the
/// file's `read_iter` or `write_iter` gives, a count or a negative errno,
/// for the completion event. As Linux's, it tells no inotify watch.
pub(crate) fn aio_transfer(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    write: bool,
    segments: &[(u64, usize)],
    offset: u64,
    flags: u32,
) -> i64 {
    let memory = Memory::Guest(segments);
    let result = if write {
        aio_write(c, file, memory, offset, flags)
    } else {
        aio_read(c, file, memory, offset, flags)
    };
    result.map_or_else(|e| -i64::from(e.0), |count| count as i64)
}

/// An io_uring read or write of `memory` with the `RWF_*` `flags` that
/// `kiocb_set_rw_flags` took, as Linux's `__io_read` and `io_write` go on
/// from there. The outer error is one from before the file's `read_iter`
/// or `write_iter`, the inner result what that gives.
///
/// - A buffered write the file system cannot do without waiting, with
///   `RWF_NOWAIT`, is `EAGAIN` (no `FOP_BUFFER_WASYNC`, and the request
///   may not wait).
/// - An `offset` of -1 is the file's position, which moves past what was
///   moved (an appending write's starts at the end), as
///   `io_kiocb_update_pos` and `kiocb_done` do, but stays for a regular
///   file's write cut short, which ends as a request that failed
///   (`need_complete_io`). A stream has none.
/// - `rw_verify_area`: `EINVAL` for a negative offset, or an end past the
///   largest. Then a read's `FAN_ACCESS_PERM`, for no bytes too.
/// - The operation: a directory reads `EISDIR` (`generic_read_dir`), and a
///   file with no read or write `EINVAL`.
/// - A plain `write` ([`has_write_iter`]) of registered buffers takes the
///   request's own `address` and length (`loop_rw_iter`), which for a
///   vector are the entries' own address and how many they are.
/// - A file that would wait (a pipe, a socket, an eventfd) gives `EAGAIN`,
///   as Linux's issue with `IO_URING_F_NONBLOCK` does; the ring then waits
///   for the file (`crate::io_uring`'s `arm`).
pub(crate) fn ring_transfer(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    write: bool,
    (memory, address): (Memory<'_>, (u64, usize)),
    offset: u64,
    flags: u32,
) -> Result<Result<u64, Errno>, Errno> {
    if write && refuses_nowait_write(file, flags)? {
        return Err(Errno::EAGAIN);
    }
    let positioned = aio_positioned(file);
    let current = offset == u64::MAX;
    let at = match (current, positioned) {
        (true, true) => Some(file.seek(0, 1)?),
        (true, false) => None,
        (false, _) => Some(offset),
    };
    let total = memory.total() as u64;
    if let Some(at) = at
        && ((at as i64) < 0 || (at as i64).checked_add(total as i64).is_none())
    {
        return Err(Errno::EINVAL);
    }
    if !write {
        access_permission(c, file)?;
    }
    ring_operation(file, write)?;
    // Each part of a vector is a write of its own (`loop_rw_iter`), of which
    // an eventfd says itself whether it would wait.
    let counter = is_counter(file);
    if let Memory::Guest(parts @ [first, _, ..]) = memory
        && write
        && counter
        && total > 0
    {
        let mut done = 0;
        for part in parts.iter().filter(|part| part.1 > 0 || part == &first) {
            let part = Memory::Guest(std::slice::from_ref(part));
            let written = match part.total() {
                0 => Err(Errno::EINVAL),
                _ => aio_write(c, file, part, 0, flags | RWF_NOWAIT),
            };
            match written {
                Ok(count) => done += count,
                Err(e) if done == 0 => return Ok(Err(e)),
                Err(_) => break,
            }
        }
        return Ok(Ok(done));
    }
    // Linux hands these to a worker: such a file cannot say whether it
    // would wait.
    if write && !has_write_iter(&**file) && !counter {
        if total == 0 {
            return Ok(Ok(0));
        }
        let start = at.unwrap_or(0);
        let mut next = start;
        // A registered buffer's bytes are what the guest has at the
        // request's address by now, not its pinned pages.
        let given = [address];
        let buffers = match memory {
            Memory::Guest(segments) => segments,
            Memory::Pinned { .. } => &given,
        };
        let credentials = c.process.credentials.clone();
        let events = crate::io_uring::worker_events(c);
        let result = crate::proc::as_worker(credentials, events, || {
            write_buffers(c, file, buffers, Some(&mut next))
        });
        if current
            && result == Ok(total)
            && next != start
            && !file
                .as_any()
                .is_some_and(|any| crate::seq::move_to(any, next))
        {
            file.seek(next as i64, 0)?;
        }
        return Ok(result);
    }
    let transfer = |c: &mut Context<'_>, at: u64, flags: u32| {
        if write {
            aio_write(c, file, memory, at, flags)
        } else {
            aio_read(c, file, memory, at, flags)
        }
    };
    Ok(match at {
        Some(at) if positioned && current => {
            let metadata = file.stat()?;
            let appends = (file.flags() & O_APPEND != 0 || flags & RWF_APPEND != 0)
                && flags & RWF_NOAPPEND == 0
                && metadata.mode & S_IFMT == S_IFREG;
            let start = if write && appends { metadata.size } else { at };
            let result = transfer(c, start, flags);
            let regular = metadata.mode & S_IFMT == S_IFREG;
            if let Ok(count) = result
                && (count == total || !write || !regular)
            {
                file.seek((start + count) as i64, 0)?;
            }
            result
        }
        Some(at) if positioned => transfer(c, at, flags),
        _ => transfer(c, 0, flags | RWF_NOWAIT),
    })
}

/// Whether `file` has the read (or with `write`, the write) an io_uring
/// request needs, `read_iter` or `read` as Linux's `io_iter_do_read` and
/// `io_write` look for them: a directory's `read` is `EISDIR`, and an
/// epoll instance, an io_uring ring, a pidfd and a secret memfd have
/// neither (`EINVAL`); an inotify instance, a signalfd and a timerfd only
/// read. The epoll instance, the ring and the pidfd get here only once
/// they are ready, as `io_uring`'s `polled_first` waits for them first.
fn ring_operation(file: &Arc<dyn FileHandle>, write: bool) -> Result<(), Errno> {
    if !write && file.stat()?.mode & S_IFMT == 0o040000 {
        return Err(Errno::EISDIR);
    }
    if cannot_read_or_write(file) || write && cannot_write(file) {
        return Err(Errno::EINVAL);
    }
    let Some(any) = file.as_any() else {
        return Ok(());
    };
    if any.is::<crate::epoll::EpollInstance>()
        || any.is::<crate::io_uring::Ring>()
        || any.is::<crate::processes::PidFd>()
        || (write
            && (any.is::<crate::inotify::Instance>()
                || any.is::<crate::signalfd::SignalFile>()
                || any.is::<crate::timerfd::TimerFile>()))
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Checks that the first `len` bytes of `segments` can be written.
fn writable_prefix(
    c: &Context<'_>,
    segments: &[(u64, usize)],
    mut len: usize,
) -> Result<(), Errno> {
    for &(base, length) in segments {
        let length = length.min(len);
        c.copy_checked(base, length, true)?;
        len -= length;
    }
    Ok(())
}

fn aio_read(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    memory: Memory<'_>,
    offset: u64,
    flags: u32,
) -> Result<u64, Errno> {
    let total = memory.total();
    if total == 0 {
        return Ok(0);
    }
    if let Some(result) = pipe_read(c, file, memory, flags & RWF_NOWAIT != 0) {
        return result;
    }
    let (len, from) = if aio_positioned(file) {
        (
            request(file, total as u64, offset, true)?,
            At::Offset(offset),
        )
    } else {
        (total, At::Position(flags & RWF_NOWAIT != 0))
    };
    // A message queue's file has a plain read, which gives a ring what it
    // gives `read`: as much as can be written ([`partial_read_len`]) of the
    // bytes the read is of, and no page past them is asked.
    let len = match memory {
        Memory::Guest(segments) if crate::mqueue::is_queue(&**file) => {
            let mut left = len;
            let asked: Vec<_> = segments
                .iter()
                .map(|&(base, length)| {
                    let length = length.min(left);
                    left -= length;
                    (base, length)
                })
                .collect();
            partial_read_len(c, file, &asked, len)?
        }
        _ => {
            memory.writable_prefix(c, len)?;
            len
        }
    };
    read_to(c, file, memory, len, from)
}

fn aio_write(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    memory: Memory<'_>,
    offset: u64,
    flags: u32,
) -> Result<u64, Errno> {
    let (nosignal, nowait) = (flags & RWF_NOSIGNAL != 0, flags & RWF_NOWAIT != 0);
    if let Some(written) = pipe_write(c, file, memory, memory.total(), nosignal, nowait) {
        return sync_written(file, flags, written?);
    }
    // A UDP socket reads no more of its datagram than its length can need.
    if let Memory::Guest(segments) = memory
        && crate::inet::of(file).is_some_and(|s| !s.is_stream())
    {
        let written =
            crate::inet::write_guest(c, file, segments, memory.total(), nosignal, nowait)?;
        return sync_written(file, flags, written);
    }
    // A guest buffer is taken as `write` takes it, up to the page that
    // faults where the file copies in part.
    let taken = |c: &mut Context<'_>, len, at| match memory {
        Memory::Guest(segments) => written_from(c, file, segments, len, at, flags),
        Memory::Pinned { .. } => Ok(Written::pinned(file, memory).cut(len)),
    };
    if !aio_positioned(file) {
        // What `written_from` checks of a socket before the guest's memory.
        if let Memory::Pinned { .. } = memory {
            if let Some(socket) = crate::sockets::endpoint(file) {
                socket.check_datagram_send(memory.total())?;
            }
            crate::netlink::check_write(c, file, memory.total())?;
        }
        let bytes = taken(c, memory.total(), None)?;
        // A socket's `write_iter` runs for no bytes too, a vector's as well.
        if bytes.is_empty() && !crate::sockets::is_socket(file) {
            return Ok(0);
        }
        let written = bytes.write(c, |c, _, b| write_io_with(c, file, b, nosignal, nowait))?;
        return sync_written(file, flags, written);
    }
    if memory.total() == 0 {
        return Ok(0);
    }
    // A buffered write the file system cannot do without waiting
    // (ext4_buffered_write_iter's EOPNOTSUPP) is the event's result.
    if refuses_nowait_write(file, flags)? {
        return Err(Errno::EOPNOTSUPP);
    }
    let lock = hold_writes(file);
    let _whole = hold_unless_nowait(lock.as_deref(), flags)?;
    let start = appending(file, flags)?.unwrap_or(offset);
    let unappended = unappended(file, flags);
    let len = if unappended {
        size_limited_from(c, file, start, memory.total())?
    } else {
        size_limited(c, file, Some(start), memory.total())?
    };
    let written = taken(c, len, Some(offset))?.write_held(c, |c, done, b| {
        let at = start + done as u64;
        let writer = Some(&c.process.credentials);
        Ok(if unappended {
            write_at_unappended(file, at, b, writer)?
        } else {
            write_at(file, at, b, writer)?
        } as u64)
    })?;
    if written > 0 {
        crate::permissions::after_write(&c.process.credentials, &**file);
    }
    sync_written(file, flags, written)
}

/// After a write of a regular file with `RWF_DSYNC` or `RWF_SYNC`, its
/// data reaches the file as `fdatasync` brings it (`generic_write_sync`).
fn sync_written(file: &Arc<dyn FileHandle>, flags: u32, written: u64) -> Result<u64, Errno> {
    if written > 0 && flags & (RWF_DSYNC | RWF_SYNC) != 0 && file.stat()?.mode & S_IFMT == S_IFREG {
        file.sync()?;
    }
    Ok(written)
}

/// Where an `RWF_APPEND` write of a regular file starts: at its end.
fn appending(file: &Arc<dyn FileHandle>, flags: u32) -> Result<Option<u64>, Errno> {
    if flags & RWF_APPEND == 0 {
        return Ok(None);
    }
    let metadata = file.stat()?;
    Ok((metadata.mode & S_IFMT == S_IFREG).then_some(metadata.size))
}

/// Whether `file` has neither `read`/`read_iter` nor `write`/`write_iter`,
/// so that Linux opens it without `FMODE_CAN_READ` and `FMODE_CAN_WRITE`
/// and refuses `read`, `write` and their vectored forms (`EINVAL`) once
/// the access mode allows them: a secret memfd.
fn cannot_read_or_write(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any()
        .and_then(|any| any.downcast_ref::<crate::memfd::Memfd>())
        .is_some_and(crate::memfd::Memfd::is_secret)
}
/// Whether `file` has no `write`/`write_iter` (no `FMODE_CAN_WRITE`): a
/// secret memfd, and a `MFD_HUGETLB` one, as hugetlbfs only reads, and the
/// files of a process in `/proc` that only read. Those of `/proc` that
/// `proc_create` makes have a `write`, which fails.
fn cannot_write(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|any| {
        any.downcast_ref::<crate::memfd::Memfd>()
            .is_some_and(|m| m.is_secret() || m.is_huge())
            || any.is::<crate::proc::PagemapFile>()
            || any
                .downcast_ref::<crate::proc::GeneratedFile>()
                .is_some_and(crate::proc::GeneratedFile::cannot_write)
            || crate::seq::cannot_write(any)
    })
}
/// `readv(fd, iov, count)`, and `preadv2` at the file position, as Linux's
/// `vfs_readv`: the access mode, a file that cannot be read
/// ([`cannot_read_or_write`]), the vector, nothing to do for no bytes, the
/// range, then the flags.
fn readv(c: &mut Context<'_>, a: [u64; 6], flags: u32) -> Result<u64, Errno> {
    let file = c.files.descriptor(a[0])?.file;
    if !file.opened_to_read() {
        return Err(Errno::EBADF);
    }
    if !file.operations().has(false) {
        return Err(Errno::EINVAL);
    }
    if let Some(instance) = crate::inotify::of(&file) {
        return readv_instance(
            c,
            &|c, base, length| crate::inotify::read_guest(c, instance, base, length),
            a,
            flags,
        );
    }
    if let Some(group) = crate::fanotify::of(&file) {
        return readv_instance(
            c,
            &|c, base, length| crate::fanotify::read_guest(c, group, base, length),
            a,
            flags,
        );
    }
    if let Some(uffd) = crate::userfaultfd::of(&file) {
        return readv_instance(
            c,
            &|c, base, length| crate::userfaultfd::read_guest(c, uffd, base, length),
            a,
            flags,
        );
    }
    if let Some(event) = crate::perf::event_file(&file) {
        return readv_instance(
            c,
            &|c, base, length| crate::perf::read_guest(c, event, base, length),
            a,
            flags,
        );
    }
    let pipe = crate::sockets::pipe(&file).is_some();
    let segments = iovecs_checked(c.mem, a[1], a[2], |_, _| Ok(()))?;
    // A signal file, an eventfd and a timerfd read into the buffers in turn,
    // as into one, taking what they read first.
    if let Some(kind) = taken_first(&file)
        && segments.iter().any(|&(_, length)| length > 0)
    {
        let flags = rw_flags(&file, flags, false)?;
        return read_taken(c, &file, kind, &segments, flags & RWF_NOWAIT != 0);
    }
    // So does an AF_UNIX socket, as its recvmsg.
    if is_unix_socket(&file) && segments.iter().any(|&(_, length)| length > 0) {
        let flags = rw_flags(&file, flags, false)?;
        access_permission(c, &file)?;
        return crate::sockets::read_guest(c, &file, &segments, flags & RWF_NOWAIT != 0);
    }
    // A regular file's read copies out up to the page that faults.
    let partial = !pipe && !writable(c, &segments);
    let faulting = partial && !copies_in_part(&file, &file.stat()?);
    let total = segments.iter().map(|(_, length)| length).sum::<usize>();
    // No bytes are nothing to ask, of a directory too.
    if total == 0 {
        return Ok(0);
    }
    let position = file.seek(0, 1).ok();
    let len = match position {
        Some(position) => request(&file, total as u64, position, true)?,
        None => total,
    };
    let len = if partial && !faulting {
        partial_read_len(c, &file, &segments, len)?
    } else {
        len
    };
    let flags = rw_flags(&file, flags, false)?;
    access_permission(c, &file)?;
    if faulting {
        let from = At::Position(flags & RWF_NOWAIT != 0);
        return read_faulting(c, &file, &segments, from, true);
    }
    let nowait = flags & RWF_NOWAIT != 0;
    if let Some(result) = pipe_read(c, &file, Memory::Guest(&segments), nowait) {
        return result;
    }
    if !partial || len > PIECE && reads_in_pieces(&file) {
        return read_to(
            c,
            &file,
            Memory::Guest(&segments),
            len,
            At::Position(nowait),
        );
    }
    let mut b = buffer(len)?;
    let count = read_waiting(c, &file, &mut b, nowait)?;
    copy_out_read(c, &file, &segments, &b[..count], true)
}

/// [`readv`] of an inotify instance, which has no `read_iter`: Linux's
/// `do_loop_readv_writev` reads each buffer in turn as
/// [`read_guest`](crate::inotify::read_guest) does, until one is not filled or fails;
/// nothing to do for no bytes, and any flag but `RWF_HIPRI` `EOPNOTSUPP`.
fn readv_instance(
    c: &mut Context<'_>,
    read_guest: &dyn Fn(&mut Context<'_>, u64, usize) -> Result<usize, Errno>,
    a: [u64; 6],
    flags: u32,
) -> Result<u64, Errno> {
    let segments = iovecs_checked(c.mem, a[1], a[2], |_, _| Ok(()))?;
    if segments.iter().all(|&(_, length)| length == 0) {
        return Ok(0);
    }
    if flags & !RWF_HIPRI != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut done = 0;
    for (base, length) in segments {
        match read_guest(c, base, length) {
            Ok(count) => {
                done += count as u64;
                if count != length {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// `writev(fd, iov, count)`, and `pwritev2` at the file position, as
/// Linux's `vfs_writev`: the descriptor and its access mode (EBADF), a file
/// that cannot be written ([`cannot_read_or_write`], EINVAL), the vector
/// (see [`iovecs`]), nothing to do for no bytes, then the flags.
fn writev(c: &mut Context<'_>, a: [u64; 6], flags: u32) -> Result<u64, Errno> {
    let file = c.files.descriptor(a[0])?.file;
    if !file.opened_to_write() {
        return Err(Errno::EBADF);
    }
    if !file.operations().has(true) {
        return Err(Errno::EINVAL);
    }
    let segments = iovecs_checked(c.mem, a[1], a[2], |_, _| Ok(()))?;
    let total = segments.iter().map(|(_, length)| length).sum::<usize>();
    // The file hears nothing of no bytes: no socket sends an empty datagram.
    if total == 0 {
        return Ok(0);
    }
    if crate::sockets::pipe(&file).is_some() {
        let flags = rw_flags(&file, flags, true)?;
        let nosignal = flags & RWF_NOSIGNAL != 0;
        let written = pipe_write(
            c,
            &file,
            Memory::Guest(&segments),
            total,
            nosignal,
            flags & RWF_NOWAIT != 0,
        )
        .unwrap_or(Err(Errno::EBADF))?;
        return sync_written(&file, flags, written);
    }
    // An AF_UNIX stream sends the parts before the page that faults.
    if crate::sockets::endpoint(&file).is_some_and(|s| s.sends_in_parts()) {
        let flags = rw_flags(&file, flags, true)?;
        let written = crate::sockets::write_guest(
            c,
            &file,
            &segments,
            flags & RWF_NOSIGNAL != 0,
            flags & RWF_NOWAIT != 0,
        )?;
        return sync_written(&file, flags, written);
    }
    if crate::inet::of(&file).is_some_and(|s| !s.is_stream()) {
        let flags = rw_flags(&file, flags, true)?;
        let written = crate::inet::write_guest(
            c,
            &file,
            &segments,
            total,
            flags & RWF_NOSIGNAL != 0,
            flags & RWF_NOWAIT != 0,
        )?;
        return sync_written(&file, flags, written);
    }
    if let Some(position) = position_asked(c, &file, total as u64, flags) {
        area(&file, total as u64, position)?;
    }
    if !has_write_iter(&*file) {
        if flags & !RWF_HIPRI != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        return write_buffers(c, &file, &segments, None);
    }
    let flags = rw_flags(&file, flags, true)?;
    // As in `write`: held from before the end and the limit cut the write,
    // which looks only at the memory of what is left.
    let lock = hold_writes(&file);
    let _whole = hold_unless_nowait(lock.as_deref(), flags)?;
    // An RWF_APPEND write starts at the end and leaves the position after
    // what it wrote, as the kiocb's position goes back to the file's. As in
    // Linux's `do_writev`, a write that fails (`EFBIG`, `EINTR`, or a sync
    // after it) leaves the position as it was.
    let before = if flags != 0 {
        file.seek(0, 1).ok()
    } else {
        None
    };
    let result = (|| {
        // RWF_NOAPPEND writes an O_APPEND regular file at its position, which
        // then moves past what was written.
        if unappended(&file, flags) && file.stat()?.mode & S_IFMT == S_IFREG {
            let position = file.seek(0, 1)?;
            let len = size_limited_from(c, &file, position, total)?;
            let bytes = written_from(c, &file, &segments, len, None, flags)?;
            let written = bytes.write_held(c, |c, done, b| {
                let at = position + done as u64;
                Ok(write_at_unappended(&file, at, b, Some(&c.process.credentials))? as u64)
            })?;
            file.seek((position + written) as i64, 0)?;
            if written > 0 {
                crate::permissions::after_write(&c.process.credentials, &*file);
            }
            return sync_written(&file, flags, written);
        }
        let end = appending(&file, flags)?;
        let len = match end {
            Some(end) => size_limited_from(c, &file, end, total)?,
            None => size_limited(c, &file, None, total)?,
        };
        let bytes = written_from(c, &file, &segments, len, None, flags)?;
        // Only once the memory is there: `fdinfo` shows the position.
        if let Some(end) = end {
            file.seek(end as i64, 0)?;
        }
        let written = bytes.write_held(c, |c, _, b| {
            write_io_with(
                c,
                &file,
                b,
                flags & RWF_NOSIGNAL != 0,
                flags & RWF_NOWAIT != 0,
            )
        })?;
        sync_written(&file, flags, written)
    })();
    // A count of 0 moves it, as `do_writev` takes any `ret >= 0`; the
    // write's error stands even when putting the position back fails.
    if result.is_err()
        && let Some(before) = before
    {
        let _ = file.seek(before as i64, 0);
    }
    result.map_err(|e| write_error(&file, total as u64, e))
}

/// `preadv` and `pwritev`, and `preadv2` and `pwritev2` at an offset, as
/// Linux's `do_preadv` and `do_pwritev`.
fn positioned_vector(
    c: &mut Context<'_>,
    a: [u64; 6],
    write: bool,
    flags: u32,
) -> Result<u64, Errno> {
    let file = positioned(c, a[0], a[3], write)?;
    if !file.operations().has(write) {
        return Err(Errno::EINVAL);
    }
    let segments = iovecs_checked(c.mem, a[1], a[2], |_, _| Ok(()))?;
    // A regular file's read copies out up to the page that faults.
    let partial = !write && !writable(c, &segments);
    let faulting = partial && !copies_in_part(&file, &file.stat()?);
    let total = segments.iter().map(|(_, length)| length).sum::<usize>();
    if total == 0 {
        return Ok(0);
    }
    let len = request(&file, total as u64, a[3], !write)?;
    if write && !has_write_iter(&*file) {
        if flags & !RWF_HIPRI != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        return write_buffers(c, &file, &segments, Some(&mut { a[3] }));
    }
    let flags = rw_flags(&file, flags, write)?;
    if !write {
        access_permission(c, &file)?;
        if faulting {
            return read_faulting(c, &file, &segments, At::Offset(a[3]), true);
        }
        let len = if partial {
            partial_read_len(c, &file, &segments, len)?
        } else {
            len
        };
        if !partial || len > PIECE && reads_in_pieces(&file) {
            return read_to(c, &file, Memory::Guest(&segments), len, At::Offset(a[3]));
        }
        let mut b = buffer(len)?;
        let count = read_at(&file, a[3], &mut b)?;
        return copy_out_read(c, &file, &segments, &b[..count], false);
    }
    let lock = hold_writes(&file);
    let _whole = hold_unless_nowait(lock.as_deref(), flags)?;
    let offset = appending(&file, flags)?.unwrap_or(a[3]);
    let len = if unappended(&file, flags) {
        size_limited_from(c, &file, offset, len)?
    } else {
        size_limited(c, &file, Some(offset), len)?
    };
    let b = written_from(c, &file, &segments, len, Some(a[3]), flags)?;
    let unappended = unappended(&file, flags);
    let written = b.write_held(c, |c, done, b| {
        let at = offset + done as u64;
        let writer = Some(&c.process.credentials);
        Ok(if unappended {
            write_at_unappended(&file, at, b, writer)?
        } else {
            write_at(&file, at, b, writer)?
        } as u64)
    })?;
    if written > 0 {
        crate::permissions::after_write(&c.process.credentials, &*file);
    }
    sync_written(&file, flags, written)
}
/// The `FAN_ACCESS_PERM` of a read of `file` (`fsnotify_file_area_perm`,
/// at the end of `rw_verify_area`): a description opened while a group's
/// mark wanted it waits for the groups' answers, the denial its error.
pub(crate) fn access_permission(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
) -> Result<(), Errno> {
    if !c.files.caches.notify.fan.active() {
        return Ok(());
    }
    let ((), answered) = crate::fanotify::asking(c, |_| {
        file.notify_event(crate::fanotify::ACCESS_PERM);
    });
    answered.map(|_| ())
}
/// A read of the pipe `file` to `memory`, which is copied to with the pipe
/// held ([`crate::sockets::PipeEnd::read_to`]), so that what
/// cannot be copied stays in it; `None` for another file.
fn pipe_read(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    memory: Memory<'_>,
    nowait: bool,
) -> Option<Result<u64, Errno>> {
    let pipe = crate::sockets::pipe(file)?;
    let want = memory.total();
    if want == 0 {
        return Some(Ok(0));
    }
    let mem = c.mem;
    let result = wait_for_read(c, file, nowait, || pipe.read_to(mem, memory, want));
    // A pipe read signals the writer as it ends, with data or not, unless a
    // signal interrupts it, as Linux's `pipe_read`.
    if matches!(result, Ok(_) | Err(Errno::EAGAIN | Errno::EFAULT)) {
        crate::sockets::pipe_read_ended(file);
    }
    Some(result.map(|count| count as u64))
}
/// A write to the pipe `file` of the first `total` bytes of `memory`, which
/// are copied from with the pipe held
/// ([`crate::sockets::PipeEnd::write_from`]); `None` for another file.
fn pipe_write(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    memory: Memory<'_>,
    total: usize,
    nosignal: bool,
    dontwait: bool,
) -> Option<Result<u64, Errno>> {
    let pipe = crate::sockets::pipe(file)?;
    if total == 0 {
        return Some(Ok(0));
    }
    let written = write_total(c, file, total, nosignal, dontwait, |c, done| {
        pipe.write_from(c.mem, memory, done, total)
    });
    if written.is_ok() {
        crate::permissions::remove_set_ids(&c.process.credentials, &**file);
    }
    Some(written)
}

/// A file whose read takes what it gives before it copies it out, so that
/// a copy that faults loses it.
#[derive(Clone, Copy)]
enum Taken {
    /// A signal file's signals, a record at a time.
    Signals,
    /// An eventfd's count.
    Count,
    /// A timerfd's expirations.
    Ticks,
}
/// What kind of [`Taken`] file `file` is, if any.
fn taken_first(file: &Arc<dyn FileHandle>) -> Option<Taken> {
    let any = file.as_any()?;
    if any.is::<crate::signalfd::SignalFile>() {
        Some(Taken::Signals)
    } else if any.is::<crate::events::EventCounter>() {
        Some(Taken::Count)
    } else if any.is::<crate::timerfd::TimerFile>() {
        Some(Taken::Ticks)
    } else {
        None
    }
}
/// `read(2)` and `readv(2)` of a [`Taken`] file into the guest's buffers
/// `segments`, which `access_ok` has passed, in turn as one; with `nowait`
/// (`RWF_NOWAIT`) it does not wait. Each takes what it reads first and then
/// copies it out up to the page it cannot write, whose fault counts as the
/// copy's:
/// - a signal file takes its records one at a time, the one that meets
///   that page the last, and gives the bytes of the whole records before
///   it, or `EFAULT` for none;
/// - an eventfd takes its count and is `EFAULT` once its 8 bytes do not all
///   fit;
/// - a timerfd takes its expirations and gives the bytes it copied of
///   their 8, or `EFAULT` for none.
fn read_taken(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    kind: Taken,
    segments: &[(u64, usize)],
    nowait: bool,
) -> Result<u64, Errno> {
    let len = segments.iter().map(|&(_, length)| length).sum::<usize>();
    // The bytes that can be written, in order, and the address of the
    // first that cannot.
    let mut writable = 0;
    let mut fault = None;
    for &(base, length) in segments {
        let fits = crate::inotify::writable(c, base, length);
        writable += fits;
        if fits < length {
            fault = Some(base.wrapping_add(fits as u64));
            break;
        }
    }
    let size = match kind {
        Taken::Signals if fault.is_some() => {
            let record = crate::signalfd::RECORD;
            (len / record).min(writable / record + 1) * record
        }
        Taken::Signals => len,
        Taken::Count | Taken::Ticks => len.min(8),
    };
    let mut b = buffer(size)?;
    if !file.opened_to_read() {
        return Err(Errno::EBADF);
    }
    access_permission(c, file)?;
    let count = read_waiting(c, file, &mut b, nowait)?;
    scatter(c, segments, &b[..count.min(writable)])?;
    let Some(fault) = fault.filter(|_| count > writable) else {
        return Ok(count as u64);
    };
    crate::inotify::copy_faulted(c, fault, 0);
    let given = match kind {
        Taken::Signals => writable / crate::signalfd::RECORD * crate::signalfd::RECORD,
        Taken::Count => 0,
        Taken::Ticks => writable,
    };
    if given == 0 {
        return Err(Errno::EFAULT);
    }
    Ok(given as u64)
}
/// Whether `file` is an AF_UNIX socket, which a pipe is not.
fn is_unix_socket(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any()
        .is_some_and(|any| any.is::<crate::sockets::SocketPairEnd>())
}
/// A read that waits while a blocking file has nothing to give yet.
fn read_blocking(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    b: &mut [u8],
) -> Result<usize, Errno> {
    read_waiting(c, file, b, false)
}
/// [`read_blocking`] that, with `nowait` (`RWF_NOWAIT`), does not wait, as
/// if the file were non-blocking.
fn read_waiting(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    b: &mut [u8],
    nowait: bool,
) -> Result<usize, Errno> {
    // A pseudo-terminal reads as its line discipline says.
    if let Some(result) = crate::pty::read(c, file, b) {
        return result;
    }
    // A signal file reads the reading thread's signals.
    if let Some(result) = crate::signalfd::read(c, file, b, nowait) {
        return result;
    }
    // An inotify instance reads its events.
    if let Some(result) = crate::inotify::read(c, file, b, nowait) {
        return result;
    }
    // So does a fanotify group.
    if let Some(result) = crate::fanotify::read(c, file, b, nowait) {
        return result;
    }
    // And a userfaultfd its faults.
    if let Some(result) = crate::userfaultfd::read(c, file, b, nowait) {
        return result;
    }
    // A socket's read waits as its SO_RCVLOWAT says. A pipe is a PipeEnd,
    // not a SocketPairEnd, so it reads below and still signals its writer.
    if file
        .as_any()
        .is_some_and(|a| a.is::<crate::sockets::SocketPairEnd>())
    {
        return crate::sockets::read(c, file, b, nowait);
    }
    // So does a TCP connection's with a mark of its own.
    if let Some(result) = crate::inet::read(c, file, b, nowait) {
        return result;
    }
    let result = wait_for_read(c, file, nowait, || file.read(b));
    // A pipe read signals the writer as it ends, with data or not, unless a
    // signal interrupts it, as Linux's `pipe_read`.
    if !b.is_empty() && (result.is_ok() || result == Err(Errno::EAGAIN)) {
        crate::sockets::pipe_read_ended(file);
    }
    result
}
/// Repeats `read` while it finds nothing yet (EAGAIN) and `file` blocks:
/// neither `O_NONBLOCK` nor, with `dontwait`, `MSG_DONTWAIT`; a socket waits
/// no longer than its `SO_RCVTIMEO`.
pub(crate) fn wait_for_read<T>(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    dontwait: bool,
    read: impl FnMut() -> Result<T, Errno>,
) -> Result<T, Errno> {
    let wait = crate::sockets::deadline(c, file, true)?;
    wait_for_read_until(c, file, dontwait, wait, read)
}
/// [`wait_for_read`] that waits as `wait` allows: EAGAIN once it is over,
/// and a signal that ends a wait with a time limit is EINTR, which no
/// SA_RESTART restarts, as Linux's `sock_intr_errno`.
pub(crate) fn wait_for_read_until<T>(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    dontwait: bool,
    wait: crate::sockets::Wait,
    read: impl FnMut() -> Result<T, Errno>,
) -> Result<T, Errno> {
    let look = || crate::sockets::look(file, true);
    wait_for_read_looking(c, file, (dontwait, wait), look, read)
}
/// [`wait_for_read_until`] with a `look` of its own at whether the read
/// that slept has woken ([`crate::waits::Slept::attempt`]).
pub(crate) fn wait_for_read_looking<T>(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    (dontwait, wait): (bool, crate::sockets::Wait),
    look: impl Fn() -> crate::waits::Found,
    mut read: impl FnMut() -> Result<T, Errno>,
) -> Result<T, Errno> {
    let mut slept = crate::waits::Slept::default().timed(!wait.forever());
    loop {
        let ticket = c.files.readiness.token.value();
        match slept.attempt(c.host, &look, &mut read) {
            Err(e)
                if e == Errno::EAGAIN
                    && !dontwait
                    && file.readiness().is_ok()
                    && (slept.ended() || file.flags() & crate::events::NONBLOCK == 0) =>
            {
                slept.nothing(c)?;
                let deadline = wait.deadline(c)?.ok_or(Errno::EAGAIN)?;
                crate::sockets::wait_data(file, true);
                slept = slept.looks_again(crate::sockets::looks_before_signals(file, true));
                let waited = slept.wait(c, ticket, deadline);
                crate::sockets::wait_data(file, false);
                waited?;
            }
            result => {
                slept.over(c.host);
                return result;
            }
        }
    }
}
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_EMPTY_PATH: u64 = 0x1000;
/// AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC; both together are invalid.
const AT_STATX_SYNC_TYPE: u64 = 0x6000;
/// STATX_TYPE ... STATX_BLOCKS: the fields a `stat` also has.
const STATX_BASIC_STATS: u32 = 0x7ff;
/// `stx_mnt_id` holds the mount's ID, as /proc/self/mountinfo numbers it.
const STATX_MNT_ID: u32 = 0x1000;
/// `stx_mnt_id` holds the mount's 64-bit ID that is never reused (Linux 6.8),
/// numbered from 2^31 (Linux's `MNT_UNIQUE_ID_OFFSET`).
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
/// The attributes tmpfs's `shmem_getattr` reports: `STATX_ATTR_IMMUTABLE`,
/// `STATX_ATTR_APPEND` and `STATX_ATTR_NODUMP`.
const STATX_ATTR_FLAGS: u32 = 0x10 | 0x20 | 0x40;
/// `STATX_ATTR_MOUNT_ROOT`: the file is the root of its mount.
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;
/// The attributes every `statx` says it knows, set or not: those of
/// Linux's `vfs_getattr_nosec` (`STATX_ATTR_AUTOMOUNT`, `STATX_ATTR_DAX` and,
/// since its f9e450420da2, `STATX_ATTR_VERITY`, which no file here has) and
/// `vfs_statx_path`'s `STATX_ATTR_MOUNT_ROOT`.
const STATX_ATTR_KNOWN: u64 = 0x1000 | STATX_ATTR_MOUNT_ROOT | 0x0010_0000 | 0x0020_0000;
/// The status and the device of the working directory `cwd` itself, on the
/// mount `on` ([`Files::cwd_place`]), as an empty path names it: that of the
/// kernel's own file where the mount it is on shows those, as such a mount
/// may not have what the file has now, or not hold it at all (`/proc/sys`).
/// The mount tells, and not the path: a tmpfs may have a `/dev` of its own,
/// whose removal leaves none, and another mount may be on top of the one it
/// is on.
fn cwd_stat(c: &Context<'_>, cwd: &Route, on: Option<u64>) -> Result<(FileStat, u64), Errno> {
    let namespaced = c.files.namespaced();
    let entered = on
        .and_then(|on| namespaced.generated_on(on, cwd))
        .filter(|at| !held_by_mount(at));
    if let Some(at) = entered {
        enter_view(&at);
        reach_through(&at);
        if let Some((stat, ..)) = generated_stat(c, &Route::from_root(&at.file[..]), true)? {
            return Ok((stat, at.device));
        }
    }
    let stat = walked_cwd_stat(c, &namespaced, cwd)?;
    Ok((stat, device(c, cwd)))
}
/// [`cwd_stat`]'s status as a walk of `cwd` finds it, for one whose mount
/// is not known, or shows none of the kernel's files.
fn walked_cwd_stat(
    c: &Context<'_>,
    namespaced: &paludarium_vfs::NamespacedFs,
    cwd: &Route,
) -> Result<FileStat, Errno> {
    let root = c.files.root_place();
    let kernels = namespaced
        .generated_mount_in(&root, cwd, true)
        .is_some_and(|at| !held_by_mount(&at));
    if !kernels {
        let found = c.files.fs().metadata(cwd, true);
        if found.is_ok() || generated_mount_at(namespaced, &root, cwd).is_none() {
            return found;
        }
    }
    let own = c.files.through_generated(cwd, true);
    let file = own.as_ref().map_or(cwd, |(file, _)| file);
    match generated_stat(c, file, true)? {
        Some((stat, ..)) => Ok(stat),
        None => c.files.fs().metadata(cwd, true),
    }
}
/// `statx(dirfd, path, flags, mask, buffer)`, with the checks of Linux's
/// do_statx and vfs_statx. As since Linux 6.11, a null path with
/// AT_EMPTY_PATH names the descriptor like an empty one.
fn statx(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let (dir, flags, mask, out) = (a[0], u64::from(a[2] as u32), a[3] as u32, a[4]);
    if mask & 0x8000_0000 != 0 || flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE {
        return Err(Errno::EINVAL);
    }
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE) != 0 {
        return Err(Errno::EINVAL);
    }
    // What is wrong with the path is told as it is walked.
    let raw = if a[1] == 0 && flags & AT_EMPTY_PATH != 0 {
        Vec::new()
    } else {
        path(c, a[1])?
    };
    // Whether the file keeps inode flags, as a tmpfs one does, whose
    // `shmem_getattr` gives them as attributes.
    let noop = &mut |_: &mut u32| {};
    // `place` is where the file is, to tell whether it is its mount's root,
    // and `tmpfs` whether the file is of tmpfs or devtmpfs: by the
    // descriptor's own file system for a descriptor, which may have been
    // renamed or removed since it was opened.
    let tmpfs = |kind: u64| kind == paludarium_vfs::TMPFS_MAGIC;
    let mut held = None;
    let (s, device, block_size, kept, at, place, on_tmpfs) =
        if raw.is_empty() && flags & AT_EMPTY_PATH != 0 {
            if dir as i32 == -100 {
                let (cwd, on) = c.files.cwd_place()?;
                let (stat, device) = cwd_stat(c, &cwd, on)?;
                (
                    stat,
                    device,
                    path_block_size(&cwd),
                    c.files.fs().with_attributes(&cwd, true, noop).is_ok(),
                    cwd.clone(),
                    cwd.clone(),
                    tmpfs(path_kind(c, &cwd, true)),
                )
            } else {
                let d = *c.files.starting_descriptor(dir)?;
                let device = descriptor_device(c, &d);
                held = d.file.mount_held();
                let stat = descriptor_stat(c, &d)?;
                // A named fifo's descriptor is a pipe's to `fstatfs`, so its
                // device tells what mount it is on.
                let fifo = stat.mode & 0o170000 == 0o010000 && d.path.first() == Some(&b'/');
                let on_tmpfs = if fifo {
                    tmpfs_device(c, device)
                } else {
                    descriptor_statfs(c, &d).is_ok_and(|s| tmpfs(s.kind))
                };
                (
                    stat,
                    device,
                    descriptor_block_size(c, &d),
                    d.file.with_attributes(noop).is_ok(),
                    descriptor_at(c.files, &d),
                    descriptor_at(c.files, &d),
                    on_tmpfs,
                )
            }
        } else if !raw.is_empty()
            && let Some(end) = c.files.gone_end(dir, &raw)?
            && let Some(found) = end.stat(c)
        {
            // A directory of a task that is gone, which the walk holds.
            let (stat, device, block_size) = found?;
            (
                stat,
                device,
                block_size,
                false,
                Route::from_root(""),
                Route::from_root(end.path),
                false,
            )
        } else {
            let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
            let (p, _) = lookup(c, dir, raw, follow)?;
            let on_tmpfs = tmpfs(path_kind(c, &p, follow));
            match generated_stat(c, &p, follow)? {
                Some((stat, device, block_size)) => (
                    stat,
                    device,
                    block_size,
                    false,
                    Route::from_root(""),
                    p,
                    on_tmpfs,
                ),
                None => match metadata_on(c, &p, follow) {
                    Err(e) => {
                        let (stat, device, block_size, _) =
                            linked_generated(c, &c.process.credentials, &p, follow, e)?;
                        (
                            stat,
                            device,
                            block_size,
                            false,
                            Route::from_root(""),
                            p,
                            on_tmpfs,
                        )
                    }
                    Ok((s, device)) => (
                        s,
                        device,
                        path_block_size(&p),
                        c.files.fs().with_attributes(&p, follow, noop).is_ok(),
                        p.clone(),
                        p,
                        on_tmpfs,
                    ),
                },
            }
        };
    let mut attributes = 0;
    let mut known = STATX_ATTR_KNOWN;
    // STATX_ATTR_IMMUTABLE, STATX_ATTR_APPEND and STATX_ATTR_NODUMP, which
    // have the inode flags' values.
    // A tmpfs file that keeps none, as a symbolic link, a special file or
    // one of devtmpfs, says it knows them too, as `shmem_getattr` does.
    if kept {
        attributes |= u64::from(s.attributes & STATX_ATTR_FLAGS);
    }
    if kept || on_tmpfs {
        known |= u64::from(STATX_ATTR_FLAGS);
    }
    if mount_root(c, &place, s.mode) {
        attributes |= STATX_ATTR_MOUNT_ROOT;
    }
    let mode = s.mode;
    let mut b = encode_statx(shown(c, s), device, block_size)?;
    b[8..16].copy_from_slice(&attributes.to_le_bytes());
    b[56..64].copy_from_slice(&known.to_le_bytes());
    // As Linux's vfs_statx, the mount's ID whether or not it was asked for:
    // the unique one if that was, the one mountinfo shows otherwise, whose
    // IDs start at 21; an internal file system's mount has a small one that
    // mountinfo does not show, as Linux's internal mounts are not shown.
    let id = mount_id(c, device, mode, &at, held);
    let (bit, id) = if mask & STATX_MNT_ID_UNIQUE != 0 {
        (STATX_MNT_ID_UNIQUE, unique_mount_id(c, id))
    } else {
        (STATX_MNT_ID, id)
    };
    b[0..4].copy_from_slice(&(STATX_BASIC_STATS | bit).to_le_bytes());
    b[144..152].copy_from_slice(&id.to_le_bytes());
    output_struct(c, out, &b)?;
    Ok(0)
}
/// Whether `device` is a tmpfs or devtmpfs mount's.
fn tmpfs_device(c: &Context<'_>, device: u64) -> bool {
    c.files
        .fs()
        .mounts()
        .iter()
        .any(|m| m.device == device && matches!(m.kind, "tmpfs" | "devtmpfs"))
}
/// Whether the file at `place`, of mode `mode`, is the root of its mount,
/// as `vfs_statx_path`'s `path_mounted` tells: with `.`, `..` and links on
/// the way resolved, and never a symbolic link itself, a file a mount
/// covers, or a file of a pipe's or socket's internal mount, which has no
/// path.
fn mount_root(c: &Context<'_>, place: &Route, mode: u32) -> bool {
    if place.first() != Some(&b'/') || mode & 0o170000 == 0o120000 {
        return false;
    }
    let Some(real) = resolved(c.files, place).or_else(|| place.normalized().ok()) else {
        return false;
    };
    real == c.files.fs().mount_root(&real)
}
/// `MAX_HANDLE_SZ`: the most bytes a file handle's own part may have.
const MAX_HANDLE_SZ: u32 = 128;
/// `name_to_handle_at` gives the mount's unique 64-bit ID (Linux 6.12).
const AT_HANDLE_MNT_ID_UNIQUE: u64 = 0x001;
/// A handle that can be opened again with its path's directories (Linux
/// 6.13), which tmpfs cannot give (no `fh_to_parent`).
const AT_HANDLE_CONNECTABLE: u64 = 0x002;
/// A handle only to tell files apart, which any file system gives.
const AT_HANDLE_FID: u64 = 0x200;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
/// `FILEID_INVALID`: the type of a handle that did not fit.
const FILEID_INVALID: u32 = 0xff;
/// The handle types: tmpfs's, pidfs's, and the identifier of a file system
/// without NFS export.
const FILEID_INO32_GEN: u32 = 1;
const FILEID_KERNFS: u32 = 0xfe;
const FILEID_INO64_GEN: u32 = 0x81;
/// The flags `name_to_handle_at` may put in a handle's type, above its low
/// 16 bits: a connectable handle's and a directory's.
const FILEID_IS_CONNECTABLE: u32 = 0x1_0000;
const FILEID_IS_DIR: u32 = 0x2_0000;
/// `ESTALE`: a handle that names no file the file system has.
pub(crate) const ESTALE: Errno = Errno(116);

/// The handle a file of the file system `kind` with inode `inode` has, as
/// Linux encodes it: its type and its bytes. A tmpfs file's is
/// `shmem_encode_fh`'s (`FILEID_INO32_GEN`: the generation, then the inode's
/// low and high halves) and a pidfd's `pidfs_encode_fh`'s (`FILEID_KERNFS`:
/// the inode); any other's is the identifier `exportfs_encode_ino64_fid`
/// gives a file system without NFS export (`FILEID_INO64_GEN`: the inode,
/// then the generation). The in-memory root's files have the generation 0
/// and memfds (on `device` [`crate::memfd::DEVICE`] or
/// [`crate::memfd::SECRET_DEVICE`]) 1, so that neither's
/// handle names the other's file, where tmpfs picks a random generation for
/// each inode. A hugetlbfs memfd's is 0, as `hugetlbfs_get_inode` sets no
/// generation; its handle is only an identifier (`AT_HANDLE_FID`), on a
/// mount of its own.
pub(crate) fn file_handle(kind: u64, device: u64, inode: u64) -> (u32, Vec<u8>) {
    let generation =
        u32::from(device == crate::memfd::DEVICE || device == crate::memfd::SECRET_DEVICE);
    match kind {
        paludarium_vfs::TMPFS_MAGIC => (
            FILEID_INO32_GEN,
            [
                generation.to_le_bytes(),
                (inode as u32).to_le_bytes(),
                ((inode >> 32) as u32).to_le_bytes(),
            ]
            .concat(),
        ),
        PID_FS_MAGIC => (FILEID_KERNFS, inode.to_le_bytes().to_vec()),
        _ => (
            FILEID_INO64_GEN,
            [&inode.to_le_bytes()[..], &generation.to_le_bytes()].concat(),
        ),
    }
}
/// Whether the file system `kind` has Linux's NFS export operations, so
/// that it gives a handle that is not `AT_HANDLE_FID` and decodes one: tmpfs
/// and pidfs here.
pub(crate) fn exportable(kind: u64) -> bool {
    matches!(kind, paludarium_vfs::TMPFS_MAGIC | PID_FS_MAGIC)
}
/// `name_to_handle_at(dirfd, path, handle, mount_id, flags)`, as Linux's
/// (6.13 and later): the flags (`EINVAL`), the path, whether the file
/// system can give the handle asked for (`EOPNOTSUPP`: only tmpfs and
/// pidfs, the file systems here with NFS export, give one that is not
/// `AT_HANDLE_FID`, and none a connectable one), the size the caller gives
/// (`EINVAL` over `MAX_HANDLE_SZ`; `EOVERFLOW` under the handle's, with that
/// size and `FILEID_INVALID` written back), then the mount's ID, as `statx`
/// gives it, and the handle.
fn name_to_handle_at(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let (dir, handle, mount, flags) = (a[0], a[2], a[3], a[4]);
    if flags
        & !(AT_SYMLINK_FOLLOW
            | AT_EMPTY_PATH
            | AT_HANDLE_FID
            | AT_HANDLE_MNT_ID_UNIQUE
            | AT_HANDLE_CONNECTABLE)
        != 0
        || (flags & AT_HANDLE_CONNECTABLE != 0 && flags & (AT_HANDLE_FID | AT_EMPTY_PATH) != 0)
    {
        return Err(Errno::EINVAL);
    }
    let raw = path(c, a[1])?;
    let mut held = None;
    let (stat, device, kind, at) = if raw.is_empty() && flags & AT_EMPTY_PATH != 0 {
        if dir as i32 == -100 {
            let cwd = c.files.cwd_path()?;
            let (stat, device, kind) = named(c, &cwd, true)?;
            (stat, device, kind, cwd)
        } else {
            let d = *c.files.starting_descriptor(dir)?;
            held = d.file.mount_held();
            (
                d.file.stat()?,
                descriptor_device(c, &d),
                descriptor_kind(c, &d)?,
                descriptor_at(c.files, &d),
            )
        }
    } else {
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let (p, _) = lookup_linked(c, dir, raw, follow)?;
        let (stat, device, kind) = named(c, &p, follow)?;
        (stat, device, kind, p)
    };
    if flags & AT_HANDLE_CONNECTABLE != 0 || (flags & AT_HANDLE_FID == 0 && !exportable(kind)) {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut given = [0u8; 4];
    c.mem
        .read(GuestAddr(handle), &mut given)
        .map_err(|_| Errno::EFAULT)?;
    // The whole header is read, as `copy_from_user` of the struct does.
    c.mem
        .read(GuestAddr(handle.wrapping_add(4)), &mut [0u8; 4])
        .map_err(|_| Errno::EFAULT)?;
    let given = u32::from_le_bytes(given);
    if given > MAX_HANDLE_SZ {
        return Err(Errno::EINVAL);
    }
    let (kind, bytes) = file_handle(kind, device, stat.inode);
    // The file system takes the size in 4-byte words, as it encodes them.
    let fits = given >> 2 >= bytes.len() as u32 >> 2;
    let id = mount_id(c, device, stat.mode, &at, held);
    if flags & AT_HANDLE_MNT_ID_UNIQUE != 0 {
        output(c, mount, &unique_mount_id(c, id).to_le_bytes())?;
    } else {
        output(c, mount, &(id as u32).to_le_bytes())?;
    }
    let mut out = Vec::with_capacity(8 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(if fits { kind } else { FILEID_INVALID }).to_le_bytes());
    if fits {
        out.extend_from_slice(&bytes);
    }
    output_struct(c, handle, &out)?;
    if fits { Ok(0) } else { Err(Errno::EOVERFLOW) }
}
/// `FD_PIDFS_ROOT` and `FD_NSFS_ROOT`: the roots of pidfs and nsfs, which
/// `open_by_handle_at` takes for the mount to decode a handle on.
const FD_PIDFS_ROOT: i32 = -10002;
const FD_NSFS_ROOT: i32 = -10003;
/// What a link in `/proc` to failfs's root reads (`failfs_dname`), which
/// no walk follows (`EOPNOTSUPP`).
pub(crate) const FAILFS_NAME: &[u8] = b"failfs:/";
/// `FD_FAILFS_ROOT`: the root of failfs, where Linux master's `fchdir`
/// moves the working directory ([`InFailfs`]).
const FD_FAILFS_ROOT: i32 = -10004;
/// What `open_by_handle_at` decodes a handle on: the mount of its
/// `mountdirfd`.
enum HandleMount {
    /// pidfs: its root, or the pidfd whose inode is `Some(inode)`.
    Pidfs(Option<u64>),
    /// nsfs, whose handles name namespaces.
    Nsfs,
    /// Another file system, `kind`, by the path of its directory or file.
    Path(u64, Vec<u8>),
}
/// `open_by_handle_at(mountdirfd, handle, flags)`, as Linux's
/// `do_handle_open` (master): the handle's header (`EFAULT`), its size
/// (`EINVAL` for 0 or over `MAX_HANDLE_SZ`) and the flags of its type
/// (`EINVAL`), the mount (`EBADF`), whether the caller may decode handles
/// there (pidfs's `permission` takes only the flags a pidfd opens with, and
/// `EINVAL` for others; nsfs's takes any; elsewhere it is `EPERM` without
/// `CAP_DAC_READ_SEARCH`), the handle's bytes (`EFAULT`), then the file it
/// names (`ESTALE` for none), which is opened.
fn open_by_handle_at(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    const O_CREAT: u32 = 0o100;
    const O_EXCL: u32 = 0o200;
    const O_NONBLOCK: u32 = 0o4000;
    const O_LARGEFILE: u32 = 0o100000;
    const O_NOFOLLOW: u32 = 0o400000;
    const O_CLOEXEC: u32 = 0o2000000;
    const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
    let (handle, flags) = (a[1], a[2] as u32);
    let mut header = [0u8; 8];
    c.mem
        .read(GuestAddr(handle), &mut header)
        .map_err(|_| Errno::EFAULT)?;
    let size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let kind = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if size == 0 || size > MAX_HANDLE_SZ {
        return Err(Errno::EINVAL);
    }
    if (kind as i32) < 0 || kind & 0xffff_0000 & !(FILEID_IS_CONNECTABLE | FILEID_IS_DIR) != 0 {
        return Err(Errno::EINVAL);
    }
    let mount = match a[0] as i32 {
        FD_PIDFS_ROOT => HandleMount::Pidfs(None),
        FD_NSFS_ROOT => HandleMount::Nsfs,
        -100 => {
            let cwd = c.files.cwd_path()?;
            HandleMount::Path(path_kind(c, &cwd, true), cwd.into_shown())
        }
        fd if fd >= 0 => {
            let d = c.files.descriptor(u64::from(fd as u32))?;
            if let Some(pidfd) = d
                .file
                .as_any()
                .and_then(|v| v.downcast_ref::<crate::processes::PidFd>())
            {
                HandleMount::Pidfs(Some(pidfd.inode()))
            } else if is_namespace(&d) {
                HandleMount::Nsfs
            } else {
                HandleMount::Path(descriptor_kind(c, &d).unwrap_or(0), d.path.clone())
            }
        }
        _ => return Err(Errno::EBADF),
    };
    // pidfs's `pidfs_export_permission`, nsfs's (its decoding checks), and
    // `may_decode_fh` elsewhere. Linux 6.10 also lets a caller with
    // CAP_SYS_ADMIN over the mount decode a directory's handle with
    // `O_DIRECTORY`; that relaxed check is not made here.
    match mount {
        HandleMount::Pidfs(_) => {
            if flags & !(3 | O_NONBLOCK | O_CLOEXEC | O_EXCL | O_LARGEFILE) != 0 {
                return Err(Errno::EINVAL);
            }
        }
        HandleMount::Nsfs => {}
        HandleMount::Path(..) => {
            if !c.process.credentials.capable(CAP_DAC_READ_SEARCH) {
                return Err(Errno::EPERM);
            }
        }
    }
    let mut bytes = vec![0u8; size as usize];
    c.mem
        .read(GuestAddr(handle.wrapping_add(8)), &mut bytes)
        .map_err(|_| Errno::EFAULT)?;
    let (connectable, directory) = (kind & FILEID_IS_CONNECTABLE != 0, kind & FILEID_IS_DIR != 0);
    let kind = kind & 0xffff;
    // The file system decodes the size in 4-byte words.
    let words = size as usize >> 2;
    let cloexec = flags & O_CLOEXEC != 0;
    match mount {
        HandleMount::Pidfs(anchor) => {
            // `pidfs_fh_to_dentry`; a pidfd is no directory, and a
            // connectable handle's file is reached only from its own pidfd,
            // as pidfs's files have no parents. `do_handle_to_path` gives
            // `ESTALE` for any file the decoding refuses.
            if kind != FILEID_KERNFS || words < 2 {
                return Err(ESTALE);
            }
            let inode = u64::from_le_bytes(bytes[..8].try_into().map_err(|_| ESTALE)?);
            let space = c.group.namespaces(c.tid).pid.clone();
            let pidfd = crate::processes::PidFd::by_inode(c.processes, &space, inode, flags)?;
            if directory || connectable && anchor != Some(inode) {
                return Err(ESTALE);
            }
            c.files
                .install(pidfd, cloexec, c.group.nofile())
                .map(u64::from)
        }
        // No namespace has a handle here (`name_to_handle_at` of one is
        // `EOPNOTSUPP`), so none decodes.
        HandleMount::Nsfs => Err(ESTALE),
        HandleMount::Path(file_system, anchor) => {
            // Only the in-memory root is a file system here that decodes
            // handles, tmpfs's `shmem_fh_to_dentry`: the generation (0
            // there, [`file_handle`]) and the inode, of a file a name links.
            if file_system != paludarium_vfs::TMPFS_MAGIC || words < 3 || bytes[..4] != [0; 4] {
                return Err(ESTALE);
            }
            let low = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| ESTALE)?);
            let high = u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| ESTALE)?);
            let inode = u64::from(high) << 32 | u64::from(low);
            let anchor = Route::from_root(anchor);
            let p = c.files.fs().memory_path(&anchor, inode).ok_or(ESTALE)?;
            let p = Route::from_root(p);
            let stat = c.files.fs().metadata(&p, false)?;
            let is_directory = stat.mode & 0o170000 == 0o040000;
            // A directory's handle names a directory, and a connectable
            // handle's file must be reached from the mount's directory
            // (`vfs_dentry_acceptable`'s check of the subtree); the
            // decoding's `ENOTDIR` and `EACCES` both become `ESTALE`.
            let under = |root: &[u8]| {
                root == b"/" || p == root || p.starts_with(root) && p.get(root.len()) == Some(&b'/')
            };
            if directory && !is_directory || connectable && !under(&anchor) {
                return Err(ESTALE);
            }
            // `file_open_root` of the file itself: as the last component of
            // an open, `O_CREAT` finds it there (`EEXIST` with `O_EXCL`,
            // `EISDIR` for a directory), and a symbolic link is not followed.
            let flags = path_flags(flags);
            if crate::permissions::OpenIntent::of(flags).create {
                if crate::permissions::OpenIntent::of(flags).exclusive {
                    return Err(Errno::EEXIST);
                }
                if is_directory {
                    return Err(Errno::EISDIR);
                }
            }
            let link = stat.mode & 0o170000 == 0o120000;
            let flags = flags & !(O_CREAT | O_EXCL) | if link { O_NOFOLLOW } else { 0 };
            open_at(c, (-100i32) as u64, p.into_shown(), u64::from(flags), 0, 0)
        }
    }
}
/// The status, device and file system (`f_type`) of what path `p` names
/// (the last link itself without `follow`), as the calls that name a file
/// without opening it reach it: through a descriptor's link in `/proc`, a
/// file paludarium makes, or the mounted directories.
pub(crate) fn named(
    c: &Context<'_>,
    p: &Route,
    follow: bool,
) -> Result<(FileStat, u64, u64), Errno> {
    Ok(match followed(c, p, follow)? {
        Some(followed) => named_through(c, followed)?,
        None => match generated_stat(c, p, follow)? {
            Some((stat, device, _)) => (stat, device, path_kind(c, p, follow)),
            None => match c.files.fs().metadata(p, follow) {
                // A link on the way to a file the kernel generates.
                Err(e) => return named(c, &generated_target(c, p, follow, e)?, follow),
                Ok(stat) => (stat, watched_device(c, p, follow), path_kind(c, p, follow)),
            },
        },
    })
}
/// [`named`] for what a descriptor's link leads to.
fn named_through(c: &Context<'_>, followed: Followed) -> Result<Named, Errno> {
    Ok(match followed {
        Followed::Path { path, follow } => (
            path_stat(c, &path, follow)?,
            watched_device(c, &path, follow),
            path_kind(c, &path, follow),
        ),
        Followed::File(d) => (
            d.file.stat()?,
            descriptor_device(c, &d),
            descriptor_kind(c, &d)?,
        ),
    })
}
/// The file system (`f_type`) of the file `d` holds, as `fstatfs` gives it;
/// a memfd's is shmem's, a tmpfs.
fn descriptor_kind(c: &Context<'_>, d: &Descriptor) -> Result<u64, Errno> {
    if let Some(memfd) = d
        .file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
    {
        return Ok(if memfd.is_secret() {
            crate::memfd::SECRETMEM_MAGIC
        } else if memfd.is_huge() {
            crate::memfd::HUGETLBFS_MAGIC
        } else {
            paludarium_vfs::TMPFS_MAGIC
        });
    }
    Ok(descriptor_statfs(c, d)?.kind)
}
/// The file system (`f_type`) of the file path `p` names, as `statfs` of it
/// gives it, or of its directory for a symbolic link not followed. The proc
/// file system the call came through stays, also where a descriptor's link
/// leads into another.
fn path_kind(c: &Context<'_>, p: &Route, follow: bool) -> u64 {
    let link = !follow
        && c.files
            .fs()
            .metadata(p, false)
            .is_ok_and(|s| s.mode & 0o170000 == 0o120000);
    let place = match p.iter().rposition(|&b| b == b'/') {
        Some(at) if link => &p.prefix(at.max(1)),
        _ => p,
    };
    let kind = || path_statfs(c, place).map_or(0, |s| s.kind);
    crate::proc_mounts::viewing(crate::proc_mounts::current(), kind)
}
/// What `statfs` reports for path `p`, which it follows: /proc's, a
/// descriptor's for a link in `fd`, the `mqueue` file system's, or that of
/// the mounted directory holding it.
fn path_statfs(c: &Context<'_>, p: &Route) -> Result<paludarium_host::FsStats, Errno> {
    // Not for `/dev/fd/N`, which is on no file system by its own path.
    let asks = in_proc(p)
        || matches!(
            crate::devices::entry(p),
            Some(crate::devices::Entry::Link(_))
        );
    let linked = match asks {
        true => linked_descriptor(c, p)?,
        false => None,
    };
    looked_statfs(c, p, linked.as_ref())
}
/// [`path_statfs`] of `p`, for which [`linked_descriptor`] gave `linked`: a
/// descriptor is not looked up again, as the number may be another file's by
/// now. Two that it did not find still are: the program of an `exe` link, as
/// one that holds no file is not found either, and a descriptor of a thread
/// with a table of its own whose process's first thread ends just then. For a
/// call other than `statfs` every link not found is looked up again.
fn looked_statfs(
    c: &Context<'_>,
    p: &Route,
    linked: Option<&Descriptor>,
) -> Result<paludarium_host::FsStats, Errno> {
    if let Some(d) = linked {
        return descriptor_statfs(c, d);
    }
    Ok(if in_proc(p) {
        match generated_stat(c, p, true)? {
            // A namespace's link leads to its nsfs file.
            Some((_, device, _)) if device == crate::namespaces::DEVICE => pseudo_fs(NSFS_MAGIC),
            Some(_) => pseudo_fs(PROC_SUPER_MAGIC),
            None => {
                c.files.fs().metadata(p, true)?;
                pseudo_fs(PROC_SUPER_MAGIC)
            }
        }
    } else if let Some(name) = paludarium_vfs::normalize_path(p)
        .ok()
        .filter(|p| p.as_slice() == b"/dev/mqueue" || crate::mqueue::mounted_name(p).is_some())
    {
        // `/dev/mqueue` and its queues are the `mqueue` filesystem.
        if let Some(name) = crate::mqueue::mounted_name(&name) {
            crate::mqueue::mounted_file(c, name)?;
        }
        pseudo_fs(MQUEUE_MAGIC)
    } else if let Some(entry) = crate::devices::entry(p) {
        let target = dev_followed(p, true);
        if target != *p {
            return looked_statfs(c, &target, None);
        }
        generated_stat(c, p, true)?.ok_or(Errno::ENOENT)?;
        device_statfs(c, entry)?
    } else {
        c.files.fs().statfs(p)?
    })
}
/// The ID of the mount holding `place`, a file (or a symbolic link itself, as
/// its `mode` tells) whose device is `device`, as
/// `/proc/self/mountinfo` numbers it: `held`, that of the mount an open file
/// is held on, where it knows it; else by the path while it is still on that
/// device (a bind mount shares its superblock's device), else the first
/// mount of the device; a detached one's, which mountinfo no longer lists,
/// is 20 and its minor number. An internal file system's mount
/// ([`Internal`]) has one of the small IDs below 21, as Linux's
/// `kern_mount`s take theirs first, at boot.
pub(crate) fn mount_id(
    c: &Context<'_>,
    device: u64,
    mode: u32,
    place: &Route,
    held: Option<u64>,
) -> u64 {
    mount_id_in(&*c.files.fs().at(place), device, mode, place, held)
}
/// The unique ID (`mnt_id_unique`) of the mount numbered `id`, as
/// `statmount` and `listmount` give it; for an internal file system's,
/// which no table lists, one past [`paludarium_vfs::UNIQUE_OFFSET`] by its
/// number.
pub(crate) fn unique_mount_id(c: &Context<'_>, id: u64) -> u64 {
    c.files
        .fs()
        .mounts()
        .iter()
        .find(|m| m.id == id && m.unique != 0)
        .map_or(paludarium_vfs::UNIQUE_OFFSET | id, |m| m.unique)
}
/// [`mount_id`] in the file system `fs`.
pub(crate) fn mount_id_in(
    fs: &dyn FileSystem,
    device: u64,
    mode: u32,
    path: &[u8],
    held: Option<u64>,
) -> u64 {
    if let Some(i) = Internal::ALL.iter().position(|fs| fs.device() == device) {
        return i as u64 + 1;
    }
    // Another file of its file system can have the path by now.
    if let Some(id) = held {
        return id;
    }
    // A symbolic link itself is on its own mount, not on its target's.
    let follow = mode & 0o170000 != 0o120000;
    if path.first() == Some(&b'/')
        && !generated(path)
        && let (on, id) = fs.mount_on(path, follow)
        && on == device
    {
        return id;
    }
    fs.mounts().iter().find(|m| m.device == device).map_or(
        20 + u64::from(paludarium_types::device_numbers(device).1),
        |m| m.id,
    )
}
/// `struct statx` with what [`encode_stat`] gives a `struct stat`: the basic
/// fields, no birth time, and the mount's number as the device minor.
fn encode_statx(s: FileStat, device: u64, block_size: u32) -> Result<[u8; 256], Errno> {
    let (seconds, nanos) = linux_mtime(s.mtime_ns)?;
    let mut b = [0; 256];
    b[0..4].copy_from_slice(&STATX_BASIC_STATS.to_le_bytes());
    b[4..8].copy_from_slice(&block_size.to_le_bytes());
    b[16..20].copy_from_slice(&u32::try_from(s.links).unwrap_or(u32::MAX).to_le_bytes());
    b[20..24].copy_from_slice(&s.uid.to_le_bytes());
    b[24..28].copy_from_slice(&s.gid.to_le_bytes());
    b[28..30].copy_from_slice(&(s.mode as u16).to_le_bytes());
    b[32..40].copy_from_slice(&s.inode.to_le_bytes());
    b[40..48].copy_from_slice(&s.size.to_le_bytes());
    b[48..56].copy_from_slice(&blocks(&s).to_le_bytes());
    b[112..120].copy_from_slice(&seconds.to_le_bytes());
    b[120..124].copy_from_slice(&(nanos as u32).to_le_bytes());
    // Linux's encoding of a device number into its major and minor.
    let split = paludarium_types::device_numbers;
    let (rdev_major, rdev_minor) = split(s.rdev);
    b[128..132].copy_from_slice(&rdev_major.to_le_bytes());
    b[132..136].copy_from_slice(&rdev_minor.to_le_bytes());
    let (major, minor) = split(device);
    b[136..140].copy_from_slice(&major.to_le_bytes());
    b[140..144].copy_from_slice(&minor.to_le_bytes());
    Ok(b)
}
/// `stat` of a file at guest `path`: its `st_dev` names the mount holding
/// it, numbered as /proc/self/mountinfo numbers mounts (0:1 is the root).
fn stat(
    c: &Context<'_>,
    addr: u64,
    s: FileStat,
    device: u64,
    block_size: u32,
) -> Result<u64, Errno> {
    let mut bytes = encode_stat(shown(c, s), block_size)?;
    bytes[0..8].copy_from_slice(&device.to_le_bytes());
    output_struct(c, addr, &bytes)?;
    Ok(0)
}
/// Waits up to 10 ms for a lock another holder has, as a blocking `flock` or
/// `F_SETLKW` does between its tries: `EINTR` when a signal, a group exit or
/// a cancellation comes first.
pub(crate) fn pause_for_lock(c: &mut Context<'_>) -> Result<(), Errno> {
    let timer_generation = c.group.timer_generation();
    // As in [`crate::events::wait`]: counted before the drain clears the
    // wake, a process signal that sets it again shows in a later count.
    let notices = c.group.process_notices();
    let receipt = c.inbox.drain(c.process);
    c.group.drain_process(c.process);
    let now = c.host.clock(ClockId::Monotonic)?;
    c.group.expire_timer(c.process, now);
    if c.group.status().is_some()
        || crate::signals::next_pending(c.process, true).is_some()
        || receipt.interrupted
    {
        return Err(Errno(4));
    }
    if !c.inbox.owns_wake(c.cancellation)
        && c.cancellation.load(std::sync::atomic::Ordering::SeqCst)
    {
        return Err(Errno(4));
    }
    let outcome = crate::waits::until(
        c.host,
        ClockId::Monotonic,
        now.saturating_add(10_000_000),
        c.cancellation,
    )?;
    let receipt = c.inbox.drain(c.process);
    let sent = c.group.drain_process(c.process) | (c.group.process_notices() != notices);
    if c.group.status().is_some()
        || crate::signals::next_pending(c.process, true).is_some()
        || receipt.interrupted
        || (outcome == paludarium_host::WaitOutcome::Interrupted
            && !receipt.timer_changed
            && !receipt.signals
            && !sent
            && c.group.timer_generation() == timer_generation)
    {
        return Err(Errno(4));
    }
    Ok(())
}
/// The file systems Linux keeps on internal mounts that no path reaches.
/// Each has a device of its own, as `get_anon_bdev` gives each superblock
/// one: here from the top of the 20-bit minors down, which no mount takes.
#[derive(Clone, Copy)]
pub(crate) enum Internal {
    /// `shm_mnt`, the tmpfs of memfds.
    Shmem,
    Nsfs,
    Pipefs,
    Sockfs,
    /// The anonymous inodes' (eventfds, epolls, timerfds and the like).
    AnonInodes,
    Pidfs,
    Secretmem,
    /// The hugetlbfs that `hugetlbfs_init` mounts for its 2 MiB pages, of
    /// `MFD_HUGETLB` memfds.
    Hugetlbfs,
    /// AIO's, of the files of its rings (`aio_mnt`).
    Aio,
}
impl Internal {
    const ALL: [Self; 9] = [
        Self::Shmem,
        Self::Nsfs,
        Self::Pipefs,
        Self::Sockfs,
        Self::AnonInodes,
        Self::Pidfs,
        Self::Secretmem,
        Self::Hugetlbfs,
        Self::Aio,
    ];
    /// Its device, in `stat`'s encoding (`new_encode_dev`).
    pub(crate) const fn device(self) -> u64 {
        let minor = 0xf_ffff - self as u64;
        minor & 0xff | (minor & !0xff) << 12
    }
}
/// The number of the `mqueue` filesystem's internal mount (`mq_mnt`), after
/// those of [`Internal`].
pub(crate) const MQUEUE_MOUNT: u64 = Internal::ALL.len() as u64 + 1;
/// The number of the inode Linux's `anon_inode_getfile` and
/// `anon_inode_getfd` share among all the files they make (eventfds,
/// epolls, timerfds, signalfds, inotify and fanotify instances, perf
/// events, seccomp listeners, BPF maps, programs and BTFs, Landlock rulesets and
/// file system contexts): one [`anonymous_inode`] number, taken once, as
/// `anon_inode_init` takes one from `get_next_ino` at boot.
pub(crate) fn anon_inode() -> u64 {
    static INODE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *INODE.get_or_init(anonymous_inode)
}
/// What `fstat` gives for that inode: `alloc_anon_inode`'s 0600, with its
/// file type hidden (`anon_inode_getattr`), and one link.
pub(crate) fn anon_inode_stat() -> FileStat {
    FileStat {
        inode: anon_inode(),
        mode: 0o600,
        links: 1,
        ..FileStat::default()
    }
}
/// The device of the file a descriptor holds: an internal file system's for
/// a memfd, a namespace file, a pipe, a socket, a pidfd or a file of no type
/// (an anonymous inode) that no path opened, else that of the mount it was
/// opened on ([`FileHandle::mount_device`]), or for a file that does not know
/// the one holding its path.
pub(crate) fn descriptor_device(c: &Context<'_>, d: &Descriptor) -> u64 {
    descriptor_device_in(&**c.files.fs().whole(), d)
}
/// [`descriptor_device`] of a path `d` holds in the file system `fs`.
pub(crate) fn descriptor_device_in(fs: &dyn FileSystem, d: &Descriptor) -> u64 {
    let any = d.file.as_any();
    if let Some(memfd) = any.and_then(|v| v.downcast_ref::<crate::memfd::Memfd>()) {
        return crate::memfd::device(memfd);
    }
    if let Some(inode) = any.and_then(|v| v.downcast_ref::<MappedInode>()) {
        return inode.device;
    }
    if is_namespace(d) {
        return crate::namespaces::DEVICE;
    }
    if let Some(told) = d.told.as_ref().filter(|_| !crate::mqueue::is_its(&*d.file)) {
        return told.device();
    }
    // A file of a devpts `mount` made is on that devpts's superblock: the
    // one of the mount it was opened on, or for a slave a master found from
    // elsewhere (`TIOCGPTPEER`), of its terminal's devpts.
    if crate::devices::pts_made(&d.path).is_some() {
        let held = d.keeps.as_ref().map(|pin| pin.mount());
        let made = |path: &[u8]| crate::devices::pts_made(path).map(|(made, _)| made);
        let held = held.filter(|mount| mount.kernels_root().and_then(made) == made(&d.path));
        if let Some(device) = held
            .and_then(|mount| mount.generated_device())
            .or_else(|| crate::pty::device_of(&d.file))
        {
            return device;
        }
    }
    if !d.path.is_empty() {
        let device = d.file.mount_device().unwrap_or_else(|| {
            // A file the kernel makes in `/proc` is on that mount, whatever
            // its path is and is covered by.
            if in_proc(&d.path) {
                return fs.device(b"/proc");
            }
            let link = any.is_some_and(|v| v.is::<LinkPath>());
            fs.device_at(&d.path, !link)
        });
        // One opened through a proc file system `mount` made is on its own.
        return match &d.proc_view {
            Some(view) if in_proc(&d.path) && device == fs.device(b"/proc") => view.device,
            _ => device,
        };
    }
    if any.is_some_and(|v| v.is::<crate::processes::PidFd>()) {
        return Internal::Pidfs.device();
    }
    match d.file.stat().map(|stat| stat.mode & 0o170000) {
        Ok(0o010000) => Internal::Pipefs.device(),
        Ok(0o140000) => Internal::Sockfs.device(),
        Ok(0) => Internal::AnonInodes.device(),
        _ => fs.device(&d.path),
    }
}
/// The minor number of the mount that holds `path` (the longest matching
/// mount point), so that each mount is its own device.
fn device(c: &Context<'_>, path: &Route) -> u64 {
    device_at(c, path, true)
}
/// [`device`] of what `path` names, a last symbolic link itself unless
/// `follow`.
fn device_at(c: &Context<'_>, path: &Route, follow: bool) -> u64 {
    let fs = c.files.fs();
    shown_device(c, path, fs.device_at(path, follow))
}
/// The status of what `path` names and its [`device_at`], by one lookup.
fn metadata_on(c: &Context<'_>, path: &Route, follow: bool) -> Result<(FileStat, u64), Errno> {
    let fs = c.files.fs();
    let (stat, device) = fs.metadata_on(path, follow)?;
    Ok((stat, shown_device(c, path, device)))
}
/// `device`, that of the mount holding `path`, or the proc file system's.
fn shown_device(c: &Context<'_>, path: &[u8], device: u64) -> u64 {
    if in_proc(path) {
        proc_device(c, device)
    } else if crate::devices::pts_made(path).is_some() {
        // A devpts `mount` made has its own, wherever a mount shows it.
        crate::pty::Devpts::at(&c.files.devpts, path).map_or(device, |pts| pts.device())
    } else {
        device
    }
}
/// The block size of a guest's file: `st_blksize`, `stx_blksize`,
/// `FIGETBSZ`, and `f_bsize` of a pipe or a socket, which Linux all take from
/// the superblock. A mounted directory's `statfs` reports the host's own.
pub(crate) const BLOCK_SIZE: u32 = 4096;
/// The block size of procfs and devpts, whose superblocks Linux's
/// `proc_fill_super` and `devpts_fill_super` give an `s_blocksize` of 1024.
const SMALL_BLOCK_SIZE: u32 = 1024;
/// procfs's and devpts's `s_magic`, which their `statfs` gives as `f_type`.
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;
const MQUEUE_MAGIC: u64 = 0x1980_0202;
/// pidfs's `s_magic`, a pidfd's file system from Linux 6.9.
const PID_FS_MAGIC: u64 = 0x5049_4446;
const NSFS_MAGIC: u64 = 0x6e73_6673;
/// The anonymous inodes' file system, which eventfds, epolls, timerfds,
/// signalfds, inotify instances and the like are on.
const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;
const PIPEFS_MAGIC: u64 = 0x5049_5045;
const SOCKFS_MAGIC: u64 = 0x534F_434B;
/// [`Generated::in_proc`] of `path`.
pub(crate) fn in_proc(path: &[u8]) -> bool {
    Generated::of(path).in_proc()
}
/// The block size of the file at guest `path`, which is not one of
/// [`generated_stat`]'s: procfs's in `/proc`, else [`BLOCK_SIZE`].
fn path_block_size(path: &[u8]) -> u32 {
    if in_proc(path) {
        SMALL_BLOCK_SIZE
    } else {
        BLOCK_SIZE
    }
}
/// Whether `d` is one of the host's standard streams and a terminal, as
/// `TCGETS` finds it, which on Linux is a pseudo-terminal's devpts file.
fn is_terminal(c: &Context<'_>, d: &Descriptor) -> bool {
    if crate::pty::is_slave(&d.file) {
        return true;
    }
    let stream = match d.file.stdio_channel() {
        Some(0) => paludarium_host::StreamId::Stdin,
        Some(1) => paludarium_host::StreamId::Stdout,
        Some(2) => paludarium_host::StreamId::Stderr,
        _ => return false,
    };
    c.files.terminal_size.is_some() || matches!(c.host.terminal_info(stream), Ok(Some(_)))
}
/// Whether `d` holds a namespace file (nsfs), which a path in /proc opens.
pub(crate) fn is_namespace(d: &Descriptor) -> bool {
    d.file
        .as_any()
        .is_some_and(|v| v.is::<crate::namespaces::NamespaceFile>())
}
/// The block size of the file a descriptor holds: procfs's for one opened
/// in `/proc` but a namespace file, devpts's for a terminal, the huge page
/// for a `MFD_HUGETLB` memfd (hugetlbfs's `s_blocksize`), else
/// [`BLOCK_SIZE`].
pub(crate) fn descriptor_block_size(c: &Context<'_>, d: &Descriptor) -> u32 {
    if in_proc(&d.path) && !is_namespace(d) || is_terminal(c, d) {
        SMALL_BLOCK_SIZE
    } else if d
        .file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
        .is_some_and(crate::memfd::Memfd::is_huge)
    {
        crate::hugetlb::HUGE_PAGE as u32
    } else {
        BLOCK_SIZE
    }
}
/// `st_blocks`: what the file system counts, or the size in 512-byte blocks.
pub(crate) fn blocks(s: &FileStat) -> u64 {
    s.blocks.unwrap_or(s.size.div_ceil(512))
}
/// A file's status with its owner and group as the caller's user
/// namespace shows them (`from_kuid_munged`), and the links the root of a
/// proc file system has now.
fn shown(c: &Context<'_>, s: FileStat) -> FileStat {
    FileStat {
        links: match s.links {
            crate::proc::ROOT_LINKS => tasks::root_links(c.processes),
            links => links,
        },
        uid: c.shown_uid(s.uid),
        gid: c.shown_gid(s.gid),
        ..s
    }
}
fn encode_stat(s: FileStat, block_size: u32) -> Result<[u8; 144], Errno> {
    let (seconds, nanos) = linux_mtime(s.mtime_ns)?;
    let mut b = [0; 144];
    b[8..16].copy_from_slice(&s.inode.to_le_bytes());
    b[16..24].copy_from_slice(&s.links.to_le_bytes());
    b[24..28].copy_from_slice(&s.mode.to_le_bytes());
    b[28..32].copy_from_slice(&s.uid.to_le_bytes());
    b[32..36].copy_from_slice(&s.gid.to_le_bytes());
    b[40..48].copy_from_slice(&s.rdev.to_le_bytes());
    b[48..56].copy_from_slice(&s.size.to_le_bytes());
    b[56..64].copy_from_slice(&u64::from(block_size).to_le_bytes());
    b[64..72].copy_from_slice(&blocks(&s).to_le_bytes());
    b[88..96].copy_from_slice(&seconds.to_le_bytes());
    b[96..104].copy_from_slice(&nanos.to_le_bytes());
    Ok(b)
}
fn linux_mtime(ns: i128) -> Result<(i64, u64), Errno> {
    let seconds = i64::try_from(ns.div_euclid(1_000_000_000)).map_err(|_| Errno(75))?;
    let nanos = u64::try_from(ns.rem_euclid(1_000_000_000)).map_err(|_| Errno(75))?;
    Ok((seconds, nanos))
}
#[cfg(test)]
mod mtime_tests {
    use super::*;
    #[test]
    fn umask_is_shared_exactly_with_clone_fs() {
        let files = Files::default();
        let shared = files.for_clone(false, true).unwrap();
        let separate = files.for_clone(true, false).unwrap();
        shared.umask.store(0o077, Ordering::SeqCst);
        assert_eq!(files.umask(), 0o077);
        assert_eq!(separate.umask(), 0o022);
        assert_eq!(files.for_exec().unwrap().umask(), 0o077);
    }
    #[test]
    fn mtime_stat_codec_signed_boundaries() {
        for (ns, seconds, nanos) in [
            (-1_000_000_000, -1i64, 0u64),
            (-500_000_000, -1, 500_000_000),
            (-1, -1, 999_999_999),
            (0, 0, 0),
            (1, 0, 1),
            (1_500_000_000, 1, 500_000_000),
            (i128::from(u64::MAX), 18_446_744_073, 709_551_615),
        ] {
            let bytes = encode_stat(
                FileStat {
                    mtime_ns: ns,
                    ..FileStat::default()
                },
                BLOCK_SIZE,
            )
            .unwrap();
            assert_eq!(&bytes[88..96], &seconds.to_le_bytes());
            assert_eq!(&bytes[96..104], &nanos.to_le_bytes());
        }
    }
    #[test]
    fn mtime_stat_codec_checked_seconds_overflow() {
        for ns in [
            i128::MIN,
            i128::MAX,
            (i128::from(i64::MAX) + 1) * 1_000_000_000,
            i128::from(i64::MIN) * 1_000_000_000 - 1,
        ] {
            assert_eq!(
                encode_stat(
                    FileStat {
                        mtime_ns: ns,
                        ..FileStat::default()
                    },
                    BLOCK_SIZE
                ),
                Err(Errno(75))
            );
        }
        assert_eq!(
            linux_mtime(i128::from(i64::MIN) * 1_000_000_000),
            Ok((i64::MIN, 0))
        );
        assert_eq!(
            linux_mtime(i128::from(i64::MAX) * 1_000_000_000 + 999_999_999),
            Ok((i64::MAX, 999_999_999))
        );
    }
}
pub(crate) fn dispatch(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let n = c.number;
    crate::io_accounting::not_reached();
    let result = run(c, n, a);
    if c.files.caches.notify.watching() {
        accessed(c, n, a, &result);
    }
    let ret = match result {
        Ok(v) => v,
        Err(e) => e.to_syscall_return(),
    };
    crate::io_accounting::account(c, n, a, ret);
    Outcome::Return(ret)
}
/// The inotify events of a call that read or wrote files, as Linux's
/// `fsnotify_access` and `fsnotify_modify` follow them: a read or write that
/// moved bytes, a `readv`, `preadv` or `preadv2` that read none too,
/// `sendfile` and `copy_file_range` (the input's, then the output's),
/// `splice` (the output's first, as `do_splice` has it), `tee`
/// and `vmsplice` that moved bytes (a write end's `IN_MODIFY`, a read end's
/// `IN_ACCESS`), a `fallocate` that succeeded, and every `getdents` and
/// `getdents64` that reached `iterate_dir` (one with too small a buffer too).
/// A pipe has no watches, but a FIFO that a path opened does.
fn accessed(c: &Context<'_>, n: u64, a: [u64; 6], result: &Result<u64, Errno>) {
    use crate::inotify::{ACCESS, MODIFY};
    let moved = matches!(result, Ok(v) if *v > 0);
    let vmspliced;
    let events: &[(u64, u32)] = match n {
        275 if moved => &[(a[2], MODIFY), (a[0], ACCESS)],
        276 if moved => &[(a[0], ACCESS), (a[1], MODIFY)],
        // `vmsplice_to_pipe` for a descriptor open for writing.
        278 if moved => {
            let writes = crate::made_events::held(a[0] as u32)
                .or_else(|| c.files.descriptor(a[0]).ok())
                .is_some_and(|d| d.file.opened_to_write());
            vmspliced = [(a[0], if writes { MODIFY } else { ACCESS })];
            &vmspliced
        }
        0 | 17 if moved => &[(a[0], ACCESS)],
        19 | 295 | 327 if result.is_ok() => &[(a[0], ACCESS)],
        1 | 18 | 20 | 296 | 328 if moved => &[(a[0], MODIFY)],
        40 if moved => &[(a[1], ACCESS), (a[0], MODIFY)],
        326 if moved => &[(a[0], ACCESS), (a[2], MODIFY)],
        285 if result.is_ok() => &[(a[0], MODIFY)],
        78 | 217 if result.is_ok() || *result == Err(Errno::EINVAL) => &[(a[0], ACCESS)],
        _ => &[],
    };
    // `sendfile`, `splice`, `tee`, `copy_file_range` and `fallocate`.
    let tell = match n {
        40 | 275 | 276 | 285 | 326 => notify_moved,
        _ => notify_open,
    };
    for &(fd, mask) in events {
        with_descriptor(c, fd, |d| tell(c, d, mask));
    }
}
/// [`notify_open`] for a call that Linux refuses of a message queue, which has
/// no such file operation: nothing is told of one, though the call may be let
/// through here (`limitations.md`).
pub(crate) fn notify_moved(c: &Context<'_>, d: &Descriptor, mask: u32) {
    if !crate::mqueue::is_queue(&*d.file) {
        notify_open(c, d, mask);
    }
}
/// Gives `tell` the open file of descriptor `fd`: the one the call held, though
/// its descriptor is closed by now.
fn with_descriptor(c: &Context<'_>, fd: u64, tell: impl FnOnce(&Descriptor)) {
    if let Some(d) = crate::made_events::held(fd as u32) {
        tell(&d);
    } else if let Ok(d) = c.files.descriptor(fd) {
        tell(&d);
    }
}
/// Tells the inotify watches of `mask` on the open file `d` (`fsnotify_file`),
/// which may be one no descriptor holds any more (a file `io_uring`
/// registered). A pipe, a socket or another file no path opened has none, as
/// Linux's pseudo files are `FMODE_NONOTIFY`.
pub(crate) fn notify_open(c: &Context<'_>, d: &Descriptor, mask: u32) {
    let queues = crate::mqueue::told_device(&*d.file);
    let there = queues
        .filter(|_| !d.path.is_empty())
        .map(|_| descriptor_device(c, d));
    // A queue at a place where watches do not find it by its own device is
    // told of by its path as well, as another file.
    let elsewhere = there.is_some_and(|there| queues != Some(there));
    if let Some(told) = d.told.as_ref().filter(|_| d.file.flags() & O_PATH == 0) {
        told.tell(mask);
        if !elsewhere {
            // fanotify's groups hear of its reads and writes alone, by its path.
            if !d.path.is_empty()
                && let Ok(stat) = d.file.stat()
            {
                let fs = c.files.fs();
                c.files.caches.notify.fan_event(
                    (&**fs.whole(), &d.path, false),
                    there.unwrap_or_else(|| descriptor_device(c, d)),
                    &stat,
                    mask,
                    &|| crate::fanotify::path_opener(fs.whole(), &d.path),
                );
            }
            return;
        }
    }
    // One that never tells.
    if queues.is_none() && tells_as_made(d).is_some() {
        return;
    }
    if d.path.is_empty() || d.file.flags() & O_PATH != 0 || d.file.notify_event(mask) {
        return;
    }
    let Ok(stat) = d.file.stat() else {
        return;
    };
    let fs = c.files.fs();
    let fs = fs.whole();
    let opener = || crate::fanotify::path_opener(fs, &d.path);
    c.files.caches.notify.file_event(
        Some((&**fs, &d.path, false)),
        there.unwrap_or_else(|| descriptor_device(c, d)),
        &stat,
        mask,
        d.file.mount_held(),
        &opener,
    );
}
pub(crate) fn run(c: &mut Context<'_>, n: u64, a: [u64; 6]) -> Result<u64, Errno> {
    refuse_path_only(c, n, a)?;
    // `read`, `write`, their vectored forms at the position, `lseek` and
    // `getdents` hold the description's position lock throughout, as
    // Linux's `fdget_pos` takes `f_pos_lock`: another of them on the same
    // description waits, and never sees the position partway. A
    // description no one else can reach needs none, as on Linux.
    let holds_position = match n {
        0 | 1 | 8 | 19 | 20 | 78 | 217 => true,
        327 | 328 => a[3] == u64::MAX,
        _ => false,
    };
    let file = holds_position
        .then(|| c.files.shared_description(a[0]))
        .flatten();
    let _position = file
        .as_deref()
        .and_then(|file| file.position_lock())
        .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));
    match n {
        40 => sendfile(c, a),
        275 => splice::splice(c, a),
        276 => splice::tee(c, a),
        278 => splice::vmsplice(c, a),
        303 => name_to_handle_at(c, a),
        304 => open_by_handle_at(c, a),
        332 => statx(c, a),
        326 => copy_file_range(c, a),
        451 => cachestat(c, a),
        436 => close_range(c, a),
        285 => fallocate(c, a),
        319 => crate::memfd::memfd_create(c, a),
        447 => crate::memfd::memfd_secret(c, a),
        // pread64, pwrite64, preadv, pwritev: at an offset, leaving the file
        // position. On x86-64 the offset of preadv and pwritev is a[3] alone.
        17 => {
            let file = positioned(c, a[0], a[3], false)?;
            verified(&file, false, a[1], a[2], Some(a[3]))?;
            let len = amount(&file, a[2], a[3], true)?;
            // A regular file's read copies out up to the page that faults.
            let partial = c.mem.check_write(GuestAddr(a[1]), len).is_err();
            let len = if !partial {
                len
            } else if copies_in_part(&file, &file.stat()?) {
                partial_read_len(c, &file, &[(a[1], len)], len)?
            } else {
                access_permission(c, &file)?;
                return read_faulting(c, &file, &[(a[1], len)], At::Offset(a[3]), false);
            };
            access_permission(c, &file)?;
            if !partial || len > PIECE && reads_in_pieces(&file) {
                let segments = [(a[1], len)];
                return read_to(c, &file, Memory::Guest(&segments), len, At::Offset(a[3]));
            }
            let mut b = buffer(len)?;
            let count = read_at(&file, a[3], &mut b)?;
            copy_out_read(c, &file, &[(a[1], len)], &b[..count], false)
        }
        18 => {
            let file = positioned(c, a[0], a[3], true)?;
            verified(&file, true, a[1], a[2], Some(a[3]))?;
            let len = amount(&file, a[2], a[3], false)?;
            let lock = hold_writes(&file);
            let _whole = hold(lock.as_deref());
            let len = size_limited(c, &file, Some(a[3]), len)?;
            let segments = [(a[1], len)];
            let b = written_from(c, &file, &segments, len, Some(a[3]), 0)?;
            let written = b.write_held(c, |c, done, b| {
                let at = a[3] + done as u64;
                Ok(write_at(&file, at, b, Some(&c.process.credentials))? as u64)
            })?;
            if written > 0 {
                crate::permissions::after_write(&c.process.credentials, &*file);
            }
            Ok(written)
        }
        19 => readv(c, a, 0),
        295 | 296 => positioned_vector(c, a, n == 296, 0),
        327 | 328 => {
            // pos_from_hilo: on x86-64 the high word shifts out, and -1 is
            // the file position, as readv and writev.
            let flags = a[5] as u32;
            match (a[3] == u64::MAX, n == 328) {
                (true, false) => readv(c, a, flags),
                (true, true) => writev(c, a, flags),
                (false, write) => positioned_vector(c, a, write, flags),
            }
        }
        22 | 293 => {
            let flags = if n == 22 {
                0
            } else {
                u32::try_from(a[1]).map_err(|_| Errno::EINVAL)?
            };
            // `__do_pipe_flags`: O_DIRECT makes packets.
            if flags & !(crate::events::NONBLOCK | crate::events::CLOEXEC | O_DIRECT) != 0 {
                return Err(Errno::EINVAL);
            }
            // `do_pipe2`: the pipe, then its two descriptors (EMFILE), then
            // their numbers (EFAULT), which leaves neither installed.
            let ends = new_pipe(c, flags)?;
            let limit = c.group.nofile();
            let first = c.files.reserve(limit)?;
            let second = c
                .files
                .reserve(limit)
                .inspect_err(|_| c.files.unreserve(first))?;
            let mut bytes = [0; 8];
            bytes[..4].copy_from_slice(&first.to_le_bytes());
            bytes[4..].copy_from_slice(&second.to_le_bytes());
            if let Err(e) = output(c, a[0], &bytes) {
                c.files.unreserve(first);
                c.files.unreserve(second);
                return Err(e);
            }
            let cloexec = flags & crate::events::CLOEXEC != 0;
            for (n, file) in [first, second].into_iter().zip(ends) {
                c.files.fill(
                    n,
                    Descriptor {
                        shown: None,
                        proc_view: None,
                        keeps: None,
                        told: None,
                        opener: None,
                        mount_namespace: None,
                        file,
                        path: Vec::new(),
                        cloexec,
                        opened: None,
                        listed: Arc::default(),
                        landlock: crate::landlock::FS,
                    },
                );
            }
            Ok(0)
        }
        20 => writev(c, a, 0),
        0 | 1 => {
            let requested = usize::try_from(a[2].min(0x7fff_f000)).map_err(|_| Errno::EINVAL)?;
            let d = Some(c.files.descriptor(a[0])?);
            let mut position = None;
            if let Some(d) = &d {
                // As in `vfs_read` and `vfs_write`, the access mode is first.
                let opened = if n == 1 {
                    d.file.opened_to_write()
                } else {
                    d.file.opened_to_read()
                };
                if !opened {
                    return Err(Errno::EBADF);
                }
                if n == 0 {
                    position = d.file.seek(0, 1).ok();
                    verified(&d.file, false, a[1], a[2], position)?;
                } else {
                    verified_write(c, &d.file, a[1], a[2])?;
                }
                // No bytes are nothing to receive (Linux's `sock_read_iter`).
                if n == 0 && requested == 0 && crate::sockets::is_socket(&d.file) {
                    return Ok(0);
                }
            }
            // A write holds its file's write lock from before it finds where
            // `O_APPEND` puts it and its `RLIMIT_FSIZE` limit ([`hold_writes`]).
            let lock = d
                .as_ref()
                .filter(|_| n == 1)
                .and_then(|d| hold_writes(&d.file));
            let _whole = hold(lock.as_deref());
            // A regular file's read copies out up to the page that faults.
            let mut partial = false;
            let len = if n == 0 {
                if let Some(d) = &d {
                    let metadata = d.file.stat()?;
                    partial = copies_in_part(&d.file, &metadata);
                    // A namespace file is regular but has no position.
                    if metadata.mode & 0o170000 != 0o100000 || is_namespace(d) {
                        requested
                    } else {
                        let size = read_limit(&d.file, &metadata);
                        let pos = position.ok_or(Errno::ESPIPE)?;
                        requested
                            .min(usize::try_from(size.saturating_sub(pos)).unwrap_or(usize::MAX))
                    }
                } else {
                    requested
                }
            } else if let Some(d) = &d {
                size_limited(c, &d.file, None, requested)?
            } else {
                requested
            };
            // An inotify instance copies each record out as it takes it.
            if n == 0
                && let Some(d) = &d
                && let Some(instance) = crate::inotify::of(&d.file)
            {
                return crate::inotify::read_guest(c, instance, a[1], len).map(|n| n as u64);
            }
            if n == 0
                && let Some(d) = &d
                && let Some(group) = crate::fanotify::of(&d.file)
            {
                return crate::fanotify::read_guest(c, group, a[1], len).map(|n| n as u64);
            }
            if n == 0
                && let Some(d) = &d
                && let Some(uffd) = crate::userfaultfd::of(&d.file)
            {
                return crate::userfaultfd::read_guest(c, uffd, a[1], len).map(|n| n as u64);
            }
            // A perf event copies its values out as Linux's `perf_read` does.
            if n == 0
                && let Some(d) = &d
                && let Some(event) = crate::perf::event_file(&d.file)
            {
                return crate::perf::read_guest(c, event, a[1], len).map(|n| n as u64);
            }
            // A signal file, an eventfd and a timerfd take what they read
            // before they copy it out.
            if n == 0
                && let Some(d) = &d
                && let Some(kind) = taken_first(&d.file)
            {
                return read_taken(c, &d.file, kind, &[(a[1], len)], false);
            }
            // A fanotify group takes responses to its permission events.
            if n == 1
                && let Some(d) = &d
                && let Some(result) = crate::fanotify::write(c, &d.file, a[1], len as u64)
            {
                return result;
            }
            if let Some(d) = &d
                && crate::sockets::pipe(&d.file).is_some()
            {
                let access = d.file.flags() & 3;
                if access == u32::from(n == 0) {
                    return Err(Errno::EBADF);
                }
                let segments = [(a[1], len)];
                let memory = Memory::Guest(&segments);
                if n == 0 {
                    access_permission(c, &d.file)?;
                }
                let done = if n == 0 {
                    pipe_read(c, &d.file, memory, false)
                } else {
                    pipe_write(c, &d.file, memory, len, false, false)
                };
                return done.unwrap_or(Err(Errno::EBADF));
            }
            // An AF_UNIX socket's read is its recv, copied out up to the
            // page that faults.
            if n == 0
                && let Some(d) = &d
                && is_unix_socket(&d.file)
            {
                if !d.file.opened_to_read() {
                    return Err(Errno::EBADF);
                }
                access_permission(c, &d.file)?;
                return crate::sockets::read_guest(c, &d.file, &[(a[1], len)], false);
            }
            // An AF_UNIX stream's write sends the parts before the page
            // that faults.
            if n == 1
                && let Some(d) = &d
                && crate::sockets::endpoint(&d.file).is_some_and(|s| s.sends_in_parts())
            {
                return crate::sockets::write_guest(c, &d.file, &[(a[1], len)], false, false);
            }
            // A UDP socket's write reads no more of its datagram than its
            // length can need.
            if n == 1
                && let Some(d) = &d
                && crate::inet::of(&d.file).is_some_and(|s| !s.is_stream())
            {
                return crate::inet::write_guest(c, &d.file, &[(a[1], len)], len, false, false);
            }
            if n == 1 {
                let file = &d.ok_or(Errno::EBADF)?.file;
                let segments = [(a[1], len)];
                let written = written_from(c, file, &segments, len, None, 0)?;
                return written
                    .write_held(c, |c, _, b| write_io(c, file, b, false))
                    .map_err(|e| write_error(file, a[2], e));
            }
            let len = if c.mem.check_write(GuestAddr(a[1]), len).is_ok() {
                partial = false;
                len
            } else if partial {
                let file = &d.as_ref().ok_or(Errno::EBADF)?.file;
                partial_read_len(c, file, &[(a[1], len)], len)?
            } else {
                let file = &d.as_ref().ok_or(Errno::EBADF)?.file;
                if !file.opened_to_read() {
                    return Err(Errno::EBADF);
                }
                access_permission(c, file)?;
                return read_faulting(c, file, &[(a[1], len)], At::Position(false), false);
            };
            let Some(d) = d else {
                if a[0] != 0 {
                    return Err(Errno::EBADF);
                }
                let mut b = buffer(len)?;
                let count = c.host.read_stdin(&mut b)?;
                output(c, a[1], &b[..count])?;
                return Ok(count as u64);
            };
            // `vfs_read` refuses a description not open for reading
            // (`EBADF`) before `rw_verify_area` asks anything.
            if !d.file.opened_to_read() {
                return Err(Errno::EBADF);
            }
            access_permission(c, &d.file)?;
            // What a read in pieces reads can all be written ([`partial_read_len`]).
            if !partial || len > PIECE && reads_in_pieces(&d.file) {
                let segments = [(a[1], len)];
                return read_to(
                    c,
                    &d.file,
                    Memory::Guest(&segments),
                    len,
                    At::Position(false),
                );
            }
            let mut b = buffer(len)?;
            let count = read_blocking(c, &d.file, &mut b)?;
            copy_out_read(c, &d.file, &[(a[1], requested)], &b[..count], true)
        }
        2 | 85 | 257 => {
            let (dir, raw, flags, mode) = match n {
                2 => (
                    (-100i32) as u64,
                    open_path_at(c, a[0], a[1], true)?,
                    a[1],
                    a[2],
                ),
                85 => (
                    (-100i32) as u64,
                    open_path_at(c, a[0], 577, true)?,
                    577,
                    a[1],
                ),
                _ => (a[0], open_path_at(c, a[1], a[2], true)?, a[2], a[3]),
            };
            open_at(c, dir, raw, flags, mode as u32, 0)
        }
        437 => openat2(c, a),
        3 => {
            let closed = c
                .files
                .fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&(a[0] as u32))
                .ok_or(Errno::EBADF)?;
            crate::record_locks::closed(c, &closed);
            crate::mqueue::closed(c, &closed);
            crate::dnotify::closed(c, &closed);
            crate::inet::linger(c, &closed.file);
            crate::sockets::closing(&closed.file);
            Ok(0)
        }
        4 | 6 | 262 => {
            let (dir, raw, out, follow) = if n == 262 {
                // `AT_NO_AUTOMOUNT` and `statx`'s `AT_STATX_SYNC_TYPE` too.
                if a[3] as u32 as u64
                    & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE)
                    != 0
                {
                    return Err(Errno::EINVAL);
                }
                // A null path with it is an empty one (`getname_maybe_null`).
                let raw = match a[1] {
                    0 if a[3] & AT_EMPTY_PATH != 0 => Vec::new(),
                    at => path(c, at)?,
                };
                // With AT_FDCWD, the working directory itself, as Linux's
                // `vfs_fstatat` hands a dfd that is no descriptor to statx.
                if raw.is_empty() && a[3] & 0x1000 != 0 && a[0] as i32 == -100 {
                    let (cwd, on) = c.files.cwd_place()?;
                    let (s, device) = cwd_stat(c, &cwd, on)?;
                    return stat(c, a[2], s, device, path_block_size(&cwd));
                }
                if raw.is_empty() && a[3] & 0x1000 != 0 {
                    let d = c.files.descriptor(a[0])?;
                    return stat(
                        c,
                        a[2],
                        descriptor_stat(c, &d)?,
                        descriptor_device(c, &d),
                        descriptor_block_size(c, &d),
                    );
                }
                (a[0], raw, a[2], a[3] & 0x100 == 0)
            } else {
                ((-100i32) as u64, path(c, a[0])?, a[1], n == 4)
            };
            // A directory of a task that is gone, which the walk holds.
            if !raw.is_empty()
                && let Some(end) = c.files.gone_end(dir, &raw)?
                && let Some(found) = end.stat(c)
            {
                let (s, device, block_size) = found?;
                return stat(c, out, s, device, block_size);
            }
            let p = lookup(c, dir, raw, follow)?.0;
            if let Some((generated, device, block_size)) = generated_stat(c, &p, follow)? {
                return stat(c, out, generated, device, block_size);
            }
            match metadata_on(c, &p, follow) {
                Err(e) => {
                    let (generated, device, block_size, _) =
                        linked_generated(c, &c.process.credentials, &p, follow, e)?;
                    stat(c, out, generated, device, block_size)
                }
                Ok((s, device)) => stat(c, out, s, device, path_block_size(&p)),
            }
        }
        5 => {
            let d = c.files.descriptor(a[0])?;
            stat(
                c,
                a[1],
                descriptor_stat(c, &d)?,
                descriptor_device(c, &d),
                descriptor_block_size(c, &d),
            )
        }
        8 => {
            let file = c.files.descriptor(a[0])?.file;
            let (offset, whence) = (a[1] as i64, a[2] as u32);
            // Whatever the file is, even one that cannot be sought in.
            const SEEK_HOLE: u32 = 4;
            if whence > SEEK_HOLE {
                return Err(Errno::EINVAL);
            }
            file.as_any()
                .and_then(|any| {
                    seeks_nowhere(any).or_else(|| crate::seq::lseek(any, offset, whence))
                })
                .unwrap_or_else(|| file.seek(offset, whence))
        }
        32 => {
            let d = Descriptor {
                cloexec: false,
                ..c.files.descriptor(a[0])?
            };
            c.files.allocate(d, 0, c.group.nofile()).map(u64::from)
        }
        33 | 292 => {
            // Both take unsigned int descriptors.
            let (old, new) = (a[0] as u32, a[1] as u32);
            if n == 292 && (a[2] & !0x80000 != 0 || old == new) {
                return Err(Errno::EINVAL);
            }
            // dup2 onto itself only checks the descriptor, keeping its flags.
            if old == new {
                return c.files.descriptor(u64::from(old)).map(|_| u64::from(new));
            }
            if u64::from(new) >= c.group.nofile() {
                return Err(Errno::EBADF);
            }
            // The table grows for `new` before `old` is looked at, and a
            // table that cannot is `EBADF` too (`ksys_dup3`).
            let room = c.files.room_for(new);
            let d = Descriptor {
                cloexec: n == 292 && a[2] & 0x80000 != 0,
                ..c.files.descriptor(u64::from(old))?
            };
            room.map_err(|e| if e == Errno::EMFILE { Errno::EBADF } else { e })?;
            if let Some(closed) = c.files.replace(new, d)? {
                crate::record_locks::closed(c, &closed);
                crate::mqueue::closed(c, &closed);
                crate::dnotify::closed(c, &closed);
                crate::inet::linger(c, &closed.file);
                crate::sockets::closing(&closed.file);
            }
            Ok(u64::from(new))
        }
        72 => {
            let mut d = c.files.descriptor(a[0])?;
            match a[1] {
                0 | 1030 => {
                    d.cloexec = a[1] == 1030;
                    // F_DUPFD takes an int, and a start at or past the limit
                    // is EINVAL rather than EMFILE.
                    let from = a[2] as u32;
                    let limit = c.group.nofile();
                    if u64::from(from) >= limit {
                        return Err(Errno::EINVAL);
                    }
                    c.files.allocate(d, from, limit).map(u64::from)
                }
                1 => Ok(u64::from(d.cloexec)),
                2 => c.files.set_cloexec(a[0], a[2] & 1 != 0).map(|()| 0),
                3 => Ok(u64::from(status_flags(&d))),
                // F_ADD_SEALS and F_GET_SEALS, for memfds only.
                1033 | 1034 => {
                    // A secret file is no shmem file and has no seals.
                    let memfd = d
                        .file
                        .as_any()
                        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
                        .filter(|memfd| !memfd.is_secret());
                    match (a[1], memfd) {
                        (1034, Some(memfd)) => Ok(u64::from(memfd.seals())),
                        (1033, Some(memfd)) => {
                            let key = (crate::memfd::device(memfd), d.file.stat()?.inode);
                            let caches = &c.files.caches;
                            let mapped = || {
                                memfd.huge_mapped_writable()
                                    || caches
                                        .find(key)
                                        .is_some_and(|cache| cache.mapped_writable())
                            };
                            memfd.add_seals(d.file.opened_to_write(), a[2] as u32, mapped)?;
                            Ok(0)
                        }
                        // memfd_add_seals checks the access and the bits first.
                        (1033, None) if !d.file.opened_to_write() => Err(Errno::EPERM),
                        _ => Err(Errno::EINVAL),
                    }
                }
                // F_SETPIPE_SZ and F_GETPIPE_SZ, for pipes only.
                1031 | 1032 => {
                    let pipe = d
                        .file
                        .as_any()
                        .and_then(|any| any.downcast_ref::<crate::sockets::PipeEnd>())
                        .ok_or(Errno::EBADF)?;
                    if a[1] == 1031 {
                        pipe.set_size(
                            a[2] as u32,
                            c.processes.sysctls.pipe_max_size(),
                            crate::sockets::PipeMaker::of(&c.process.credentials),
                        )
                    } else {
                        Ok(pipe.size())
                    }
                }
                4 => {
                    let direct = direct_io(&*d.file, &d.path, d.opened.is_some());
                    crate::fasync::set_flags(c, &d.file, a[0], a[2] as u32, direct).map(|()| 0)
                }
                // F_NOTIFY: dnotify.
                1026 => crate::dnotify::fcntl(c, &d, a[0], a[2] as u32),
                // F_SETLEASE and F_GETLEASE.
                1024 => crate::leases::set(c, a[0], &d, a[2]),
                1025 => crate::leases::get(c, &d),
                // F_GET_RW_HINT and F_SET_RW_HINT: the inode's write hint.
                crate::write_hints::GET | crate::write_hints::SET => {
                    crate::write_hints::fcntl(c, &d, a[1], a[2])
                }
                // The owner and signal of signal-driven I/O.
                8..=11 | 15 | 16 => crate::fasync::fcntl(c, &d.file, a[1], a[2]),
                // Byte-range locks: F_GETLK, F_SETLK, F_SETLKW and their OFD forms.
                5..=7 | 36..=38 => crate::record_locks::fcntl(c, &d, a[1], a[2]),
                _ => Err(Errno::EINVAL),
            }
        }
        // The request before the descriptor.
        73 if flock_request(a[1]).is_none() => Ok(0),
        73 if flock_request(a[1]) == Some(false) => Err(Errno::EINVAL),
        73 => {
            let d = c.files.descriptor(a[0])?;
            // One opened neither to read nor to write takes no lock, though
            // it may give one up.
            if matches!(a[1] as u32 & !4, 1 | 2)
                && !d.file.opened_to_read()
                && !d.file.opened_to_write()
            {
                return Err(Errno::EBADF);
            }
            // A file that cannot be told by its inode is not listed.
            let key = crate::record_locks::key(c, &d).ok();
            let processes = Arc::clone(c.processes);
            let locks = processes.locks();
            let request = (a[1] & 4 == 0).then(|| locks.blocked().request());
            loop {
                let result = d.file.flock(a[1] as u32);
                locks.flocked(
                    (&d.file, key),
                    (c.process.pid, crate::syscalls::cpu(c)),
                    a[1] as u32,
                    result,
                    request.as_ref(),
                );
                let Some(request) = &request else {
                    return result.map(|()| 0);
                };
                match result {
                    Ok(()) => return Ok(0),
                    Err(e) if e == Errno::EAGAIN => pause_for_lock(c)?,
                    Err(e) => return Err(e),
                }
                while request.behind() {
                    pause_for_lock(c)?;
                }
            }
        }
        // `do_sys_truncate` and `do_sys_ftruncate`: a negative length before
        // the path or the descriptor.
        76 | 77 if a[1] > i64::MAX as u64 => Err(Errno::EINVAL),
        77 => {
            let d = c.files.descriptor(a[0])?;
            if d.file.flags() & O_PATH != 0 {
                return Err(Errno::EBADF);
            }
            ftruncate_open(c, &d, a[1])
        }
        76 => {
            let f = {
                let (p, found) = looked_up_linked(c, (-100i32) as u64, a[0], true)?;
                // Landlock's TRUNCATE on the file (`hook_path_truncate`),
                // after the break of its leases (`vfs_truncate`), but for a
                // file the kernel generates, which has none, before its
                // change.
                let linked = linked_open_file(c, &p)?;
                let confined = |c: &Context<'_>| landlock_truncated(c, &p, linked.as_ref());
                let generated = |path: &[u8]| Generated::of(path).kernels();
                // An open setting of `/proc/sys` keeps who may write it, and an
                // open directory of it is one wherever the caller is by now.
                // So is one of the kernel's own that knows its mount.
                if let Some((_, d)) = &linked
                    && (truncated_as_held(c, d) || crate::sysctl::opened_gone(&*d.file).is_some())
                {
                    enter_own(d);
                    confined(c)?;
                    let path = descriptor_at(c.files, d);
                    let changed = change_generated_file(c, &path, false, Some(d), Change::Size);
                    return truncate_generated(c, &path, Some(d), a[1], changed);
                }
                let reached = match &linked {
                    Some((_, d)) => {
                        enter_own(d);
                        Some(descriptor_followed(c.files, d.clone())?)
                    }
                    None => reached(c, &p, true)?,
                };
                let file = match reached {
                    // A link in `/proc/self/fd` leads to the descriptor's
                    // file, which the call opens for writing again, as
                    // does a queue's path in `/dev/mqueue`.
                    Some(Followed::Path { path, follow }) => {
                        if generated(&path) {
                            confined(c)?;
                        }
                        if let Some(changed) = change_generated(c, &path, follow, Change::Size) {
                            return truncate_generated(c, &path, None, a[1], changed);
                        }
                        let stat = c.files.fs().metadata(&path, follow)?;
                        crate::permissions::truncate(&c.process.credentials, &stat, || {
                            crate::permissions::want_write(c.files, &path, follow)
                        })?;
                        crate::leases::breaking(c, 1, |c| {
                            crate::inotify::unnoticed(|| open_to_truncate(c, &path))
                        })?
                    }
                    Some(Followed::File(d)) => {
                        crate::permissions::truncate(
                            &c.process.credentials,
                            &d.file.stat()?,
                            || crate::permissions::want_write_opened(c.files, &d).map(drop),
                        )?;
                        crate::leases::breaking(c, 1, |_| {
                            crate::inotify::unnoticed(|| d.file.reopen(1))
                        })?
                    }
                    None => {
                        if generated(&p) {
                            confined(c)?;
                        }
                        if let Some(changed) = change_generated(c, &p, true, Change::Size) {
                            return truncate_generated(c, &p, None, a[1], changed);
                        }
                        let writable = || crate::permissions::want_write(c.files, &p, true);
                        match found.file {
                            Some(stat) => {
                                crate::permissions::truncate(
                                    &c.process.credentials,
                                    &stat,
                                    writable,
                                )?;
                            }
                            None => {
                                match c.files.fs().metadata(&p, true) {
                                    Ok(stat) if stat.mode & 0o170000 == 0o100000 => writable()?,
                                    // `vfs_truncate`, which opens nothing.
                                    Ok(stat) if stat.mode & 0o170000 != DIRECTORY => {
                                        return Err(Errno::EINVAL);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        crate::leases::breaking(c, 1, |c| {
                            crate::inotify::unnoticed(|| open_to_truncate(c, &p))
                        })?
                    }
                };
                confined(c)?;
                file
            };
            truncate_to(c, &f, a[1], false)
        }
        79 => {
            // From the process's root, as Linux's `prepend_path` gives it,
            // or from the machine's, marked unreachable, when the working
            // directory is not under the root; `/`, marked unreachable, when
            // it left its mount and is not under a root that left it too
            // ([`Left`]), as the walk up from it ends at the root of its file
            // system.
            if c.files.cwd_unlinked() {
                return Err(Errno::ENOENT);
            }
            // Failfs's root, on no mount of a namespace: the walk up ends at
            // once, unreachable, or at the root when that is failfs's too.
            if c.files.cwd_in_failfs() {
                let p: &[u8] = if c.files.root_in_failfs() {
                    b"/\0"
                } else {
                    b"(unreachable)/\0"
                };
                if a[1] < p.len() as u64 {
                    return Err(Errno::ERANGE);
                }
                output(c, a[0], p)?;
                return Ok(p.len() as u64);
            }
            let cwd = c.files.cwd_path()?;
            let left = c.files.fs_struct().left.clone();
            // Below failfs's root no directory is: the walk up ends at the
            // namespace's root, unreachable.
            let shown = if c.files.root_in_failfs() {
                None
            } else {
                c.files.seen_from_root(&cwd)
            };
            let mut p = match (&left.cwd, shown) {
                (Some(out), Some(shown))
                    if left
                        .root
                        .as_ref()
                        .is_some_and(|root| root.point == out.point) =>
                {
                    shown
                }
                (Some(_), _) => b"(unreachable)/".to_vec(),
                // On a mount an unmount took away, which the root is not
                // on: the walk up ends at that mount's root, on nothing.
                (None, Some(shown)) if shown.starts_with(b"/\0") => {
                    let rest = shown[2..]
                        .iter()
                        .position(|&b| b == b'/')
                        .map_or(&b"/"[..], |at| &shown[2 + at..]);
                    [&b"(unreachable)"[..], rest].concat()
                }
                // Under a root that left its mount, only one that left it too.
                (None, Some(shown)) if left.root.is_none() => shown,
                (None, _) => [&b"(unreachable)"[..], &cwd].concat(),
            };
            p.push(0);
            if a[1] < p.len() as u64 {
                return Err(Errno::ERANGE);
            }
            output(c, a[0], &p)?;
            Ok(p.len() as u64)
        }
        80 | 81 => {
            // Looked up and set with no rename between
            // ([`crate::page_cache::PageCaches::setting_path`]).
            let caches = Arc::clone(&c.files.caches);
            let _setting = caches.setting_path();
            // FD_FAILFS_ROOT, for any caller, as Linux master's
            // `failfs_current_chdir` asks nothing.
            if n == 81 && a[0] as i32 == FD_FAILFS_ROOT {
                c.files.enter_failfs_cwd();
                return Ok(0);
            }
            // A directory the kernel generates, through a bind mount of
            // it: the working directory is the mount's place, as `getcwd`
            // names it, and paths from it lead there again.
            let gone = if n == 80 {
                c.files.gone_end((-100i32) as u64, &path(c, a[0])?)?
            } else {
                c.files.gone_end(a[0], b"")?
            };
            // A directory of a task that is gone, which the walk holds (or
            // the descriptor), with the search permission `chdir` asks.
            if let Some(end) = gone
                && let Some(inode) = end.inode(c)
            {
                end.permission(c, &inode, crate::permissions::MAY_EXEC)?;
                c.files
                    .enter_directory(Route::from_root(end.path), None, None, Some(end.task));
                return Ok(0);
            }
            // The mount it is on, where another covers its place.
            let mut on = None;
            let (p, stat, out) = if n == 80 {
                directory_named(c, path(c, a[0])?)?
            } else {
                let d = c.files.descriptor(a[0])?;
                let out = left_by(&d);
                let held = d.file.mount_held();
                let entered = descriptor_entered(c, d)?;
                if let Some(held) = held.filter(|&held| held != mount_of(c, &entered.0)) {
                    let mounts = c.files.fs().mounts();
                    on = mounts.iter().find(|m| m.id == held).map(|m| m.unique);
                }
                (entered.0, entered.1, Some(out))
            };
            if stat.mode & 0o170000 != 0o040000 {
                return Err(Errno::ENOTDIR);
            }
            task_directory_entered(c, &p)?;
            if !crate::permissions::unchecked(&c.process.credentials) {
                crate::permissions::permission(
                    &c.process.credentials,
                    &stat,
                    crate::permissions::MAY_EXEC,
                )?;
            }
            // The directory, without the slash a path to it may end in,
            // as `getcwd` names it.
            let p = p.prefix(crate::permissions::trimmed(&p).len().max(1));
            // By way of `self`, the directory of the process that walks
            // it, which a child's working directory stays too.
            let p = numbered(c, &p).map_or(p, Route::from_root);
            // The root keeps its own task, which may be gone and its ID
            // handed out again.
            let task = if p == c.files.root() {
                c.files.root_task()
            } else {
                held_task(c, &p)
            };
            c.files.enter_directory(p, out, on, task);
            Ok(0)
        }
        161 => {
            let caches = Arc::clone(&c.files.caches);
            let _setting = caches.setting_path();
            // chroot(path), as Linux's: the directory the path names, its
            // links followed (ENOENT, ENOTDIR, ELOOP, EACCES on the way),
            // then search permission on it (EACCES), then CAP_SYS_CHROOT in
            // the caller's user namespace (EPERM). The working directory
            // stays where it is.
            let (p, stat, out) = directory_named(c, path(c, a[0])?)?;
            if stat.mode & 0o170000 != 0o040000 {
                return Err(Errno::ENOTDIR);
            }
            if !crate::permissions::unchecked(&c.process.credentials) {
                crate::permissions::permission(
                    &c.process.credentials,
                    &stat,
                    crate::permissions::MAY_EXEC,
                )?;
            }
            if !c.process.credentials.may_chroot() {
                return Err(Errno::EPERM);
            }
            enter_root(c, &p, out)
        }
        472 => {
            // fchroot(fd, flags), Linux master's `chroot` of a descriptor's
            // directory: the flags must be 0 (EINVAL), then the descriptor
            // (EBADF), an `O_PATH` one too, then a directory (ENOTDIR), then
            // search permission on it (EACCES), then CAP_SYS_CHROOT in the
            // caller's user namespace (EPERM). The working directory stays
            // where it is. Failfs's root (`FD_FAILFS_ROOT`) needs no
            // directory: without CAP_SYS_CHROOT, `no_new_privs` (EPERM), a
            // working directory no other task shares (EINVAL), as a sibling
            // could exec past the check, and a root that is the
            // namespace's (EPERM), as failfs has no `..` barrier.
            if a[1] != 0 {
                return Err(Errno::EINVAL);
            }
            let caches = Arc::clone(&c.files.caches);
            let _setting = caches.setting_path();
            if a[0] as i32 == FD_FAILFS_ROOT {
                if !c.process.credentials.may_chroot() {
                    if !c.process.no_new_privs {
                        return Err(Errno::EPERM);
                    }
                    if c.files.shares_fs() {
                        return Err(Errno::EINVAL);
                    }
                    if c.files.chrooted() {
                        return Err(Errno::EPERM);
                    }
                }
                let _entering = c.files.entering();
                c.files.enter_failfs_root()?;
                return Ok(0);
            }
            let d = c.files.descriptor(a[0])?;
            let stat = descriptor_stat(c, &d)?;
            if stat.mode & 0o170000 != 0o040000 {
                return Err(Errno::ENOTDIR);
            }
            if !crate::permissions::unchecked(&c.process.credentials) {
                crate::permissions::permission(
                    &c.process.credentials,
                    &stat,
                    crate::permissions::MAY_EXEC,
                )?;
            }
            if !c.process.credentials.may_chroot() {
                return Err(Errno::EPERM);
            }
            let out = left_by(&d);
            // The directory itself, as `fchdir` finds it: its links and
            // renames taken, as the descriptor holds its dentry.
            let p = match d.shown.clone() {
                Some(shown) => Route::from_root(shown),
                None if d.path.is_empty() || generated(&d.path) => Route::from_root(d.path),
                None => current_path(c.files, &d, stat.inode)
                    .unwrap_or_else(|| Route::from_root(d.path)),
            };
            enter_root(c, &p, Some(out))
        }
        82 | 264 | 316 => {
            // renameat2's flags, checked as Linux's do_renameat2 checks them
            // before it looks a name up: RENAME_NOREPLACE (1),
            // RENAME_EXCHANGE (2) and RENAME_WHITEOUT (4), which needs
            // CAP_MKNOD and which no filesystem here has (EINVAL).
            let flags = if n == 316 { a[4] } else { 0 };
            if flags & !7 != 0 || flags & 5 != 0 && flags & 2 != 0 {
                return Err(Errno::EINVAL);
            }
            if flags & 4 != 0 && !crate::permissions::may_mknod(&c.process.credentials) {
                return Err(Errno::EPERM);
            }
            let flags = flags as u32;
            // Its names are looked up, and the working directories and roots
            // it moves found and moved, with no other change of one between.
            let caches = Arc::clone(&c.files.caches);
            let _moving = caches.moving_paths();
            let ((old_dir, old_raw), (new_dir, new_raw)) = if n == 82 {
                (
                    ((-100i32) as u64, name_path(c, a[0])?),
                    ((-100i32) as u64, name_path(c, a[1])?),
                )
            } else {
                ((a[0], name_path(c, a[1])?), (a[2], name_path(c, a[3])?))
            };
            renames_no_dots(c, (old_dir, &old_raw), (new_dir, &new_raw), flags)?;
            let old = named_parent_through(c, old_dir, old_raw.clone())?;
            let new = named_parent_through(c, new_dir, new_raw.clone())?;
            // Where either name is answered by what is there, both ways are
            // asked first, and the old name's directory is found before the
            // new name's way refuses.
            if kernels_name(&old_raw, &old) || kernels_name(&new_raw, &new) {
                if way_closed(c, old_dir, &old_raw) {
                    return Err(Errno::EACCES);
                }
                if way_closed(c, new_dir, &new_raw) {
                    holder_there(c, &old)?;
                    return Err(Errno::EACCES);
                }
            }
            let names = (queue_name(&old), queue_name(&new));
            if names.0.is_some() || names.1.is_some() {
                let walks = ((old_dir, &old_raw[..]), (new_dir, &new_raw[..]));
                return rename_queue(c, (&old, &new), walks, names, flags);
            }
            let (old_seen, new_seen) = (
                c.files.beside_a_node(&old, &new),
                c.files.beside_a_node(&new, &old),
            );
            if let Some(renamed) =
                generated_names::rename(c, (&old_raw, &old_seen), (&new_raw, &new_seen), flags)
            {
                return renamed;
            }
            // Neither last name is followed, with a trailing slash either:
            // what the slash refuses is in `permissions::rename`.
            let itself = |p: Route, raw: &[u8]| match crate::permissions::trimmed(&p) {
                [] => p,
                _ if !crate::permissions::last_is_name(raw) => p,
                name => p.prefix(name.len()),
            };
            let (old, new) = (itself(old, &old_raw), itself(new, &new_raw));
            crate::bpf_fs::lookup(c, &old)?;
            crate::bpf_fs::lookup(c, &new)?;
            let access = crate::permissions::rename(
                c,
                &c.process.credentials,
                (old_dir, &old_raw),
                (new_dir, &new_raw),
                (&old, &new),
                flags,
                || mount_of_name(c, &old) == mount_of_name(c, &new),
            )?;
            // A filesystem here refuses RENAME_WHITEOUT (EINVAL), but Linux
            // first refuses a name RENAME_NOREPLACE would replace, also for
            // root, whose lookups permissions::rename skips.
            if flags & 5 == 5
                && c.files.fs().metadata(&old, false).is_ok()
                && c.files.fs().metadata(&new, false).is_ok()
            {
                return Err(Errno::EEXIST);
            }
            // Landlock's check (`hook_path_rename`) of names that are there
            // as the flags ask, on one filesystem.
            if c.process.credentials.landlock != Default::default()
                && mount_of_name(c, &old) == mount_of_name(c, &new)
                && let (Some((old_path, Some(old_stat))), Some((new_path, new_stat))) =
                    (landlock_named(c, &old), landlock_named(c, &new))
                && (flags & 1 == 0 || new_stat.is_none())
                && (flags & 2 == 0 || new_stat.is_some())
            {
                let how = crate::landlock::Move::renaming(flags);
                let new = (&new_path, new_stat.as_ref());
                crate::landlock::moved(c, how, (&old_path, &old_stat), new)?;
            }
            // `vfs_rename`'s checks, after the security hooks', as Linux.
            if let Some(access) = access {
                access.check(&c.process.credentials)?;
            }
            let others = c.files.renaming(&old, &new, flags == 2);
            let replaced = if flags & 2 == 0 {
                mounts_replaced(c, &old, &new)
            } else {
                Vec::new()
            };
            // A rename of a directory onto itself does nothing.
            let removed = (flags & 2 == 0)
                .then(|| c.files.directory_going(&new))
                .flatten()
                .filter(|(key, _)| c.files.directory_key(&old) != Some(*key));
            c.files.fs().rename_with(&old, &new, flags)?;
            c.files.directory_removed(removed);
            c.files.detach_mounts(replaced);
            // The paths of descriptors under a name that moved; an exchange
            // moves both names.
            let moved = |p: &[u8]| renamed_path(p, &old, &new, flags == 2);
            for d in c
                .files
                .fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values_mut()
            {
                if let Some(p) = moved(&d.path) {
                    d.path = p;
                }
            }
            // The working directories and roots, this process's too, as
            // their dentries move with the rename.
            others.apply();
            c.files.starts_changed();
            Ok(0)
        }
        83 | 258 => {
            let (dir, raw, mode) = if n == 83 {
                ((-100i32) as u64, name_path(c, a[0])?, a[1])
            } else {
                (a[0], name_path(c, a[1])?, a[2])
            };
            queue_long(c, dir, &raw)?;
            let p = new_parent_through(c, dir, &raw)?;
            let queue = queue_new(c, (dir, &raw), &p, true)?;
            if queue_root(&p) {
                return Err(Errno::EEXIST);
            }
            if let Some(name) = queue {
                return crate::mqueue::make_mounted(c, &name, Err(Errno::EOPNOTSUPP), || {
                    landlock_name(c, &p, crate::landlock::MAKE_DIR)
                });
            }
            if let Some(error) = generated_names::make(
                c,
                dir,
                &raw,
                &p,
                generated_names::New::Directory,
                crate::landlock::MAKE_DIR,
            ) {
                return Err(error);
            }
            // `/proc` and `/dev` are there, with a trailing slash or
            // through a link as by their names.
            let end = p.iter().rposition(|&b| b != b'/').map_or(1, |i| i + 1);
            let named = &p.prefix(end);
            if Generated::of(named).kernels() && generated_stat(c, named, false)?.is_some() {
                return Err(Errno::EEXIST);
            }
            crate::bpf_fs::lookup(c, &p)?;
            // A trailing slash says nothing here, and a link it is after is
            // there (`EEXIST`), not followed (`filename_create`).
            let (raw, p) = match crate::permissions::trimmed(&raw) {
                b"" => (raw.clone(), p.clone()),
                raw => (raw.to_vec(), named.clone()),
            };
            crate::permissions::create(c, &c.process.credentials, dir, &raw, true)?;
            if landlock_named(c, &p).is_some_and(|(_, there)| there.is_none()) {
                landlock_name(c, &p, crate::landlock::MAKE_DIR)?;
            }
            // Its set-user-ID and set-group-ID bits are not the call's to give.
            let mode = mode as u32 & 0o1777 & !c.files.umask();
            let new = c.process.credentials.makes(mode);
            c.files.fs().mkdir_as(&p, new)?;
            Ok(0)
        }
        133 | 259 => {
            let (dir, ptr, mode, dev) = if n == 133 {
                ((-100i32) as u64, a[0], a[1], a[2] as u32)
            } else {
                (a[0], a[1], a[2], a[3] as u32)
            };
            // A `umode_t`, whose kind is looked at before the path
            // (`may_mknod`).
            let mode = u32::from(mode as u16);
            match mode & 0o170000 {
                0 | 0o100000 | 0o010000 | 0o140000 | 0o020000 | 0o060000 => {}
                DIRECTORY => return Err(Errno::EPERM),
                _ => return Err(Errno::EINVAL),
            }
            let raw = name_path(c, ptr)?;
            mknod(c, dir, &raw, mode, dev)?;
            Ok(0)
        }
        84 | 87 | 263 => {
            let (at_dir, raw, dir) = if n == 263 {
                if a[2] & !512 != 0 {
                    return Err(Errno::EINVAL);
                }
                (a[0], name_path(c, a[1])?, a[2] & 512 != 0)
            } else {
                ((-100i32) as u64, name_path(c, a[0])?, n == 84)
            };
            let p = gone_parent_through(c, at_dir, &raw)?;
            if let Some(name) = paludarium_vfs::normalize_path(&p)
                .ok()
                .as_deref()
                .and_then(crate::mqueue::mounted_name)
            {
                let request = if dir {
                    crate::landlock::REMOVE_DIR
                } else {
                    crate::landlock::REMOVE_FILE
                };
                return crate::mqueue::unlink_mounted(c, name, dir, raw.ends_with(b"/"), || {
                    landlock_name(c, &p, request)
                });
            }
            if let Some(error) = generated_names::remove(c, &raw, &p, dir) {
                return Err(error);
            }
            crate::permissions::delete(c, &c.process.credentials, at_dir, &raw, dir)?;
            crate::permissions::removable_name(c.files, at_dir, &raw, dir)?;
            if landlock_named(c, &p).is_some_and(|(_, there)| there.is_some()) {
                let request = if dir {
                    crate::landlock::REMOVE_DIR
                } else {
                    crate::landlock::REMOVE_FILE
                };
                landlock_name(c, &p, request)?;
            }
            let caches = Arc::clone(&c.files.caches);
            let moving = caches.moving_paths();
            let on = c.files.namespaced().starting_in(&p).mounts_elsewhere(&p);
            let removed = dir.then(|| c.files.directory_going(&p)).flatten();
            c.files.fs().unlink(&p, dir)?;
            c.files.directory_removed(removed);
            c.files.detach_mounts(on);
            drop(moving);
            Ok(0)
        }
        86 | 265 => link(c, n, a),
        88 | 266 => {
            let target = string(c, a[0])?;
            if target.is_empty() {
                return Err(Errno::ENOENT);
            }
            let (dir, raw) = if n == 88 {
                ((-100i32) as u64, name_path(c, a[1])?)
            } else {
                (a[1], name_path(c, a[2])?)
            };
            queue_long(c, dir, &raw)?;
            let p = new_parent_through(c, dir, &raw)?;
            let queue = queue_new(c, (dir, &raw), &p, false)?;
            if queue_root(&p) {
                return Err(Errno::EEXIST);
            }
            if let Some(name) = queue {
                return crate::mqueue::make_mounted(c, &name, Err(Errno::EPERM), || {
                    landlock_name(c, &p, crate::landlock::MAKE_SYM)
                });
            }
            if let Some(error) = generated_names::make(
                c,
                dir,
                &raw,
                &p,
                generated_names::New::Other,
                crate::landlock::MAKE_SYM,
            ) {
                return Err(error);
            }
            crate::bpf_fs::lookup(c, &p)?;
            crate::permissions::create(c, &c.process.credentials, dir, &raw, false)?;
            if landlock_named(c, &p).is_some_and(|(_, there)| there.is_none()) {
                landlock_name(c, &p, crate::landlock::MAKE_SYM)?;
            }
            let new = c.process.credentials.makes(0o777);
            c.files.fs().symlink_as(&target, &p, new)?;
            Ok(0)
        }
        89 | 267 => {
            // `do_readlinkat`: an `int` size above 0 (EINVAL) before the
            // path. An empty path reads the link an `O_PATH | O_NOFOLLOW`
            // descriptor holds; any other descriptor, and the working
            // directory (AT_FDCWD), is no link (ENOENT). `readlink_copy`
            // copies up to a fault and then gives EFAULT.
            let size = if n == 89 { a[2] } else { a[3] } as i32;
            if size <= 0 {
                return Err(Errno::EINVAL);
            }
            let copy = |c: &Context<'_>, buf: u64, link: &[u8]| {
                let count = link.len().min(size as usize);
                if c.copy_out(buf, &link[..count]) < count {
                    return Err(Errno::EFAULT);
                }
                Ok(count as u64)
            };
            if n == 267 && path(c, a[1])?.is_empty() {
                if a[0] as i32 == -100 {
                    return Err(Errno::ENOENT);
                }
                let d = c.files.descriptor(a[0])?;
                let link = d
                    .file
                    .as_any()
                    .and_then(|v| v.downcast_ref::<LinkPath>())
                    .ok_or(Errno::ENOENT)?;
                let b = link.read(c)?;
                return copy(c, a[2], &b);
            }
            let (p, buf) = if n == 89 {
                (looked_up(c, (-100i32) as u64, a[0], false)?.0, a[1])
            } else {
                (looked_up(c, a[0], a[1], false)?.0, a[2])
            };
            let b = read_link(c, p)?;
            copy(c, buf, &b)
        }
        // getdents (the old `linux_dirent`), getdents64
        78 | 217 => directory_entries(c, a[0], a[1], a[2] as u32, n == 78),
        // ustat(dev, ubuf)
        136 => ustat(c, a[0] as u32, a[1]),
        // umask
        95 => Ok(u64::from(
            c.files.umask.swap(a[0] as u32 & 0o777, Ordering::SeqCst),
        )),
        // chmod, fchmod, fchmodat (which has no flags argument)
        90 | 268 => {
            let (p, mode) = if n == 90 {
                (looked_up_linked(c, (-100i32) as u64, a[0], true)?, a[1])
            } else {
                (looked_up_linked(c, a[0], a[1], true)?, a[2])
            };
            let (p, found) = p;
            if let Some(target) = reached_to_change(c, &p, true, true)? {
                return chmod_followed(c, target, mode as u32);
            }
            if let Some(changed) = change_generated(c, &p, true, Change::Mode(mode as u32)) {
                return changed;
            }
            crate::permissions::want_write(c.files, &p, true)?;
            let mode = match found.file {
                Some(stat) => {
                    crate::permissions::chmod(&c.process.credentials, &stat, mode as u32)?
                }
                None => mode as u32,
            };
            c.files.fs().set_mode(&p, mode)?;
            fifo_ends_take_attributes(c, &p, true);
            Ok(0)
        }
        91 => {
            let d = opened_descriptor(c, a[0])?;
            if let Some(changed) = change_open(c, &d, Change::Mode(a[1] as u32)) {
                return changed;
            }
            let _writes = crate::permissions::want_write_opened(c.files, &d)?;
            let mode =
                crate::permissions::chmod(&c.process.credentials, &d.file.stat()?, a[1] as u32)?;
            d.file.set_mode(mode)?;
            fifo_node_takes_attributes(c, &d.file, &descriptor_at(c.files, &d));
            Ok(0)
        }
        452 => fchmodat2(c, a),
        // Extended attributes.
        188..=199 | 463..=466 => xattrs::call(c, n, a),
        468 | 469 => attributes::call(c, n, a),
        // chown, fchown, lchown, fchownat
        92 | 94 => {
            let (p, _) = looked_up_linked(c, (-100i32) as u64, a[0], n == 92)?;
            chown_path(c, &p, n == 92, a[1], a[2])
        }
        93 => chown_file(c, &opened_descriptor(c, a[0])?, a[1], a[2]),
        260 => fchownat(c, a),
        280 => utimensat(c, a),
        132 => utime(c, a[0], a[1]),
        235 => futimesat(c, AT_FDCWD, a[0], a[1]),
        261 => futimesat(c, a[0], a[1], a[2]),
        // statfs, fstatfs
        137 => {
            let (p, _) = looked_up_linked(c, (-100i32) as u64, a[0], true)?;
            // A link in a process's `fd` leads to its descriptor's file, on
            // that file's mount: all of the answer goes by the one look at it,
            // as the number may be another file's at the next.
            let (stats, flags, device) = match linked_descriptor(c, &p)? {
                // This hold of the file goes before the answer is written, which
                // may wait; an own descriptor is held for the whole call.
                Some(d) => {
                    let stats = looked_statfs(c, &p, Some(&d))?;
                    let flags = descriptor_statfs_flags(c, &d, &stats);
                    (stats, flags, descriptor_device(c, &d))
                }
                None => {
                    // As one in `/dev` leads to `/proc` (`/dev/fd`).
                    let target = dev_followed(&p, true);
                    // The link of a descriptor that was not found is not
                    // there, though its process may be by now.
                    if is_descriptor_link(c, &target) {
                        return Err(Errno::ENOENT);
                    }
                    let stats = looked_statfs(c, &p, None)?;
                    let flags = mount_statfs_flags(c, &stats, &target, false);
                    (stats, flags, watched_device(c, &p, true))
                }
            };
            write_statfs(c, a[1], stats, device, flags)
        }
        138 => {
            let d = c.files.descriptor(a[0])?;
            let stats = descriptor_statfs(c, &d)?;
            let flags = descriptor_statfs_flags(c, &d, &stats);
            write_statfs(c, a[1], stats, descriptor_device(c, &d), flags)
        }
        // access, faccessat, faccessat2
        21 => access(c, (-100i32) as u64, a[0], a[1], 0),
        269 => access(c, a[0], a[1], a[2], 0),
        439 => access(c, a[0], a[1], a[2], a[3]),
        // fsync, fdatasync: both write everything, as nothing is cached; an
        // `O_PATH` descriptor is EBADF, as Linux's `fdget` refuses it.
        74 | 75 => io_descriptor(c, a[0])?.sync().map(|()| 0),
        // sync: nothing is cached, so there is nothing to write
        162 => Ok(0),
        // syncfs: every file is written through already, as after sync.
        306 => io_descriptor(c, a[0]).map(|_| 0),
        // readahead(fd, offset, count), as Linux's `ksys_readahead`: a
        // descriptor open for reading (EBADF), of a regular file or a block
        // device (EINVAL), and an offset and a count that are not negative as
        // a `loff_t` (`generic_fadvise`'s EINVAL). There is no cache to fill.
        187 => {
            let file = io_descriptor(c, a[0])?;
            if !file.opened_to_read() {
                return Err(Errno::EBADF);
            }
            let kind = file.stat()?.mode & 0o170000;
            if kind != 0o100000 && kind != 0o060000 || (a[1] as i64) < 0 || (a[2] as i64) < 0 {
                return Err(Errno::EINVAL);
            }
            Ok(0)
        }
        // sync_file_range(fd, offset, nbytes, flags), checked in the order of
        // Linux's: the descriptor (EBADF, `O_PATH` too), the flags and the
        // range (EINVAL: a negative offset or end, or an end before the
        // offset), then the file's type (ESPIPE for one that is not a regular
        // file, a directory, a block device or a link). Its `stat` writes the
        // stores of shared mappings back to the file; what reaches the host's
        // file is the host's to write out, as for `write`.
        277 => sync_file_range_open(&io_descriptor(c, a[0])?, a[1], a[2], a[3]),
        // fadvise64: a hint, checked as Linux checks it
        221 => fadvise(&io_descriptor(c, a[0])?, a[1], a[2], a[3]),
        _ => Err(Errno::ENOSYS),
    }
}
/// `sync_file_range` of an open file, after its descriptor (which
/// io_uring's `IORING_OP_SYNC_FILE_RANGE` may have from a registered slot):
/// the flags and the range (EINVAL), then the file's type (ESPIPE).
pub(crate) fn sync_file_range_open(
    file: &Arc<dyn FileHandle>,
    offset: u64,
    nbytes: u64,
    flags: u64,
) -> Result<u64, Errno> {
    let (offset, nbytes) = (offset as i64, nbytes as i64);
    let end = offset.wrapping_add(nbytes);
    if flags as u32 & !7 != 0 || offset < 0 || end < 0 || end < offset {
        return Err(Errno::EINVAL);
    }
    if !matches!(
        file.stat()?.mode & 0o170000,
        0o100000 | 0o040000 | 0o060000 | 0o120000
    ) {
        return Err(Errno(29)); // ESPIPE
    }
    Ok(0)
}
/// `do_ftruncate`.
pub(crate) fn ftruncate_open(c: &mut Context<'_>, d: &Descriptor, len: u64) -> Result<u64, Errno> {
    // An append-only file is not truncated (EPERM), after the description's
    // EINVAL, before Landlock's right.
    if d.file.opened_to_write()
        && let Ok(stat) = d.file.stat()
        && stat.mode & 0o170000 == 0o100000
        && attributes::append_only(&stat)
    {
        return Err(Errno::EPERM);
    }
    // Landlock's right kept from the open (`hook_file_truncate`), for a
    // description open for writing.
    if d.file.opened_to_write() && d.landlock & crate::landlock::TRUNCATE == 0 {
        return Err(Errno::EACCES);
    }
    let cut = truncate_to(c, &d.file, len, true)?;
    if let Some(told) = d.told.as_ref().filter(|_| in_proc(&d.path)) {
        told.tell_change(crate::inotify::MODIFY);
    }
    Ok(cut)
}
fn truncate_to(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    len: u64,
    by_descriptor: bool,
) -> Result<u64, Errno> {
    let by_kernel = made_by_kernel(file);
    if len > i64::MAX as u64 || by_descriptor && !file.opened_to_write() {
        return Err(Errno::EINVAL);
    }
    if len > c.group.fsize() {
        size_within_limit(c, file.stat()?.size, len)?;
    }
    // One the kernel makes takes any size, which changes nothing.
    if by_kernel {
        return if len > most_bytes(file) {
            Err(Errno(27))
        } else {
            // A file of `/sys` keeps attributes, of which this takes one.
            if crate::sysfs::opened(&**file) {
                crate::permissions::remove_set_ids(&c.process.credentials, &**file);
            }
            Ok(0)
        };
    }
    let (cut, told) = crate::inotify::as_one_change(|| {
        // `do_truncate` of a path asks for no new modification time, and
        // `shmem_setattr` gives one where the size changes or pages may go.
        let same = |found: FileStat| found.size == len && found.blocks == Some(0);
        if !by_descriptor && file.stat().is_ok_and(same) {
            file.notify_change(crate::inotify::MODIFY);
        } else {
            locked(file, || file.truncate(len))?;
        }
        if by_descriptor {
            crate::mqueue::truncated(c, &**file);
        }
        crate::permissions::remove_set_ids(&c.process.credentials, &**file);
        Ok(0)
    });
    file.notify_change(told);
    cut
}
/// `vfs_fadvise`.
pub(crate) fn fadvise(
    file: &Arc<dyn FileHandle>,
    offset: u64,
    len: u64,
    advice: u64,
) -> Result<u64, Errno> {
    if file.stat()?.mode & 0o170000 == 0o010000 {
        return Err(Errno(29)); // ESPIPE
    }
    if (len as i64) < 0 || (offset as i64) < 0 || advice > 5 {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}
/// Blocking stream writes preserve partial progress across readiness retries.
/// No descriptor-table, stream-state or guest-memory lock spans a Host wait.
pub(crate) fn write_io(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    bytes: &[u8],
    nosignal: bool,
) -> Result<u64, Errno> {
    write_io_with(c, file, bytes, nosignal, false)
}
/// [`write_io`] of pages that a pipe or a file gives: a socket takes them as
/// they are (`MSG_SPLICE_PAGES`), not copied into the thread's page
/// fragment ([`crate::inet::PageFragment`]), which stays as it was.
pub(crate) fn write_io_spliced(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    bytes: &[u8],
    nosignal: bool,
) -> Result<u64, Errno> {
    let fragment = std::mem::take(&mut c.process.fragment);
    let written = write_io(c, file, bytes, nosignal);
    c.process.fragment = fragment;
    written
}
/// [`write_io`] that, with `dontwait` (`RWF_NOWAIT`), does not wait.
fn write_io_with(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    bytes: &[u8],
    nosignal: bool,
    dontwait: bool,
) -> Result<u64, Errno> {
    // A netlink socket sends as the writer.
    if let Some(result) = crate::netlink::write(c, file, bytes, nosignal, dontwait) {
        return result;
    }
    // A pseudo-terminal writes all, unless it does not block.
    if let Some(result) = crate::pty::write(c, file, bytes) {
        return result;
    }
    // A sysctl checks its writer again.
    if let Some(result) = crate::sysctl::write(c, file, bytes) {
        return result;
    }
    // So does a switch of an auxiliary clock, and a CPU's.
    if let Some(result) = crate::sysfs::write(
        &**file,
        bytes,
        c.process
            .credentials
            .capable(crate::credentials::CAP_SYS_TIME),
    ) {
        return result.map(|n| n as u64);
    }
    // A socket's writes carry the credentials of their process.
    if let Some(socket) = file
        .as_any()
        .and_then(|a| a.downcast_ref::<crate::sockets::SocketPairEnd>())
    {
        let sender = crate::sockets::Sender::process(c);
        return write_with(c, file, bytes, nosignal, dontwait, |b| {
            socket.send(b, &mut Vec::new(), &sender)
        });
    }
    // An INET socket's datagram filters run as its writer.
    if let Some(socket) = file
        .as_any()
        .and_then(|a| a.downcast_ref::<crate::inet::InetSocket>())
    {
        socket.landlock_send(c, None, 0)?;
        let ids = (c.process.credentials.uid, c.process.credentials.gid);
        return write_total(c, file, bytes.len(), nosignal, dontwait, |c, done| {
            if socket.is_datagram() {
                return socket.write_as(Some(&mut c.process.fragment), &bytes[done..], ids);
            }
            socket.sent_through(&mut c.process.fragment, &bytes[done..], |b| {
                socket.write_ended(b, ids)
            })
        });
    }
    let written = write_with(c, file, bytes, nosignal, dontwait, |b| file.write(b))?;
    if written > 0 {
        crate::permissions::after_write(&c.process.credentials, &**file);
    }
    Ok(written)
}
/// [`write_io`] through `write`, which writes to `file`; with `dontwait`
/// (`MSG_DONTWAIT`) it does not wait, as if `file` were nonblocking.
pub(crate) fn write_with(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    bytes: &[u8],
    nosignal: bool,
    dontwait: bool,
    mut write: impl FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<u64, Errno> {
    write_total(c, file, bytes.len(), nosignal, dontwait, |_, done| {
        write(&bytes[done..])
    })
}
/// [`write_with`] of `total` bytes, whose `write` is told how many are
/// written so far, and may read the guest's memory for the rest.
pub(crate) fn write_total(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    total: usize,
    nosignal: bool,
    dontwait: bool,
    mut write: impl FnMut(&mut Context<'_>, usize) -> Result<usize, Errno>,
) -> Result<u64, Errno> {
    // A socket or pipe write goes on until all is written, as Linux's
    // `unix_stream_sendmsg` and `pipe_write` do.
    let stream = crate::sockets::endpoint(file).is_some()
        || crate::inet::of(file).is_some_and(crate::inet::InetSocket::is_stream);
    // A socket waits no longer than its SO_SNDTIMEO.
    let wait = crate::sockets::deadline(c, file, false)?;
    let mut done = 0;
    let mut blocked = false;
    let mut slept = crate::waits::Slept::default().timed(!wait.forever());
    loop {
        let ticket = c.files.readiness.token.value();
        let nonblocking = dontwait || file.flags() & crate::events::NONBLOCK != 0;
        // Of these only a pipe's looks at `O_NONBLOCK` again as it wakes, and
        // before the signal (`pipe_write`).
        let nonblocking = nonblocking && (!slept.ended() || crate::sockets::is_pipe(file));
        let look = || crate::sockets::look(file, false);
        let result = slept.attempt(c.host, look, || write(c, done));
        // A pipe write that finds the pipe full signals its reader before it
        // waits, as Linux's `pipe_write`, or as it ends; after a part, which
        // signalled itself, a wait it ends is that part's.
        if !blocked && done == 0 && result.is_err_and(|e| e == Errno::EAGAIN) {
            blocked = true;
            crate::sockets::pipe_write_blocked(file);
        }
        match result {
            Ok(count) => {
                slept.over(c.host);
                done += count;
                if count == 0 || done == total || nonblocking || !stream {
                    return Ok(done as u64);
                }
            }
            Err(e) if e == Errno::EAGAIN && file.readiness().is_ok() && !nonblocking => {
                // Read at once, as another thread's send on the socket may
                // change it while this one waits.
                let out_of_room = crate::sockets::out_of_room(file);
                let ended = |e| if done != 0 { Ok(done as u64) } else { Err(e) };
                if let Err(e) = slept.nothing(c) {
                    return ended(e);
                }
                let deadline = match wait.deadline(c)? {
                    Some(deadline) => deadline,
                    None if done != 0 => return Ok(done as u64),
                    None => return Err(Errno::EAGAIN),
                };
                slept = slept.looks_again(crate::sockets::looks_before_signals(file, false));
                if let Err(e) = slept.wait(c, ticket, deadline) {
                    return ended(e);
                }
                // A datagram sender with no room sleeps on until a quarter
                // of its send buffer is free, or its time is up, when it
                // looks once more, as Linux's `sock_alloc_send_pskb` does. So
                // does a stream's, which a signal wakes too: any room will do
                // for it then.
                if out_of_room {
                    loop {
                        let ticket = c.files.readiness.token.value();
                        if slept.ended() || !crate::sockets::sleeps_for_room(file) {
                            break;
                        }
                        let Some(deadline) = wait.deadline(c)? else {
                            break;
                        };
                        if let Err(e) = slept.wait(c, ticket, deadline) {
                            return ended(e);
                        }
                    }
                    // Its `EPIPE` raises no SIGPIPE, even on a stream.
                    if let Some(error) = crate::sockets::error_on_waking(file) {
                        return if done != 0 {
                            Ok(done as u64)
                        } else {
                            Err(error)
                        };
                    }
                }
            }
            Err(e) => {
                if done != 0 {
                    // A pipe whose last reader left during the write raises
                    // SIGPIPE with the part written, unless RWF_NOSIGNAL
                    // spares it, as Linux's `pipe_write` does (the host's
                    // streams are pipes to the guest); a stream socket
                    // raises it only when nothing went
                    // (`unix_stream_sendmsg`, `tcp_sendmsg_locked`).
                    let pipe = file.as_any().is_some_and(|a| {
                        a.is::<crate::sockets::PipeEnd>() || a.is::<StandardFile>()
                    });
                    if e == Errno(32) && pipe && !nosignal {
                        crate::signals::broken_pipe(c);
                    }
                    return Ok(done as u64);
                }
                // A UDP socket's EPIPE raises none, as `sock_alloc_send_pskb`
                // gives it without one.
                let sigpipe = file
                    .as_any()
                    .and_then(|a| a.downcast_ref::<crate::sockets::SocketPairEnd>())
                    .is_none_or(crate::sockets::SocketPairEnd::raises_sigpipe)
                    && crate::inet::of(file).is_none_or(crate::inet::InetSocket::is_stream);
                if e == Errno(32) && !nosignal && sigpipe {
                    crate::signals::broken_pipe(c);
                }
                return Err(e);
            }
        }
    }
}
/// `O_PATH`: only a path, not an open file.
pub(crate) const O_PATH: u32 = 0o10000000;
/// The descriptor `O_PATH | O_NOFOLLOW` gives for a symbolic link: the link
/// itself, as Linux opens it, whose `fstat` is the link's and whose
/// `readlinkat(fd, "")` reads where it points; nothing reads or writes
/// through it.
pub(crate) struct LinkPath {
    stat: FileStat,
    target: LinkTarget,
    /// A link of a file system, at this path: its status is read from the
    /// link itself, which the file system opened as a path, as Linux's
    /// `fstat` reads the link's inode, or, on a file system that opens no
    /// link, at the path while it names the link.
    node: Option<(Arc<dyn FileSystem>, Vec<u8>)>,
    itself: Option<Arc<dyn FileHandle>>,
    /// The inode of a link of a process's `/proc` directory.
    inode: Option<crate::proc::Owner>,
}
/// Where a [`LinkPath`] points.
enum LinkTarget {
    /// A symbolic link of the filesystem or `/dev`, whose target stays.
    Fixed(Vec<u8>),
    /// A link of a process's `/proc` directory at this path (`fd/<n>`,
    /// `exe`, `cwd`, `root`, of the process that opened it or another),
    /// which leads where it does when read, as Linux's `proc_pid_readlink`
    /// asks the task then.
    Task(Vec<u8>),
    /// `/proc/self`, which names the directory of the process that reads it.
    OwnProcess,
}
impl LinkPath {
    /// The inode of a link of a process's `/proc` directory.
    pub(crate) fn inode(&self) -> Option<&crate::proc::Owner> {
        self.inode.as_ref()
    }
    /// The symbolic link `p` names itself, or `None` when it is no link.
    fn of(c: &Context<'_>, p: &Route) -> Result<Option<Self>, Errno> {
        if let Some(crate::devices::Entry::Link(target)) = crate::devices::entry(p) {
            return Ok(Some(Self {
                stat: c.files.dev_nodes.stat(crate::devices::Entry::Link(target)),
                target: LinkTarget::Fixed(target.to_vec()),
                node: None,
                itself: None,
                inode: None,
            }));
        }
        // Its inode is of the process that opened it: a forked child reads
        // the parent's link.
        let pinned = || {
            if leads_to_reader(p) {
                p.to_vec()
            } else {
                own_proc(c, p)
            }
        };
        match own_entry(c, p) {
            Some(crate::proc::OwnEntry::Descriptor(n)) => {
                let d = staying(|| c.files.starting_descriptor(u64::from(n)))
                    .map_err(|_| Errno::ENOENT)?;
                return Ok(Some(Self {
                    stat: crate::proc::link_stat(d.file.flags()),
                    target: LinkTarget::Task(pinned()),
                    node: None,
                    itself: None,
                    inode: None,
                }));
            }
            Some(
                entry @ (crate::proc::OwnEntry::Exe
                | crate::proc::OwnEntry::Cwd
                | crate::proc::OwnEntry::Root),
            ) if own_link(c, entry).is_some() => {
                return Ok(Some(Self {
                    stat: own_stat(c, crate::proc::self_link_stat()),
                    target: LinkTarget::Task(pinned()),
                    node: None,
                    itself: None,
                    inode: None,
                }));
            }
            _ => {}
        }
        if p == b"/proc/self" {
            return Ok(Some(Self {
                stat: crate::proc::self_link_stat(),
                target: LinkTarget::OwnProcess,
                node: None,
                itself: None,
                inode: None,
            }));
        }
        if let Some(path) = task_path(c, p) {
            let task = tasks::find(c, &path)?;
            // Only a link is checked: `O_PATH` opens a file such as `maps`
            // without its `open`, which is what refuses a reader.
            return match tasks::link(&task, path.entry) {
                Some(target) => {
                    // Who may not read the process is refused where the link
                    // is read or followed.
                    tasks::named(c, &task, path.entry)?;
                    target?;
                    Ok(Some(Self {
                        stat: crate::proc::self_link_stat(),
                        target: LinkTarget::Task(pinned()),
                        node: None,
                        itself: None,
                        inode: None,
                    }))
                }
                None => Ok(None),
            };
        }
        if generated(p) {
            return Ok(None);
        }
        let fs = c.files.fs();
        match fs.metadata(p, false) {
            Ok(stat) if stat.mode & 0o170000 == 0o120000 => Ok(Some(Self {
                stat,
                target: LinkTarget::Fixed(fs.readlink(p)?),
                // A file system that opens no link (`ELOOP`) leaves it to
                // be read by its path.
                itself: match fs.open(p, O_PATH | 0o400000, 0) {
                    Ok(link) => Some(link)
                        .filter(|link| link.stat().is_ok_and(|now| now.inode == stat.inode)),
                    Err(Errno(40)) => None,
                    Err(e) => return Err(e),
                },
                node: Some((fs.at(p), p.to_vec())),
                inode: None,
            })),
            _ => Ok(None),
        }
    }
    /// Where the link leads, from the machine's root.
    fn target(&self, c: &Context<'_>) -> Result<Vec<u8>, Errno> {
        match &self.target {
            LinkTarget::Fixed(target) => Ok(target.clone()),
            LinkTarget::OwnProcess => Ok(own_number(c)?.to_string().into_bytes()),
            LinkTarget::Task(path) => {
                task_link(c, path).map(|name| deleted(name, task_link_removed(c, path)))
            }
        }
    }
    /// What `readlinkat(fd, "")` of the link gives: a symbolic link's text,
    /// or where a `/proc` link leads as the reader sees it ([`from_reader`]).
    fn read(&self, c: &Context<'_>) -> Result<Vec<u8>, Errno> {
        match &self.target {
            LinkTarget::Fixed(target) => Ok(target.clone()),
            _ => Ok(from_reader(c, self.target(c)?)),
        }
    }
}
impl FileHandle for LinkPath {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn mount_device(&self) -> Option<u64> {
        self.itself.as_ref()?.mount_device()
    }
    fn mount_held(&self) -> Option<u64> {
        self.itself.as_ref()?.mount_held()
    }
    fn mount_superblock(&self) -> Option<usize> {
        self.itself.as_ref()?.mount_superblock()
    }
    fn mount_place(&self) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        self.itself.as_ref()?.mount_place()
    }
    fn mount_flags(&self) -> Option<u32> {
        self.itself.as_ref()?.mount_flags()
    }
    fn mount_superblock_read_only(&self) -> Option<bool> {
        self.itself.as_ref()?.mount_superblock_read_only()
    }
    fn mount_writer(&self) -> Option<Result<Box<dyn std::any::Any + Send + Sync>, Errno>> {
        self.itself.as_ref()?.mount_writer()
    }
    fn mount_statfs(&self) -> Option<(Option<paludarium_host::FsStats>, u64)> {
        self.itself.as_ref()?.mount_statfs()
    }
    fn set_mode(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        let link = self.itself.as_ref().ok_or(Errno::EPERM)?;
        link.set_owner(uid, gid)
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        let link = self.itself.as_ref().ok_or(Errno::EPERM)?;
        link.set_times(atime, mtime)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::EBADF)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        if let Some(link) = &self.itself {
            return link.stat();
        }
        if let Some((fs, path)) = &self.node
            && let Ok(now) = fs.metadata(path, false)
            && now.inode == self.stat.inode
            && now.mode & 0o170000 == 0o120000
        {
            return Ok(now);
        }
        Ok(match &self.inode {
            Some(inode) => crate::proc::owned(self.stat, inode),
            None => self.stat,
        })
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
    fn flags(&self) -> u32 {
        O_PATH | 0o400000
    }
    fn set_flags(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
}
/// The file of a mapping of an inode of no type, as a link of `map_files`
/// leads to it: a ring of `io_uring` or AIO, a BPF map's values or a perf
/// buffer. Its inode has no open of its own (`no_open`, `ENXIO`), so only
/// its `stat`, its device and its name are ever seen, the last two through
/// `O_PATH`.
pub(crate) struct MappedInode {
    stat: FileStat,
    device: u64,
    name: Vec<u8>,
}
impl MappedInode {
    /// That of the mapping of `source`, if its inode is one.
    fn of(source: &dyn paludarium_mmu::PageSource) -> Option<Arc<dyn FileHandle>> {
        let (device, inode) = source.identity();
        let stat = if device == Internal::Aio.device() {
            FileStat {
                size: source.size().unwrap_or(0),
                inode,
                ..anon_inode_stat()
            }
        } else if device == Internal::AnonInodes.device() {
            source
                .as_any()
                .and_then(crate::io_uring::mapped_stat)
                .unwrap_or_else(anon_inode_stat)
        } else {
            return None;
        };
        Some(Arc::new(Self {
            stat,
            device,
            name: source.name()?,
        }))
    }
}
impl FileHandle for MappedInode {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::EBADF)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.stat)
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
    /// The mapping's file is open for both (`O_RDWR`).
    fn flags(&self) -> u32 {
        2
    }
    fn set_flags(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
}
/// The descriptor `O_PATH` gives for a file whose own kind knows no such
/// open, as the files of `/proc` do: only its path, with `file` for what
/// `fstat` and the descriptor's link show of it, and what a call that needs no
/// open changes: its mode, owner, times and extended attributes.
pub(crate) struct PathOnly {
    file: Shown,
    /// The open's, of which [`path_flags`] keeps four.
    flags: u32,
}
/// What a [`PathOnly`] shows.
enum Shown {
    File(Arc<dyn FileHandle>),
    /// The node of a file that is not opened, as an open of it has an effect,
    /// and its status then, of which what a call changes is asked again.
    Node(FileStat, Inode),
}
/// What keeps the mode, owner and time of a node that is not opened.
enum Inode {
    Device(crate::devices::Node),
    Slave(Arc<crate::pty::SlaveNode>),
}
impl PathOnly {
    fn of(file: Arc<dyn FileHandle>, flags: u32) -> Arc<dyn FileHandle> {
        if flags & O_PATH == 0 || file.flags() & O_PATH != 0 {
            return file;
        }
        let file = Shown::File(file);
        Arc::new(Self { file, flags })
    }
}
impl FileHandle for PathOnly {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        match &self.file {
            Shown::File(file) => file.as_any(),
            Shown::Node(..) => None,
        }
    }
    fn guest_path_hint(&self) -> Option<Vec<u8>> {
        match &self.file {
            Shown::File(file) => file.guest_path_hint(),
            Shown::Node(..) => None,
        }
    }
    fn dentry_path(&self) -> Option<(Vec<u8>, bool)> {
        match &self.file {
            Shown::File(file) => file.dentry_path(),
            Shown::Node(..) => None,
        }
    }
    fn mount_device(&self) -> Option<u64> {
        match &self.file {
            Shown::File(file) => file.mount_device(),
            Shown::Node(..) => None,
        }
    }
    fn mount_held(&self) -> Option<u64> {
        match &self.file {
            Shown::File(file) => file.mount_held(),
            Shown::Node(..) => None,
        }
    }
    fn mount_superblock(&self) -> Option<usize> {
        match &self.file {
            Shown::File(file) => file.mount_superblock(),
            Shown::Node(..) => None,
        }
    }
    fn mount_place(&self) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        match &self.file {
            Shown::File(file) => file.mount_place(),
            Shown::Node(..) => None,
        }
    }
    fn mount_flags(&self) -> Option<u32> {
        match &self.file {
            Shown::File(file) => file.mount_flags(),
            Shown::Node(..) => None,
        }
    }
    fn mount_superblock_read_only(&self) -> Option<bool> {
        match &self.file {
            Shown::File(file) => file.mount_superblock_read_only(),
            Shown::Node(..) => None,
        }
    }
    fn mount_writer(&self) -> Option<Result<Box<dyn std::any::Any + Send + Sync>, Errno>> {
        match &self.file {
            Shown::File(file) => file.mount_writer(),
            Shown::Node(..) => None,
        }
    }
    fn mount_statfs(&self) -> Option<(Option<paludarium_host::FsStats>, u64)> {
        match &self.file {
            Shown::File(file) => file.mount_statfs(),
            Shown::Node(..) => None,
        }
    }
    fn out_of_mount(&self) -> bool {
        match &self.file {
            Shown::File(file) => file.out_of_mount(),
            Shown::Node(..) => false,
        }
    }
    fn left_mount(&self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        match &self.file {
            Shown::File(file) => file.left_mount(),
            Shown::Node(..) => None,
        }
    }
    fn detached_name(&self) -> Option<(Vec<u8>, bool)> {
        match &self.file {
            Shown::File(file) => file.detached_name(),
            Shown::Node(..) => None,
        }
    }
    fn file_system(&self) -> Option<u64> {
        match &self.file {
            Shown::File(file) => file.file_system(),
            Shown::Node(..) => None,
        }
    }
    // Its inode is the file's, which a call that needs no open changes.
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        match &self.file {
            Shown::File(file) => file.set_mode(mode),
            Shown::Node(_, Inode::Device(node)) => node.set_mode(mode),
            Shown::Node(_, Inode::Slave(slave)) => {
                slave.change(Some(mode), None, None, None);
                Ok(())
            }
        }
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        match &self.file {
            Shown::File(file) => file.set_owner(uid, gid),
            Shown::Node(_, Inode::Device(node)) => node.set_owner(uid, gid),
            Shown::Node(_, Inode::Slave(slave)) => {
                slave.change(None, uid, gid, None);
                Ok(())
            }
        }
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        match &self.file {
            Shown::File(file) => file.set_times(atime, mtime),
            Shown::Node(_, Inode::Device(node)) => node.set_times(mtime),
            Shown::Node(_, Inode::Slave(slave)) => {
                slave.change(None, None, None, mtime);
                Ok(())
            }
        }
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        match &self.file {
            Shown::File(file) => file.with_xattrs(f),
            Shown::Node(_, Inode::Device(node)) => node.with_xattrs(f),
            Shown::Node(_, Inode::Slave(_)) => Err(Errno::EOPNOTSUPP),
        }
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::EBADF)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        let (opened, now) = match &self.file {
            Shown::File(file) => return file.stat(),
            Shown::Node(opened, Inode::Device(node)) => (opened, node.stat()),
            Shown::Node(opened, Inode::Slave(slave)) => (opened, slave.stat()),
        };
        Ok(FileStat {
            mode: now.mode,
            uid: now.uid,
            gid: now.gid,
            links: now.links,
            mtime_ns: now.mtime_ns,
            ..*opened
        })
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
    fn flags(&self) -> u32 {
        self.flags
    }
    fn set_flags(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::EBADF)
    }
}
/// The root of a detached copy of a removed file's mount, which
/// `open_tree(OPEN_TREE_CLONE)` gives: the file itself, which its link in
/// `/proc/self/fd` names `/ (deleted)` as the root of a mount in no tree,
/// and an open through that link names the same. No `linkat` names it
/// (`EXDEV`) and no `move_mount` attaches it, as on Linux, where the
/// unlinked root keeps the copy out of every tree.
pub(crate) struct DetachedRoot {
    file: Arc<dyn FileHandle>,
    /// What an open through its link opens again: the description the
    /// copy was made from.
    source: Arc<dyn FileHandle>,
    /// The copy's own `O_PATH` descriptor, which `linkat`, `move_mount`
    /// and another copy know by its type; an open through its link shows
    /// the file's own type instead.
    own: bool,
    /// The copy's mount, which a change of the one it was made from does not
    /// reach ([`FileHandle::mount_copy`]).
    mount: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// What counts the mount namespace Linux keeps the copy in, which goes
    /// with this descriptor.
    _counted: Option<Arc<crate::namespace_counts::Counted>>,
}
impl DetachedRoot {
    /// The copy of `source`, opened `O_PATH` as `file`. One of another such
    /// copy holds what that was made from, not that copy, which counts until
    /// its own descriptor is closed.
    pub(crate) fn copy(
        file: Arc<dyn FileHandle>,
        source: Arc<dyn FileHandle>,
        counted: Arc<crate::namespace_counts::Counted>,
    ) -> Arc<dyn FileHandle> {
        let mount = file.mount_copy();
        let copied = source.as_any().and_then(|v| v.downcast_ref::<Self>());
        let source = copied.map_or_else(|| Arc::clone(&source), |of| Arc::clone(&of.source));
        Arc::new(Self {
            file,
            source,
            own: true,
            mount,
            _counted: Some(counted),
        })
    }
    fn mount(&self) -> Option<&paludarium_vfs::HeldMount> {
        self.mount.as_ref()?.downcast_ref()
    }
    /// Whether `file` is such a copy's own descriptor.
    pub(crate) fn is(file: &dyn FileHandle) -> bool {
        file.as_any().is_some_and(|v| v.is::<Self>())
    }
}
impl FileHandle for DetachedRoot {
    fn write_lock(&self) -> Option<Arc<std::sync::Mutex<()>>> {
        self.file.write_lock()
    }
    fn position_lock(&self) -> Option<&std::sync::Mutex<()>> {
        self.file.position_lock()
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        self.file.readiness()
    }
    fn keyed_wakeups(&self) -> bool {
        self.file.keyed_wakeups()
    }
    fn wakes_heard(&self, events: u32) -> Option<u64> {
        self.file.wakes_heard(events)
    }
    fn wakes_by_key(&self) -> Option<paludarium_host::WakesByKey> {
        self.file.wakes_by_key()
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        if self.own {
            Some(self)
        } else {
            self.file.as_any()
        }
    }
    fn stdio_channel(&self) -> Option<u32> {
        self.file.stdio_channel()
    }
    fn guest_path_hint(&self) -> Option<Vec<u8>> {
        self.file.guest_path_hint()
    }
    fn dentry_path(&self) -> Option<(Vec<u8>, bool)> {
        self.file.dentry_path()
    }
    fn mount_device(&self) -> Option<u64> {
        self.file.mount_device()
    }
    fn mount_held(&self) -> Option<u64> {
        self.mount().map(paludarium_vfs::HeldMount::id)
    }
    fn mount_superblock(&self) -> Option<usize> {
        self.mount().map(paludarium_vfs::HeldMount::superblock)
    }
    fn mount_flags(&self) -> Option<u32> {
        self.mount().map(paludarium_vfs::HeldMount::flags)
    }
    fn mount_superblock_read_only(&self) -> Option<bool> {
        Some(self.mount()?.read_only().superblock)
    }
    fn mount_writer(&self) -> Option<Result<Box<dyn std::any::Any + Send + Sync>, Errno>> {
        self.mount().map(crate::page_cache::writer)
    }
    fn mount_statfs(&self) -> Option<(Option<paludarium_host::FsStats>, u64)> {
        self.mount().map(paludarium_vfs::HeldMount::statfs)
    }
    fn mount_copy(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(Arc::new(self.mount()?.copy()))
    }
    fn out_of_mount(&self) -> bool {
        true
    }
    fn left_mount(&self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        self.file.left_mount()
    }
    fn detached_name(&self) -> Option<(Vec<u8>, bool)> {
        self.file.detached_name()
    }
    fn notify_change(&self, mask: u32) {
        self.file.notify_change(mask);
    }
    fn empties(&self) -> bool {
        self.file.empties()
    }
    fn empty(&self) -> Result<(), Errno> {
        self.file.empty()
    }
    fn notify_event(&self, mask: u32) -> bool {
        self.file.notify_event(mask)
    }
    fn leasable(&self) -> bool {
        self.file.leasable()
    }
    fn kept_open_flags(&self) -> u32 {
        self.file.kept_open_flags()
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.file.read(buf)
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.file.write(buf)
    }
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        self.file.seek(offset, whence)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        self.file.stat()
    }
    fn truncate(&self, size: u64) -> Result<(), Errno> {
        self.file.truncate(size)
    }
    fn flock(&self, op: u32) -> Result<(), Errno> {
        self.file.flock(op)
    }
    fn flags(&self) -> u32 {
        self.file.flags()
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.file.set_flags(flags)
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.file.with_xattrs(f)
    }
    fn with_attributes(&self, f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        self.file.with_attributes(f)
    }
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        self.file.cached_pages(first, last)
    }
    fn dirty_page(&self, index: u64) -> bool {
        self.file.dirty_page(index)
    }
    fn shmem_pages(&self) -> bool {
        self.file.shmem_pages()
    }
    fn huge_placement(&self) -> bool {
        self.file.huge_placement()
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.file.set_mode(mode)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.file.set_owner(uid, gid)
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.file.set_times(atime, mtime)
    }
    fn file_system(&self) -> Option<u64> {
        self.file.file_system()
    }
    fn sync(&self) -> Result<(), Errno> {
        self.file.sync()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.file.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        self.file.write_at(offset, buf)
    }
    fn write_at_unappended(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        self.file.write_at_unappended(offset, buf)
    }
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.file.zero_range(offset, len)
    }
    fn write_back(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        self.file.write_back(offset, buf)
    }
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.file.allocate(offset, len)
    }
    fn charge(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.file.charge(offset, len)
    }
    fn uncharge(&self, offset: u64, len: u64) {
        self.file.uncharge(offset, len)
    }
    fn fault(&self, offset: u64, order: u8, advised: Option<bool>) -> Result<(), Errno> {
        self.file.fault(offset, order, advised)
    }
    fn reopens(&self) -> bool {
        self.source.reopens()
    }
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let file = match &self.mount {
            Some(mount) => self.source.reopen_on(flags, &**mount)?,
            None => self.source.reopen(flags)?,
        };
        Ok(Arc::new(Self {
            file: Arc::clone(&file),
            source: file,
            own: false,
            _counted: None,
            mount: self.mount.clone(),
        }))
    }
    fn reopen_on(
        &self,
        flags: u32,
        mount: &(dyn std::any::Any + Send + Sync),
    ) -> Result<Arc<dyn FileHandle>, Errno> {
        self.source.reopen_on(flags, mount)
    }
}
pub(crate) struct StandardFile {
    host: Arc<dyn paludarium_host::Host>,
    channel: u32,
    /// For edge-triggered epoll on standard input: how often it has become
    /// ready, and whether it was ready when last asked.
    rises: AtomicU64,
    was_ready: std::sync::atomic::AtomicBool,
    /// The status flags, as `F_SETFL` leaves them: the guest's own, which
    /// never reach the host's descriptor.
    flags: AtomicU32,
    /// Standard input's `O_ASYNC` registration, and whether a thread
    /// watches the host's input for it.
    registration: Mutex<Option<crate::fasync::Registration>>,
    watching: std::sync::atomic::AtomicBool,
    /// The guest was told `EAGAIN`, and may wait for `SIGIO` from now on. The
    /// watcher looks only now and then, and must not miss what comes next.
    refused: std::sync::atomic::AtomicBool,
    /// Whether the guest's terminal is given ([`crate::Kernel::with_terminal_size`]),
    /// which every standard stream then is.
    terminal: std::sync::atomic::AtomicBool,
    /// The type of the file behind the stream ([`StandardFile::kind`]),
    /// looked at once: what is behind a host's descriptor does not change.
    kind: std::sync::OnceLock<u32>,
    /// Whether the device behind it has a position ([`Self::positioned`]),
    /// which the host is asked for once, as it stays the same device.
    device_positioned: std::sync::OnceLock<bool>,
    /// Whether it is the host's `/dev/null`
    /// ([`paludarium_host::Host::stream_is_null`]). It is asked for once too:
    /// this stream is one descriptor of the host's, which the emulator puts
    /// nothing else under, and a guest's `dup2` puts another file under its
    /// own number instead.
    null: std::sync::OnceLock<bool>,
    /// Its `f_pos_lock`, which only a regular file or a directory takes
    /// ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
}
/// `O_DIRECT`.
pub(crate) const O_DIRECT: u32 = 0o40000;
/// `O_NOTIFICATION_PIPE`, which is `O_EXCL`.
const O_NOTIFICATION_PIPE: u32 = 0o200;
/// `O_NOATIME`.
pub(crate) const O_NOATIME: u32 = 0o1000000;
/// Whether an open file description has Linux's `FMODE_CAN_ODIRECT`,
/// which `O_DIRECT` needs at `open` (`do_dentry_open`, `EINVAL`) and at
/// `F_SETFL` (`setfl`): a regular file of a disk file system or tmpfs,
/// whose address space has `direct_IO` or whose open sets it
/// (`ext4_file_open`, `shmem_file_open`), opened by `path`. A memfd has
/// it only once opened again by a path, as `memfd_create` makes its file
/// with no open; `/proc`'s files and `/dev`'s own, mqueue's queues, a
/// pidfd and every file that is not regular have none.
pub(crate) fn direct_io(file: &dyn FileHandle, path: &[u8], opened: bool) -> bool {
    if file
        .as_any()
        .is_some_and(|any| any.is::<crate::memfd::Memfd>())
    {
        return opened;
    }
    opened
        && !path.is_empty()
        && !generated(path)
        && !crate::mqueue::is_queue(file)
        && file
            .stat()
            .is_ok_and(|stat| stat.mode & 0o170000 == 0o100000)
}
/// The flags `F_SETFL` changes (Linux's `SETFL_MASK` but `O_ASYNC`, which
/// only a file with `fasync` keeps): `O_APPEND`, `O_NONBLOCK`, `O_DIRECT`
/// and `O_NOATIME`.
const SETFL_FLAGS: u32 = 0o2000 | 0o4000 | 0o40000 | 0o1000000;
/// A file's flags after `F_SETFL` asks for `asked`, as Linux's `setfl`
/// keeps them: only [`SETFL_FLAGS`] change, and the access mode and every
/// other flag stay what they were. `O_ASYNC` is not among them: a file with
/// `fasync` keeps it itself ([`crate::fasync::set_flags`]).
pub(crate) fn setfl(before: u32, asked: u32) -> u32 {
    (before & !SETFL_FLAGS) | (asked & SETFL_FLAGS)
}
/// Keeps in `status`, the word a file has its flags in, what `F_SETFL` asks
/// for ([`setfl`]), with `O_ASYNC`, which [`crate::fasync::set_flags`] has
/// taken out for a file without `fasync`.
pub(crate) fn keep_setfl(status: &AtomicU32, asked: u32) {
    const O_ASYNC: u32 = crate::fasync::O_ASYNC;
    let before = status.load(Ordering::SeqCst) & !O_ASYNC;
    status.store(setfl(before, asked) | asked & O_ASYNC, Ordering::SeqCst);
}
/// The flags of a file whose other flags are fixed: those `F_SETFL` last
/// set, and those of its open that stay, as Linux's `f_flags` keeps them.
/// [`StatusFlags::of`] puts them over the fixed ones.
#[derive(Default)]
pub(crate) struct StatusFlags {
    set: AtomicU32,
    kept: u32,
}
impl StatusFlags {
    /// `O_DIRECTORY`, `O_NOFOLLOW` and `O_SYNC` with its `O_DSYNC`.
    const KEPT: u32 = 0o200000 | 0o400000 | 0o4010000;
    /// The flags an open with `flags` left, as Linux keeps them in
    /// `f_flags` from the open.
    pub(crate) fn opened(flags: u32) -> Self {
        Self {
            set: AtomicU32::new(flags & SETFL_FLAGS),
            kept: flags & Self::KEPT,
        }
    }
    /// The file's flags, `fixed` with what its open kept and `F_SETFL` set.
    pub(crate) fn of(&self, fixed: u32) -> u32 {
        setfl(fixed | self.kept, self.set.load(Ordering::SeqCst))
    }
    /// `F_SETFL` asks for `asked`, of which [`SETFL_FLAGS`] are kept.
    pub(crate) fn set(&self, asked: u32) {
        self.set.store(asked & SETFL_FLAGS, Ordering::SeqCst);
    }
}
/// What `F_GETFL` gives for `d`, as Linux keeps a file's `f_flags`: the open
/// flags less `O_CLOEXEC` (`build_open_flags`) and `O_CREAT`, `O_EXCL`,
/// `O_NOCTTY` and `O_TRUNC` (`do_dentry_open`), and `O_LARGEFILE` for a
/// description opened by a path ([`Descriptor`]'s `opened`) or a memfd,
/// which x86-64's `force_o_largefile` adds; an `O_PATH` file keeps only
/// `O_DIRECTORY`, `O_NOFOLLOW`, `O_EMPTYPATH` and `O_PATH`. Pipes, sockets, the kernel's
/// own files and the host's standard streams, made with no open by path,
/// have no `O_LARGEFILE`.
fn status_flags(d: &Descriptor) -> u32 {
    status_flags_of(&*d.file, d.opened)
}
/// [`status_flags`] of `file`, whose description was `opened` so.
fn status_flags_of(file: &dyn FileHandle, opened: Option<u32>) -> u32 {
    const O_LARGEFILE: u32 = 0o100000;
    const O_DIRECTORY: u32 = 0o200000;
    const O_NOFOLLOW: u32 = 0o400000;
    const O_CLOEXEC: u32 = 0o2000000;
    const OPEN_ONLY: u32 = 0o100 | 0o200 | 0o400 | 0o1000 | O_CLOEXEC;
    let flags = file.flags() | opened.unwrap_or(0);
    if flags & O_PATH != 0 && opened.is_some_and(|o| o & OPEN_TREE != 0) {
        return O_PATH;
    }
    if flags & O_PATH != 0 {
        return flags & (O_DIRECTORY | O_NOFOLLOW | O_PATH | O_EMPTYPATH);
    }
    let any = file.as_any();
    let shown = opened.is_some() || any.is_some_and(|v| v.is::<crate::memfd::Memfd>());
    // A pidfd keeps `PIDFD_THREAD`, which is `O_EXCL`, and `PIDFD_AUTOKILL`,
    // which is `O_TRUNC`: `pidfs_alloc_file` sets them again after
    // `do_dentry_open` drops the flags of the open.
    // One opened by `open_by_handle_at` keeps `O_CLOEXEC` too, as
    // `pidfs_export_open` hands the flags to `dentry_open` as they are.
    let open_only = if any.is_some_and(|v| v.is::<crate::processes::PidFd>()) {
        OPEN_ONLY & !(0o200 | 0o1000 | O_CLOEXEC)
    } else {
        OPEN_ONLY
    };
    let open_only = open_only & !file.kept_open_flags();
    flags & !open_only | if shown { O_LARGEFILE } else { 0 }
}
/// How often a thread looks at a host's standard stream for `O_ASYNC`.
const STREAM_WATCH: std::time::Duration = std::time::Duration::from_millis(10);
impl StandardFile {
    fn new(host: &Arc<dyn paludarium_host::Host>, channel: u32) -> Self {
        Self {
            host: Arc::clone(host),
            channel,
            rises: AtomicU64::new(0),
            was_ready: std::sync::atomic::AtomicBool::new(false),
            flags: AtomicU32::new(u32::from(channel != 0)),
            registration: Mutex::new(None),
            watching: std::sync::atomic::AtomicBool::new(false),
            refused: std::sync::atomic::AtomicBool::new(false),
            terminal: std::sync::atomic::AtomicBool::new(false),
            kind: std::sync::OnceLock::new(),
            device_positioned: std::sync::OnceLock::new(),
            null: std::sync::OnceLock::new(),
            position_lock: Mutex::default(),
        }
    }
    /// The host's stream this is.
    fn stream(&self) -> paludarium_host::StreamId {
        match self.channel {
            0 => paludarium_host::StreamId::Stdin,
            1 => paludarium_host::StreamId::Stdout,
            _ => paludarium_host::StreamId::Stderr,
        }
    }
    /// Marks the stream as the guest's terminal, as every standard stream is
    /// when the guest is given one.
    pub(crate) fn make_terminal(&self) {
        self.terminal.store(true, Ordering::SeqCst);
    }
    /// Whether the stream is a terminal: the guest's, or the host's own.
    fn is_terminal(&self) -> bool {
        self.terminal.load(Ordering::SeqCst)
            || matches!(self.host.terminal_info(self.stream()), Ok(Some(_)))
    }
    /// The type bits (`S_IFMT`) of what is behind the stream, as Linux shows
    /// the file a redirect opened: what the host finds, else a terminal's
    /// character device, else a pipe (where the host cannot tell, as
    /// WebAssembly's streams are).
    /// A given terminal is looked at first, as [`StandardFile::make_terminal`]
    /// may come after the host's answer was kept.
    fn kind(&self) -> u32 {
        if self.terminal.load(Ordering::SeqCst) {
            return 0o020_000;
        }
        *self
            .kind
            .get_or_init(|| match self.host.stream_stat(self.stream()) {
                Some(stat) => stat.mode & 0o170_000,
                None if self.is_terminal() => 0o020_000,
                None => 0o010_000,
            })
    }
    /// Whether the stream has a position: a regular file or a directory
    /// behind it, or a device other than a terminal (`/dev/null`'s, which
    /// Linux's `null_lseek` keeps at 0).
    fn positioned(&self) -> bool {
        match self.kind() {
            0o100_000 | 0o040_000 => true,
            0o020_000 if self.terminal.load(Ordering::SeqCst) => false,
            0o020_000 => *self.device_positioned.get_or_init(|| !self.is_terminal()),
            _ => false,
        }
    }
    /// Whether the host's standard input has something for a read: bytes,
    /// or its end; where the host cannot tell, always.
    fn stdin_ready(&self) -> bool {
        self.host.stdin_state() != Some(paludarium_host::StdinState::Waiting)
    }
    /// Whether this stream is ready for what its `O_ASYNC` signals: input
    /// to read, or output with room; where the host cannot tell, always.
    fn ready(&self) -> bool {
        if self.channel == 0 {
            self.stdin_ready()
        } else {
            self.host.output_writable(self.channel) != Some(false)
        }
    }
    /// Whether a write of output with `O_NONBLOCK` is `EAGAIN`: the host
    /// has no room for it now. One with some room goes whole, waiting on
    /// the host for the rest, where Linux writes what fits: only the host's
    /// descriptor's own `O_NONBLOCK` could stop it short, and that flag is
    /// shared with the host's other processes.
    pub(crate) fn would_block(&self) -> bool {
        let full = self.channel != 0
            && self.flags() & crate::events::NONBLOCK != 0
            && self.host.output_writable(self.channel) == Some(false);
        if full {
            self.refused.store(true, Ordering::SeqCst);
        }
        full
    }
    /// Whether the host's stream behind this one is a pipe, socket or
    /// terminal, which signals with `O_ASYNC`.
    pub(crate) fn signals(&self) -> bool {
        if self.channel == 0 {
            self.host.stdin_signals()
        } else {
            self.host.output_signals(self.channel)
        }
    }
    /// `F_SETFL` turning `O_ASYNC` on, with its registration, or off. The
    /// host's streams change outside the emulator, so a thread looks at the
    /// stream every [`STREAM_WATCH`] while `O_ASYNC` is on, and sends `SIGIO`
    /// each time it becomes ready ([`StandardFile::ready`]) after it was
    /// not, or after the guest was told `EAGAIN`: `POLL_IN` for input that
    /// comes, as Linux's pipe and terminal do, and `POLL_OUT` for output that
    /// has room again. A host without
    /// threads (WebAssembly) sends none.
    pub(crate) fn set_async(
        &self,
        file: &Arc<dyn FileHandle>,
        registration: Option<crate::fasync::Registration>,
    ) {
        let mut kept = self
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *kept = registration;
        if kept.is_none() || self.watching.swap(true, Ordering::SeqCst) {
            return;
        }
        let file = Arc::downgrade(file);
        // Taken now, so that a change before the thread first looks still
        // counts.
        self.refused.store(false, Ordering::SeqCst);
        let mut was = self.ready();
        let reason = if self.channel == 0 {
            crate::fasync::Reason::In
        } else {
            crate::fasync::Reason::Out
        };
        let started = self.host.spawn_thread(Box::new(move || {
            loop {
                std::thread::sleep(STREAM_WATCH);
                let Some(file) = file.upgrade() else { return };
                let Some(stream) = standard(&file) else {
                    return;
                };
                let to = {
                    let kept = stream
                        .registration
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let Some(to) = kept.clone() else {
                        stream.watching.store(false, Ordering::SeqCst);
                        return;
                    };
                    to
                };
                // Read in this order: a refusal after it counts next time.
                let refused = stream.refused.swap(false, Ordering::SeqCst);
                let ready = stream.ready();
                if ready
                    && (!was || refused)
                    && let Some(processes) = to.processes.upgrade()
                {
                    let owner = processes.file_owner(&file);
                    processes.send_io(&owner, to.fd, reason);
                }
                was = ready;
            }
        }));
        if started.is_err() {
            self.watching.store(false, Ordering::SeqCst);
        }
    }
}
/// The host's standard stream behind `file`, if it is one.
pub(crate) fn standard(file: &Arc<dyn FileHandle>) -> Option<&StandardFile> {
    file.as_any()?.downcast_ref::<StandardFile>()
}
impl FileHandle for StandardFile {
    fn reopens(&self) -> bool {
        true
    }
    /// The same stream as a new open file description: its own status
    /// flags, from this open's `O_NONBLOCK`, and no `O_ASYNC` yet.
    /// Only the access the stream has opens it (`ENXIO`).
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        const ENXIO: Errno = Errno(6);
        if flags & 3 != u32::from(self.channel != 0) {
            return Err(ENXIO);
        }
        let file = Self::new(&self.host, self.channel);
        file.flags.store(
            u32::from(self.channel != 0) | flags & crate::events::NONBLOCK,
            Ordering::SeqCst,
        );
        Ok(Arc::new(file))
    }
    fn stdio_channel(&self) -> Option<u32> {
        Some(self.channel)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// A regular file, a directory or a device such as `/dev/null` behind the
    /// stream has no poll. Standard input is readable with bytes to read, and
    /// at its end readable and hung up, as a terminal whose other side is
    /// gone, or as a pipe only hung up (`pipe_poll`); where the host cannot
    /// tell, always readable. The output streams are writable unless the host
    /// says that they are full. A host stream has no generation of its own, so
    /// the input's counts each time it becomes ready, and an edge-triggered
    /// interest sees that.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        use paludarium_host::StdinState;
        if self.positioned() {
            return Err(Errno::EPERM);
        }
        if self.channel != 0 {
            let full = self.host.output_writable(self.channel) == Some(false);
            return Ok((if full { 0 } else { crate::events::ROOM }, 0, 0));
        }
        let mask = match self.host.stdin_state() {
            Some(StdinState::Waiting) => 0,
            Some(StdinState::Ended) if self.kind() == 0o010_000 => 0x10,
            Some(StdinState::Ended | StdinState::Last) => crate::events::INPUT | 0x10,
            Some(StdinState::Readable) | None => crate::events::INPUT,
        };
        let ready = mask != 0;
        if ready && !self.was_ready.swap(true, Ordering::SeqCst) {
            self.rises.fetch_add(1, Ordering::SeqCst);
        } else if !ready {
            self.was_ready.store(false, Ordering::SeqCst);
        }
        Ok((mask, self.rises.load(Ordering::SeqCst), 0))
    }
    /// A read finding nothing yet is `EAGAIN` rather than a wait on the
    /// host: with `O_NONBLOCK` that is the answer, and without it the
    /// caller ([`wait_for_read`]) waits in the kernel, where a signal ends
    /// the wait (`EINTR`, or a restart with `SA_RESTART`) as on Linux. A
    /// host that cannot tell whether input waits reads at once, waiting on
    /// the host as before. An empty read reads nothing at once, as Linux's
    /// `pipe_read`.
    fn read(&self, b: &mut [u8]) -> Result<usize, Errno> {
        if self.channel == 0 {
            if !b.is_empty() && !self.positioned() && !self.stdin_ready() {
                self.refused.store(true, Ordering::SeqCst);
                return Err(Errno::EAGAIN);
            }
            self.host.read_stdin(b)
        } else {
            Err(Errno::EBADF)
        }
    }
    fn write(&self, b: &[u8]) -> Result<usize, Errno> {
        if !b.is_empty() && self.would_block() {
            return Err(Errno::EAGAIN);
        }
        match self.channel {
            1 => self.host.write_stdout(b),
            2 => self.host.write_stderr(b),
            _ => Err(Errno::EBADF),
        }
    }
    /// The host's descriptor's position, which its reads and writes use, as
    /// the guest's descriptor is the host's file on Linux; a pipe, a socket
    /// and a terminal have none (`ESPIPE`).
    fn seek(&self, o: i64, w: u32) -> Result<u64, Errno> {
        if !self.positioned() {
            return Err(Errno::ESPIPE);
        }
        // `/dev/null` stays at 0 wherever it is sought to.
        const SEEK_MAX: u32 = 4;
        let null = || self.host.stream_is_null(self.stream());
        if *self.null.get_or_init(null) {
            return if w <= SEEK_MAX {
                Ok(0)
            } else {
                Err(Errno::EINVAL)
            };
        }
        self.host.stream_seek(self.stream(), o, w)
    }
    fn refuses_past_end(&self) -> bool {
        self.host.streams_refuse_past_end()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.channel != 0 || !self.positioned() {
            return Err(Errno::ENODEV);
        }
        self.host.stream_read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if self.channel == 0 || !self.positioned() {
            return Err(Errno::ENODEV);
        }
        self.host.stream_write_at(self.channel, offset, buf)
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        matches!(self.kind(), 0o100_000 | 0o040_000).then_some(&self.position_lock)
    }
    /// What the host finds behind the stream, with the stream's own inode
    /// number, as the file is not in the guest's file systems; a terminal
    /// the guest was given, or one the host cannot look at, is a terminal's
    /// character device, and anything else it cannot tell is a pipe.
    fn stat(&self) -> Result<FileStat, Errno> {
        let kind = self.kind();
        if kind != 0o010_000
            && !self.terminal.load(Ordering::SeqCst)
            && let Some(stat) = self.host.stream_stat(self.stream())
            && stat.mode & 0o170_000 == kind
        {
            return Ok(FileStat {
                inode: self.channel as u64,
                ..stat
            });
        }
        Ok(FileStat {
            inode: self.channel as u64,
            size: 0,
            mode: if kind == 0o020_000 {
                0o020_620
            } else {
                0o010_666
            },
            uid: 0,
            gid: 0,
            links: 1,
            mtime_ns: 0,
            rdev: 0,
            blocks: None,
            attributes: 0,
        })
    }
    fn truncate(&self, _n: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _o: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::SeqCst)
    }
    /// `F_SETFL`, as Linux's `setfl`: the access mode stays, and `O_ASYNC`
    /// only with [`StandardFile::signals`].
    fn set_flags(&self, f: u32) -> Result<(), Errno> {
        let kept = if self.signals() {
            SETFL_FLAGS | crate::fasync::O_ASYNC
        } else {
            SETFL_FLAGS
        };
        let access = u32::from(self.channel != 0);
        self.flags.store(access | (f & kept), Ordering::SeqCst);
        Ok(())
    }
}
#[cfg(test)]
mod files_tests {
    use super::*;
    /// Each path's kind, and each method the set the checks it replaced
    /// spelled out: `generated()` was `devices::entry` or below `/proc`,
    /// and the rest added `/proc`, `/dev` and the other names in `/dev`
    /// but `/dev/shm`.
    #[test]
    fn generated_kinds_keep_the_sets_their_checks_had() {
        use Generated::*;
        let cases: &[(&[u8], Generated)] = &[
            (b"/proc", ProcRoot),
            (b"/proc/", Proc),
            (b"/proc/self", Proc),
            (b"/proc/sys/kernel/ostype", Proc),
            (b"/procx", Outside),
            (b"/dev", DevRoot),
            (b"/dev/", DevRoot),
            (b"/dev/null", Dev),
            (b"/dev/pts", Dev),
            (b"/dev/pts/", Dev),
            (b"/dev/pts/0", Dev),
            (b"/dev/pts/ptmx", Dev),
            (b"/dev/mqueue", Dev),
            (b"/dev/fd", Dev),
            (b"/dev/made-by-root", DevOther),
            (b"/dev/pts/0/x", DevOther),
            (b"/dev/shm", Shm),
            (b"/dev/shm/", Shm),
            (b"/dev/shm/x", Shm),
            (b"/dev/shmx", DevOther),
            (b"/devx", Outside),
            (b"/", Outside),
            (b"/tmp/proc", Outside),
            (b"", Outside),
        ];
        for &(path, kind) in cases {
            let name = String::from_utf8_lossy(path);
            assert_eq!(Generated::of(path), kind, "{name}");
            let old = crate::devices::entry(path).is_some() || path.starts_with(b"/proc/");
            assert_eq!(kind.made(), old, "made {name}");
            assert_eq!(kind.kernels(), old || path == b"/proc", "kernels {name}");
            let mounted = old
                || path == b"/proc"
                || path == b"/dev"
                || path.starts_with(b"/dev/") && !in_shm(path);
            assert_eq!(kind.mounted(), mounted, "mounted {name}");
            let in_proc = path == b"/proc" || path.starts_with(b"/proc/");
            assert_eq!(kind.in_proc(), in_proc, "in_proc {name}");
            assert_eq!(
                kind.root(),
                path == b"/proc" || path == b"/dev" || path == b"/dev/"
            );
        }
    }
    fn entries(names: &[&str]) -> Vec<paludarium_host::DirectoryEntry> {
        names
            .iter()
            .map(|n| paludarium_host::DirectoryEntry {
                name: n.as_bytes().to_vec(),
                inode: 1,
                kind: 8,
            })
            .collect()
    }
    #[test]
    fn listing_past_its_end_passes_nothing_added_later() {
        let mut listed = Listed::default();
        listed.seek(100, &entries(&["a", "b"]));
        assert_eq!(listed.order.len(), 2);
        // The position did not move, so what comes now was not passed.
        listed.seek(100, &entries(&["a", "b", "c"]));
        assert!(!listed.names.contains(b"c".as_slice()));
        listed.returned(&[&b"c".to_vec()]);
        assert_eq!(listed.position, 101);
        // Not a size to allocate.
        let mut far = Listed::default();
        far.seek(usize::MAX, &entries(&["a"]));
        assert_eq!(far.order.len(), 1);
    }
    #[test]
    fn listing_back_forgets_what_came_after() {
        let mut listed = Listed::default();
        let all = entries(&["a", "b", "c"]);
        listed.returned(&[&b"a".to_vec(), &b"b".to_vec()]);
        listed.seek(1, &all);
        assert_eq!(listed.order, [b"a".to_vec()]);
        assert!(!listed.names.contains(b"b".as_slice()));
        listed.seek(0, &all);
        assert!(listed.names.is_empty());
        // Ahead on a new description passes as many of the listing.
        listed.seek(2, &all);
        assert_eq!(listed.order, [b"a".to_vec(), b"b".to_vec()]);
    }
    fn d(fs: &MemFs, p: &[u8]) -> Descriptor {
        Descriptor {
            shown: None,
            proc_view: None,
            keeps: None,
            told: None,
            opener: None,
            mount_namespace: None,
            file: fs.open(p, 66, 0o600).unwrap(),
            path: p.to_vec(),
            cloexec: false,
            opened: Some(0),
            listed: Arc::default(),
            landlock: crate::landlock::FS,
        }
    }
    #[test]
    fn fd_allocate() {
        let fs = MemFs::new();
        let mut f = Files::default();
        assert_eq!(f.allocate(d(&fs, b"/a"), 3, 1024), Ok(3));
        assert_eq!(f.allocate(d(&fs, b"/b"), 3, 1024), Ok(4));
    }
    #[test]
    fn fd_limit() {
        let fs = MemFs::new();
        let mut f = Files::default();
        assert_eq!(f.allocate(d(&fs, b"/a"), 3, 5), Ok(3));
        assert_eq!(f.allocate(d(&fs, b"/b"), 3, 5), Ok(4));
        assert_eq!(f.allocate(d(&fs, b"/c"), 3, 5), Err(Errno::EMFILE));
        assert_eq!(f.reserve(0), Err(Errno::EMFILE));
        // A reserved number is not free again until it is unreserved.
        assert_eq!(f.reserve(2), Ok(0));
        assert_eq!(f.reserve(1), Err(Errno::EMFILE));
        assert_eq!(f.reserve(2), Ok(1));
        f.unreserve(0);
        assert_eq!(f.reserve(1), Ok(0));
    }
    #[test]
    fn a_table_grows_as_far_as_nr_open_lets_it() {
        // A power of two past what is wanted, cut back to a multiple of 64
        // at `nr_open`, and never past 2^27 numbers.
        assert_eq!(Slots::holding(65, 1 << 20), Ok(128));
        assert_eq!(Slots::holding(1025, 1 << 20), Ok(2048));
        assert_eq!(Slots::holding(1025, 1100), Ok(1088));
        assert_eq!(Slots::holding(1100, 1100), Err(Errno::EMFILE));
        assert_eq!(Slots::holding(1 << 27, u32::MAX), Ok(1 << 27));
        assert_eq!(Slots::holding((1 << 27) + 1, u32::MAX), Err(Errno::EMFILE));
        let fs = MemFs::new();
        let mut f = Files::default();
        f.nr_open.store(100, Ordering::SeqCst);
        // The first 64 numbers are always there; past them, a number at or
        // past `nr_open` is `EMFILE`, below it the table grows (to 64 here,
        // `nr_open` cut back, which does not hold 64: `EMFILE` too).
        assert_eq!(f.allocate(d(&fs, b"/a"), 63, 1024), Ok(63));
        assert_eq!(f.allocate(d(&fs, b"/b"), 64, 1024), Err(Errno::EMFILE));
        assert_eq!(f.room_for(100), Err(Errno::EMFILE));
        f.nr_open.store(1 << 20, Ordering::SeqCst);
        assert_eq!(f.allocate(d(&fs, b"/b"), 200, 1024), Ok(200));
        // Grown, the table keeps its room though `nr_open` drops.
        f.nr_open.store(64, Ordering::SeqCst);
        assert_eq!(f.allocate(d(&fs, b"/c"), 250, 1024), Ok(250));
        assert_eq!(f.room_for(255), Ok(()));
        assert_eq!(f.room_for(256), Err(Errno::EMFILE));
        // A copy needs room for its highest number, 250, in steps of 64:
        // 256, which a table of 64 at most cannot have.
        assert!(f.for_clone(false, false).is_err());
        assert!(f.for_clone(true, false).is_ok());
        f.nr_open.store(256, Ordering::SeqCst);
        let copy = f.for_clone(false, false).unwrap();
        assert_eq!(copy.room_for(255), Ok(()));
        assert_eq!(copy.room_for(256), Err(Errno::EMFILE));
        // `close_range`'s copy needs none for the numbers it closes.
        f.nr_open.store(64, Ordering::SeqCst);
        let shared = f.for_clone(true, true).unwrap();
        let copies = |numbers, except, cloexec_only| {
            let range = CloseRange {
                numbers,
                except,
                cloexec_only,
            };
            shared.unshared(true, Some(&range)).is_ok()
        };
        assert!(copies(100..=300, false, false));
        assert!(!copies(201..=300, false, false));
        assert!(!copies(240..=249, false, false));
        // Nor for those outside the range it keeps, unless they stay for not
        // being close-on-exec.
        assert!(copies(0..=99, true, false));
        assert!(!copies(0..=200, true, false));
        assert!(!copies(0..=99, true, true));
        for n in [200, 250] {
            f.fds.lock().unwrap().get_mut(&n).unwrap().cloexec = true;
        }
        assert!(copies(0..=99, true, true));
    }
    #[test]
    fn a_table_keeps_its_number_where_it_stays_the_same_table() {
        let mut f = Files::default();
        // A CLONE_FILES task shares the table; a fork's child has its own.
        let mut shared = f.for_clone(true, true).unwrap();
        assert_eq!(shared.table(), f.table());
        let forked = f.for_clone(false, false).unwrap();
        assert_ne!(forked.table(), f.table());
        // Unsharing a shared table copies it; one used by no other task stays.
        let copy = f.unshared(true, None).unwrap();
        assert_ne!(copy.table(), f.table());
        let lone = forked.unshared(true, None).unwrap();
        assert_eq!(lone.table(), forked.table());
        assert_eq!(forked.for_exec().unwrap().table(), forked.table());
        // Only the last task to let go gets the table's number, for its locks.
        let table = f.table();
        assert_eq!(f.release_descriptors().0, None);
        assert_ne!(f.table(), table);
        assert_eq!(shared.release_descriptors().0, Some(table));
    }
    /// A task that ends and an exec close the highest descriptor first.
    #[test]
    fn descriptors_closed_together_go_from_the_highest_down() {
        let fs = MemFs::new();
        let mut f = Files::default();
        for (fd, path, cloexec) in [
            (4, b"/a", true),
            (9, b"/b", false),
            (2, b"/c", true),
            (7, b"/d", true),
            (3, b"/e", false),
        ] {
            f.fill(
                fd,
                Descriptor {
                    cloexec,
                    ..d(&fs, path)
                },
            );
        }
        let paths = |of: Vec<Descriptor>| of.into_iter().map(|d| d.path).collect::<Vec<_>>();
        assert_eq!(paths(f.take_close_on_exec()), [b"/d", b"/a", b"/c"]);
        assert_eq!(paths(f.release_descriptors().1), [b"/b", b"/e"]);
    }
    #[test]
    fn exec_takes_the_close_on_exec_descriptors_of_a_table_of_its_own() {
        let fs = MemFs::new();
        let f = Files::default();
        f.fill(0, d(&fs, b"/kept"));
        f.fill(
            1,
            Descriptor {
                cloexec: true,
                ..d(&fs, b"/closed")
            },
        );
        // Shared with another task, the table keeps them open there.
        let shared = f.for_clone(true, true).unwrap();
        assert!(f.take_close_on_exec().is_empty());
        drop(shared);
        let closed = f.take_close_on_exec();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].path, b"/closed");
        assert!(f.descriptor(1).is_err());
        assert_eq!(f.descriptor(0).unwrap().path, b"/kept");
    }
    #[test]
    fn fd_reservation() {
        let fs = MemFs::new();
        let mut f = Files::default();
        // An open's number is taken but not seen until the file is there.
        assert_eq!(f.reserve(1024), Ok(0));
        assert_eq!(f.allocate(d(&fs, b"/a"), 0, 1024), Ok(1));
        assert_eq!(f.reserve(2), Err(Errno::EMFILE));
        assert!(f.descriptor(0).is_err());
        assert_eq!(f.replace(0, d(&fs, b"/b")).err(), Some(EBUSY));
        f.fill(0, d(&fs, b"/c"));
        assert_eq!(f.descriptor(0).unwrap().path, b"/c");
        // What was there is handed back to be closed.
        assert_eq!(f.replace(0, d(&fs, b"/b")).unwrap().unwrap().path, b"/c");
        // A failed open gives its number back.
        assert_eq!(f.reserve(1024), Ok(2));
        f.unreserve(2);
        assert_eq!(f.allocate(d(&fs, b"/d"), 0, 1024), Ok(2));
        // A process of its own starts with no reservations.
        assert_eq!(f.reserve(1024), Ok(3));
        assert_eq!(
            f.for_clone(false, false)
                .unwrap()
                .allocate(d(&fs, b"/e"), 0, 1024),
            Ok(3)
        );
    }
    #[test]
    fn fd_minimum() {
        let fs = MemFs::new();
        assert_eq!(Files::default().allocate(d(&fs, b"/a"), 20, 1024), Ok(20));
    }
    #[test]
    fn fd_bad() {
        assert!(matches!(
            Files::default().descriptor(100),
            Err(Errno::EBADF)
        ));
    }
    #[test]
    fn fd_relative() {
        assert_eq!(
            Files::default().path((-100i32) as u64, b"a".to_vec()),
            Ok(Route::from_root("/a"))
        );
    }
    #[test]
    fn fd_absolute_ignores_bad_dir() {
        assert_eq!(
            Files::default().path(999, b"/a".to_vec()),
            Ok(Route::from_root("/a"))
        );
    }
    #[test]
    fn fd_empty() {
        assert_eq!(
            Files::default().path((-100i32) as u64, vec![]),
            Err(Errno::ENOENT)
        );
    }
    #[test]
    fn fd_directory_type() {
        let fs = MemFs::new();
        let mut f = Files::default();
        f.allocate(d(&fs, b"/a"), 3, 1024).unwrap();
        assert_eq!(f.path(3, b"b".to_vec()), Err(Errno::ENOTDIR));
    }
    #[test]
    fn fd_shared_offset() {
        let fs = MemFs::new();
        let x = d(&fs, b"/a");
        x.file.write(b"abc").unwrap();
        let y = x.clone();
        y.file.seek(0, 0).unwrap();
        let mut b = [0];
        x.file.read(&mut b).unwrap();
        assert_eq!(y.file.seek(0, 1), Ok(1));
    }
}

/// The flags of an open, as Linux's `build_open_how` takes them: `O_PATH`
/// beats all but `O_DIRECTORY`, `O_NOFOLLOW` and `O_CLOEXEC`, the access
/// mode too. (`openat2` refuses the others, `EINVAL`, before it comes here.)
fn path_flags(flags: u32) -> u32 {
    const O_DIRECTORY: u32 = 0o200000;
    const O_NOFOLLOW: u32 = 0o400000;
    const O_CLOEXEC: u32 = 0o2000000;
    if flags & O_PATH == 0 {
        return flags;
    }
    flags & (O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC)
}
/// `O_EMPTYPATH`, which takes an empty path for the file `openat`'s
/// descriptor holds itself (Linux's 31cf44efa6df, after 7.0).
const O_EMPTYPATH: u32 = 1 << 26;
/// `OPENAT2_REGULAR`, a flag of `openat2` alone (8b82cacad92e): it is in the
/// upper half, which the `int` of the others cannot have. [`open_how`] gives
/// it among the `RESOLVE_*` flags, none of which has its bit.
const OPENAT2_REGULAR: u64 = 1 << 32;
const EFTYPE: Errno = Errno(134);
/// The flags of an open by path that stay in its `f_flags` and that only its
/// path's walk reads, so that the open file may not have kept them.
const OPEN_SHOWN: u32 = O_EMPTYPATH | 0o400000; // O_NOFOLLOW
/// In [`Descriptor`]'s `opened`, an `O_PATH` description `open_tree` made,
/// as Linux's `dentry_open(O_PATH)` makes one, which keeps no flag of an
/// open: its status flags are `O_PATH` alone ([`status_flags`]). No open
/// flag has this bit.
const OPEN_TREE: u32 = 1 << 31;
/// `open_tree`'s `O_PATH` descriptor, closed on `execve` with `cloexec`, of
/// the file at `raw` from `dir`, its last link followed unless `nofollow`,
/// or with an empty path of the file of `dir` itself or of the working
/// directory ([`open_empty`]), however the file is reached: a memfd, a pipe,
/// a socket or a removed file through its link in `/proc` too.
pub(crate) fn open_tree_path(
    c: &mut Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    nofollow: bool,
    cloexec: u64,
) -> Result<u64, Errno> {
    let how = if raw.is_empty() {
        O_EMPTYPATH
    } else if nofollow {
        0o400000 // O_NOFOLLOW
    } else {
        0
    };
    let flags = u64::from(O_PATH | how) | cloexec;
    let (fd, mut opened) = open_with(c, dir, raw, flags, 0, 0, true)?;
    opened.opened = Some(OPEN_TREE);
    let fd = fd.ok_or(Errno::EBADF)?;
    c.files.fill(fd, opened);
    Ok(u64::from(fd))
}
/// [`open_tree_path`] for `OPEN_TREE_CLONE` of a removed file or
/// directory, the descriptor `d` it ends at: the root of a detached copy of
/// its mount ([`DetachedRoot`]), which `counted` counts while it lasts.
pub(crate) fn open_tree_copy(
    c: &mut Context<'_>,
    (dir, raw): (u64, Vec<u8>),
    nofollow: bool,
    cloexec: u64,
    d: &Descriptor,
    counted: Arc<crate::namespace_counts::Counted>,
) -> Result<u64, Errno> {
    let how = if raw.is_empty() {
        O_EMPTYPATH
    } else if nofollow {
        0o400000 // O_NOFOLLOW
    } else {
        0
    };
    let flags = u64::from(O_PATH | how) | cloexec;
    let (fd, mut opened) = open_with(c, dir, raw, flags, 0, 0, true)?;
    opened.opened = Some(OPEN_TREE);
    opened.file = DetachedRoot::copy(opened.file, Arc::clone(&d.file), counted);
    let fd = fd.ok_or(Errno::EBADF)?;
    c.files.fill(fd, opened);
    Ok(u64::from(fd))
}
/// The descriptor whose file no path names (a memfd, a pipe, a socket or a
/// removed file) that the walk to `raw` from `dir` ends at through its link
/// in a process's `fd` directory, its last link followed with `follow`, or
/// with an empty path `dir` itself: what `open_tree` copies no mount of.
/// None for any other file, but for the one of a program whose name is known
/// to be `removed` ([`names_removed`]), as another link of it may be there now.
pub(crate) fn unnamed_at(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    follow: bool,
    removed: bool,
) -> Result<Option<Descriptor>, Errno> {
    let followed = |p: &[u8]| match linked_descriptor(c, p)? {
        Some(d) if removed => {
            enter_own(&d);
            Ok(Some(Followed::File(d)))
        }
        _ => followed(c, p, true),
    };
    let found = if raw.is_empty() {
        if dir as i32 == -100 {
            return Ok(None);
        }
        Some(descriptor_followed(
            c.files,
            *c.files.starting_descriptor(dir)?,
        )?)
    } else {
        let p = lookup_named(c, dir, raw.to_vec(), follow)?;
        // A symbolic link may lead to that link.
        let p = linked_generated_path(c, p, follow)?;
        match if follow { followed(&p)? } else { None } {
            None if follow => {
                // A link in a proc file system mounted elsewhere.
                let view = crate::proc_mounts::current();
                let led = match generated_place(c, &p, true) {
                    Some((file, _)) => followed(&file),
                    None => Ok(None),
                };
                crate::proc_mounts::restore(view);
                led?
            }
            found => found,
        }
    };
    Ok(match found {
        Some(Followed::File(d)) => Some(d),
        _ => None,
    })
}
/// The number of the mount namespace that has the mount `d`'s file is on,
/// whoever opened it, as Linux's `check_mnt` asks the file's own mount: none
/// for one opened in a tree of `open_tree` that was unmounted since. A copy
/// of one file's mount alone, which no table has, and a file that does not
/// know its mount are of the namespace they were opened in.
fn namespace_held(files: &Files, d: &Descriptor) -> Option<u64> {
    let own = files.namespaced();
    if let Some(id) = d.file.mount_held() {
        let found = own.namespace_of(id);
        if found.is_some() || d.path.starts_with(b"/\0") && !d.file.out_of_mount() {
            return found;
        }
    }
    d.mount_namespace.or(Some(own.table().namespace_id()))
}
/// Whether the mount `d`'s file is on is not one of the caller's namespace,
/// whose mounts alone are the caller's to bind ([`namespace_held`]).
pub(crate) fn opened_elsewhere(c: &Context<'_>, d: &Descriptor) -> bool {
    namespace_held(c.files, d) != Some(c.files.namespaced().table().namespace_id())
}
/// Whether `d`'s file is a memfd or on a mount that was detached.
fn on_no_mount(d: &Descriptor) -> bool {
    let memfd = |v: &dyn std::any::Any| v.is::<crate::memfd::Memfd>();
    d.file.as_any().is_some_and(memfd) || on_detached_mount(d)
}
/// Whether `d`'s file is on a mount that was detached, not one of a tree
/// `open_tree` or `fsmount` gave, which has files of its own to copy.
fn on_detached_mount(d: &Descriptor) -> bool {
    d.file.detached_name().is_some() && !d.path.starts_with(b"/\0")
}
/// Whether `d`'s file is on a mount that was detached, or on one of the
/// kernel's internal mounts other than nsfs, which `__do_loopback` copies
/// none of (`EINVAL`).
pub(crate) fn on_uncopied_mount(c: &Context<'_>, d: &Descriptor) -> bool {
    let device = descriptor_device(c, d);
    d.shown.is_none() && on_detached_mount(d)
        || d.shown.is_none()
            && Internal::ALL
                .iter()
                .any(|at| !matches!(at, Internal::Nsfs) && at.device() == device)
}
/// `open`, `creat` and `openat` of `raw` from `dir`, and `openat2` with its
/// `RESOLVE_*` flags `resolve` ([`resolve_scoped`]).
pub(crate) fn open_at(
    c: &mut Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    flags: u64,
    mode: u32,
    resolve: u64,
) -> Result<u64, Errno> {
    let (fd, opened) = open_with(c, dir, raw, flags, mode, resolve, true)?;
    let fd = fd.ok_or(Errno::EBADF)?;
    c.files.fill(fd, opened);
    Ok(u64::from(fd))
}
/// [`open_at`], the open file not in the table yet: with `reserve`, the
/// descriptor taken for it.
pub(crate) fn open_with(
    c: &mut Context<'_>,
    dir: u64,
    raw: Vec<u8>,
    flags: u64,
    mode: u32,
    resolve: u64,
    reserve: bool,
) -> Result<(Option<u32>, Descriptor), Errno> {
    let asked = flags as u32;
    // `build_open_flags`: `__O_TMPFILE` only with `O_DIRECTORY`, without
    // `O_CREAT`, and to write. `O_PATH` beats it ([`path_flags`]).
    const O_TMPFILE_MASK: u32 = 0o20000000 | 0o200000 | 0o100;
    let unnamed = path_flags(asked) & 0o20000000 != 0;
    if unnamed && (asked & O_TMPFILE_MASK != 0o20200000 || asked & 3 == 0) {
        return Err(Errno::EINVAL);
    }
    // No directory is made of a name, whatever the path.
    const DIRECTORY_MADE: u32 = 0o200000 | 0o100;
    if path_flags(asked) & DIRECTORY_MADE == DIRECTORY_MADE {
        return Err(Errno::EINVAL);
    }
    let flags = flags & !u64::from(O_EMPTYPATH);
    if raw.is_empty() && asked & O_EMPTYPATH != 0 {
        return open_empty(c, dir, asked, mode, resolve, reserve);
    }
    // `.` from a descriptor of a removed directory, which no path names, with
    // any slashes and dots after it: the directory itself, where Linux's walk
    // stays.
    if raw.starts_with(b".")
        && raw
            .split(|&b| b == b'/')
            .all(|part| matches!(part, b"" | b"."))
        && dir as i32 != -100
        && let Ok(d) = c.files.starting_descriptor(dir)
        && let Ok(stat) = d.file.stat()
        && stat.mode & 0o170000 == 0o040000
        && stat.links == 0
    {
        // Which it searches, for a dot too.
        let creds = &c.process.credentials;
        let searched = crate::permissions::permission(creds, &stat, crate::permissions::MAY_EXEC);
        none_free_first(c, reserve, searched)?;
        return open_empty(c, dir, asked, mode, resolve, reserve);
    }
    let regular = resolve & OPENAT2_REGULAR != 0;
    let resolve = resolve & !OPENAT2_REGULAR;
    // `RESOLVE_CACHED` finds the end of such a path as a walk without it.
    if resolve & !RESOLVE_CACHED == 0
        && !raw.is_empty()
        && let Some(end) = c.files.gone_end(dir, &raw)?
    {
        let flags = path_flags(u32::try_from(flags).map_err(|_| Errno::EINVAL)?);
        if let Some(opened) = open_gone(c, &end, flags) {
            let fd = reserve
                .then(|| c.files.reserve(c.group.nofile()))
                .transpose()?;
            return match opened.and_then(|file| {
                if regular && file.stat()?.mode & 0o170000 != 0o100000 {
                    return Err(EFTYPE);
                }
                let at = Route::from_root(&end.path[..]);
                Ok((file, landlock_after_open(c, &at, flags)?))
            }) {
                Ok((file, landlock)) => {
                    let mut opened = Descriptor {
                        shown: None,
                        // That of the directory it starts from.
                        proc_view: crate::proc_mounts::current(),
                        keeps: None,
                        told: None,
                        opener: None,
                        mount_namespace: None,
                        file,
                        path: end.path,
                        cloexec: flags & 0x80000 != 0,
                        opened: Some(asked & OPEN_SHOWN),
                        listed: Arc::default(),
                        landlock,
                    };
                    opened.told = made_opened(c, &opened, flags, None);
                    Ok((fd, opened))
                }
                Err(error) => {
                    if let Some(fd) = fd {
                        c.files.unreserve(fd);
                    }
                    Err(error)
                }
            };
        }
    }
    let flags = u32::try_from(flags).map_err(|_| Errno::EINVAL)?;
    let mut flags = path_flags(flags);
    // `O_NOFOLLOW` is about a last name alone: a slash after it, `.` or `..`
    // goes on from where the link leads. (With `O_CREAT`, a name with a slash
    // is refused before its link is looked at.)
    if flags & 0o100 == 0 && (raw.ends_with(b"/") || !crate::permissions::last_is_name(&raw)) {
        flags &= !0o400000;
    }
    // `O_CREAT | O_EXCL` follows no last link, as `O_NOFOLLOW` does not.
    let intent = crate::permissions::OpenIntent::of(flags);
    // The walk with `RESOLVE_*` flags meets each link itself, and refuses one
    // before what is past it.
    let p = if resolve == 0 {
        let p = named_from(c, dir, &raw);
        let p = p.and_then(|p| relative_through_magic_links(c, &raw, p));
        none_free_first(
            c,
            reserve,
            p.map_err(|e| denied_first(c, dir, &raw, flags, e)),
        )?
    } else {
        let p = c.files.joined(&c.files.root(), dir, raw.clone());
        none_free_first(c, reserve, p)?
    };
    let walked = no_dev_link_from_failfs(c, &p, intent.may_follow());
    none_free_first(c, reserve, walked)?;
    // The walk with `RESOLVE_*` flags asks the mount of each link it comes to.
    if resolve == 0 {
        let walked = no_generated_link_followed(c, dir, &raw, intent.follows_last());
        none_free_first(c, reserve, walked)?;
    }
    let walked = jumped_links_within_limit(c, &p, intent.follows_last());
    none_free_first(c, reserve, walked)?;
    // A file the kernel generates, through a bind mount of it: its own
    // path, and the place its link in `/proc/self/fd` names.
    const O_NOFOLLOW: u32 = 0o400000;
    const O_DIRECTORY: u32 = 0o200000;
    const O_TMPFILE: u32 = 0o20000000 | O_DIRECTORY;
    const O_CREAT: u32 = 0o100;
    // One that only makes the file finds a last link itself, and so does one that
    // may make it with a slash after the link.
    let slash = raw.ends_with(b"/");
    let itself = resolve == 0
        && (intent.makes_only() || intent.create && slash)
        && is_symlink(
            c.files,
            &p.prefix(crate::permissions::trimmed(&p).len().max(1)),
        );
    let place = (!itself).then(|| generated_place(c, &p, intent.may_follow()));
    let (p, mut shown) = match place.flatten() {
        Some((mut file, shown)) => {
            let past = if resolve == 0 {
                let past = led_past(c, &file).map_err(|e| denied_first(c, dir, &raw, flags, e));
                none_free_first(c, reserve, past)?
            } else {
                None
            };
            let shown = past.is_none().then_some(shown);
            file = past.unwrap_or(file);
            // A slash in the text of a last link asks for a directory, and no file is
            // made of such a name, whatever the kernel has there.
            if resolve == 0 && !slash && crate::permissions::slash_ends(&*c.files.fs().at(&p), &p) {
                if intent.create
                    && shown.is_some()
                    && let Ok(Some((holder, ..))) = generated_stat(c, &file.parent(), true)
                    && holder.mode & 0o170000 == 0o040000
                {
                    let error = denied_first(c, dir, &raw, flags, Errno::EISDIR);
                    return none_free_first(c, reserve, Err(error));
                }
                c.files.end_in_slash(&mut file);
            }
            (file, shown)
        }
        None => (p, None),
    };
    REOPENED.set(None);
    LINKED.set(None);
    // An open that may make the file, by a symbolic link into `/proc` or
    // `/dev`: the rest of the open takes the path the walk reached.
    let (reached, makes) = if resolve == 0 && intent.create && shown.is_none() {
        let found = creating_through_link(c, dir, &raw, &p, flags);
        none_free_first(c, reserve, found)?
    } else {
        (None, None)
    };
    // A slash or a dot after the last name, which only a directory takes.
    let below = flags & (O_CREAT | O_TMPFILE & !O_DIRECTORY) == 0
        && (raw.ends_with(b"/") || !crate::permissions::last_is_name(&raw));
    let mut searched = None;
    // Its look at the folder enters that one's proc file system, and the walk
    // may have come to another.
    let folder = crate::proc_mounts::viewing(crate::proc_mounts::current(), || {
        kept_by_folder(c, dir, &raw, flags, resolve)
    });
    // The mount that a walk in a mounted proc file system ended on.
    let mut came = None;
    // Whether it went by the files' own paths on a bind mount of the kernel's,
    // which it ended on then.
    let mut on_bind = false;
    // The walk of `openat2` with `RESOLVE_*` flags, which ends at a path
    // the rest of the open takes as it is.
    let (dir, raw, p) = if let Some(reached) = reached {
        let p = match generated_place(c, &reached, intent.follows_last()) {
            Some((file, place)) => {
                shown = Some(place);
                file
            }
            None => reached,
        };
        ((-100i32) as u64, p.shown().to_vec(), p)
    } else if resolve == 0 {
        (dir, raw, p)
    } else {
        // Its end, a place too, leads to the generated file as above.
        let Walked {
            path: p,
            view,
            named,
            bound,
        } = none_free_first(c, reserve, resolve_scoped(c, dir, &raw, flags, resolve))?;
        // One in a mounted proc file system is its own path there already.
        let p = if let Some(view) = view {
            shown = view.ended_at(c.files, &p);
            came = Some(view.keeps);
            p
        } else {
            let place = generated_place(c, &p, intent.may_follow());
            // The walk went by the files' own paths, unless a mount on one led
            // it elsewhere.
            let bound = bound.filter(|_| place.as_ref().is_none_or(|(_, place)| p == place));
            if let Some(at) = bound {
                shown = at.ended_at(c.files, &p);
                came = Some(at.keeps);
                on_bind = true;
                p
            } else if let Some((file, place)) = place {
                shown = Some(place);
                file
            } else {
                shown = None;
                p
            }
        };
        // A slash after the last name still asks for a directory. After `.`
        // or `..` there is one already, and no name it could be after.
        let mut end = p.clone();
        if crate::permissions::slash_after_name(&raw) {
            end.end_in_slash();
        }
        // The walk has searched every directory on its way, so the checks of
        // the open go on from the one its end is in; from the end itself where
        // the walk did not come to it by its name, which searches none above it.
        let name = crate::permissions::trimmed(&end);
        searched = if named {
            name.iter()
                .rposition(|&b| b == b'/')
                .map(|slash| slash.max(1))
        } else {
            Some(name.len().max(1))
        };
        ((-100i32) as u64, end.into_shown(), p)
    };
    let own_paths = came.is_some() && !on_bind;
    let came = match came {
        Some(keeps) => keeps.filter(|_| stays_on_mount(&p, flags)),
        None => mount_reached(c, folder, &p, shown.as_deref(), flags),
    };
    // Linux takes the descriptor before it opens, so with none free
    // nothing is opened or created.
    let fd = reserve
        .then(|| c.files.reserve(c.group.nofile()))
        .transpose()?;
    // Nothing returns until these are put back.
    let earlier = searched.map(|at| {
        if p.keeps_start() {
            c.files
                .jumped_to
                .borrow_mut()
                .push((raw[..at].to_vec(), p.prefix(at)));
        }
        c.files.jumps.replace(vec![(raw.clone(), Some(at))])
    });
    if own_paths {
        crate::proc_mounts::begin_own_paths();
    }
    let made = generated_names::open_create(c, &raw, &p, flags);
    let credentials = &c.process.credentials;
    // The file by its own name: that a link leads to, where the open makes it.
    let named_or_made = makes.as_ref().unwrap_or(&p);
    let (mut granted, mut held) = (flags, None);
    let opened = match crate::bpf_fs::lookup(c, &p)
        .and_then(|()| {
            let Some(error) = made else {
                return Ok(());
            };
            // A directory on the way that the caller may not search comes
            // before what is at the end of it.
            Err(denied_first(c, dir, &raw, flags, error))
        })
        .and_then(|()| {
            if makes.is_some() {
                Ok(Some(None))
            } else {
                create_in_sticky(c, &p, flags).map(|file| file.map(Some))
            }
        })
        .and_then(|found| {
            if regular {
                only_regular(c, dir, &raw, &p, flags)?;
            }
            Ok(found.map(|file| (&p, file)))
        })
        .and_then(|found| {
            let makes = makes.as_ref();
            crate::permissions::open(c, credentials, dir, &raw, flags, found, makes)
        })
        .and_then(|created| {
            // The walk refuses a slash or a dot after a queue's name first.
            if below
                && crate::mqueue::mounted_name(&p).is_some()
                && leads_to_no_directory(c, &p, true)
            {
                return Err(Errno::ENOTDIR);
            }
            (granted, held) = may_write_generated(c, &p, flags, came.as_deref())?;
            Ok(created)
        }) {
        Ok(created) => landlock_before_open(
            c,
            named_or_made,
            flags,
            crate::permissions::last_is_name(&raw),
        )
        .and_then(|landlock| {
            crate::bpf_fs::may_open(c, &p, flags)?;
            // Before the open, which may empty the file or wait for it.
            if (flags & (O_TMPFILE | O_NOFOLLOW) == O_DIRECTORY || below)
                && leads_to_no_directory(c, &p, below)
            {
                return Err(Errno::ENOTDIR);
            }
            // Its `FAN_OPEN_PERM`, asked once Landlock's check passed (as
            // `do_dentry_open` calls `security_file_open` first), waits for
            // the groups' answers, then its `IN_OPEN`; a file refused or
            // denied goes, never opened, and tells nothing.
            let (opened, pending) = crate::fanotify::asked_by(c, |c| {
                let (file, path) = if flags & O_TMPFILE == O_TMPFILE {
                    open_tmpfile(c, &p, flags, mode)?
                } else {
                    let chosen = created.as_ref().map_or(mode.into(), |parent| {
                        Chosen::of(&c.process.credentials, parent, mode)
                    });
                    open_granted(c, &p, (flags, granted), chosen)?
                };
                // A generated file that is no directory, as `do_open` refuses
                // it (an `O_TMPFILE` open has `O_DIRECTORY` too), or as the walk
                // refuses it for a slash or a dot after its name.
                if (flags & O_TMPFILE == O_DIRECTORY || below)
                    && file.stat().is_ok_and(|s| s.mode & 0o170000 != 0o040000)
                {
                    return Err(Errno::ENOTDIR);
                }
                Ok((PathOnly::of(file, flags), path))
            });
            let opened = opened?;
            // `do_dentry_open`: `O_DIRECT` without `FMODE_CAN_ODIRECT` is
            // refused once the file is open (a FIFO too, unlike
            // `F_SETFL`), so a file it created stays, with no `IN_OPEN`.
            // An `O_PATH` open has none of the flags (`build_open_flags`).
            if flags & (O_PATH | O_DIRECT) == O_DIRECT && !direct_io(&*opened.0, &opened.1, true) {
                return Err(Errno::EINVAL);
            }
            let landlock = match landlock {
                Some(rights) => rights,
                None => landlock_after_open(c, named_or_made, flags)?,
            };
            // Those of the link's file too.
            let landlock = landlock & LINKED.take().unwrap_or(u64::MAX);
            if crate::fanotify::answers(c, pending)? {
                opened.0.notify_event(crate::inotify::OPEN);
            }
            // `handle_truncate`, once the file is open.
            if opened.0.empties() {
                let (emptied, told) = crate::inotify::as_one_change(|| {
                    opened.0.empty()?;
                    crate::permissions::remove_set_ids(&c.process.credentials, &*opened.0);
                    Ok::<_, Errno>(())
                });
                emptied?;
                opened.0.notify_change(told);
            }
            Ok((opened, landlock))
        }),
        Err(error) => Err(error),
    };
    if let Some(earlier) = earlier {
        c.files.jumps.replace(earlier);
    }
    crate::proc_mounts::end_own_paths();
    // Taken after a failed open too, which keeps no mount in use.
    let reopened = REOPENED.take();
    let opened = opened.and_then(|((file, path), landlock)| {
        // An open by a descriptor's link is at the place that descriptor
        // was opened through, on the mount it keeps.
        let (shown, keeps, again) = reopened.unwrap_or((shown, came, None));
        let keeps = keeps.map(|pin| kept_for(&*file, pin, flags)).transpose()?;
        Ok(((file, path), landlock, (shown, keeps, again)))
    });
    // `do_open` asks for a directory (`ENOTDIR`) before `may_open` refuses a last
    // link that is not followed (`ELOOP`).
    let opened = opened.map_err(|error| {
        let asks = intent.refuses_link() && flags & O_DIRECTORY != 0;
        let is_link =
            || named(c, &p, false).is_ok_and(|(stat, ..)| stat.mode & 0o170000 == 0o120000);
        match error {
            Errno(40) if asks && is_link() => Errno::ENOTDIR,
            _ => error,
        }
    });
    drop(held);
    match opened {
        Ok(((file, path), landlock, (shown, keeps, again))) => {
            let cloexec = flags & 0x80000 != 0;
            let mut opened = Descriptor {
                shown,
                // The proc file system it came through, which calls on
                // it take again.
                proc_view: crate::proc_mounts::current().filter(|_| Generated::of(&path).kernels()),
                keeps,
                told: None,
                opener: None,
                mount_namespace: None,
                path: kept_path(c, &*file, path),
                file,
                cloexec,
                opened: Some(asked & OPEN_SHOWN),
                listed: Arc::default(),
                landlock,
            };
            opened.told = made_opened(c, &opened, flags, again);
            Ok((fd, opened))
        }
        Err(error) => {
            if let Some(fd) = fd {
                c.files.unreserve(fd);
            }
            Err(error)
        }
    }
}
/// Tells the watches of the guest's open of `d` with `flags`, when it is a
/// file the kernel makes in `/proc` or `/dev`, and gives what tells them
/// the rest: nothing for `O_PATH`, which opens no file, though an open by its
/// link takes from it whose the file is. None for a file that tells nothing
/// on Linux ([`tells_as_made`]). `again` is of a file opened again by a
/// descriptor's link ([`OpenedAt`]).
fn made_opened(
    c: &Context<'_>,
    d: &Descriptor,
    flags: u32,
    again: Option<crate::made_events::Again>,
) -> Option<Arc<dyn crate::made_events::Tell>> {
    use crate::made_events::Tell;
    const O_TRUNC: u32 = 0o1000;
    if crate::mqueue::is_queue(&*d.file) {
        return (flags & O_PATH == 0)
            .then(|| crate::mqueue::opened(&*d.file))
            .flatten();
    }
    if tells_as_made(d) != Some(true) {
        return None;
    }
    let told = crate::made_events::Opened::new(c, d, flags, again);
    told.tell(crate::inotify::OPEN);
    if flags & (O_TRUNC | O_PATH) == O_TRUNC && in_proc(&d.path) {
        told.tell_change(crate::inotify::MODIFY);
    }
    Some(Arc::new(told))
}
/// Whether `d`, if it is a file the kernel makes in `/proc` or `/dev`, tells
/// watches of what is done with it: not a namespace's file nor a
/// pseudo-terminal's master. None for any other file.
fn tells_as_made(d: &Descriptor) -> Option<bool> {
    use crate::devices::Entry;
    if in_proc(&d.path) {
        return Some(!is_namespace(d));
    }
    if !d.path.starts_with(b"/dev") {
        return None;
    }
    match crate::devices::entry(&d.path)? {
        Entry::Mqueue | Entry::Queue => crate::mqueue::is_its(&*d.file).then_some(true),
        Entry::Ptmx { .. } => Some(false),
        _ => Some(true),
    }
}
/// Whether the name `path` of the open file `file` the kernel made is gone
/// (`d_unlinked`): its task or its terminal's master is, or a lookup found
/// it so.
pub(crate) fn name_gone(file: &dyn FileHandle, path: &[u8]) -> bool {
    let any = file.as_any();
    any.and_then(crate::proc::task_inode)
        .is_some_and(|inode| inode.unlinked())
        || any
            .and_then(|any| any.downcast_ref::<crate::pty::Slave>())
            .is_some_and(crate::pty::Slave::name_gone)
        || any
            .and_then(|any| any.downcast_ref::<crate::proc::OwnDirectory>())
            .and_then(crate::proc::OwnDirectory::task)
            .is_some_and(|task| {
                below_task(path).is_some_and(|below| {
                    task.unlinked(&below) || unlinked_with_task(&below) && task.gone()
                })
            })
}
/// Whether `path` is of a file in a process's `net`, whose name leads to a
/// new inode each time nothing holds the last one: a watch on it hears of
/// no later open.
pub(crate) fn in_net(path: &[u8]) -> bool {
    path.windows(5).any(|part| part == b"/net/") && !path.starts_with(b"/proc/sys/")
}
/// Whether the place the file of `d` was opened at still shows the devpts
/// `mount` made that the file is in, by a mount of the devpts or of one
/// file of it: a walk that goes on from that place
/// finds nothing where the mount is gone from it, or another is there. So
/// for any other file.
pub(crate) fn shows_its_devpts(files: &Files, d: &Descriptor) -> bool {
    let (Some((made, _)), Some(place)) = (crate::devices::pts_made(&d.path), d.shown.as_deref())
    else {
        return true;
    };
    // The mount there is of that devpts: of its root, or of one file of it.
    let of = |root: &[u8]| crate::devices::pts_made(root).map(|(made, _)| made);
    let there = files.namespaced().held_mount(place, false);
    there.is_some_and(|mount| mount.kernels_root().and_then(of) == Some(made))
}
/// Fills number `n` with the slave `file` at `path` that an open with `flags`
/// of its master's (`TIOCGPTPEER`) gave, at the place `shown` if its devpts
/// is mounted elsewhere, on the mount that it `keeps`, and tells the watches of
/// the slave.
pub(crate) fn fill_peer(
    c: &Context<'_>,
    n: u32,
    (file, landlock): (Arc<dyn FileHandle>, u64),
    (path, shown): (Vec<u8>, Option<Vec<u8>>),
    keeps: Option<Arc<paludarium_vfs::MountPin>>,
    flags: u32,
) {
    let mut d = Descriptor {
        path,
        shown,
        keeps,
        landlock,
        ..Descriptor::unnamed(file, flags & 0x80000 != 0)
    };
    d.told = made_opened(c, &d, flags, None);
    c.files.fill(n, d);
}
/// Whether `p`, a path of `/proc` or `/dev` to be opened as a directory, is
/// that of another file: a link of a process (`fd/N`, `exe`, `map_files`),
/// followed, or with `any` whatever is there. What is not there or may not
/// be looked at is left for the open to tell.
fn leads_to_no_directory(c: &Context<'_>, p: &Route, any: bool) -> bool {
    use crate::proc::{OwnEntry, TaskEntry};
    if Generated::of(p) == Generated::Outside {
        return false;
    }
    let p = &p.prefix(crate::permissions::trimmed(p).len());
    let through = crate::devices::through_link(p).or_else(|| match crate::devices::entry(p) {
        Some(crate::devices::Entry::Link(target)) => Some(target.to_vec()),
        _ => None,
    });
    let through = through.map(Route::from_root);
    let file = through.as_ref().unwrap_or(p);
    let link = || match own_entry(c, file) {
        Some(entry) => matches!(entry, OwnEntry::Descriptor(_) | OwnEntry::Exe),
        None => task_path(c, file).is_some_and(|path| {
            matches!(
                path.entry,
                TaskEntry::Descriptor(_) | TaskEntry::Exe | TaskEntry::MappedFile(..)
            )
        }),
    };
    if !any && !link() {
        return false;
    }
    // The file may be in another proc file system, which the look at it goes
    // into: the open starts from the one it came to.
    let found = crate::proc_mounts::viewing(crate::proc_mounts::current(), || {
        generated_stat_of_last(c, file, true)
    });
    let stat = match found {
        Ok(Some((stat, ..))) => Some(stat),
        Ok(None) => c.files.fs().metadata(file, true).ok(),
        Err(_) => None,
    };
    stat.is_some_and(|stat| stat.mode & 0o170000 != 0o040000)
}
/// Where an open goes on past a link into `/proc` or `/dev`, and, without one,
/// where its walk ended if no file is there.
type PastLink = (Option<Route>, Option<Route>);
/// Where an `O_CREAT` open of `raw` from `dir`, at `p`, goes on when a
/// symbolic link on the way, or the last one that `flags` follow, leads into
/// `/proc` or `/dev` ([`through_generated_links`]): none for any other path,
/// with where the walk ended if no file is there. A name with a trailing
/// slash keeps it and is not followed, as the open refuses it first. One that
/// leads to the directory `/dev/shm` is refused here as one: its own path would ask for the search
/// of `/dev`, which a walk from inside the tmpfs does not go through.
fn creating_through_link(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    p: &Route,
    flags: u32,
) -> Result<PastLink, Errno> {
    let intent = crate::permissions::OpenIntent::of(flags);
    let exclusive = intent.exclusive;
    let fs = c.files.fs();
    if Generated::of(p).kernels() {
        return Ok((None, None));
    }
    let slash = raw.ends_with(b"/") || p.ends_with(b"/");
    let name = if slash {
        &p.prefix(crate::permissions::trimmed(p).len())
    } else {
        p
    };
    let follow = intent.may_follow() && !exclusive && !slash;
    // Where the walk ended, unless a slash keeps the open from making it.
    let made = |end: Route| {
        let slash =
            slash || end != *name && follow && crate::permissions::slash_ends(&*fs.at(name), name);
        (!slash).then_some(end)
    };
    // Under another root no link leads there.
    if fs.root() != b"/" {
        let end = fs.walk_end(name, follow).filter(|&(_, there)| !there);
        return Ok((None, end.and_then(|(end, _)| made(end))));
    }
    // One walk tells for nearly every path. It fails at a link to a file of
    // the kernel's, and ends in `/proc` or `/dev` where the file system has
    // the directories they are mounted on.
    let reached = match fs.walk_end(name, follow) {
        Some((end, true))
            if end == b"/dev/shm"
                && name.shown() != end.shown()
                && fs
                    .metadata(&end, false)
                    .is_ok_and(|stat| stat.mode & 0o170_000 == 0o040_000) =>
        {
            Err(generated_names::create_of_directory(raw, exclusive))
        }
        Some((end, there)) if !Generated::of(&end).mounted() => {
            return Ok((None, if there { None } else { made(end) }));
        }
        _ => through_generated_links(c, &c.process.credentials, name, follow),
    };
    if matches!(reached, Ok(None)) {
        return Ok((None, None));
    }
    // The way there is searched and its links are checked as the caller
    // wrote them, before what is wrong past the link; the rest of the open
    // sees only where it ended.
    let credentials = &c.process.credentials;
    crate::permissions::search_to_open(c, credentials, dir, raw, flags)?;
    let mut reached = reached?;
    // The end by a link's `.` is searched from where a link of `/proc` before
    // the `.` led, which the end's own path does not tell.
    if let Some(end) = &reached
        && let slashed = end.ends_with(b"/")
        && let end = &end.prefix(crate::permissions::trimmed(end).len())
        && generated_names::mounted_directory(end)
        && c.files.jumped(end).is_none()
        && let Some((target, ..)) = into_generated_counted(&fs, name, follow)
    {
        let mut at = through_links_of(c, target)?;
        if at.normalized().is_ok_and(|at| at == *end) {
            if slashed {
                c.files.end_in_slash(&mut at);
            }
            reached = Some(at);
        }
    }
    if slash && let Some(path) = &mut reached {
        c.files.end_in_slash(path);
    }
    Ok((reached, None))
}
/// An open of an empty path with `O_EMPTYPATH`: of the file the descriptor
/// `dir` holds itself, or of the working directory, as since Linux's
/// 31cf44efa6df (`LOOKUP_EMPTY`). The walk has no name to look up, so what
/// the `RESOLVE_*` flags refuse is not there, and neither root nor `/proc`
/// matters: the file opens again as its link in `/proc/self/fd` opens it.
fn open_empty(
    c: &mut Context<'_>,
    dir: u64,
    asked: u32,
    mode: u32,
    resolve: u64,
    reserve: bool,
) -> Result<(Option<u32>, Descriptor), Errno> {
    const AT_FDCWD: u64 = -100i64 as u64;
    const O_NOFOLLOW: u32 = 0o400000;
    let cwd = dir as i32 == -100;
    let raw = if cwd {
        b".".to_vec()
    } else {
        c.files.starting_descriptor(dir)?;
        format!("/proc/self/fd/{}", dir as u32).into_bytes()
    };
    // The link is this call's way to the file, not a link the caller named.
    let flags = u64::from(asked & !(O_NOFOLLOW | O_EMPTYPATH));
    let resolve = resolve & OPENAT2_REGULAR;
    // The kernel's own `/proc`, whatever the caller's root holds there.
    let mut rooted = None;
    if !cwd && c.files.root() != b"/" {
        let mut machine = c.files.cloned(None, false);
        machine.call_begins();
        machine.enter_root();
        // The file found above, whatever has its number by now.
        machine.starts.descriptors = c.files.starts.descriptors.clone();
        rooted = Some(std::mem::replace(&mut *c.files, machine));
    }
    let opened = open_with(c, AT_FDCWD, raw, flags, mode, resolve, reserve);
    if let Some(files) = rooted {
        *c.files = files;
    }
    let (fd, mut opened) = opened?;
    opened.opened = Some(asked & OPEN_SHOWN);
    Ok((fd, opened))
}
/// `OPENAT2_REGULAR`: `do_open` refuses a file that is not a regular one
/// (`EFTYPE`) before it asks for any permission of the file, and so before
/// its open has an effect. The walk to it comes first, and what `O_CREAT`
/// finds: `EEXIST` with `O_EXCL`, and `EISDIR`.
fn only_regular(c: &Context<'_>, dir: u64, raw: &[u8], p: &Route, flags: u32) -> Result<(), Errno> {
    let intent = crate::permissions::OpenIntent::of(flags);
    if intent.makes_only() {
        return Ok(());
    }
    // A slash after a name to make is `EISDIR`, whatever is there, which the
    // open finds.
    if intent.create && crate::permissions::slash_after_name(raw) {
        return Ok(());
    }
    let follow = intent.may_follow();
    let credentials = &c.process.credentials;
    crate::permissions::search_to_open(c, credentials, dir, raw, flags)?;
    match named(c, p, follow).map(|(stat, ..)| stat.mode & 0o170000) {
        Ok(0o040000) if intent.create => Err(Errno::EISDIR),
        Ok(kind) if kind != 0o100000 => Err(EFTYPE),
        _ => Ok(()),
    }
}
/// `do_open`'s check of an `O_CREAT` open of a file that is there already
/// ([`crate::permissions::may_create_in_sticky`]), by the directory that
/// holds the file the path `p` leads to. Root is checked as anyone is. With
/// `O_EXCL` the file is `EEXIST` first, which the open finds, as it finds a
/// directory's `EISDIR` and the `ELOOP` of a symbolic link not followed.
/// The kernel's own files are in no sticky directory but `/dev/mqueue`.
/// Returns the file at `p` itself where it looked it up.
fn create_in_sticky(c: &Context<'_>, p: &Route, flags: u32) -> Result<Option<FileStat>, Errno> {
    let intent = crate::permissions::OpenIntent::of(flags);
    if !intent.create || intent.exclusive {
        return Ok(None);
    }
    let credentials = &c.process.credentials;
    let protected = c.processes.sysctls.protected_creates();
    let check = |parent: &FileStat, file: &FileStat| {
        crate::permissions::may_create_in_sticky(credentials, protected, parent, file)
    };
    // A walk that fails, the open reports.
    let named = p;
    // The open has read `p` already: this is no other path of the call's, for
    // which [`Files::jumped`] would take where that one led from it.
    let read = c.files.jumps.borrow().len();
    let through = through_links_of(c, p.clone());
    c.files.jumps.borrow_mut().truncate(read);
    let Ok(p) = through else {
        return Ok(None);
    };
    if let Some(name) = queue_name(&p) {
        return match crate::mqueue::mounted_stat(c, &name) {
            Ok(file) => check(&crate::mqueue::mounted_root_stat(c), &file),
            Err(_) => Ok(()),
        }
        .map(|()| None);
    }
    let fs = c.files.fs();
    let Ok(file) = fs.metadata(&p, intent.may_follow()) else {
        return Ok(None);
    };
    let found = (p == *named).then_some(file);
    let unprotected = match file.mode & 0o170000 {
        0o040000 | 0o120000 => true,
        0o100000 => protected.regular == 0,
        0o010000 => protected.fifos == 0,
        _ => false,
    };
    if unprotected {
        return Ok(found);
    }
    let Some(target) = resolved(c.files, &p).filter(|target| !generated(target)) else {
        return Ok(found);
    };
    match fs.metadata(&target.parent(), false) {
        Ok(parent) => check(&parent, &file),
        Err(_) => Ok(()),
    }
    .map(|()| found)
}
/// An open of `end`, a directory of a task that is gone that the walk
/// holds, as Linux's `do_open` makes it: `EISDIR` to create or write, and,
/// but for `O_PATH`, the read permission `may_open` asks (`ESRCH` from
/// `proc_pid_permission` for the process's directory and its `task`).
/// None for a directory paludarium does not know there, or `O_TMPFILE`.
fn open_gone(
    c: &Context<'_>,
    end: &GoneEnd,
    flags: u32,
) -> Option<Result<Arc<dyn FileHandle>, Errno>> {
    const O_TMPFILE: u32 = 0o20000000;
    if flags & O_TMPFILE != 0 {
        return None;
    }
    let inode = end.inode(c)?;
    Some((|| {
        if crate::permissions::OpenIntent::of(flags).create {
            return Err(Errno::EISDIR);
        }
        if flags & O_PATH == 0 {
            if opens_to_write(flags) {
                return Err(Errno::EISDIR);
            }
            end.permission(c, &inode, crate::permissions::MAY_READ)?;
        }
        let directory = crate::proc::OwnDirectory::opened(flags, inode).of_task(end.task.clone());
        let directory = if end.below.last().is_some_and(|name| name == b"fd") {
            directory.counting(tasks::live_descriptors(end.task.clone()))
        } else {
            directory
        };
        // The process's or thread's directory and its `ns` are root's once
        // the task is gone, whatever their inode has.
        let live = unlinked_with_task(&end.below) || end.below.last().is_some_and(|n| n == b"ns");
        let directory = match live {
            true => directory.owned_by(Arc::new(|| (0, 0))),
            false => directory,
        };
        // It keeps its inode, which a lookup may have unlinked or still may.
        let directory = match end.task.opened(&end.below, (inode.uid, inode.gid)) {
            Some(kept) => directory.of_inode(kept),
            None => directory,
        };
        Ok(PathOnly::of(Arc::new(directory), flags))
    })())
}
const EBUSY: Errno = Errno(16);
const EXDEV: Errno = Errno(18);
const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_IN_ROOT: u64 = 0x10;
const RESOLVE_CACHED: u64 = 0x20;
/// Looks at a struct of `size` bytes at `addr` past the `known` bytes the
/// kernel has a use for, from the first on and a page at a time: a byte that
/// is not 0 is `E2BIG`, a page that cannot be read before one is `EFAULT`.
/// A struct with nothing past them passes wherever it lies.
pub(crate) fn zero_past(
    mem: &paludarium_mmu::AddressSpace,
    addr: u64,
    size: u64,
    known: u64,
) -> Result<(), Errno> {
    const PAGE_SIZE: u64 = 4096;
    if size <= known {
        return Ok(());
    }
    let mut at = addr.checked_add(known).ok_or(Errno::EFAULT)?;
    let end = addr.checked_add(size).ok_or(Errno::EFAULT)?;
    while at < end {
        // The page's end, which in the last page is past `u64::MAX`.
        let next = end.min((at | (PAGE_SIZE - 1)).saturating_add(1));
        let mut tail = vec![0; (next - at) as usize];
        mem.read(GuestAddr(at), &mut tail)
            .map_err(|_| Errno::EFAULT)?;
        if tail.iter().any(|&b| b != 0) {
            return Err(Errno::E2BIG);
        }
        at = next;
    }
    Ok(())
}
/// The one rule for a struct a call takes with its size, as Linux's
/// `copy_struct_from_user`: what lies past the `known` bytes is looked at
/// first ([`zero_past`]), then those are read (`EFAULT`), the ones past a
/// shorter struct's end 0. Which sizes a call takes, and which error another
/// one is, is its own.
pub(crate) fn copy_known(
    mem: &paludarium_mmu::AddressSpace,
    addr: u64,
    size: u64,
    known: u64,
) -> Result<Vec<u8>, Errno> {
    zero_past(mem, addr, size, known)?;
    let mut copied = vec![0; known as usize];
    mem.read(GuestAddr(addr), &mut copied[..size.min(known) as usize])
        .map_err(|_| Errno::EFAULT)?;
    Ok(copied)
}
/// [`copy_known`] for a struct whose first version, all that is known, is
/// `first` bytes: a size below that is `EINVAL` and above a page `E2BIG`.
pub(crate) fn copy_struct(
    c: &Context<'_>,
    addr: u64,
    size: u64,
    first: u64,
) -> Result<Vec<u8>, Errno> {
    if size < first {
        return Err(Errno::EINVAL);
    }
    if size > 4096 {
        return Err(Errno::E2BIG);
    }
    copy_known(c.mem, addr, size, first)
}
/// `openat2(dirfd, path, how, size)`, as Linux's `do_sys_openat2` takes
/// `struct open_how` (`flags`, `mode` and `resolve`, 24 bytes in its first
/// version) and `build_open_flags` checks it: unlike `openat`, an unknown
/// flag, a mode without `O_CREAT` or `O_TMPFILE` or with more than the
/// permission bits, and `O_PATH` with other flags than `O_DIRECTORY`,
/// `O_NOFOLLOW`, `O_EMPTYPATH` and `O_CLOEXEC` are all `EINVAL`.
fn openat2(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    const OPEN_HOW_SIZE_VER0: u64 = 24;
    let how = copy_struct(c, a[2], a[3], OPEN_HOW_SIZE_VER0)?;
    let field = |i: usize| u64::from_le_bytes(how[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    let (flags, resolve, raw) = open_how(c, (field(0), field(1), field(2)), a[1], true)?;
    open_at(c, a[0], raw, flags, field(1) as u32, resolve)
}
/// The checks of [`openat2`]'s `struct open_how`, its flags, mode and
/// `RESOLVE_*` flags, then the path at `at`: the flags and resolve flags
/// the open takes, and the path, with `reserve` for an open that takes a
/// descriptor ([`none_free_first`]).
pub(crate) fn open_how(
    c: &Context<'_>,
    (flags, mode, resolve): (u64, u64, u64),
    at: u64,
    reserve: bool,
) -> Result<(u64, u64, Vec<u8>), Errno> {
    const O_CREAT: u64 = 0o100;
    const O_TRUNC: u64 = 0o1000;
    const O_DSYNC: u64 = 0o10000;
    const O_DIRECTORY: u64 = 0o200000;
    const O_NOFOLLOW: u64 = 0o400000;
    const O_CLOEXEC: u64 = 0o2000000;
    const O_SYNC: u64 = 0o4000000;
    const O_PATH: u64 = 0o10000000;
    const O_TMPFILE: u64 = 0o20000000;
    // Linux's `VALID_OPEN_FLAGS`: the access mode and every flag from
    // `O_CREAT` to `__O_TMPFILE`, and `O_EMPTYPATH`.
    const VALID_OPEN_FLAGS: u64 = 0o37777703 | O_EMPTYPATH as u64;
    const VALID_RESOLVE_FLAGS: u64 = 0x3f;
    const O_PATH_FLAGS: u64 = O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC | O_EMPTYPATH as u64;
    let regular = flags & OPENAT2_REGULAR;
    let mut flags = flags & !OPENAT2_REGULAR;
    if flags & !O_CLOEXEC & !VALID_OPEN_FLAGS != 0 || resolve & !VALID_RESOLVE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    if resolve & RESOLVE_BENEATH != 0 && resolve & RESOLVE_IN_ROOT != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & (O_CREAT | O_TMPFILE) != 0 {
        if mode & !0o7777 != 0 {
            return Err(Errno::EINVAL);
        }
    } else if mode != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & (O_DIRECTORY | O_CREAT) == O_DIRECTORY | O_CREAT {
        return Err(Errno::EINVAL);
    }
    if flags & O_TMPFILE != 0 && (flags & O_DIRECTORY == 0 || flags & 3 == 0) {
        return Err(Errno::EINVAL);
    }
    // No file is both, and `O_PATH` takes few other flags.
    if regular != 0 && flags & (O_DIRECTORY | O_PATH) != 0
        || flags & O_PATH != 0 && flags & !O_PATH_FLAGS != 0
    {
        return Err(Errno::EINVAL);
    }
    // `RESOLVE_CACHED` would only look in the dentry cache, so an open that
    // may change a file never tries; anything else this walk always finds,
    // but for a magic link, which only a walk that may wait follows
    // ([`resolve_scoped`]).
    if resolve & RESOLVE_CACHED != 0 && flags & (O_TRUNC | O_CREAT | O_TMPFILE) != 0 {
        return Err(Errno::EAGAIN);
    }
    if flags & O_SYNC != 0 {
        flags |= O_DSYNC;
    }
    // With `RESOLVE_*` flags its own walk meets each magic link, which they
    // may refuse; without, the path is taken as `openat` takes it.
    let raw = if resolve == 0 {
        open_path_at(c, at, flags, reserve)?
    } else {
        string(c, at)?
    };
    Ok((flags, resolve | regular, raw))
}
/// What a walk starts from, read once.
#[derive(Clone)]
enum WalkFrom {
    Cwd(Box<Cwd>),
    Descriptor(Box<Descriptor>),
}
/// Where [`resolve_scoped`] ended.
struct Walked {
    path: Route,
    view: ProcView,
    /// Whether it came there by its name.
    named: bool,
    /// The bind mount of the kernel's own files that it is on, whose mount
    /// [`InProc::keeps`] says.
    bound: Option<InProc>,
}
/// The proc file system a walk is in, none for what is seen at `/proc`.
type ProcView = Option<InProc>;
/// One that is mounted, which a walk came into by a descriptor of a file in it
/// or by the working directory there. The walk is in it while it stays on the
/// mount that directory is on: [`resolve_scoped`] tells what it does then.
#[derive(Clone)]
struct InProc {
    view: Option<Arc<crate::proc_mounts::View>>,
    /// The mount it came in through, the one that directory keeps in use,
    /// whatever covers it now: none when it keeps none.
    keeps: Option<Arc<paludarium_vfs::MountPin>>,
    /// That mount's root where it is mounted now: none in another mount
    /// namespace, or when only descriptors keep one that is mounted no more.
    root: Option<Arc<paludarium_vfs::GeneratedAt>>,
    /// The file it came in by.
    from: Vec<u8>,
}
impl InProc {
    /// That of descriptor `d`, a file in it, with the file's path there.
    fn of(files: &Files, d: &Descriptor) -> Option<(Vec<u8>, Self)> {
        let file = crate::permissions::trimmed(&d.path).to_vec();
        let view = d.proc_view.clone().filter(|_| in_proc(&file))?;
        let root = d
            .keeps
            .as_ref()
            .and_then(|pin| files.namespaced().generated_root_on(pin.unique()));
        let here = Self {
            view: Some(view),
            keeps: d.keeps.clone(),
            root: root.map(Arc::new),
            from: file.clone(),
        };
        Some((file, here))
    }
    /// For descriptor `d` of a file on a bind mount of the kernel's own `/proc`
    /// or `/dev`, that mount.
    fn bound(files: &Files, d: &Descriptor) -> Option<Self> {
        Self::bound_on(files, d.keeps.clone()?, d.path.clone())
    }
    /// [`Self::bound`] for the working directory `cwd`, on the mount whose
    /// unique ID is `on`.
    fn bound_cwd(files: &Files, cwd: &[u8], on: u64) -> Option<Self> {
        let namespaced = files.namespaced();
        let at = namespaced.generated_on(on, cwd)?;
        Self::bound_on(files, Arc::new(namespaced.pin_on(on)?), at.file)
    }
    /// That of `from` on the mount `keeps` pins: none for the kernel's own,
    /// where a file is at its own path.
    fn bound_on(
        files: &Files,
        keeps: Arc<paludarium_vfs::MountPin>,
        from: Vec<u8>,
    ) -> Option<Self> {
        let root = files.namespaced().generated_root_on(keeps.unique())?;
        (root.place != root.file).then(|| Self {
            view: None,
            keeps: Some(keeps),
            root: Some(Arc::new(root)),
            from,
        })
    }
    /// That of the working directory `cwd`, on the mount whose unique ID is
    /// `on`, with its path there.
    fn of_cwd(files: &Files, cwd: &[u8], on: u64) -> Option<(Vec<u8>, Self)> {
        let namespaced = files.namespaced();
        let at = namespaced.generated_on(on, cwd)?;
        let view = crate::proc_mounts::View::of(at.instance, at.kept.as_ref());
        let here = Self {
            view: Some(view.filter(|_| in_proc(&at.file))?),
            keeps: namespaced.pin_on(on).map(Arc::new),
            root: namespaced.generated_root_on(on).map(Arc::new),
            from: at.file.clone(),
        };
        Some((at.file, here))
    }
    /// Has the call see it.
    fn see(view: &ProcView) {
        crate::proc_mounts::restore(view.as_ref().and_then(|at| at.view.clone()));
    }
    /// Where its mount shows its `file`, with that mount's unique ID.
    fn place(&self, file: &[u8]) -> Option<(u64, Vec<u8>)> {
        let root = self.root.as_ref()?;
        let below = crate::permissions::trimmed(file)
            .strip_prefix(&root.file[..])
            .filter(|below| below.is_empty() || below[0] == b'/')?;
        Some((self.keeps.as_ref()?.unique(), [&root.place, below].concat()))
    }
    /// [`Self::place`] of the file an open ends at, which the call then
    /// reached through that mount.
    fn ended_at(&self, files: &Files, file: &[u8]) -> Option<Vec<u8>> {
        let (on, place) = self.place(file)?;
        let at = files.namespaced().generated_on(on, &place)?;
        reach_through(&at);
        Some(at.place)
    }
    /// Whether a mount covers its `file`.
    fn covered(&self, files: &Files, file: &[u8]) -> bool {
        self.place(file)
            .is_some_and(|(on, place)| files.namespaced().covered_on(on, &place))
    }
    /// Where `..` from its `file` leads. Where nothing tells the mount's root, the
    /// file it came in by is on it, and what is below that.
    fn up(&self, file: &[u8]) -> Up {
        let top = file == b"/proc";
        let alone = || self.keeps.as_ref().is_some_and(|pin| pin.unmounted());
        let below = |from: &[u8]| {
            file.strip_prefix(from)
                .is_some_and(|rest| rest.first() == Some(&b'/'))
        };
        match &self.root {
            Some(root) if top || root.file == file => match alone() {
                true => Up::Stays,
                false => Up::Out,
            },
            Some(_) => Up::Within,
            None if below(&self.from) => Up::Within,
            None => Up::Unknown,
        }
    }
    /// Whether the mount lets no walk follow a link on it (`nosymfollow`).
    fn follows_none(&self) -> bool {
        self.keeps
            .as_ref()
            .is_some_and(|pin| pin.mount().flags() & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0)
    }
}
/// Where `..` leads from a file on a mount ([`InProc::up`]).
#[derive(Clone, Copy, PartialEq)]
enum Up {
    /// To a directory on it.
    Within,
    /// To where it is mounted.
    Out,
    /// Nowhere: the mount is alone.
    Stays,
    /// Nothing tells: a walk goes on by the file's path then.
    Unknown,
}
/// The ID of the mount `path` is on, `/proc`, `/dev` and what is mounted in
/// them too: that of a file opened there ([`FileHandle::mount_held`]). Files
/// are in one mount by it alone, as those of a mount can be of several devices,
/// and those of one device in several mounts. A last symbolic link is on its
/// own, whatever it leads to.
fn mount_of(c: &Context<'_>, path: &Route) -> u64 {
    c.files.fs().mount_id_at(path, false)
}
/// The mount of the directory that holds the name `path`, whatever is mounted
/// on the name: the one a new or renamed name is made in.
fn mount_of_name(c: &Context<'_>, path: &Route) -> u64 {
    c.files.fs().mount_id_at(&path.parent(), true)
}
/// The path `openat2` opens for `raw` from `dir` with the `RESOLVE_*` flags
/// `resolve`, as Linux's walk with them (`LOOKUP_NO_XDEV` and the rest)
/// goes one name at a time, at most 40 symbolic links:
/// - `RESOLVE_NO_SYMLINKS` follows no link (`ELOOP`), and
///   `RESOLVE_NO_MAGICLINKS` none in `/proc/self/fd` or `exe` and `cwd`
///   (`ELOOP`, `nd_jump_link`).
/// - `RESOLVE_NO_XDEV` crosses no mount (`EXDEV`), as a name, `..`, a link
///   to an absolute path or a magic link may.
/// - `RESOLVE_BENEATH` stays in `dir`: an absolute path or link, `..` out
///   of it and a magic link are `EXDEV`. `RESOLVE_IN_ROOT` takes `dir` as
///   the root, where those stay, but for a magic link (`EXDEV`).
/// - `RESOLVE_CACHED` follows no magic link (`EAGAIN`), as Linux's walk
///   would wait there: told after a walk that follows no link, or one link
///   too many, refuses it, and before who may follow it is asked. Every
///   other name it finds as if it were cached.
///
/// The last name is followed as `open` follows it (not with `O_NOFOLLOW`
/// or `O_CREAT | O_EXCL`); a magic link there is left for the open to take
/// ([`reopen`]). It comes with the mounted proc file system the path is in, and
/// whether the walk came to it by its name, not by `.`, `..` or as the directory
/// it starts in.
///
/// From a directory of a mounted proc file system it goes by the files' own
/// paths while it stays on the mount which that directory is on. Where it leaves
/// that, onto a mount that covers what it came to or by `..` from its root, it
/// goes on by paths alone from the place where that mount shows the file, which
/// lead to what is on top there, and does not come back to the mount.
fn resolve_scoped(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    flags: u32,
    resolve: u64,
) -> Result<Walked, Errno> {
    let named_at = |p: &[u8]| {
        p.split(|&b| b == b'/')
            .filter(|p| !p.is_empty() && *p != b".")
            .fold(Route::from_root("/"), |at, name| at.join(name))
    };
    let fs = c.files.fs();
    let scoped = resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) != 0;
    // The proc file system the walk is in where a path names it as `/proc`: the
    // kernel's own, or that of the directory it starts in. What was looked at
    // before may have entered another.
    crate::proc_mounts::restore(None);
    // One value for the whole walk: other threads may change what `dir` is.
    // An absolute path asks nothing of `dir`, which need not be a directory
    // or open at all then, but for a scoped walk, which starts in it.
    let from = if raw.first() == Some(&b'/') && !scoped {
        None
    } else {
        Some(c.files.walk_from(dir)?)
    };
    let own_root = c.files.root_place();
    let mut start = match &from {
        Some(from) => {
            let start = (c.files).joined_from(&own_root, Some(from.clone()), b".".to_vec())?;
            let start = c.files.reached_by(c.files.kept_in(&own_root, start));
            start.normalized()?
        }
        None => own_root.clone(),
    };
    // In a mounted proc file system it is the one that the directory is in,
    // whatever is mounted over its place now.
    let own = match &from {
        Some(WalkFrom::Cwd(cwd)) => cwd.on.and_then(|on| InProc::of_cwd(c.files, &cwd.path, on)),
        Some(WalkFrom::Descriptor(d)) => InProc::of(c.files, d),
        None => None,
    };
    let mut view = own.map(|(file, view)| {
        start = named_at(&file);
        view
    });
    // A bind mount of the kernel's own files that it starts on, by the
    // directory's own path: it is on that while it is below the mount's root.
    let mut bound = match &from {
        _ if view.is_some() => None,
        Some(WalkFrom::Descriptor(d)) => InProc::bound(c.files, d),
        Some(WalkFrom::Cwd(cwd)) => {
            (cwd.on).and_then(|on| InProc::bound_cwd(c.files, &cwd.path, on))
        }
        None => None,
    };
    InProc::see(&view);
    let mut root = if scoped { start.clone() } else { own_root };
    // Where a scoped walk starts again.
    let first = (root.clone(), view.clone());
    let mut at = if raw.first() == Some(&b'/') {
        if resolve & RESOLVE_BENEATH != 0 {
            return Err(EXDEV);
        }
        root.clone()
    } else {
        start
    };
    // `O_CREAT | O_EXCL` follows no last link either, as `build_open_flags`
    // walks with `O_NOFOLLOW` then.
    let intent = crate::permissions::OpenIntent::of(flags);
    let follow_last = intent.follows_last();
    let trailing_slash = raw.last() == Some(&b'/');
    let mut pending: Vec<Vec<u8>> = raw
        .split(|&b| b == b'/')
        .rev()
        .map(<[u8]>::to_vec)
        .collect();
    let mut links = 0;
    let cached = resolve & RESOLVE_CACHED != 0;
    // Whether the walk knows its root: from the start, or since a `..` or an absolute
    // link asked for it.
    let mut rooted = scoped || raw.first() == Some(&b'/');
    // Has the walk leave the mount at its `file`, which `RESOLVE_NO_XDEV`
    // refuses: the names it goes on from, and those of a scoped walk's root. Where
    // nothing tells the place, they are those of the files' own paths.
    let leave = |view: &mut ProcView, file: &[u8], root: &mut Route| {
        let known = view.as_ref().is_some_and(|at| at.root.is_some());
        if known && resolve & RESOLVE_NO_XDEV != 0 {
            return Err(EXDEV);
        }
        let left = view.take();
        InProc::see(view);
        let place = |file: &[u8]| {
            let place = left.as_ref().and_then(|at| at.place(file));
            named_at(&place.map_or_else(|| file.to_vec(), |(_, place)| place))
        };
        if scoped {
            *root = place(root);
        }
        Ok(place(file))
    };
    let covered =
        |view: &ProcView, file: &[u8]| view.as_ref().is_some_and(|at| at.covered(c.files, file));
    // Whether a mount may show the kernel's files outside `/proc` and `/dev`:
    // most have none, and then no name there needs to be asked for them.
    let elsewhere = c.files.namespaced().shows_generated();
    // A last link whose text ends in a slash asks for a directory too.
    let mut link_slash = false;
    // What the file system gave for the last name, for the next one's search.
    let mut found = None;
    let mut named = false;
    while let Some(part) = pending.pop() {
        if part.is_empty() {
            continue;
        }
        named = !matches!(&part[..], b"." | b"..");
        let here = at.clone();
        bound = bound.filter(|at| at.place(&here).is_some());
        // Before the name is looked up in it, `.` and `..` too.
        let mut known = found.take();
        // A name goes on only from a directory that is there: any other is
        // told when it is looked up, and `.` and `..`, which the path the
        // walk gives does not have, are told here.
        if matches!(&part[..], b"." | b"..") {
            let stat = known.map_or_else(|| walked_to(c, &here, &view), Ok)?;
            if stat.mode & 0o170000 != 0o040000 {
                return Err(Errno::ENOTDIR);
            }
            if Generated::of(&here) == Generated::Outside {
                known = Some(stat);
            }
        }
        if elsewhere || generated(&here) {
            searched_on_way(c, &here, &part, known, &view)?;
        } else {
            crate::permissions::search_one(c.files, &c.process.credentials, &here, &part, known)?;
        }
        match &part[..] {
            b"." => continue,
            b".." => {
                rooted = true;
                // Where the bind mount it is on shows it: the process's root is
                // told by that, and above the mount's own root it goes on there.
                // A scoped walk does not come so far.
                let place = bound.as_ref().filter(|_| !scoped).and_then(|at| {
                    let (_, place) = at.place(&here)?;
                    Some((named_at(&place), at.root.as_ref()?.place == place))
                });
                // Beneath a scoped walk's directory; at the process's root
                // exactly, which a working directory outside it is not.
                let at_root = match &place {
                    Some((place, _)) => place.shown() == root.shown(),
                    None if scoped => here.len() <= root.len(),
                    None => here.shown() == root.shown() || here == b"/",
                };
                if at_root {
                    if resolve & RESOLVE_BENEATH != 0 {
                        return Err(EXDEV);
                    }
                    // What covers the directory it comes back to is on top of it.
                    let top = fs.into_cover(&here);
                    if top.is_some() && resolve & RESOLVE_NO_XDEV != 0 {
                        return Err(EXDEV);
                    }
                    if covered(&view, &here) {
                        at = leave(&mut view, &here, &mut root)?;
                    } else if let Some(top) = top {
                        at = top;
                    }
                    continue;
                }
                if let Some((place, true)) = place {
                    if resolve & RESOLVE_NO_XDEV != 0 {
                        return Err(EXDEV);
                    }
                    bound = None;
                    at = place.parent();
                    continue;
                }
                let up = view.as_ref().map_or(Up::Within, |at| at.up(&here));
                if up == Up::Stays {
                    continue;
                }
                if up != Up::Within {
                    at = leave(&mut view, &here, &mut root)?;
                    if at == b"/" || !scoped && at.shown() == root.shown() {
                        continue;
                    }
                }
                let parent = fs.up(&at).unwrap_or_else(|| at.parent());
                if resolve & RESOLVE_NO_XDEV != 0 && mount_of(c, &parent) != mount_of(c, &at) {
                    return Err(EXDEV);
                }
                at = match covered(&view, &parent) {
                    true => leave(&mut view, &parent, &mut root)?,
                    false => parent,
                };
                continue;
            }
            _ => {}
        }
        at = here.join(&part);
        if covered(&view, &at) {
            at = leave(&mut view, &at, &mut root)?;
        }
        let candidate = at.clone();
        if resolve & RESOLVE_NO_XDEV != 0 && mount_of(c, &candidate) != mount_of(c, &here) {
            return Err(EXDEV);
        }
        let last = pending.iter().all(|p| p.is_empty());
        // With `O_CREAT`, a name with a trailing slash, or one in the last
        // link's text, is `EISDIR`, which the open finds, before any link
        // there is followed.
        if last
            && (!follow_last && !trailing_slash || (trailing_slash || link_slash) && intent.create)
        {
            break;
        }
        // In a proc file system mounted elsewhere, the file's own path tells
        // a magic link.
        let shown = if elsewhere {
            shown_as(c, &candidate, &view)
        } else {
            None
        };
        let made = shown.is_some() || generated(&candidate);
        let file = shown.map_or_else(
            || std::borrow::Cow::Borrowed(&candidate),
            std::borrow::Cow::Owned,
        );
        let magic = made
            && (matches!(
                own_entry(c, &file),
                Some(
                    crate::proc::OwnEntry::Descriptor(_)
                        | crate::proc::OwnEntry::Exe
                        | crate::proc::OwnEntry::Cwd
                        | crate::proc::OwnEntry::Root
                )
            ) || task_path(c, &file).is_some_and(|path| {
                matches!(
                    path.entry,
                    crate::proc::TaskEntry::Descriptor(_)
                        | crate::proc::TaskEntry::Exe
                        | crate::proc::TaskEntry::Cwd
                        | crate::proc::TaskEntry::Root
                )
            }));
        if magic {
            // A process that the file system hides has no links to find, and
            // the link of a descriptor that is not open is not there.
            if own_entry(c, &file).is_none()
                && let Some(path) = task_path(c, &file)
            {
                tasks::find(c, &path)?;
            }
            let linked = linked_descriptor(c, &file);
            // An `exe` link is there, whoever may follow it: that this caller
            // may not is told after the walk's own refusal of any link.
            let exe = matches!(own_entry(c, &file), Some(crate::proc::OwnEntry::Exe))
                || task_path(c, &file)
                    .is_some_and(|path| matches!(path.entry, crate::proc::TaskEntry::Exe));
            if !exe && let Err(error) = &linked {
                return Err(*error);
            }
            if resolve & RESOLVE_NO_SYMLINKS != 0 || follows_none(c, &candidate, &view) {
                return Err(Errno(40)); // ELOOP
            }
            // Where it leads is found only by a walk that may wait, which
            // `RESOLVE_CACHED` does not become (`ECHILD` of `get_link`). One
            // link too many is counted before that.
            if resolve & RESOLVE_CACHED != 0 {
                return Err(if links >= 40 {
                    Errno(40)
                } else {
                    Errno::EAGAIN
                });
            }
            // Who may not follow it is told so before the jump is refused.
            may_follow_task_link(c, &file)?;
            let linked = linked?;
            if resolve & RESOLVE_NO_MAGICLINKS != 0 {
                return Err(Errno(40)); // ELOOP
            }
            let mut landed = None;
            let target = match followed(c, &file, true)? {
                Some(Followed::Path { path, .. }) => {
                    // Its descriptor tells whose `/proc` it is in.
                    landed = linked
                        .as_ref()
                        .and_then(|d| InProc::of(c.files, d))
                        .map(|(_, view)| view);
                    Some(path)
                }
                Some(Followed::File(_)) => None,
                None => match magic_link_directory(c, &file) {
                    Some(Ok(led)) => Some(led),
                    _ => own_link_target(c, &file).map(Route::from_root),
                },
            };
            if resolve & RESOLVE_NO_XDEV != 0
                && (target.as_ref()).is_none_or(|target| mount_of(c, target) != mount_of(c, &here))
            {
                return Err(EXDEV);
            }
            if scoped {
                return Err(EXDEV);
            }
            if last {
                break;
            }
            at = target.ok_or(Errno::ENOTDIR)?.normalized()?;
            named = false;
            view = landed;
            bound = None;
            InProc::see(&view);
            continue;
        }
        if Generated::of(&candidate) == Generated::Outside {
            found = c.files.fs().metadata(&candidate, false).ok();
            if found.is_none_or(|stat| stat.mode & 0o170000 != 0o120000) {
                continue;
            }
            found = None;
        }
        // A namespace's link is a magic link too: a walk that does not wait
        // says so before who may follow it is asked.
        if cached
            && made
            && task_path(c, &file)
                .is_some_and(|path| matches!(path.entry, crate::proc::TaskEntry::Namespace(_)))
        {
            if resolve & RESOLVE_NO_SYMLINKS != 0
                || links >= 40
                || follows_none(c, &candidate, &view)
            {
                return Err(Errno(40)); // ELOOP
            }
            return Err(Errno::EAGAIN);
        }
        let Some(link) = LinkPath::of(c, &candidate)? else {
            continue;
        };
        // Before a walk that follows none refuses it (`pick_link`).
        if last {
            crate::permissions::may_follow_link(c.files, &c.process.credentials, &candidate)?;
        }
        if resolve & RESOLVE_NO_SYMLINKS != 0 || made && follows_none(c, &candidate, &view) {
            return Err(Errno(40)); // ELOOP
        }
        links += 1;
        if links > 40 {
            return Err(Errno(40));
        }
        // A link of the file system's, on a mount that may follow none.
        let target = if generated(&candidate) {
            link.target(c)?
        } else {
            c.files.fs().follow_link(&candidate)?
        };
        at = at.parent();
        named = false;
        link_slash |= last && target.last() == Some(&b'/');
        if target.first() == Some(&b'/') {
            if resolve & RESOLVE_BENEATH != 0 {
                return Err(EXDEV);
            }
            // A walk that has not asked for its root yet takes it for another
            // mount's (`nd_jump_root`).
            if resolve & RESOLVE_NO_XDEV != 0 && (!rooted || mount_of(c, &at) != mount_of(c, &root))
            {
                return Err(EXDEV);
            }
            if scoped {
                (root, view) = first.clone();
            } else {
                view = None;
                bound = None;
            }
            rooted = true;
            at = root.clone();
            InProc::see(&view);
        }
        pending.extend(target.split(|&b| b == b'/').rev().map(<[u8]>::to_vec));
    }
    let mut p = at;
    let view = view.filter(|_| in_proc(&p));
    InProc::see(&view);
    if link_slash || crate::permissions::slash_after_name(raw) {
        p.end_in_slash();
    }
    let bound = bound.filter(|at| at.place(&p).is_some());
    Ok(Walked {
        path: p,
        view,
        named,
        bound,
    })
}
/// Whether the link the kernel makes at `path`, which a walk in `view` came to,
/// is on a mount that lets none follow it (`nosymfollow`).
fn follows_none(c: &Context<'_>, path: &Route, view: &ProcView) -> bool {
    match view {
        Some(at) => at.follows_none(),
        None => {
            c.files.generated_nosymfollow()
                && generated_mount_at(&c.files.namespaced(), &c.files.root_place(), path)
                    .is_some_and(|at| at.flags & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0)
        }
    }
}
/// The kernel's own path of the file it generates at `path`, one of its own
/// or one that a mount shows, whose proc file system the call then sees.
/// `view` is the one a walk is in where `path` is in `/proc`: a mounted one,
/// or what is seen there, which a mount on `/proc` or in it covers.
fn shown_as(c: &Context<'_>, path: &Route, view: &ProcView) -> Option<Route> {
    let at = Generated::of(path);
    if !matches!(at, Generated::Dev | Generated::DevRoot) && !(at.in_proc() && view.is_some()) {
        // A bind mount of the kernel's own `/proc` enters no other.
        crate::proc_mounts::restore(None);
        if let Some((file, _)) = c.files.through_generated(path, false) {
            return Some(file);
        }
    }
    InProc::see(view);
    at.mounted().then(|| path.clone())
}
/// Searches `here` for `part`, as a walk that goes on from it does: a
/// directory of `/proc` as the kernel makes it, wherever it is shown, any
/// other as [`crate::permissions::search_one`] does. The proc file system
/// the walk is in stays.
fn searched_on_way(
    c: &Context<'_>,
    here: &Route,
    part: &[u8],
    known: Option<FileStat>,
    view: &ProcView,
) -> Result<(), Errno> {
    let creds = &c.process.credentials;
    if crate::permissions::unchecked(creds) {
        return Ok(());
    }
    let made = crate::proc_mounts::viewing(crate::proc_mounts::current(), || {
        let file = shown_as(c, here, view).filter(|file| in_proc(file))?;
        if let Some(path) = task_path(c, &file) {
            return Some(tasks::find(c, &path).and_then(|task| tasks::searched(c, &task, &path)));
        }
        // Only the root and `sysvipc` may have a mode that shuts the caller
        // out: the caller's own `fd` lets it in whatever its mode.
        Some(match crate::proc_nodes::directory(c.files, &file) {
            Some(stat) => {
                crate::permissions::permission(creds, &stat, crate::permissions::MAY_EXEC)
            }
            None => Ok(()),
        })
    });
    made.unwrap_or_else(|| crate::permissions::search_one(c.files, creds, here, part, known))
}
/// The status of the file at `path`, no link, that a walk has come to, also
/// of one that the kernel generates or that a mount of `/proc` or `/dev`
/// shows. The proc file system the walk is in stays.
fn walked_to(c: &Context<'_>, path: &Route, view: &ProcView) -> Result<FileStat, Errno> {
    crate::proc_mounts::viewing(crate::proc_mounts::current(), || {
        if let Some(file) = shown_as(c, path, view)
            && let Some((stat, ..)) = generated_stat_of_last(c, &file, true)?
        {
            return Ok(stat);
        }
        c.files.fs().metadata(path, false)
    })
}
/// [`tasks::entered`] for a process's own directory at `path`, if it is one;
/// its `fdinfo` asks for who may read the task (`proc_fdinfo_permission`).
fn task_directory_entered(c: &Context<'_>, path: &[u8]) -> Result<(), Errno> {
    if let Some(task_path) = task_path(c, path) {
        let task = tasks::find(c, &task_path)?;
        task_entered(c, &task, &task_path)?;
    }
    Ok(())
}
/// What the file at `path` of `task` asks of it before its mode is looked at.
fn task_entered(
    c: &Context<'_>,
    task: &tasks::Task,
    path: &crate::proc::TaskPath,
) -> Result<(), Errno> {
    if path.entry == crate::proc::TaskEntry::DescriptorInfos {
        tasks::check(c, task, path.entry)?;
    }
    tasks::entered(c, task, path)
}
/// Where this process's `exe` or `cwd` link at `path` leads, or another
/// task's.
fn own_link_target(c: &Context<'_>, path: &[u8]) -> Option<Vec<u8>> {
    if let Some(entry) = own_entry(c, path) {
        return own_link(c, entry);
    }
    let task_path = task_path(c, path)?;
    let task = tasks::find(c, &task_path).ok()?;
    tasks::link(&task, task_path.entry)?.ok()
}
/// Where the link of a process's `/proc` directory at `path` leads now, as
/// `readlink` reads it: a descriptor's file, the program, the current
/// directory or the root, of this process or of another one that the
/// reader may look at ([`tasks::check`]). `ENOENT` once it is gone.
fn task_link(c: &Context<'_>, path: &[u8]) -> Result<Vec<u8>, Errno> {
    match own_entry(c, path) {
        Some(crate::proc::OwnEntry::Descriptor(n)) => {
            let d = c
                .files
                .starting_descriptor(u64::from(n))
                .map_err(|_| Errno::ENOENT)?;
            return link_target(&Holder::of(c), &d);
        }
        Some(entry) => {
            let target = own_link(c, entry).ok_or(Errno::ENOENT)?;
            return Ok(if own_left(c, entry) {
                b"/".to_vec()
            } else {
                target
            });
        }
        None => {}
    }
    let task_path = task_path(c, path).ok_or(Errno::ENOENT)?;
    let task = tasks::find(c, &task_path)?;
    let target = tasks::link(&task, task_path.entry).ok_or(Errno::ENOENT)?;
    tasks::check(c, &task, task_path.entry)?;
    if tasks::left(&task, task_path.entry) {
        return target.map(|_| b"/".to_vec());
    }
    target
}
/// Whether the link of a process's `/proc` directory at `path` is the
/// `cwd` of one whose working directory was removed, which `readlink` marks
/// ([`deleted`]).
fn task_link_removed(c: &Context<'_>, path: &[u8]) -> bool {
    if let Some(entry) = own_entry(c, path) {
        return own_removed(c, entry);
    }
    task_path(c, path).is_some_and(|path| {
        tasks::find(c, &path).is_ok_and(|task| tasks::removed(&task, path.entry))
    })
}
/// The file that opening guest path `p` gives, and the path its descriptor
/// records: the generated files, a link in `/proc/self/fd` opened again,
/// or the filesystem's file.
/// `O_TMPFILE` in the directory `p`, as Linux's `vfs_tmpfile`: a directory
/// the thread may write and search (`EACCES`), not an immutable one, as a
/// process's or a thread's is (`EPERM`), of a file system that makes such files
/// (`EOPNOTSUPP`, as `/proc`'s), and a regular file there with no name, of the
/// mode and owner any file the thread makes there has. Its path is the
/// directory's, with the name `#<inode>` taken away, where nothing is found.
fn open_tmpfile(
    c: &mut Context<'_>,
    p: &Route,
    flags: u32,
    mode: u32,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    use crate::permissions::{MAY_EXEC, MAY_WRITE};
    // It takes only a directory, whatever slashes ask for one. One after
    // `/proc` stays, with which the kernel tells the mode that has now.
    let p = match crate::permissions::trimmed(p) {
        b"" | b"/proc" => p,
        name => &p.prefix(name.len()),
    };
    // A last link that is not followed is no directory.
    if !crate::permissions::OpenIntent::of(flags).may_follow() {
        let last = if generated(p) {
            generated_stat(c, p, false)?.map(|(stat, ..)| stat)
        } else {
            c.files.fs().metadata(p, false).ok()
        };
        if last.is_some_and(|last| last.mode & 0o170000 == 0o120000) {
            return Err(Errno::ENOTDIR);
        }
    }
    // The root of a proc file system, by whatever path: one with a slash after
    // it tells the mode that has now.
    let root = Route::from_root(&b"/proc/"[..]);
    let p = if is_proc(c, p) { &root } else { p };
    let dir = if generated(p) {
        generated_stat(c, p, true)?.ok_or(Errno::ENOENT)?.0
    } else {
        match c.files.fs().metadata(p, true) {
            Ok(dir) => dir,
            // A link on the way to a file the kernel generates.
            Err(e) => {
                let target = generated_target(c, p, true, e)?;
                // Nothing has asked for the search of the directories past a
                // link of `/proc`, so no file is made there.
                if !generated(&target)
                    && c.files
                        .fs()
                        .metadata(&target, true)
                        .is_ok_and(|end| end.mode & 0o170000 == 0o040000)
                {
                    return Err(e);
                }
                return open_tmpfile(c, &target, flags, mode);
            }
        }
    };
    if dir.mode & 0o170000 != 0o040000 {
        return Err(Errno::ENOTDIR);
    }
    if generated(p) {
        // The directory that `self`, `thread-self` and dots lead to.
        let at = own_proc(c, &generated_dots(c, p)?);
        may_write_directory(c, crate::permissions::trimmed(&at), &dir)?;
        return Err(Errno::EOPNOTSUPP);
    }
    crate::permissions::permission(&c.process.credentials, &dir, MAY_WRITE | MAY_EXEC)?;
    let chosen = Chosen::of(&c.process.credentials, &dir, mode & 0o7777);
    let new = chosen.made_by(&c.process.credentials, c.files.umask());
    // The directory itself, its `.`, `..` and links taken, as Linux keeps its
    // dentry for the file's parent.
    let p = resolved(c.files, p).unwrap_or_else(|| p.clone());
    let file = c.files.fs().tmpfile(&p, flags, new)?;
    let mut path = p.into_shown();
    if path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(format!("#{}", file.stat()?.inode).as_bytes());
    Ok((file, path))
}
/// Whether `p` leads to the root of the proc file system on `/proc`, by links
/// that a lookup may follow.
fn is_proc(c: &Context<'_>, p: &Route) -> bool {
    looked_up_at(c.files, p).is_some_and(|p| p[..] == b"/proc"[..])
        && c.files
            .namespaced()
            .generated_mount_in(&Route::from_root("/"), &Route::from_root("/proc"), false)
            .is_some_and(|on| on.file == b"/proc")
}
/// Whether the thread may write and search the kernel's directory at `p` with
/// status `stat`, as `inode_permission` asks it. The directory of a process or
/// a thread in `/proc` is immutable, one in `/proc/sys` lets no one write, not
/// root either, and a process may do all to its own descriptors' directory.
fn may_write_directory(c: &Context<'_>, p: &[u8], stat: &FileStat) -> Result<(), Errno> {
    use crate::permissions::{MAY_EXEC, MAY_WRITE};
    use crate::proc::{OwnEntry, TaskEntry};
    if Generated::of(p) == Generated::Proc {
        if p == b"/proc/sys" || p.starts_with(b"/proc/sys/") {
            return Err(Errno::EACCES);
        }
        match own_entry(c, p) {
            Some(OwnEntry::Directory) => return Err(Errno::EPERM),
            Some(OwnEntry::Descriptors) => return Ok(()),
            _ => {}
        }
        match task_path(c, p) {
            Some(path) if path.entry == TaskEntry::Directory => return Err(Errno::EPERM),
            Some(path)
                if path.pid == c.process.pid
                    && matches!(path.entry, TaskEntry::Descriptors | TaskEntry::MappedFiles) =>
            {
                return Ok(());
            }
            _ => {}
        }
    }
    crate::permissions::permission(&c.process.credentials, stat, MAY_WRITE | MAY_EXEC)
}
/// Whether the kernel's `path` in `/dev` or `/dev/pts` is a device that is
/// there.
fn a_device(c: &Context<'_>, path: &[u8]) -> bool {
    use crate::devices::Entry;
    match crate::devices::entry(path) {
        Some(Entry::Slave(number)) => number.is_some_and(|n| {
            crate::pty::Devpts::at(&c.files.devpts, path).is_some_and(|pts| pts.named(n).is_some())
        }),
        Some(Entry::Device(_) | Entry::Ptmx { .. } | Entry::Userfaultfd | Entry::Tty) => true,
        _ => false,
    }
}
fn open_path(
    c: &mut Context<'_>,
    p: &Route,
    flags: u32,
    chosen: Chosen,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    let mode = chosen.mode;
    let intent = crate::permissions::OpenIntent::of(flags);
    let dotted = generated_dots(c, p)?;
    if dotted != *p {
        return open_path(c, &dotted, flags, chosen);
    }
    if let Some(target) = crate::devices::through_link(p) {
        return open_path(c, &Route::from_root(target), flags, chosen);
    }
    if outside_subset(c, p) {
        return Err(Errno::ENOENT);
    }
    generated_directories_on_the_way(c, p, !intent.create)?;
    if intent.takes_link()
        && let Some(mut link) = LinkPath::of(c, p)?
    {
        // The link's inode, as `lstat` of the path shows it.
        if p.starts_with(b"/proc/")
            && let Some((stat, ..)) = generated_stat(c, p, false)?
        {
            // `/proc/self` and `/proc/thread-self` are procfs's own.
            if !matches!(p.shown(), b"/proc/self" | b"/proc/thread-self") {
                link.inode = proc_lookup(c, p, &stat);
            }
            link.stat = stat;
        }
        return Ok((Arc::new(link), p.to_vec()));
    }
    // A device on a mount without devices (`may_open_dev`), once its lookup
    // found that it is no directory where one is asked for.
    if flags & (O_PATH | 0o200000) == 0 && a_device(c, p) && mount_says(c.files, p, ST_NODEV) {
        return Err(Errno::EACCES);
    }
    // `/dev/tty`: the controlling terminal, when it is one of the
    // emulator's pseudo-terminals. It is no directory (`ENOTDIR`), which
    // the open finds of the node before it looks for a terminal.
    if p == b"/dev/tty" && flags & 0o200000 != 0 {
        return Err(Errno::ENOTDIR);
    }
    // `may_open`'s permission of the node, before `tty_open` looks for the
    // controlling terminal.
    if p == b"/dev/tty" && flags & O_PATH == 0 {
        crate::permissions::permission(
            &c.process.credentials,
            &c.files.dev_nodes.stat(crate::devices::Entry::Tty),
            open_mask(flags),
        )?;
    }
    // `O_PATH` opens the name alone (`FMODE_PATH`, no `tty_open`), with or
    // without a controlling terminal.
    if p == b"/dev/tty"
        && flags & O_PATH == 0
        && let Some(file) = crate::pty::open_controlling(c, flags)
    {
        return Ok((file?, p.to_vec()));
    }
    // An open of a pseudo-terminal, of the controlling terminal or of
    // `userfaultfd`'s device, makes or changes something, which an open of
    // its path does not.
    if flags & O_PATH != 0
        && let Some(
            entry @ (crate::devices::Entry::Ptmx { .. }
            | crate::devices::Entry::Slave(Some(_))
            | crate::devices::Entry::Tty
            | crate::devices::Entry::Userfaultfd),
        ) = crate::devices::entry(p)
    {
        let (stat, ..) = generated_stat(c, p, true)?.ok_or(Errno::ENOENT)?;
        let node = match entry {
            crate::devices::Entry::Slave(Some(index)) => {
                Inode::Slave(crate::pty::SlaveNode::named(c, p, index)?)
            }
            _ => Inode::Device(crate::devices::Node::new(entry, &c.files.nodes_of(p))),
        };
        let file = Shown::Node(stat, node);
        return Ok((Arc::new(PathOnly { file, flags }), p.to_vec()));
    }
    let file: Arc<dyn FileHandle> = if let Some(entry) = crate::devices::entry(p) {
        const O_DIRECTORY: u32 = 0o200000;
        match entry {
            crate::devices::Entry::Slave(None) => return Err(Errno::ENOENT),
            crate::devices::Entry::Mqueue => crate::mqueue::MountedRoot::open(c, flags)?,
            crate::devices::Entry::Queue => {
                let name = crate::mqueue::mounted_name(p).ok_or(Errno::ENOENT)?;
                crate::mqueue::open_mounted(c, name, flags, mode)?
            }
            crate::devices::Entry::Ptmx { .. } | crate::devices::Entry::Slave(_)
                if flags & O_DIRECTORY != 0 =>
            {
                return Err(Errno::ENOTDIR);
            }
            // `may_open`'s `inode_permission` for the access asked, which
            // devpts's own ptmx, of mode 0, refuses a user without
            // `CAP_DAC_OVERRIDE`.
            crate::devices::Entry::Ptmx { devpts } => {
                crate::permissions::permission(
                    &c.process.credentials,
                    &c.files.nodes_of(p).stat(entry),
                    open_mask(flags),
                )?;
                let place =
                    crate::proc_mounts::reached(p).map(crate::proc_mounts::Through::into_place);
                crate::pty::open_master(c, flags, devpts.then_some(&p[..]), place)?
            }
            // `may_open`'s `inode_permission` of the mode and owner the
            // terminal has now, before `tty_open` looks at its state.
            crate::devices::Entry::Slave(Some(n)) => {
                if let Some((stat, ..)) = generated_stat(c, p, true)? {
                    crate::permissions::permission(
                        &c.process.credentials,
                        &stat,
                        open_mask(flags),
                    )?;
                }
                crate::pty::open_named(c, p, n, flags)?
            }
            // No controlling terminal here, in the session outside the
            // emulator: the host's `/dev/tty` where a mount shows it, else
            // none to open (`ENXIO`), as Linux's `tty_open_current_tty`.
            crate::devices::Entry::Tty => match c.files.fs().open(p, flags, mode) {
                Err(Errno::ENOENT) => return Err(Errno(6)),
                opened => opened?,
            },
            // A directory opens only for reading, a device not as one.
            crate::devices::Entry::Directory | crate::devices::Entry::Pts
                if opens_to_write(flags) =>
            {
                return Err(Errno::EISDIR);
            }
            // `may_open` of the mode `/dev` or `/dev/pts` has now, and an
            // `fstat` that shows it as it is then.
            crate::devices::Entry::Directory | crate::devices::Entry::Pts => {
                let nodes = c.files.nodes_of(p);
                if flags & O_PATH == 0 {
                    crate::permissions::permission(
                        &c.process.credentials,
                        &nodes.stat(entry),
                        open_mask(flags),
                    )?;
                }
                let of = Arc::clone(&nodes);
                let names = c.files.dev_names.clone();
                let stat = move || match entry {
                    crate::devices::Entry::Pts => nodes.stat(entry),
                    _ => dev_stat(&nodes, &names),
                };
                Arc::new(
                    crate::proc::OwnDirectory::opened(flags, stat())
                        .of_devices(crate::devices::Node::new(entry, &of))
                        .stat_from(Arc::new(stat)),
                )
            }
            crate::devices::Entry::Device(_) if flags & O_DIRECTORY != 0 => {
                return Err(Errno::ENOTDIR);
            }
            // `may_open`'s `inode_permission` for the access asked, of the
            // mode the node has now; an `O_PATH` open asks none.
            crate::devices::Entry::Device(kind) => {
                if flags & O_PATH == 0 {
                    crate::permissions::permission(
                        &c.process.credentials,
                        &c.files.dev_nodes.stat(entry),
                        open_mask(flags),
                    )?;
                }
                Arc::new(crate::devices::Device::new(
                    kind,
                    flags,
                    Some(Arc::clone(c.shared_host)),
                    &c.files.dev_nodes,
                ))
            }
            crate::devices::Entry::Userfaultfd if flags & O_DIRECTORY != 0 => {
                return Err(Errno::ENOTDIR);
            }
            // `may_open`'s `inode_permission` for the access asked: the
            // node is root's, of mode 0600.
            crate::devices::Entry::Userfaultfd => {
                crate::permissions::permission(
                    &c.process.credentials,
                    &c.files.dev_nodes.stat(entry),
                    open_mask(flags),
                )?;
                Arc::new(crate::userfaultfd::Device::new(flags, &c.files.dev_nodes))
            }
            crate::devices::Entry::Link(_) if !intent.may_follow() => {
                return Err(Errno(40)); // ELOOP
            }
            crate::devices::Entry::Link(target) => {
                return open_path(c, &Route::from_root(target), flags, chosen);
            }
        }
    } else if let Some(namespace) = namespace_at(c, p, false)? {
        // The namespace a mount shows here, whose file is no link.
        if intent.makes_only() {
            return Err(Errno::EEXIST);
        }
        Arc::new(opened_namespace(c, namespace, flags)?)
    } else if let Some(table) = crate::proc::mount_table(p) {
        // The zombie leader's directory, once the leader has ended, has no
        // `nsproxy`, whose mounts Linux's `mounts_open_common` refuses.
        if own_leader_gone(c) {
            return Err(Errno::EINVAL);
        }
        own_open_check(c, p, flags)?;
        // The mounts at each read of the namespace and root it has now.
        let stat = own_stat(c, crate::proc::stat(0));
        let owner = proc_lookup(c, p, &stat).unwrap_or_default();
        Arc::new(crate::proc::mounts_file(
            MountView {
                fs: Arc::clone(c.files.fs().whole()),
                root: c.files.root(),
                table: c.files.mount_table(),
            },
            table,
            (flags, stat, owner),
        ))
    } else if tasks::is_root(p) {
        if opens_to_write(flags) {
            return Err(Errno::EISDIR);
        }
        directory_open_check(c, p, flags)?;
        Arc::new(crate::proc::OwnDirectory::opened(
            flags,
            crate::proc::root_stat(),
        ))
    } else if let Some(path) = task_path(c, p) {
        let task = tasks::find(c, &path)?;
        let link = tasks::link(&task, path.entry).is_some();
        // What the file is, and whose: an open checks a regular file's mode
        // for its owner first, as Linux's `may_open` does before the file's
        // own open (`generic_permission`, `EACCES`); `O_PATH` checks nothing.
        let file_stat = match () {
            () if link => None,
            () if flags & O_PATH != 0 => match tasks::stat(c, p, &task, path.entry, false) {
                // The number of an `fdinfo` is closed: its name is not there. Or
                // its directory may not be searched.
                Err(e)
                    if matches!(e, Errno::ENOENT | Errno::EACCES)
                        && matches!(path.entry, crate::proc::TaskEntry::DescriptorInfo(_)) =>
                {
                    return Err(e);
                }
                stat => stat.ok(),
            },
            () => Some(tasks::stat(c, p, &task, path.entry, false)?),
        }
        .map(|(stat, ..)| stat);
        // A directory opens for reading only, which is asked first.
        if flags & O_PATH == 0
            && opens_to_write(flags)
            && file_stat.is_some_and(|stat| stat.mode & 0o170000 == 0o040000)
        {
            return Err(Errno::EISDIR);
        }
        if flags & O_PATH == 0 {
            tasks::entered(c, &task, &path)?;
        }
        // The mode of `ns` lets others search it and not read it.
        let moded = |stat: &FileStat| {
            stat.mode & 0o170000 == 0o100000 || path.entry == crate::proc::TaskEntry::Namespaces
        };
        if flags & O_PATH == 0
            && let Some(stat) = file_stat.filter(moded)
        {
            crate::permissions::permission(&c.process.credentials, &stat, open_mask(flags))?;
        }
        // `O_PATH` does not open a file, so it skips the check that an open
        // of `environ` or `maps` makes; a link is checked as it is followed.
        if flags & O_PATH == 0 || link {
            // An open that follows no link comes only to the check of its name.
            match intent.may_follow() {
                true => tasks::check(c, &task, path.entry)?,
                false => tasks::named(c, &task, path.entry)?,
            }
        }
        // A link of `ns` leads to its namespace's file, which it opens as
        // Linux's `proc_ns_get_link` does.
        if let crate::proc::TaskEntry::Namespace(entry) = path.entry {
            const O_DIRECTORY: u32 = 0o200000;
            let namespace = tasks::namespace(&task, entry).ok_or(Errno::ENOENT)?;
            if intent.refuses_link() {
                return Err(Errno(40)); // ELOOP
            }
            if intent.makes_only() {
                return Err(Errno::EEXIST);
            }
            if flags & O_DIRECTORY != 0 {
                return Err(Errno::ENOTDIR);
            }
            let file = opened_namespace(c, namespace, flags)?;
            return Ok((Arc::new(file), p.to_vec()));
        }
        if let (crate::proc::TaskEntry::NetFile(file), Some(stat)) = (path.entry, file_stat) {
            return Ok((tasks::net_file(c, &task, file, (flags, stat))?, p.to_vec()));
        }
        // The user namespace's files take one write, as Linux's
        // `proc_uid_map_write` and `proc_setgroups_write`: opened for writing
        // by whom their mode lets, and `setgroups` only with CAP_SYS_ADMIN
        // in the namespace (`proc_setgroups_open`'s `EACCES`).
        let creds = &c.process.credentials;
        if let crate::proc::TaskEntry::IdMap(_) | crate::proc::TaskEntry::Setgroups = path.entry
            && flags & 3 != 0
        {
            let (stat, ..) = tasks::stat(c, p, &task, path.entry, false)?;
            crate::permissions::permission(creds, &stat, crate::permissions::MAY_WRITE)?;
            if path.entry == crate::proc::TaskEntry::Setgroups
                && paludarium_host::fs::lets_write(flags)
                && !creds.capable_in(crate::credentials::CAP_SYS_ADMIN, &task.user())
            {
                return Err(Errno::EACCES);
            }
        }
        // The inode an open file holds, whose owner each later lookup of
        // its path gives it (`pid_revalidate`).
        let owner = file_stat
            .as_ref()
            .and_then(|stat| proc_lookup(c, p, stat))
            .unwrap_or_default();
        // `O_PATH` takes the place of a file whose own open refuses the task
        // or the caller.
        let place_of = |refused: Errno| match file_stat {
            Some(stat) if flags & O_PATH != 0 => {
                let file = crate::proc::GeneratedFile::open(Vec::new(), flags)
                    .with_stat(stat)
                    .with_owner(Arc::clone(&owner));
                Ok((Arc::new(file) as Arc<_>, p.to_vec()))
            }
            _ => Err(refused),
        };
        // The mount namespace and root the open takes, which an ended task
        // no longer has (`EINVAL`).
        let mount_view = match path.entry {
            crate::proc::TaskEntry::Mounts(_) => match tasks::mounts(&task) {
                None => return place_of(Errno::EINVAL),
                view => view,
            },
            _ => None,
        };
        let at_read = (
            flags,
            file_stat.unwrap_or_else(|| crate::proc::stat(0)),
            Arc::clone(&owner),
        );
        // The user namespace's files take one write, as Linux's
        // `proc_uid_map_write` and `proc_setgroups_write`, and read the
        // namespace the task was in at the open.
        if let crate::proc::TaskEntry::IdMap(_) | crate::proc::TaskEntry::Setgroups = path.entry {
            let ids = match path.entry {
                crate::proc::TaskEntry::IdMap(ids) => Some(ids),
                _ => None,
            };
            // The thread that writes, whose credentials Linux's
            // `new_idmap_permitted` asks too, beside the opener's.
            let processes = Arc::downgrade(c.processes);
            let writer = Box::new(move || crate::proc::caller_credentials(&*processes.upgrade()?));
            let file = crate::users::map_file(task.user(), ids, creds.clone(), writer, at_read);
            return Ok((Arc::new(file), p.to_vec()));
        }
        if let (crate::proc::TaskEntry::Mounts(table), Some(view)) = (path.entry, mount_view) {
            let file = crate::proc::mounts_file(view, table, at_read);
            return Ok((Arc::new(file), p.to_vec()));
        }
        if let crate::proc::TaskEntry::Maps(kind) = path.entry {
            return Ok((
                tasks::maps(
                    (&task, tasks::held(c.processes, &task, path.pid)),
                    kind,
                    flags,
                    tasks::reader_root(c, c.files.root()),
                    owner,
                ),
                p.to_vec(),
            ));
        }
        if path.entry == crate::proc::TaskEntry::Pagemap {
            return tasks::pagemap(&task, flags, Arc::clone(&owner))
                .map(|file| (file, p.to_vec()))
                .or_else(place_of);
        }
        if path.entry == crate::proc::TaskEntry::Mem {
            return tasks::mem(c, &task, flags, Arc::clone(&owner))
                .map(|file| (file, p.to_vec()))
                .or_else(place_of);
        }
        if path.entry == crate::proc::TaskEntry::Io {
            return Ok((tasks::io(c.processes, &task, flags, owner), p.to_vec()));
        }
        if path.entry == crate::proc::TaskEntry::Personality {
            return Ok((
                tasks::personality(c.processes, &task, flags, owner),
                p.to_vec(),
            ));
        }
        if let crate::proc::TaskEntry::Oom(kind) = path.entry {
            return Ok((tasks::oom(c.processes, &task, kind, at_read), p.to_vec()));
        }
        if path.entry == crate::proc::TaskEntry::CoredumpFilter {
            return Ok((
                tasks::coredump_filter(c.processes, &task, at_read),
                p.to_vec(),
            ));
        }
        if path.entry == crate::proc::TaskEntry::Syscall {
            return Ok((tasks::syscall(c.processes, &task, flags, owner), p.to_vec()));
        }
        if path.entry == crate::proc::TaskEntry::Wchan {
            return Ok((tasks::wchan(c.processes, &task, flags, owner), p.to_vec()));
        }
        if let Some(file) = tasks::at_read_file(c, &task, path.entry, at_read) {
            return Ok((file, p.to_vec()));
        }
        if path.entry == crate::proc::TaskEntry::ClearRefs {
            return Ok((
                tasks::clear_refs(c.processes, &task, flags, owner),
                p.to_vec(),
            ));
        }
        // A link of `fd` opens its descriptor's file again, as this
        // process's own does.
        if let crate::proc::TaskEntry::Descriptor(n) = path.entry {
            let d = tasks::descriptor(&task, n).ok_or(Errno::ENOENT)?;
            if intent.makes_only() {
                return Err(Errno::EEXIST);
            }
            if intent.refuses_link() {
                return Err(Errno(40)); // ELOOP
            }
            let holder = tasks::holder(&task).ok_or(Errno::ENOENT)?;
            return reopen_descriptor(c, &holder, d, flags, mode);
        }
        // A link of `map_files` opens the mapping's file again, for a
        // caller that may follow it (`EPERM`), as Linux's
        // `proc_map_files_get_link` jumps to it.
        if let crate::proc::TaskEntry::MappedFile(start, end) = path.entry {
            let vma = tasks::mapped_file(&task, start, end).ok_or(Errno::ENOENT)?;
            if intent.refuses_link() {
                return Err(Errno(40)); // ELOOP
            }
            if !intent.takes_link() {
                tasks::may_follow_mapped(c)?;
            }
            if intent.makes_only() {
                return Err(Errno::EEXIST);
            }
            let d = tasks::mapped_open_file(&task, &vma).ok_or(Errno::ENOENT)?;
            tasks::ends_as_its_file(c, &d);
            let holder = tasks::holder(&task).ok_or(Errno::ENOENT)?;
            return reopen_descriptor(c, &holder, d, flags, mode);
        }
        if let Some(content) = tasks::content(c, &task, path.entry) {
            let file = crate::proc::GeneratedFile::open(content, flags);
            let file = if path.entry == crate::proc::TaskEntry::Auxv {
                file.not_seq_opened()
            } else {
                file
            };
            Arc::new(match file_stat {
                Some(stat) => file.with_stat(stat).with_owner(owner),
                None => file,
            })
        } else if let Some(target) = tasks::link(&task, path.entry) {
            // `exe`, `cwd`, `thread-self`, `net` and `mounts` are links,
            // which O_NOFOLLOW does not follow; the last three's are
            // relative to /proc.
            let led = target?;
            let target = jumped_to(led.clone())?;
            let mut target = tasks::place(c, &task, path.entry, target);
            if intent.refuses_link() {
                return Err(Errno(40)); // ELOOP
            }
            if matches!(
                path.entry,
                crate::proc::TaskEntry::ThreadLink
                    | crate::proc::TaskEntry::NetLink
                    | crate::proc::TaskEntry::MountsLink
            ) {
                target = Route::from_root("/proc/").followed_by(&target);
            } else if let Some(d) = linked_descriptor(c, p)? {
                if intent.makes_only() {
                    return Err(Errno::EEXIST);
                }
                let holder = tasks::holder(&task).ok_or(Errno::ENOENT)?;
                return reopen_descriptor(c, &holder, d, flags, mode);
            } else {
                // The mount of the directory the link led to, not of one
                // the task went to since.
                let on = tasks::on_mount(&task, path.entry, &led);
                return open_jumped(c, (target, on), flags, mode);
            }
            return open_path(c, &target, flags, chosen);
        } else {
            let (mut stat, ..) = tasks::stat(c, p, &task, path.entry, false)?;
            if opens_to_write(flags) {
                return Err(Errno::EISDIR);
            }
            stat.inode = match owner.number {
                0 => task_inode(c, p),
                number => number,
            };
            let held = tasks::held(c.processes, &task, path.pid);
            let directory = crate::proc::OwnDirectory::opened(flags, stat).of_task(held.clone());
            let directory = if path.entry == crate::proc::TaskEntry::Descriptors {
                directory.counting(tasks::live_descriptors(held))
            } else if path.entry == crate::proc::TaskEntry::Threads {
                directory.with_threads(tasks::live_threads(held))
            } else {
                directory
            };
            // The process's or thread's directory and its `ns` take their
            // owner at each `fstat` (`pid_getattr`); the others their
            // inode's, as the files do.
            let directory = match path.entry {
                crate::proc::TaskEntry::Directory | crate::proc::TaskEntry::Namespaces => directory
                    .owned_by(tasks::live_owner(
                        c.processes,
                        &task,
                        path.entry == crate::proc::TaskEntry::Directory,
                    )),
                _ => directory,
            };
            Arc::new(directory.of_inode(owner))
        }
    } else if let Some(entry) = crate::sysctl::entry(c, p) {
        crate::sysctl::open(c, entry, flags)?
    } else if crate::proc::is_sysvipc(p) {
        if opens_to_write(flags) {
            return Err(Errno::EISDIR);
        }
        directory_open_check(c, p, flags)?;
        Arc::new(crate::proc::OwnDirectory::opened(flags, sysvipc_stat()))
    } else if let Some(entry) = crate::proc::system_entry(p) {
        // Its 0444 mode checked as any file's (`may_open`): a write takes
        // what only root's `CAP_DAC_OVERRIDE` overrides.
        own_open_check(c, p, flags)?;
        system_file(c, entry, flags)
    } else if let Some(entry) = own_entry(c, p) {
        own_open_check(c, p, flags)?;
        // The inode an open file holds, whose owner each later lookup of
        // its path gives it (`pid_revalidate`).
        let stat = other_generated_stat(c, p, false).map(|(stat, ..)| stat);
        let owner = stat
            .as_ref()
            .and_then(|stat| proc_lookup(c, p, stat))
            .unwrap_or_default();
        // Its `status`, `stat`, `cmdline`, `environ` and `comm` are made at
        // each read as another process's are, from what it has published
        // of itself by then.
        if let crate::proc::OwnEntry::DescriptorInfo(n) = entry
            && c.tid == c.process.pid
        {
            // One whose number is closed has none.
            let opened = (flags, stat.ok_or(Errno::ENOENT)?, owner);
            let file = tasks::own_descriptor_info(c, n, opened)?;
            return Ok((file, p.to_vec()));
        }
        if let Some(task_entry) = own_at_read(entry) {
            let path = crate::proc::TaskPath {
                pid: c.process.pid,
                tid: None,
                entry: task_entry,
            };
            let task = tasks::find(c, &path)?;
            // An `fdinfo` whose number is closed.
            if stat.is_none() && matches!(entry, crate::proc::OwnEntry::DescriptorInfo(_)) {
                return Err(Errno::ENOENT);
            }
            let shown = stat.unwrap_or_else(|| own_stat(c, crate::proc::stat(0)));
            if let Some(file) =
                tasks::at_read_file(c, &task, task_entry, (flags, shown, Arc::clone(&owner)))
            {
                return Ok((file, p.to_vec()));
            }
        }
        // `exe` and `cwd` are links, which O_NOFOLLOW does not follow.
        if let Some(target) = own_link(c, entry) {
            if intent.refuses_link() {
                return Err(Errno(40)); // ELOOP
            }
            if let Some(d) = linked_descriptor(c, p)? {
                if intent.makes_only() {
                    return Err(Errno::EEXIST);
                }
                let holder = Holder::of(c);
                return reopen_descriptor(c, &holder, d, flags, mode);
            }
            let on = match entry {
                crate::proc::OwnEntry::Cwd => c.files.current_cwd().on,
                // Another thread may have changed the root since the link was
                // read.
                crate::proc::OwnEntry::Root => c.files.view().on_mount_at(true, &target),
                _ => None,
            };
            return open_jumped(c, (own_led(c, entry, target)?, on), flags, mode);
        }
        let number = owner.number;
        let own_directory = |stat| FileStat {
            inode: number,
            ..own_stat(c, stat)
        };
        match entry {
            // `/proc/self` is a link, which O_NOFOLLOW does not follow.
            crate::proc::OwnEntry::Directory if p == b"/proc/self" && !intent.may_follow() => {
                return Err(Errno(40)); // ELOOP
            }
            // A directory opens only for reading.
            crate::proc::OwnEntry::Directory
            | crate::proc::OwnEntry::Descriptors
            | crate::proc::OwnEntry::DescriptorInfos
                if opens_to_write(flags) =>
            {
                return Err(Errno::EISDIR);
            }
            // Its owner at each `fstat` (`pid_getattr`).
            crate::proc::OwnEntry::Directory => Arc::new(
                crate::proc::OwnDirectory::opened(
                    flags,
                    own_directory(crate::proc::task_directory_stat(false)),
                )
                .of_task(own_held(c))
                .owned_by(tasks::own_live_owner(
                    c.processes,
                    c.process.pid,
                    c.process.pid,
                    true,
                ))
                .of_inode(owner),
            ),
            crate::proc::OwnEntry::Descriptors => {
                let held = own_held(c);
                Arc::new(
                    crate::proc::OwnDirectory::opened(
                        flags,
                        own_directory(crate::proc::descriptors_stat()),
                    )
                    .of_task(held.clone())
                    .counting(tasks::live_descriptors(held))
                    .of_inode(owner),
                )
            }
            crate::proc::OwnEntry::DescriptorInfos => Arc::new(
                crate::proc::OwnDirectory::opened(
                    flags,
                    own_directory(crate::proc::directory_stat()),
                )
                .of_task(own_held(c))
                .of_inode(owner),
            ),
            // Opened above while the descriptor is open.
            crate::proc::OwnEntry::DescriptorInfo(_) => return Err(Errno::ENOENT),
            // Opened above.
            crate::proc::OwnEntry::Status
            | crate::proc::OwnEntry::Stat
            | crate::proc::OwnEntry::Cmdline
            | crate::proc::OwnEntry::Environ
            | crate::proc::OwnEntry::Comm
            | crate::proc::OwnEntry::Exe
            | crate::proc::OwnEntry::Cwd
            | crate::proc::OwnEntry::Root => return Err(Errno::ENOENT),
            crate::proc::OwnEntry::Maps
            | crate::proc::OwnEntry::Smaps
            | crate::proc::OwnEntry::SmapsRollup => Arc::new(crate::proc::maps_file(
                (Some(c.mem.view()), own_held(c)),
                c.group.start_stack(),
                flags,
                tasks::reader_root(c, c.files.root()),
                match entry {
                    crate::proc::OwnEntry::Smaps => crate::proc::MapsKind::Smaps,
                    crate::proc::OwnEntry::SmapsRollup => crate::proc::MapsKind::Rollup,
                    _ => crate::proc::MapsKind::Maps,
                },
                owner,
            )),
            crate::proc::OwnEntry::NumaMaps => {
                let view = c.processes.view(c.process.pid).ok_or(Errno(3))?;
                Arc::new(crate::proc::numa_maps_file(
                    (Some(c.mem.view()), own_held(c)),
                    c.group.start_stack(),
                    flags,
                    tasks::reader_root(c, c.files.root()),
                    tasks::policies(&view.group, c.process.pid),
                    owner,
                ))
            }
            crate::proc::OwnEntry::Pagemap => {
                Arc::new(crate::proc::PagemapFile::open(c.mem.view(), flags, owner))
            }
            crate::proc::OwnEntry::Descriptor(n) => {
                // A link for a descriptor that is not open is not there
                // (ENOENT), whatever the flags. One that is, is a symbolic
                // link that names a file there is: O_NOFOLLOW does not follow
                // it (ELOOP) but with O_PATH, and O_CREAT | O_EXCL finds it
                // there (EEXIST).
                c.files
                    .starting_descriptor(u64::from(n))
                    .map_err(|_| Errno::ENOENT)?;
                if intent.makes_only() {
                    return Err(Errno::EEXIST);
                }
                if intent.refuses_link() {
                    return Err(Errno(40)); // ELOOP
                }
                return reopen(c, n, flags, mode);
            }
        }
    } else {
        // A FIFO opens as the pipe every opener of the node shares, except
        // with O_PATH, which takes only its path.
        if flags & O_PATH == 0
            && let Ok(node) = c.files.fs().metadata(p, intent.may_follow())
            && node.mode & 0o170000 == 0o010000
        {
            const O_DIRECTORY: u32 = 0o200000;
            if intent.makes_only() {
                return Err(Errno::EEXIST);
            }
            if flags & O_DIRECTORY != 0 {
                return Err(Errno::ENOTDIR);
            }
            let key = (device(c, p), node.inode);
            return Ok((crate::fifo::open(c, p, key, &node, flags)?, p.to_vec()));
        }
        let open = |c: &mut Context<'_>| {
            crate::leases::breaking(c, flags, |c| {
                let new = chosen.made_by(&c.process.credentials, c.files.umask());
                c.files.fs().open_as(p, flags, new)
            })
        };
        match emptying(c, flags, open, Some(p)) {
            // A link on the way to a file the kernel generates.
            Err(e) => {
                let target = generated_target(c, p, intent.may_follow(), e)?;
                let on = mount_reached(c, None, &target, None, flags);
                let (granted, held) = may_write_generated(c, &target, flags, on.as_deref())?;
                // What was held of the mount goes on to the descriptor.
                let held = held.map(Arc::new);
                if REOPENED.with_borrow(Option::is_none) && on.is_some() {
                    REOPENED.set(Some((None, held.clone().or(on), None)));
                }
                let opened = open_granted(c, &target, (flags, granted), chosen);
                drop(held);
                return opened;
            }
            Ok(file) => file,
        }
    };
    Ok((file, p.to_vec()))
}
/// [`open_path`] with the flags that [`may_write_generated`] gave for `flags`. One
/// that may make no queue there tells so (`EROFS`) if the queue went since.
fn open_granted(
    c: &mut Context<'_>,
    p: &Route,
    (flags, granted): (u32, u32),
    chosen: Chosen,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    open_path(c, p, granted, chosen).map_err(|error| match error {
        Errno::ENOENT if granted != flags => Errno(30),
        error => error,
    })
}
/// The place a descriptor was opened through ([`Descriptor::shown`]), the
/// mount it keeps ([`Descriptor::keeps`]), and what its events are told by,
/// of a file the kernel makes ([`crate::made_events::Tell::again`]).
type OpenedAt = (
    Option<Vec<u8>>,
    Option<Arc<paludarium_vfs::MountPin>>,
    Option<crate::made_events::Again>,
);
thread_local! {
    /// Those of the descriptor whose file the running open opened again
    /// ([`reopen_descriptor`]), which another thread may have closed since,
    /// or of the file a link led to ([`open_jumped`]): none for an open of
    /// another file.
    static REOPENED: std::cell::RefCell<Option<OpenedAt>> = const {
        std::cell::RefCell::new(None)
    };
    /// The rights that Landlock's rules give the running open on the file which
    /// a link of a process's directory led it to ([`landlock_linked`]).
    static LINKED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}
/// Whether an open of `p` with `flags` gives the file there, and not one that
/// a link of a process's directory leads to.
fn stays_on_mount(p: &[u8], flags: u32) -> bool {
    !crate::permissions::OpenIntent::of(flags).may_follow() || !crate::proc::leads_out(p)
}
/// Whether an open with `flags` of a regular file keeps its mount writable.
fn keeps_writable(flags: u32) -> bool {
    flags & O_PATH == 0 && paludarium_host::fs::lets_write(flags)
}
/// What an open with `flags` of the kernel's `file` holds of the mount `pin`
/// is on: a regular one open for writing keeps it from becoming read-only too
/// (`file_get_write_access`), whether the descriptor it was opened again
/// by does or not. One that empties it needs the mount writable too, whatever
/// it opens it for; a queue asked for that before it was emptied.
fn kept_for(
    file: &dyn FileHandle,
    pin: Arc<paludarium_vfs::MountPin>,
    flags: u32,
) -> Result<Arc<paludarium_vfs::MountPin>, Errno> {
    const O_TRUNC: u32 = 0o1000;
    let empties = flags & (O_TRUNC | O_PATH) == O_TRUNC && !crate::mqueue::is_queue(file);
    let changes = empties || keeps_writable(flags);
    let regular = changes && file.stat()?.mode & 0o170000 == 0o100000;
    let writes = regular && keeps_writable(flags);
    if regular && !writes {
        drop(pin.mount().writer()?);
    }
    if !writes && !pin.writes() {
        return Ok(pin);
    }
    let mount = pin.mount();
    #[cfg(test)]
    if writes {
        crate::page_cache::before_writer();
    }
    Ok(Arc::new(if writes { mount.writer()? } else { mount.pin() }))
}
/// The mount that the walk of an open with `flags` came to the kernel's file
/// `p` on, which its descriptor keeps ([`Descriptor::keeps`]), and which tells
/// whether it may write ([`may_write_generated`]). Every open takes
/// it from here, once its walk is over, but for a walk that was on one mount
/// all the way ([`Walked`]) and an open by a descriptor's link, which is on the
/// mount that descriptor keeps.
///
/// It is the mount the walk noted ([`reach_through`]), for one that shows `p` at
/// `shown`; else the one of the `folder` it started in ([`kept_by_folder`]); and
/// with neither the kernel's own in the caller's namespace. None for a file the
/// kernel does not make, whose handle keeps its mount itself. A link of a
/// process's directory leads away from the mount, unless a bind mount of the
/// file it leads to is at `shown`; one of `/dev` leads into the `/proc` below
/// the caller's root. The dots that `p` may still have are walked first.
fn mount_reached(
    c: &Context<'_>,
    folder: Option<Arc<paludarium_vfs::MountPin>>,
    p: &Route,
    shown: Option<&[u8]>,
    flags: u32,
) -> Option<Arc<paludarium_vfs::MountPin>> {
    use crate::proc_mounts::Through;
    // By a link of `/dev`, as a walk from the caller's root finds it.
    let led = |target: &[u8]| {
        let root = c.files.root();
        let whole = root == b"/";
        let from = if whole {
            target.to_vec()
        } else {
            [&root[..], target].concat()
        };
        let view = crate::proc_mounts::current();
        match crate::proc_mounts::viewing(view, || {
            generated_place(c, &Route::from_root(from), true)
        }) {
            Some((file, place)) => mount_reached(c, None, &file, Some(&place), flags),
            // In the kernel's own `/proc`.
            None if whole => mount_reached(c, None, &Route::from_root(target), None, flags),
            None => None,
        }
    };
    let dots = |p: &[u8]| {
        p.split(|&b| b == b'/')
            .any(|name| name == b"." || name == b"..")
    };
    if dots(p) {
        let walked = generated_dots(c, p).ok()?;
        return if dots(&walked) {
            // The file system's walk goes on with them.
            None
        } else if in_proc(&walked) && !in_proc(p) {
            led(&walked)
        } else {
            let shown = shown.filter(|_| in_proc(&walked) == in_proc(p));
            mount_reached(c, folder, &walked, shown, flags)
        };
    }
    // A link on the way is followed whatever the flags are.
    if let Some(target) = crate::devices::through_link(p) {
        return led(&target);
    }
    if (crate::permissions::OpenIntent::of(flags).may_follow() || p.ends_with(b"/"))
        && let Some(crate::devices::Entry::Link(target)) =
            crate::devices::entry(crate::permissions::trimmed(p))
    {
        return led(target);
    }
    let own = Generated::of(p).kernels();
    let base = generated_mount(p).filter(|_| own).map(|(_, base, _)| base);
    let there =
        || shown.is_some_and(|place| c.files.fs().mount_root(&Route::from_root(place)) == place);
    if shown.is_none() && base.is_none() || !stays_on_mount(p, flags) && !there() {
        return None;
    }
    if folder.is_some() {
        return folder;
    }
    let namespaced = c.files.namespaced();
    let pin = match (shown, crate::proc_mounts::reached(p)) {
        (Some(_), Some(Through::Kept { pin, .. })) => return Some(pin),
        (Some(_), Some(Through::Mount { unique, .. })) => namespaced.pin_on(unique),
        (Some(place), _) => namespaced.held_mount(place, true).map(|mount| mount.pin()),
        (None, _) => namespaced.kernels_own(base?).map(|mount| mount.pin()),
    };
    pin.map(Arc::new)
}
/// The mount that the folder `dir` keeps, where that is not in the caller's
/// namespace (as after `unshare`), so that no path of the caller's leads to it:
/// for a walk of `raw` from there, with `flags` and the `RESOLVE_*` flags
/// `resolve`, which ends on that mount. It follows the links the kernel makes in
/// the mount, and `..` as far as its root, which is as far as one that is
/// unmounted goes; a scoped walk goes as far as the folder. None for one that
/// ends on another mount.
fn kept_by_folder(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    flags: u32,
    resolve: u64,
) -> Option<Arc<paludarium_vfs::MountPin>> {
    let scoped = resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) != 0;
    if dir as i32 == -100 || raw.first() == Some(&b'/') && !scoped {
        return None;
    }
    // As the walk itself reads it: another thread may open another file by its
    // number meanwhile.
    let WalkFrom::Descriptor(d) = c.files.walk_from(dir).ok()? else {
        return None;
    };
    generated_mount(&d.path)?;
    let folder = crate::permissions::trimmed(&d.path).to_vec();
    let keeps = d.keeps.clone()?;
    if c.files.namespaced().pin_on(keeps.unique()).is_some() {
        return None;
    }
    let mount = keeps.mount();
    let root = mount.kernels_root()?;
    const SHM: &[u8] = b"/dev/shm";
    let base = |path: &[u8]| match path.strip_prefix(SHM) {
        Some([] | [b'/', ..]) => Some(SHM.to_vec()),
        _ => generated_mount(path).map(|(_, base, _)| base.to_vec()),
    };
    let top = if scoped { &folder[..] } else { root };
    let names = |text: &[u8]| -> Vec<Vec<u8>> {
        text.split(|&b| b == b'/')
            .filter(|name| !name.is_empty() && *name != b".")
            .rev()
            .map(<[u8]>::to_vec)
            .collect()
    };
    let follow_last = crate::permissions::OpenIntent::of(flags).follows_last();
    let mut at = folder.clone();
    let mut left = names(raw);
    let mut links = 0;
    while let Some(name) = left.pop() {
        if name == b".." {
            if at == top {
                if scoped || keeps.unmounted() {
                    continue;
                }
                return None;
            }
            at.truncate(at.iter().rposition(|&b| b == b'/')?);
            continue;
        }
        let next = [&at[..], b"/", &name].concat();
        if !left.is_empty() || follow_last {
            if crate::proc::leads_out(&next) {
                return None;
            }
            if let Ok(Some(link)) = LinkPath::of(c, &Route::from_root(&next[..])) {
                let text = link.target(c).ok()?;
                links += 1;
                if text.first() == Some(&b'/') || links > 40 {
                    return None;
                }
                left.extend(names(&text));
                continue;
            }
        }
        // Its files are a guest's, links among them.
        if base(&at).as_deref() == Some(SHM) {
            return None;
        }
        at = next;
    }
    // Not on a mount that is on this one (`/dev/pts`).
    (base(&at) == base(root)).then_some(keeps)
}
/// Opening `/proc/self/fd/<n>`: a new handle on the file descriptor `n`
/// holds, as Linux opens the link's file again. A file with a path is opened
/// again by it while the path still names that file, and a removed one of
/// the guest's own filesystem through its handle ([`FileHandle::reopen`]); a
/// memfd gets a new handle on its file; a pipe or the standard streams give
/// the same handle for the access it has, and a pidfd another description
/// of its process, as root opens it. The rest cannot be opened again: a
/// socket gives ENXIO, as on Linux, and so do the anonymous inodes
/// (eventfd, epoll, timerfd), whose `open` is Linux's `no_open`; but
/// `O_PATH`, which calls no `open`, gives a descriptor of the file itself,
/// and `O_DIRECTORY` is `ENOTDIR` first.
fn reopen(
    c: &mut Context<'_>,
    n: u32,
    flags: u32,
    mode: u32,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    let d = own_followed(c, n)?;
    let holder = Holder::of(c);
    reopen_descriptor(c, &holder, d, flags, mode)
}
/// `may_open` of the file with status `stat` that a link of `/proc` leads
/// to, as `permissions::open` has it for a file a path names: the caller
/// needs the permission of the file itself, whoever opened the descriptor
/// and however. Nothing for `O_PATH` or a symbolic link, nor for a directory
/// opened to write, which the open finds (`EISDIR`); a file opened as a
/// directory is `ENOTDIR` first.
fn may_open_linked(c: &Context<'_>, stat: &FileStat, flags: u32) -> Result<(), Errno> {
    const O_DIRECTORY: u32 = 0o200000;
    if flags & O_PATH != 0 {
        return Ok(());
    }
    let mask = open_mask(flags);
    match stat.mode & 0o170000 {
        0o120000 => return Ok(()),
        0o040000
            if crate::permissions::OpenIntent::of(flags).create
                || mask & crate::permissions::MAY_WRITE != 0 =>
        {
            return Ok(());
        }
        0o040000 => {}
        _ if flags & O_DIRECTORY != 0 => return Err(Errno::ENOTDIR),
        _ => {}
    }
    let creds = &c.process.credentials;
    crate::permissions::permission(creds, stat, mask)?;
    attributes::may_open(creds, stat, flags)
}
/// The status and the device of [`named`] of the file at `target`, where a process's
/// `cwd` or `root` leads, or the `exe` of one whose program no open file holds,
/// by one lookup of a file that is not the kernel's.
fn jumped_stat(c: &Context<'_>, target: &Route) -> Result<(FileStat, u64), Errno> {
    if !Generated::of(target).kernels()
        && let Ok(found) = metadata_on(c, target, true)
    {
        return Ok(found);
    }
    named(c, target, true).map(|(stat, device, _)| (stat, device))
}
/// The open of `target`, where a process's `cwd` or `root` leads, on the mount
/// with the unique ID `on`: the open file is at the place of that file, and keeps
/// the mount there. In a Landlock domain the directory is asked for too
/// ([`landlock_linked`]). An `exe` whose program no open file holds comes here
/// with no mount, and is asked for by the mount found at its path.
fn open_jumped(
    c: &mut Context<'_>,
    (target, on): (Route, Option<u64>),
    flags: u32,
    mode: u32,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    // The place it leads to, from outside the file system the link is in.
    crate::proc_mounts::end_own_paths();
    let (file, place) = jumped_place(c, target);
    // One that is not there is the open's to tell.
    let found = jumped_stat(c, &file).ok();
    if let Some((stat, _)) = &found {
        may_open_linked(c, stat, flags)?;
    }
    let keeps = mount_reached(c, None, &file, place.as_deref(), flags);
    REOPENED.set(Some((place, keeps.clone(), None)));
    if !landlock_asks(c, flags) {
        return open_path(c, &file, flags, mode.into());
    }
    let confined = |c: &Context<'_>| {
        let Some((stat, device)) = found else {
            return Ok(());
        };
        let mount = || crate::permissions::want_write(c.files, &file, true);
        let running = || {
            let key = c.files.fs().metadata_on(&file, true);
            key.map_or(Ok(()), |(stat, device)| {
                c.files.caches.write_access((device, stat.inode)).map(drop)
            })
        };
        landlock_linked(&stat, flags, mount, running, |(read, write)| {
            let target = landlock_target(c, &file, true)?;
            // No walk of the call's own goes to these, so the mounts' expiry
            // marks stay.
            // The mount is that of the directory the link led to: where a link
            // has its name by now, what that leads to is on a mount of its own.
            let on = on.filter(|_| target == file);
            let objects = paludarium_vfs::keeping_expiry(|| {
                objects_at(c, &target, (keeps.as_deref(), on), (&stat, device))
            })?;
            Some(crate::landlock::open_among(
                c,
                objects.into_iter(),
                &stat,
                (read, write, false),
            ))
        })
    };
    // An open of a file in `/proc` changes nothing, and tells its own error
    // first.
    if generated(&file) && in_proc(&file) {
        let opened = open_path(c, &file, flags, mode.into())?;
        confined(c)?;
        return Ok(opened);
    }
    confined(c)?;
    open_path(c, &file, flags, mode.into())
}
/// The directory of a task `d` holds, once the task is gone.
fn gone_directory(d: &Descriptor) -> Option<GoneEnd> {
    let any = d.file.as_any()?;
    let directory = any.downcast_ref::<crate::proc::OwnDirectory>()?;
    let task = directory.task().filter(|task| task.gone())?;
    // As its last lookup left it, not as it was opened.
    let stat = directory.stat().ok()?;
    Some(GoneEnd {
        below: below_task(&d.path)?,
        task: task.clone().owned_now(stat.mode, (stat.uid, stat.gid)),
        path: d.path.clone(),
    })
}
/// The entry of a task's directory that `d` holds, when its path may not
/// name that file any more: the task is gone, and its number free or
/// another's by now, which the inode's number tells, or the number of an
/// `fdinfo` is closed. One of `net` always, as
/// its inode is its network namespace's, which the task may have left.
fn left_behind(c: &Context<'_>, d: &Descriptor) -> Option<crate::proc::TaskPath> {
    if !d.path.starts_with(b"/proc/") || d.file.as_any().is_some_and(|v| v.is::<LinkPath>()) {
        return None;
    }
    let stat =
        |path: &Route| crate::proc::by_open_file(held_inode(d), || generated_stat(c, path, false));
    crate::proc_mounts::viewing(d.proc_view.clone(), || {
        let held = crate::proc::task_path(&d.path, c.process.pid, c.tid, true)?;
        // One whose name is gone, or would be found gone by a lookup of it.
        let any = d.file.as_any();
        let unlinked = any
            .and_then(crate::proc::task_inode)
            .is_some_and(|inode| inode.unlinked());
        let closed = || match held.entry {
            crate::proc::TaskEntry::DescriptorInfo(n) => {
                tasks::find(c, &held).is_ok_and(|task| tasks::descriptor(&task, n).is_none())
            }
            _ => false,
        };
        if crate::seq::keeps(&*d.file) || unlinked || closed() {
            return Some(held);
        }
        let there = task_path(c, &d.path).is_some_and(|path| tasks::there(c, &path))
            || own_entry(c, &d.path).is_some();
        let same = || match stat(&descriptor_at(c.files, d)) {
            Ok(Some((now, ..))) => d.file.stat().is_ok_and(|stat| stat.inode == now.inode),
            // Hidden from the caller, among others.
            _ => true,
        };
        (!there || !same()).then_some(held)
    })
}
/// The inode of the file of a task `d` holds.
fn held_inode(d: &Descriptor) -> Option<crate::proc::Owner> {
    d.file.as_any().and_then(crate::proc::task_inode).cloned()
}
/// [`reopen`] of descriptor `d`, this process's or another's. The link leads
/// to the file's inode, whose owner then decides who may open it, and no
/// name is looked up, whether the open succeeds or not. Landlock is asked for
/// that file ([`landlock_reopened`]).
fn reopen_descriptor(
    c: &mut Context<'_>,
    h: &Holder,
    d: Descriptor,
    flags: u32,
    mode: u32,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    let inode = held_inode(&d);
    crate::proc::by_open_file(inode, || reopened_descriptor(c, h, d, flags, mode))
}
fn reopened_descriptor(
    c: &mut Context<'_>,
    h: &Holder,
    d: Descriptor,
    flags: u32,
    mode: u32,
) -> Result<(Arc<dyn FileHandle>, Vec<u8>), Errno> {
    const ENXIO: Errno = Errno(6);
    // Whatever it holds, a symbolic link itself too: what is opened is of the
    // proc file system it is in, and not of the one the link was found in.
    enter_own(&d);
    let again = d.told.as_ref().map(|told| told.again());
    REOPENED.set(Some((d.shown.clone(), d.keeps.clone(), again)));
    // The descriptor of a symbolic link itself: following its link reaches
    // that symbolic link, which an open does not follow again (ELOOP), and
    // which `O_DIRECTORY` finds no directory first (ENOTDIR). `O_PATH`
    // takes it as it is (`do_o_path` asks no `may_open`).
    if d.file.as_any().is_some_and(|v| v.is::<LinkPath>()) {
        return match flags & (O_PATH | 0o200000) {
            O_PATH => Ok((d.file, d.path)),
            0 => Err(Errno(40)),
            _ => Err(Errno::ENOTDIR),
        };
    }
    if let Some(memfd) = d
        .file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
    {
        may_open_linked(c, &memfd.stat()?, flags)?;
        // An open for writing counts as a writer, as through
        // `do_dentry_open`, unlike `memfd_create`'s own descriptor.
        let (device, key) = (crate::memfd::device(memfd), memfd.key());
        let file = crate::leases::breaking(c, flags, |c| {
            let caches = &c.files.caches;
            if crate::leases::any(caches) {
                crate::leases::check(caches, key, flags)?;
            }
            // `do_dentry_open` takes write access for an open to write, and
            // `handle_truncate` to empty the file whatever the access mode,
            // which a program running from it refuses.
            let _access = if paludarium_host::fs::lets_write(flags) || flags & 0o1000 != 0 {
                Some(caches.write_access((device, memfd.stat()?.inode))?)
            } else {
                None
            };
            crate::page_cache::CoherentFile::with_key(
                memfd.reopen(flags)?,
                Arc::clone(caches),
                device,
                Some(key),
            )
            .writing(flags)
            .map(|file| file.truncated(flags))
        })?;
        return Ok((Arc::new(file), Vec::new()));
    }
    let is_pidfd = d
        .file
        .as_any()
        .is_some_and(|v| v.is::<crate::processes::PidFd>());
    if let Some(directory) = gone_directory(&d)
        && let Some(opened) = open_gone(c, &directory, flags)
    {
        return opened.map(|file| (file, d.path));
    }
    // The link leads to the namespace's file, not to the link in `ns` it
    // was opened by, which asks more.
    if let Some(namespace) = held_namespace(&d) {
        if flags & 0o200000 != 0 {
            return Err(Errno::ENOTDIR);
        }
        let file = opened_namespace(c, Arc::clone(namespace), flags)?;
        return Ok((Arc::new(file), d.path));
    }
    let stat = descriptor_stat(c, &d)?;
    let left = left_behind(c, &d);
    // `do_open` asks the mount of a regular file it is to empty before its
    // `may_open`, and `do_dentry_open` that of one to write after it.
    let read_only = held_on_mount(&d)
        && flags & O_PATH == 0
        && stat.mode & 0o170000 == 0o100000
        && crate::permissions::may_write_opened(c.files, &d).is_err();
    if read_only && flags & (0o1000 | 0o200000) == 0o1000 {
        return Err(Errno(30)); // EROFS
    }
    // These ask for their task before their mode, as `may_open` finds it
    // (`proc_fdinfo_permission`, `proc_tid_comm_permission`), though they
    // are no directory first.
    if flags & (O_PATH | 0o200000) == 0
        && let Some(held) = &left
        && held_inode(&d).map_or_else(
            || !crate::proc_mounts::viewing(d.proc_view.clone(), || tasks::there(c, held)),
            |inode| inode.task_gone(c.processes),
        )
        && match held.entry {
            crate::proc::TaskEntry::DescriptorInfo(_) => true,
            crate::proc::TaskEntry::Comm => held.tid.is_some(),
            _ => false,
        }
    {
        return Err(Errno(3)); // ESRCH
    }
    may_open_linked(c, &stat, flags)?;
    // Access mode 3 takes no write access to the mount.
    if read_only && paludarium_host::fs::lets_write(flags) {
        // A setting says who may write it before its mount is asked, as by
        // its path.
        let creds = &c.process.credentials;
        let mask = u64::from(open_mask(flags));
        if let Some(allowed) = crate::sysctl::opened_permission(&d.file, creds, mask) {
            allowed?;
        }
        return Err(Errno(30)); // EROFS
    }
    if let Some(held) = left {
        let file = tasks::reopened(c, &d.file, held.entry, flags, stat)?;
        return Ok((file, d.path));
    }
    // An open of a file in `/proc` changes nothing, and tells its own error
    // first.
    let of_proc = generated(&d.path)
        && in_proc(&d.path)
        && stat.mode & 0o170000 != 0o010000
        && !crate::mqueue::is_queue(&*d.file);
    if !of_proc {
        landlock_reopened(c, h, &d, &stat, flags)?;
    }
    // A FIFO a path opened: its node opened again, at the same dentry.
    if stat.mode & 0o170000 == 0o010000
        && let Some(result) = crate::fifo::reopen(c, &d.file, &stat, flags)
    {
        return Ok((result?, d.path.clone()));
    }
    match stat.mode & 0o170000 {
        // A file no path names is no directory: a pipe, a pidfd, a socket or
        // an anonymous inode.
        _ if d.path.is_empty() && flags & 0o200000 != 0 => Err(Errno::ENOTDIR),
        // A pipe or a standard stream: a description of its own, which
        // checks the access it is opened with.
        0o010000 if d.path.is_empty() => Ok((d.file.reopen(flags)?, Vec::new())),
        // A pidfd: another description of the same process, or with
        // `O_PATH` a descriptor of its path alone.
        _ if d.path.is_empty() && is_pidfd && flags & O_PATH != 0 => {
            Ok((PathOnly::of(Arc::clone(&d.file), flags), Vec::new()))
        }
        // `O_TRUNC` sets its size, which pidfs lets nobody do
        // (`EOPNOTSUPP`).
        _ if d.path.is_empty() && is_pidfd && flags & 0o1000 != 0 => Err(Errno(95)),
        _ if d.path.is_empty() && is_pidfd => Ok((d.file.reopen(flags)?, Vec::new())),
        // A queue `mq_open` gave: its inode, opened again.
        _ if crate::mqueue::is_queue(&*d.file) => {
            let mount = d.keeps.as_ref().map(|pin| pin.mount());
            let (file, access) = crate::mqueue::reopened(c, &d.file, flags, mount.as_ref())?;
            if let Some(access) = access {
                let again = d.told.as_ref().map(|told| told.again());
                REOPENED.set(Some((d.shown.clone(), Some(Arc::new(access)), again)));
            }
            Ok((file, d.path.clone()))
        }
        // The rest of the files no path names, a socket or an anonymous
        // inode: `O_PATH` asks nothing of its open.
        _ if d.path.is_empty() && flags & O_PATH != 0 => {
            Ok((PathOnly::of(Arc::clone(&d.file), flags), Vec::new()))
        }
        _ if d.path.is_empty() => Err(ENXIO),
        _ if generated(&d.path) => {
            let opened = open_path(c, &descriptor_at(c.files, &d), flags, mode.into())?;
            if of_proc {
                landlock_reopened(c, h, &d, &stat, flags)?;
            }
            Ok(opened)
        }
        // A path in another file system than this process's (another
        // process's root or mount namespace) is not this one's to open:
        // the link leads to the file itself.
        _ if !std::ptr::addr_eq(Arc::as_ptr(&h.fs), Arc::as_ptr(c.files.fs().whole())) => {
            let own = open_itself(c, &d, &stat, flags);
            // On a host that opens no file again, by its name, where this
            // process finds the same file there.
            if own.as_ref().is_err_and(|e| *e == ENXIO)
                && let Some((path, _)) = own_path_in(&c.files.fs(), &d, stat.inode)
            {
                return open_path(c, &path, flags, mode.into());
            }
            Ok((own?, d.path.clone()))
        }
        _ => match own_path_in(&Walks::of(&*h.fs), &d, stat.inode) {
            // Another mount shows the file at its path now: the open is on the
            // descriptor's own, unless the host opens no file again (`ENXIO`).
            // An open of a FIFO or a socket asks nothing of its mount.
            Some((path, now)) => {
                let own = d.file.mount_held();
                if (flags & O_PATH != 0 || matches!(stat.mode & 0o170000, 0o100000 | 0o040000))
                    && now.is_some_and(|now| own.is_some_and(|own| own != now.id()))
                {
                    match open_itself(c, &d, &stat, flags) {
                        Err(ENXIO) => {}
                        file => return Ok((file?, d.path.clone())),
                    }
                }
                open_path(c, &path, flags, mode.into())
            }
            None => Ok((open_itself(c, &d, &stat, flags)?, d.path.clone())),
        },
    }
}
/// Opens the file of the descriptor `d`, with the status `stat`, by the
/// descriptor alone, as no path names it or another mount shows it there: all
/// that [`open_path`] does with a file it has found, once
/// [`may_open_linked`] let it.
fn open_itself(
    c: &mut Context<'_>,
    d: &Descriptor,
    stat: &FileStat,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    const ENXIO: Errno = Errno(6);
    if flags & O_PATH != 0 {
        return d.file.reopen(flags);
    }
    match stat.mode & 0o170000 {
        0o040000 if crate::permissions::OpenIntent::of(flags).create => return Err(Errno::EISDIR),
        0o120000 if flags & 0o200000 != 0 => return Err(Errno::ENOTDIR),
        0o120000 => return Err(Errno(40)), // ELOOP
        0o140000 => return Err(ENXIO),
        _ => {}
    }
    let open = |c: &mut Context<'_>| crate::leases::breaking(c, flags, |_| d.file.reopen(flags));
    emptying(c, flags, open, None)
}
/// The file `open` opens with `flags`, whose `O_TRUNC` takes its set-ID bits
/// and file capabilities with its bytes, one change to its watches
/// (`handle_truncate`): those of the file that `path` leads to, or without
/// one of the open file.
fn emptying(
    c: &mut Context<'_>,
    flags: u32,
    open: impl FnOnce(&mut Context<'_>) -> Result<Arc<dyn FileHandle>, Errno>,
    path: Option<&Route>,
) -> Result<Arc<dyn FileHandle>, Errno> {
    const O_TRUNC: u32 = 0o1000;
    if flags & (O_TRUNC | O_PATH) != O_TRUNC {
        return open(c);
    }
    let (file, told) = crate::inotify::as_one_change(|| {
        let file = open(c)?;
        // One that waits to be let through is emptied then.
        if !file.empties() {
            crate::permissions::remove_set_ids(&c.process.credentials, &*file);
        }
        Ok::<_, Errno>(file)
    });
    let file = file?;
    match path {
        Some(path) => {
            let fs = c.files.fs().at(path);
            c.files.caches.notify.changed(&*fs, path, true, told);
        }
        None => file.notify_change(told),
    }
    Ok(file)
}
/// Whether `path` is one of the generated files, which no filesystem holds.
/// The resolved path an open of `p` reaches: its last component followed
/// unless `O_NOFOLLOW`, and kept when it does not exist, for the file the
/// open would make. `None` when its directory does not exist.
fn landlock_target(c: &Context<'_>, p: &Route, follow: bool) -> Option<Route> {
    // /proc and /dev are named as given: no name there is a mounted file.
    if let Ok(normal) = p.normalized()
        && Generated::of(&normal).kernels()
    {
        return Some(normal);
    }
    if follow {
        if let Some(path) = looked_up_at(c.files, p) {
            return Some(path);
        }
        // The open finds the link first.
        if c.files.fs().metadata(p, true).err() == Some(Errno(40)) {
            return None;
        }
    }
    // Its directory is where the walk comes to, links and `..` on the way
    // taken as the walk takes them, each from where the one before it led.
    let walked = || {
        let end = p
            .iter()
            .rposition(|&b| b != b'/')
            .map_or(1, |last| last + 1);
        let named = p.prefix(end.min(p.len()));
        let at = named.iter().rposition(|&b| b == b'/')?;
        // The way there is one the walk takes: each name on it a directory
        // or a link to one, and no link where the mount follows none.
        let comes_to = |way: &Route| {
            let found = c.files.fs().metadata(way, true).ok()?;
            (found.mode & 0o170_000 == 0o040_000).then(|| looked_up_at(c.files, way))?
        };
        match &named[at + 1..] {
            // No name of its own: the directory it comes to.
            b"" | b"." | b".." => comes_to(&named),
            name => Some(comes_to(&named.prefix(at.max(1)))?.join(name)),
        }
    };
    // Where the walk comes to none, the call fails by itself: the path is
    // then taken by its text.
    walked().or_else(|| {
        let normal = p.normalized().ok()?;
        let at = normal.iter().rposition(|&b| b == b'/')?;
        let dir = resolved(c.files, &normal.parent())?;
        Some(dir.join(&normal[at + 1..]))
    })
}
/// The status of the file at the resolved `path`, `/proc` and `/dev` too.
fn landlock_stat(c: &Context<'_>, path: &Route) -> Option<FileStat> {
    match crate::proc::by_open_file(None, || generated_stat(c, path, false)) {
        Ok(Some((stat, _, _))) => Some(stat),
        _ => c.files.fs().metadata(path, false).ok(),
    }
}
/// Landlock's checks of an open of `p` with `flags` before it happens: of
/// opening the file there (and truncating it with `O_TRUNC`), which gives
/// the rights its description keeps, or of making a regular file in its
/// directory, in which case the open's own check waits for the file
/// (`None`, [`landlock_after_open`]). A path that ends in no name (`.`),
/// not `named`, makes none. `O_PATH` checks nothing.
fn landlock_before_open(
    c: &Context<'_>,
    p: &Route,
    flags: u32,
    named: bool,
) -> Result<Option<u64>, Errno> {
    if flags & O_PATH != 0 || c.process.credentials.landlock == Default::default() {
        return Ok(Some(crate::landlock::FS));
    }
    landlock_before_open_at(c, &past_links(c, p, flags), flags, named, LANDLOCK_LINKS)
}
/// Where an open of `p` with `flags` goes on past the links into `/proc` and
/// `/dev` on its way ([`linked_generated_path`]): `p` itself where none is, and
/// where the open finds what is wrong there.
fn past_links(c: &Context<'_>, p: &Route, flags: u32) -> Route {
    let follow = crate::permissions::OpenIntent::of(flags).may_follow();
    // The open's own walk goes into the file systems it comes to.
    let view = crate::proc_mounts::current();
    crate::proc_mounts::viewing(view, || linked_generated_path(c, p.clone(), follow))
        .unwrap_or_else(|_| p.clone())
}
/// As many links as a walk follows (`MAXSYMLINKS`); past them the open itself
/// refuses.
const LANDLOCK_LINKS: u8 = 40;
/// [`landlock_before_open`] of a domain's, where `p` may be the end of `links`
/// more links that lead to no file yet.
fn landlock_before_open_at(
    c: &Context<'_>,
    p: &Route,
    flags: u32,
    named: bool,
    links: u8,
) -> Result<Option<u64>, Errno> {
    let intent = crate::permissions::OpenIntent::of(flags);
    let follow = intent.may_follow();
    let Some(target) = landlock_target(c, p, follow) else {
        return Ok(Some(crate::landlock::FS));
    };
    let found = landlock_stat(c, &target);
    // What the open refuses before it asks: a link, or a slash, that leads to
    // no file it can open or make, a directory to write or to make, and a file
    // to write on a read-only mount. Were it to open one after all, that is
    // checked then.
    const CREATE_OR_WRITE: u32 = 0o103;
    const O_TMPFILE: u32 = 0o20000000;
    let refused = match found.map(|stat| stat.mode & 0o170000) {
        _ if Generated::of(&target).kernels() => false,
        Some(0o040000) => flags & CREATE_OR_WRITE != 0 && flags & O_TMPFILE == 0,
        Some(0o100000)
            if paludarium_host::fs::lets_write(flags)
                && crate::permissions::want_write(c.files, &target, false).is_err() =>
        {
            true
        }
        Some(_) => follow && c.files.fs().metadata(p, true).is_err(),
        None => false,
    };
    // A link to no file is no refusal where the open makes the file it
    // leads to: that one's directory is asked, as were it named.
    if refused
        && links > 0
        && intent.create
        && !intent.makes_only()
        && found.is_some_and(|stat| stat.mode & 0o170000 == 0o120000)
        && c.files.fs().metadata(p, true).err() == Some(Errno::ENOENT)
        && let Ok(to) = c.files.fs().readlink(&target)
        // One that ends in a slash or in no name makes none (`EISDIR`,
        // `ENOENT`), which the open finds.
        && !matches!(to.rsplit(|&b| b == b'/').next(), Some(b"" | b"." | b".."))
    {
        // What the link names, from the caller's root or from the link's
        // directory, and no higher than that root.
        let root = c.files.root();
        let root = &root[..];
        let from = target.parent();
        let from = match to.first() {
            Some(b'/') => &b"/"[..],
            _ if root == b"/" => from.shown(),
            _ => from.shown().strip_prefix(root).unwrap_or(b"/"),
        };
        let Ok(inside) = paludarium_vfs::normalize_path(&[from, b"/", &to[..]].concat()) else {
            return Ok(None);
        };
        let to = match root {
            b"/" => Route::from_root(inside),
            root => Route::from_root([root, &inside[..]].concat()),
        };
        // Only a refusal is taken from there: what the descriptor may do
        // is asked of the file once it is open, as without the link.
        landlock_before_open_at(c, &to, flags, named, links - 1)?;
        return Ok(None);
    }
    if refused {
        return Ok(None);
    }
    match found {
        // O_CREAT | O_EXCL on a file that is there is EEXIST first.
        Some(_) if intent.makes_only() => Ok(None),
        Some(stat) => {
            let (read, write) = (
                paludarium_host::fs::lets_read(flags),
                paludarium_host::fs::lets_write(flags),
            );
            // A file of a devpts `mount` made is asked for where the call
            // found it, as [`landlock_peer`] asks: the kernel's own name
            // of it is on no mount.
            let place = crate::devices::pts_made(&target)
                .and_then(|_| crate::proc_mounts::reached(&target))
                .map(|through| Route::from_root(through.into_place()));
            // A file of the kernel's that the call reached through a mount
            // elsewhere is below where that mount is.
            let elsewhere = || {
                if place.is_some() || !Generated::of(&target).kernels() {
                    return None;
                }
                let through = crate::proc_mounts::reached(&target)?;
                let at = Route::from_root(through.into_place());
                // One inside the kernel's own names is asked for by them.
                if Generated::of(&at).kernels() {
                    return None;
                }
                let mount = c.files.fs().held_there(&at)?;
                let own = kernels_mount(c, &target)?;
                if mount.unique() == own.unique() {
                    return None;
                }
                let (stat, device, _) = crate::files::named(c, &target, true).ok()?;
                let mut objects = kernels_above(c, &target, &mount, (device, stat.inode))?;
                let fs = c.files.namespaced();
                objects.extend(objects_of(c, fs.above_mount(mount.unique())?)?);
                Some(objects)
            };
            let rights = match place {
                Some(place) => {
                    let named = |p: &Route| identity(c, if *p == place { &target } else { p });
                    let named = crate::landlock::Identity::of(c, &named);
                    crate::landlock::open_as(c, named, &place, &stat, (read, write, false))?
                }
                None => match elsewhere() {
                    Some(objects) => crate::landlock::open_among(
                        c,
                        objects.into_iter(),
                        &stat,
                        (read, write, false),
                    )?,
                    None => crate::landlock::open(c, &target, &stat, read, write, false)?,
                },
            };
            if flags & 512 != 0
                && stat.mode & 0o170000 == 0o100000
                && rights & crate::landlock::TRUNCATE == 0
            {
                return Err(Errno::EACCES);
            }
            Ok(Some(rights))
        }
        None if intent.create && !named => Ok(None),
        None if intent.create => {
            let dir = target.parent();
            // By a link, the read-only mount of the directory was not asked
            // yet (`EROFS`), which the open finds first.
            if links < LANDLOCK_LINKS
                && crate::permissions::want_write(c.files, &dir, true).is_err()
            {
                return Ok(None);
            }
            // A name in a file is ENOTDIR, which the open finds.
            if landlock_stat(c, &dir).is_none_or(|stat| stat.mode & 0o170000 == DIRECTORY) {
                crate::landlock::check(c, &dir, crate::landlock::MAKE_REG)?;
            }
            Ok(None)
        }
        None => Ok(Some(crate::landlock::FS)),
    }
}
/// Landlock's check of an open with `flags` of the terminal `path` by its
/// master, in the devpts where it is at `place`: as of one by that name,
/// whatever is mounted on that. Gives the rights its description keeps.
pub(crate) fn landlock_peer(
    c: &Context<'_>,
    path: &[u8],
    place: &[u8],
    flags: u32,
) -> Result<u64, Errno> {
    if flags & O_PATH != 0 || c.process.credentials.landlock == Default::default() {
        return Ok(crate::landlock::FS);
    }
    let (path, place) = (Route::from_root(path), Route::from_root(place));
    let stat = landlock_stat(c, &path).ok_or(Errno(5))?;
    let access = (
        paludarium_host::fs::lets_read(flags),
        paludarium_host::fs::lets_write(flags),
        false,
    );
    let named = |p: &Route| identity(c, if *p == place { &path } else { p });
    let named = crate::landlock::Identity::of(c, &named);
    crate::landlock::open_as(c, named, &place, &stat, access)
}
/// Whether an open with `flags` by a link of a process's directory that has the
/// file asked for (one of `fd`, or `cwd`, `root` or `exe`) asks Landlock for it.
fn landlock_asks(c: &Context<'_>, flags: u32) -> bool {
    #[cfg(test)]
    if LINK_ALONE.get() {
        return false;
    }
    flags & O_PATH == 0 && c.process.credentials.landlock.handles_fs()
}
#[cfg(test)]
thread_local! {
    /// Leaves Landlock's check of the path a call names alone, without that of
    /// the file which a link of `/proc` leads to.
    pub(crate) static LINK_ALONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Landlock's check of an open with `flags` of the file with status `stat` a
/// link of a process's directory leads to, after that of the path the call
/// names ([`landlock_before_open`]), and before the file is opened, but for one
/// whose own open tells its errors first and changes nothing:
/// `rights` gives those on the file of an open to read and to write, which the
/// open's description keeps no more than, or none where nothing tells for certain
/// where the file is: the check of the link's own path is all there is then. Where
/// they are too few, what the open itself refuses is told first, in Linux's order:
/// a directory to write (`EISDIR`), and what `mount` has of a file's mount and
/// `running` of a program that runs from it.
fn landlock_linked(
    stat: &FileStat,
    flags: u32,
    mount: impl Fn() -> Result<(), Errno>,
    running: impl Fn() -> Result<(), Errno>,
    rights: impl FnOnce((bool, bool)) -> Option<Result<u64, Errno>>,
) -> Result<(), Errno> {
    let writes = paludarium_host::fs::lets_write(flags);
    let kind = stat.mode & 0o170000;
    let empties = flags & 0o1000 != 0 && kind == 0o100000;
    let Some(rights) = rights((paludarium_host::fs::lets_read(flags), writes)) else {
        return Ok(());
    };
    if let Ok(rights) = rights
        && (!empties || rights & crate::landlock::TRUNCATE != 0)
    {
        LINKED.set(Some(rights & LINKED.take().unwrap_or(u64::MAX)));
        return Ok(());
    }
    if kind == DIRECTORY && (opens_to_write(flags) || flags & 0o100 != 0) {
        return Err(Errno::EISDIR);
    }
    if empties {
        mount()?;
    }
    if kind == 0o100000 && writes {
        running()?;
        mount()?;
    }
    // One to empty that may be read is open by then.
    if empties && rights.is_ok() {
        running()?;
    }
    Err(Errno::EACCES)
}
/// [`landlock_linked`] of the file of `d`, a descriptor of `h`.
fn landlock_reopened(
    c: &Context<'_>,
    h: &Holder,
    d: &Descriptor,
    stat: &FileStat,
    flags: u32,
) -> Result<(), Errno> {
    if !landlock_asks(c, flags) {
        return Ok(());
    }
    let mount = || crate::permissions::want_write_opened(c.files, d).map(drop);
    let running = || {
        let key = (descriptor_device_in(&*h.fs, d), stat.inode);
        c.files.caches.write_access(key).map(drop)
    };
    landlock_linked(stat, flags, mount, running, |(read, write)| {
        // No walk of the call's own goes to these, so the mounts' expiry marks stay.
        let objects = paludarium_vfs::keeping_expiry(|| objects_above(c, h, d, stat))?;
        let objects = objects.into_iter();
        Some(crate::landlock::open_among(
            c,
            objects,
            stat,
            (read, write, false),
        ))
    })
}
/// Landlock's check of a `truncate` by the path `p`, which for a link of a
/// process's directory is the `linked` open file: of that file, where it is by
/// now, and of the link alone where nothing tells where that is
/// ([`objects_above`]). One in no hierarchy is not asked for.
fn landlock_truncated(
    c: &Context<'_>,
    p: &Route,
    linked: Option<&(Holder, Descriptor)>,
) -> Result<(), Errno> {
    if let Some((h, d)) = linked.filter(|_| landlock_asks(c, 1)) {
        let any = d.file.as_any();
        if d.path.is_empty() || any.is_some_and(|v| v.is::<crate::memfd::Memfd>()) {
            return Ok(());
        }
        let stat = descriptor_stat(c, d)?;
        // No walk of the call's own goes to these, so the mounts' expiry marks stay.
        if let Some(objects) = paludarium_vfs::keeping_expiry(|| objects_above(c, h, d, &stat)) {
            return crate::landlock::check_among(c, objects.into_iter(), crate::landlock::TRUNCATE);
        }
    }
    match landlock_target(c, p, true) {
        Some(target) => crate::landlock::check(c, &target, crate::landlock::TRUNCATE),
        None => Ok(()),
    }
}
/// The mount the kernel's own file at `path` is on, where nothing else is noted.
fn kernels_mount(c: &Context<'_>, path: &[u8]) -> Option<paludarium_vfs::HeldMount> {
    let (_, base, _) = generated_mount(path)?;
    c.files.namespaced().kernels_own(base)
}
/// The object at the kernel's own path `path`, on `device`, or on that of the
/// `/proc` the call came through.
fn kernels_object(c: &Context<'_>, path: &[u8], device: u64) -> Option<crate::landlock::Object> {
    let route = Route::from_root(path);
    let stat = crate::proc::by_open_file(None, || generated_stat(c, &route, false));
    let (stat, own, _) = stat.ok()??;
    Some((if in_proc(path) { own } else { device }, stat.inode))
}
/// `file` at the kernel's own path `path` on `mount`, and each directory above it
/// there. None where one of these is not found.
fn kernels_above(
    c: &Context<'_>,
    path: &[u8],
    mount: &paludarium_vfs::HeldMount,
    file: crate::landlock::Object,
) -> Option<Vec<crate::landlock::Object>> {
    let root = mount.kernels_root()?;
    let below = path.strip_prefix(root)?;
    if below.first().is_some_and(|&next| next != b'/') {
        return None;
    }
    let mut objects = vec![file];
    objects.extend(kernels_object(c, path, file.0));
    let above = crate::landlock::upwards(Route::from_root(path));
    let on_it = above.take_while(|at| at.len() >= root.len());
    for at in on_it.skip(1) {
        objects.push(kernels_object(c, &at, file.0)?);
    }
    Some(objects)
}
/// The objects of `levels`, as the kernel names its own files and as their file
/// system has them: a rule may hold either. None where one has neither.
fn objects_of(
    c: &Context<'_>,
    levels: Vec<paludarium_vfs::Level>,
) -> Option<Vec<crate::landlock::Object>> {
    let mut objects = Vec::with_capacity(levels.len());
    for level in levels {
        let kernels = level
            .kernels
            .filter(|(path, _)| Generated::of(path).kernels());
        let named = kernels.and_then(|(path, device)| kernels_object(c, &path, device));
        if named.is_none() && level.found.is_none() {
            return None;
        }
        objects.extend(named.into_iter().chain(level.found));
    }
    Some(objects)
}
/// The objects a Landlock rule on the open file of `d`, a descriptor of `h`, may
/// name: the file itself, the directories above it on the mount it was opened on,
/// and those above that mount, wherever it is now.
///
/// None for a file in no hierarchy (a pipe, a socket, a memfd, a namespace), and
/// where nothing tells where the file is ([`crate::page_cache::Dentry::above`]).
fn objects_above(
    c: &Context<'_>,
    h: &Holder,
    d: &Descriptor,
    stat: &FileStat,
) -> Option<Vec<crate::landlock::Object>> {
    if d.path.is_empty() || is_namespace(d) {
        return None;
    }
    let file = (descriptor_device_in(&*h.fs, d), stat.inode);
    let fs = c.files.namespaced();
    let place = d.file.mount_place();
    let dentry = (place.as_ref()).and_then(|at| at.downcast_ref::<crate::page_cache::Dentry>());
    let kernels = Generated::of(&d.path).kernels();
    let by_itself = |at: &&crate::page_cache::Dentry| !kernels || at.mount.kernels_root().is_none();
    let Some(dentry) = dentry.filter(by_itself) else {
        let kept = d.keeps.as_ref().map(|pin| pin.mount());
        // One that notes no mount was found at the kernel's own path.
        let own = || kernels_mount(c, &d.path).filter(|_| d.shown.is_none());
        let known = || dentry.map(|at| at.mount.clone());
        let mount = kept.or_else(known).or_else(own)?;
        let mut objects = kernels_above(c, &d.path, &mount, file)?;
        objects.extend(objects_of(c, fs.above_mount(mount.unique())?)?);
        return Some(objects);
    };
    let levels = {
        // All of it as it is before a rename, a removal or a move, or after it.
        let _setting = c.files.caches.setting_path();
        dentry.above(&c.files.caches, &fs, file)?
    };
    let mut objects = vec![file];
    objects.extend(objects_of(c, levels)?);
    Some(objects)
}
/// [`objects_above`] of the file with status `stat` at `target`, where a process's
/// `cwd` or `root` leads, on the mount with the unique ID `on`; for one the kernel
/// makes, reached by the mount of `keeps`.
fn objects_at(
    c: &Context<'_>,
    target: &Route,
    (keeps, on): (Option<&paludarium_vfs::MountPin>, Option<u64>),
    (stat, device): (&FileStat, u64),
) -> Option<Vec<crate::landlock::Object>> {
    let fs = c.files.namespaced();
    if Generated::of(target).kernels() {
        let kept = keeps.map(|pin| pin.mount());
        let mount = kept.or_else(|| kernels_mount(c, target))?;
        let mut objects = kernels_above(c, target, &mount, (device, stat.inode))?;
        objects.extend(objects_of(c, fs.above_mount(mount.unique())?)?);
        return Some(objects);
    }
    let levels = {
        let _setting = c.files.caches.setting_path();
        // The open walks to the path: what it finds there is what is checked, also
        // where that covers the directory.
        let fits = |levels: &Vec<paludarium_vfs::Level>| {
            let found = levels.first().map(|level| level.found);
            found.is_some_and(|found| found.is_none_or(|found| found == (device, stat.inode)))
        };
        let there = || {
            let held = c.files.fs().held_there(target)?;
            fs.above_path(held.unique(), target).filter(fits)
        };
        // Where nothing tells what is above the directory on its own mount, the
        // path tells no more.
        match on.map(|on| fs.above_path(on, target)) {
            Some(levels) => Some(levels?).filter(fits).or_else(there)?,
            None => there()?,
        }
    };
    objects_of(c, levels)
}
/// Landlock's check of making or removing the name `p`: `request` on the
/// directory that holds it. Nothing when the thread has no domain.
pub(crate) fn landlock_name(c: &Context<'_>, p: &Route, request: u64) -> Result<(), Errno> {
    if c.process.credentials.landlock == Default::default() {
        return Ok(());
    }
    match landlock_target(c, p, false) {
        Some(target) => crate::landlock::check(c, &crate::landlock::parent(c, &target), request),
        None => Ok(()),
    }
}
/// Landlock's check of finding by the path `p` a unix socket that a thread
/// in `server` made ([`crate::landlock::resolve_unix`]).
pub(crate) fn landlock_socket(
    c: &Context<'_>,
    p: &Route,
    server: &crate::landlock::Landlock,
) -> Result<(), Errno> {
    if c.process.credentials.landlock == Default::default() {
        return Ok(());
    }
    match landlock_target(c, p, true) {
        Some(target) => crate::landlock::resolve_unix(c, &target, server),
        None => Ok(()),
    }
}
/// The resolved path of the name `p` itself, and whether a file is there.
fn landlock_named(c: &Context<'_>, p: &Route) -> Option<(Route, Option<FileStat>)> {
    // Only a domain's check asks for it.
    if c.process.credentials.landlock == Default::default() {
        return None;
    }
    let target = landlock_target(c, p, false)?;
    let stat = landlock_stat(c, &target);
    Some((target, stat))
}
/// Landlock's check of an open that made the file at `p`.
fn landlock_after_open(c: &Context<'_>, p: &Route, flags: u32) -> Result<u64, Errno> {
    if c.process.credentials.landlock == Default::default() {
        return Ok(crate::landlock::FS);
    }
    let p = &past_links(c, p, flags);
    let Some(target) =
        landlock_target(c, p, crate::permissions::OpenIntent::of(flags).may_follow())
    else {
        return Ok(crate::landlock::FS);
    };
    let Some(stat) = landlock_stat(c, &target) else {
        return Ok(crate::landlock::FS);
    };
    let (read, write) = (
        paludarium_host::fs::lets_read(flags),
        paludarium_host::fs::lets_write(flags),
    );
    crate::landlock::open(c, &target, &stat, read, write, false)
}
/// The device and inode `stat` gives the file at the resolved `path`, which
/// Landlock's rules name ([`crate::landlock`]); `None` when there is none.
pub(crate) fn identity(c: &Context<'_>, path: &Route) -> Option<crate::landlock::Object> {
    let found = crate::proc::by_open_file(None, || generated_stat(c, path, false));
    if let Ok(Some((stat, device, _))) = found {
        return Some((device, stat.inode));
    }
    file_identity(c.files, path)
}
/// [`identity`] of a file outside `/proc` and `/dev`, for a caller with
/// only the files.
pub(crate) fn file_identity(files: &Files, path: &Route) -> Option<crate::landlock::Object> {
    let (stat, device) = files.fs().metadata_on(path, false).ok()?;
    Some((device, stat.inode))
}
/// The object of a Landlock rule's `parent_fd`, and whether it is a
/// directory: the file a descriptor (`O_PATH` too) holds. A ruleset, a pipe,
/// a socket or another file of no path is `EBADFD`, as Linux refuses
/// internal filesystems.
pub(crate) fn rule_object(
    c: &Context<'_>,
    fd: i32,
) -> Result<(crate::landlock::Object, bool), Errno> {
    let d = c.files.descriptor(u64::from(fd as u32))?;
    if d.path.is_empty() {
        return Err(Errno(77));
    }
    let stat = d.file.stat()?;
    let directory = stat.mode & 0o170000 == 0o040000;
    // The file the descriptor holds, as `fstat` names it, wherever it is
    // now; a file of /proc or /dev by its path, which nothing renames.
    let object = if generated(&d.path) {
        identity(c, &descriptor_at(c.files, &d)).ok_or(Errno(77))?
    } else {
        (descriptor_device(c, &d), stat.inode)
    };
    Ok((object, directory))
}
/// Where a path is among the files the kernel generates, by the path as
/// it is given (normalize it first where `.`, `..` or doubled slashes may
/// be in it). Every check of "a path of the generated `/proc` or `/dev`"
/// asks this, through the set of kinds its method names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Generated {
    /// `/proc` itself, procfs's root, which the machine's root holds with
    /// the mount on it.
    ProcRoot,
    /// A path below `/proc`.
    Proc,
    /// `/dev` itself, with or without a trailing slash.
    DevRoot,
    /// A name in `/dev` the kernel makes ([`crate::devices::entry`]): its
    /// fixed names, `pts` and `mqueue` and the names in them.
    Dev,
    /// Another name in `/dev`: one root made there, or none.
    DevOther,
    /// `/dev/shm` or below it, a tmpfs the mount table holds ([`in_shm`]).
    Shm,
    /// Anywhere else.
    Outside,
}
impl Generated {
    pub(crate) fn of(path: &[u8]) -> Self {
        if path == b"/proc" {
            Self::ProcRoot
        } else if path.starts_with(b"/proc/") {
            Self::Proc
        } else if in_shm(path) {
            Self::Shm
        } else {
            match crate::devices::entry(path) {
                Some(crate::devices::Entry::Directory) => Self::DevRoot,
                Some(_) => Self::Dev,
                None if path.starts_with(b"/dev/") => Self::DevOther,
                None => Self::Outside,
            }
        }
    }
    /// A file the kernel makes by its path: below `/proc`, `/dev` itself
    /// and its names ([`generated`]).
    pub(crate) fn made(self) -> bool {
        matches!(self, Self::Proc | Self::DevRoot | Self::Dev)
    }
    /// [`Self::made`], or `/proc` itself: a file the kernel's own `stat`,
    /// `readlink` and changes answer for.
    pub(crate) fn kernels(self) -> bool {
        self.made() || self == Self::ProcRoot
    }
    /// In procfs or the `/dev` mount, any name there: not `/dev/shm`.
    pub(crate) fn mounted(self) -> bool {
        !matches!(self, Self::Shm | Self::Outside)
    }
    /// `/proc` or below it, procfs on Linux.
    pub(crate) fn in_proc(self) -> bool {
        matches!(self, Self::ProcRoot | Self::Proc)
    }
    /// `/proc` or `/dev` itself.
    pub(crate) fn root(self) -> bool {
        matches!(self, Self::ProcRoot | Self::DevRoot)
    }
}
/// [`Generated::made`] of `path`.
pub(crate) fn generated(path: &[u8]) -> bool {
    Generated::of(path).made()
}
/// Whether the path `p` is `/dev/shm` or below it, which the mount table
/// holds (a tmpfs from start-up), not the kernel.
pub(crate) fn in_shm(p: &[u8]) -> bool {
    p.strip_prefix(b"/dev/shm")
        .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
}
/// `path` as `realpath` gives it: absolute, with `.`, `..` and every
/// symbolic link resolved one component at a time (at most 40 links, as
/// Linux follows), or `None` when a component is missing. For the place of
/// a file a call reached: a link on a mount that has become `nosymfollow`
/// since is read too ([`looked_up_at`] follows none).
pub(crate) fn resolved(files: &Files, path: &Route) -> Option<Route> {
    resolved_with(&files.fs(), path, true)
}
/// [`resolved`] of the text `path` in the file system `fs`, which walks it from
/// where it starts.
pub(crate) fn resolved_in(fs: &dyn FileSystem, path: &[u8]) -> Option<Vec<u8>> {
    resolved_with(&Walks::of(fs), &Route::from_root(path), true).map(Route::into_shown)
}
/// [`resolved`] for a call's own lookup of `path`: `None` too for a link on
/// a `nosymfollow` mount.
pub(crate) fn looked_up_at(files: &Files, path: &Route) -> Option<Route> {
    resolved_with(&files.fs(), path, false)
}
/// [`resolved`] of a file a call has `reached`, or [`looked_up_at`].
fn resolved_with<F: OfFiles>(fs: &Walks<F>, path: &Route, reached: bool) -> Option<Route> {
    resolved_stat(fs, path, reached).map(|(path, _)| path)
}
/// The names that a walk by hand has still to look up, the last one first.
struct Pending(Vec<Vec<u8>>);
impl Pending {
    /// Where the walk of `path` starts, and the names after that.
    fn of(path: &Route) -> (Route, Self) {
        let (start, rest) = path.parted();
        let mut names = Self(Vec::new());
        names.follow(rest);
        (start, names)
    }
    /// The next name that leads anywhere: `..`, or one to look up.
    fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            let name = self.0.pop()?;
            if !name.is_empty() && name != b"." {
                return Some(name);
            }
        }
    }
    /// Goes on by `text`, a link's, before what is left.
    fn follow(&mut self, text: &[u8]) {
        let names = text.split(|&b| b == b'/').rev();
        self.0.extend(names.map(<[u8]>::to_vec));
    }
}
/// [`resolved_with`], and the status of the file there if the walk ended by
/// looking at it.
fn resolved_stat<F: OfFiles>(
    fs: &Walks<F>,
    path: &Route,
    reached: bool,
) -> Option<(Route, Option<FileStat>)> {
    const SYMLINK: u32 = 0o120000;
    // A `..` at the root stays, and an absolute link starts there.
    let root = fs.root_place();
    let (mut at, mut pending) = Pending::of(path);
    let mut links = 0;
    let mut last = None;
    while let Some(part) = pending.next() {
        if part == b".." {
            if at.shown() != root.shown() {
                if last.is_some_and(|stat| !goes_up(fs, &at, &stat)) {
                    return None;
                }
                // From the directory the walk started in and above, on the
                // mount it started on.
                at = fs.up(&at).unwrap_or(at);
                last = None;
            } else {
                // It stays, and where the walk started in this directory goes
                // on into what covers it since.
                at = fs.into_cover(&at).unwrap_or(at);
            }
            continue;
        }
        let candidate = at.join(&part);
        last = Some(fs.metadata(&candidate, false).ok()?);
        if last.is_some_and(|stat| stat.mode & 0o170000 == SYMLINK) {
            last = None;
            links += 1;
            if links > 40 {
                return None;
            }
            let target = if reached {
                fs.readlink(&candidate).ok()?
            } else {
                fs.follow_link(&candidate).ok()?
            };
            if target.first() == Some(&b'/') {
                at = root.clone();
            }
            pending.follow(&target);
        } else {
            at = candidate;
        }
    }
    Some((at, last))
}
/// The `stat` of the generated file a symbolic link on the way of `p` leads
/// to ([`into_generated`]) when the file system's own lookup of `p` failed
/// with `error`; else that error.
fn linked_generated(
    c: &Context<'_>,
    credentials: &crate::credentials::Credentials,
    p: &Route,
    follow: bool,
    error: Errno,
) -> Result<(FileStat, u64, u32, Route), Errno> {
    let target = generated_target_as(c, credentials, p, follow, error)?;
    if let Some((stat, device, block_size)) = generated_stat(c, &target, follow)? {
        return Ok((stat, device, block_size, target));
    }
    // A link of `/proc` on the way led out of the generated files.
    let (stat, device) = metadata_on(c, &target, follow).map_err(|e| past(e, error))?;
    Ok((stat, device, path_block_size(&target), target))
}
/// The generated path a symbolic link on the way of `p` leads to
/// ([`into_generated`]) when the file system's own lookup of `p` failed
/// with `error` (else that error), which, for a path ending in `/`, must be
/// a directory (`ENOTDIR`), as a trailing slash asks of its last component.
fn generated_target(
    c: &Context<'_>,
    p: &Route,
    follow: bool,
    error: Errno,
) -> Result<Route, Errno> {
    generated_target_as(c, &c.process.credentials, p, follow, error)
}
/// What the lookup of the file a link led to tells by `e`, of a path whose
/// own lookup gave `error`: that a file is no directory, else `error`.
fn past(e: Errno, error: Errno) -> Errno {
    if e == Errno::ENOTDIR { e } else { error }
}
/// [`generated_target`], searching with `credentials`.
fn generated_target_as(
    c: &Context<'_>,
    credentials: &crate::credentials::Credentials,
    p: &Route,
    follow: bool,
    error: Errno,
) -> Result<Route, Errno> {
    if error != Errno::ENOENT && error != Errno::ENOTDIR {
        return Err(error);
    }
    let target = through_generated_links(c, credentials, p, follow)?.ok_or(error)?;
    // The jump leaves the trailing slash behind; it still asks for a
    // directory, wherever the walk ends.
    let slash = p.ends_with(b"/") || target.ends_with(b"/");
    let target = match crate::permissions::trimmed(&target) {
        b"" => target, // The root.
        name => target.prefix(name.len()),
    };
    if slash {
        let linked = crate::devices::through_link(&target);
        let linked = &linked.map_or_else(|| target.clone(), Route::from_root);
        let mode = if Generated::of(linked).kernels() {
            generated_stat(c, linked, true)?.ok_or(error)?.0.mode
        } else {
            c.files
                .fs()
                .metadata(&target, true)
                .map_err(|e| past(e, error))?
                .mode
        };
        if mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
    }
    Ok(target)
}
/// [`crate::permissions::Walked::led`] of a call: as the call's own walk goes
/// on ([`through_generated_links`]), so that the directories and the file it
/// comes to are the ones that are checked.
pub(crate) fn led_by_magic_links(
    c: &Context<'_>,
    at: &Route,
    rest: &[u8],
) -> Result<Option<(Route, usize)>, Errno> {
    // The first links that lead out are a process's (`/proc/self/cwd`), and the last
    // name is the call's own: no walk to a name above them need be looked at.
    let above = |at: &[u8]| at.iter().filter(|&&b| b == b'/').count() < 4;
    if rest.is_empty() && at.starts_with(b"/proc/") && above(at) && first_dot(at).is_none() {
        return Ok(None);
    }
    let mut refused = false;
    let (file, view) = if Generated::of(at).mounted() {
        (at.to_vec(), crate::proc_mounts::current())
    } else {
        let namespaced = c.files.namespaced();
        let Some(shown) = namespaced.generated_in(&c.files.root_place(), at, false) else {
            return Ok(None);
        };
        // The walk ends at a link that this mount refuses, and searches nothing
        // past it.
        refused = shown.flags & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0;
        if refused
            && first_dot(&[&shown.file[..], rest].concat()).is_some()
            && link_before_a_dot(c, &shown, rest)
        {
            return Err(Errno(40)); // ELOOP
        }
        let view = crate::proc_mounts::View::of(shown.instance, shown.kept.as_ref());
        (shown.file, view)
    };
    let dotted = first_dot(&[&file[..], rest].concat()).is_some();
    // What the call itself read is told of alone.
    let read = c.files.jumps.borrow().len();
    let led = crate::proc_mounts::viewing(view, || led_on(c, at, &file, rest));
    c.files.jumps.borrow_mut().truncate(read);
    if refused && !dotted && matches!(led, Ok(Some(_))) {
        return Err(Errno(40)); // ELOOP: only a link leads out by names alone.
    }
    led
}
/// [`led_by_magic_links`] once the kernel's own path of `at` is known, `file`:
/// up to the first `.` or `..` after it, as what a dot leads to is known only
/// where the links before it have led.
fn led_on(
    c: &Context<'_>,
    at: &Route,
    file: &[u8],
    rest: &[u8],
) -> Result<Option<(Route, usize)>, Errno> {
    let whole = [file, rest].concat();
    let Some((start, end)) = first_dot(&whole) else {
        return past_magic_link(c, whole);
    };
    // The names before the dot, and the dot with what comes after it.
    let (before, dot, after) = (&whole[..start], &whole[start + 1..end], &whole[end..]);
    let go_on = |path: Route, rest: &[u8]| {
        let led = path.len();
        Some((path.followed_by(rest), led))
    };
    if let Some((path, led)) = past_magic_link(c, before.to_vec())? {
        return Ok(Some((path.followed_by(&whole[start..]), led)));
    }
    let directory = generated_directory(c, &Route::from_root(before), 0)?;
    if !Generated::of(&directory).kernels() {
        return Ok(go_on(directory, &whole[start..]));
    }
    // In a mount that shows it at another place, the directory is there.
    let mut place = match at == file {
        true => directory,
        false => {
            let named = if start < file.len() {
                at.prefix(at.len() - (file.len() - start))
            } else {
                at.clone().followed_by(&whole[file.len()..start])
            };
            match generated_place(c, &named, true) {
                Some((_, place)) if named == place => named,
                Some((_, place)) => Route::from_root(place),
                None => directory,
            }
        }
    };
    if dot == b".." && place != c.files.root() {
        place.climb();
    }
    Ok(go_on(place, after))
}
/// Where the first name `.` or `..` of `path` is: the `/` before it, and its
/// end.
fn first_dot(path: &[u8]) -> Option<(usize, usize)> {
    let mut start = 0;
    while start < path.len() {
        let end = path[start + 1..]
            .iter()
            .position(|&b| b == b'/')
            .map_or(path.len(), |n| start + 1 + n);
        if matches!(&path[start + 1..end], b"." | b"..") {
            return Some((start, end));
        }
        start = end;
    }
    None
}
/// The path `path`, one of the kernel's with no dots, goes on at once a magic
/// link on its way leads out, and how much of that the link led to.
fn past_magic_link(c: &Context<'_>, path: Vec<u8>) -> Result<Option<(Route, usize)>, Errno> {
    let through = through_links_of(c, Route::from_root(path))?;
    let landed = c.files.jumps.borrow_mut().pop();
    Ok(landed
        .filter(|(path, _)| through == *path)
        .and_then(|(_, at)| at)
        .map(|at| (through, at)))
}
/// Where `p` leads when a symbolic link on the way goes into `/dev` or
/// `/proc` ([`into_generated`]), jumping through the links there
/// (`/proc/self/cwd/name`) as the path written out does, and following
/// the symbolic links of the file system the jump lands on: the generated
/// path, or the file system's path the walk ends at, with a slash after it
/// where the text of a last link has one. `None` when no link leads into them.
fn through_generated_links(
    c: &Context<'_>,
    credentials: &crate::credentials::Credentials,
    p: &Route,
    follow: bool,
) -> Result<Option<Route>, Errno> {
    let mut p = p.clone();
    let mut reached = None;
    // Every link followed on the way, symbolic or of `/proc`, as one walk
    // counts them.
    let mut links = 0;
    let mut link_slash = false;
    loop {
        let Some((target, followed, slash)) = into_generated_counted(&c.files.fs(), &p, follow)
        else {
            return Ok(reached);
        };
        link_slash |= slash;
        let (mut jumped, used) = through_links_and_dots(c, credentials, target)?;
        links += followed + used;
        if links > 40 {
            return Err(Errno(40)); // ELOOP
        }
        c.files.used_links(&jumped, links);
        if link_slash {
            c.files.end_in_slash(&mut jumped);
        }
        if Generated::of(crate::permissions::trimmed(&jumped)).kernels() {
            return Ok(Some(jumped));
        }
        if c.files.fs().metadata(&jumped, follow).is_ok() {
            links_within_limit(&c.files.fs(), &jumped, follow, links)?;
            return Ok(Some(jumped));
        }
        reached = Some(jumped.clone());
        p = jumped;
    }
}
/// [`links_within_limit`] of `p`, after the links the current call's walk
/// to it followed through `/proc` and `/dev` ([`Files::links_used`]).
fn jumped_links_within_limit(c: &Context<'_>, p: &Route, follow: bool) -> Result<(), Errno> {
    links_within_limit(&c.files.fs(), p, follow, c.files.links_used(p))
}
/// `ELOOP` when the walk of `path` on the file system, after `used` links
/// on the way through `/proc` or `/dev`, follows more links than Linux's
/// one walk does, 40 of every kind together. It stops where a name is
/// missing, or where the walk goes into `/proc` or `/dev`, for the lookup
/// itself to tell.
fn links_within_limit(fs: &Walks, path: &Route, follow: bool, used: usize) -> Result<(), Errno> {
    const SYMLINK: u32 = 0o120000;
    if used == 0 {
        return Ok(());
    }
    let trailing = path.ends_with(b"/");
    let (mut at, mut pending) = Pending::of(path);
    let mut links = used;
    while let Some(part) = pending.next() {
        if part == b".." {
            at.climb();
            continue;
        }
        let candidate = at.join(&part);
        if Generated::of(&candidate).mounted() {
            return Ok(());
        }
        let Ok(stat) = fs.metadata(&candidate, false) else {
            return Ok(());
        };
        let last = pending.0.iter().all(|p| p.is_empty() || p == b".") && !trailing;
        if stat.mode & 0o170000 == SYMLINK && (follow || !last) {
            links += 1;
            if links > 40 {
                return Err(Errno(40)); // ELOOP
            }
            let Ok(target) = fs.follow_link(&candidate) else {
                return Ok(());
            };
            if target.first() == Some(&b'/') {
                at = Route::from_root("/");
            }
            pending.follow(&target);
        } else {
            at = candidate;
        }
    }
    Ok(())
}
/// Where `path` leads when a symbolic link on the way (its last one only
/// with `follow`) goes into `/dev` or `/proc`, which no file system here
/// holds: the generated path, with the rest of `path` after it, for the
/// kernel's own walk to take on (its links, as `/proc/self`). `None` when
/// the walk stays out of them, or a name on the way is missing.
fn into_generated(fs: &Walks, path: &Route, follow: bool) -> Option<Route> {
    into_generated_counted(fs, path, follow).map(|(p, ..)| p)
}
/// [`into_generated`], with how many symbolic links the walk followed, and
/// whether the text of a last one ended in a slash.
fn into_generated_counted(fs: &Walks, path: &Route, follow: bool) -> Option<(Route, usize, bool)> {
    const SYMLINK: u32 = 0o120000;
    if fs.root() != b"/" {
        return None;
    }
    let trailing = path.ends_with(b"/");
    let (mut at, mut pending) = Pending::of(path);
    let mut links = 0;
    let mut link_slash = false;
    let mut jumped = false;
    // The last name in a mount of the kernel's files, which may be a link
    // that a `..` goes up from where it leads ([`goes_up`]).
    let mut unnumbered = None;
    while let Some(part) = pending.next() {
        if part == b".." {
            if unnumbered.as_ref() == Some(&at) {
                fs.metadata(&at.join(b".."), false).ok()?;
            }
            at.climb();
            continue;
        }
        let candidate = at.join(&part);
        if jumped && Generated::of(&candidate).mounted() {
            let rest = pending.0.iter().rev().filter(|p| !p.is_empty());
            let reached = rest.fold(candidate, |at, name| at.join(name));
            return Some((reached, links, link_slash));
        }
        // A trailing slash follows the last link too.
        let last = pending.0.iter().all(|p| p == b".") && !trailing;
        let stat = fs.metadata(&candidate, false).ok()?;
        if stat.inode == 0 {
            unnumbered = Some(candidate.clone());
        }
        if stat.mode & 0o170000 == SYMLINK && (follow || !last) {
            links += 1;
            if links > 40 {
                return None;
            }
            let target = fs.follow_link(&candidate).ok()?;
            if target.first() == Some(&b'/') {
                at = Route::from_root("/");
            }
            jumped = true;
            link_slash |= target.last() == Some(&b'/') && pending.0.iter().all(Vec::is_empty);
            pending.follow(&target);
        } else {
            at = candidate;
        }
    }
    None
}
/// The path that still names the file of `d`, or `None` once nothing does:
/// where its description's place is now, which every rename of it or of a
/// directory above it moves, in whichever process, as Linux's `d_move`
/// moves the dentry (a place the path was opened through a symbolic link
/// to included), else its recorded path resolved.
fn current_path(files: &Files, d: &Descriptor, inode: u64) -> Option<Route> {
    current_path_in(&files.fs(), d, inode)
}
/// [`current_path`] in the file system `fs`.
fn current_path_in<F: OfFiles>(fs: &Walks<F>, d: &Descriptor, inode: u64) -> Option<Route> {
    let names = |path: &[u8]| {
        let (path, last) = resolved_stat(fs, &Route::from_root(path), true)?;
        let now = match last {
            Some(stat) => stat,
            None => fs.metadata(&path, false).ok()?,
        };
        (now.inode == inode).then_some(path)
    };
    let hint = d.file.guest_path_hint();
    let held = || Some((d.file.mount_device()?, inode));
    let below =
        opened_on(d).and_then(|on| covered_file(fs, on, hint.as_ref().unwrap_or(&d.path), held));
    below
        .or_else(|| hint.and_then(|p| names(&p)))
        .or_else(|| names(&d.path))
}
/// [`current_path_in`] where that name leads to the descriptor's own file,
/// not to one with its inode number in another file system mounted over it,
/// and the mount it is on now: in the file system of the mount it was opened
/// on, or on its device for a file that does not know its mount.
fn own_path_in<F: OfFiles>(
    fs: &Walks<F>,
    d: &Descriptor,
    inode: u64,
) -> Option<(Route, Option<paludarium_vfs::HeldMount>)> {
    let path = current_path_in(fs, d, inode)?;
    let own = d.file.mount_superblock();
    let now = own.and_then(|_| fs.held_there(&path));
    let same = match own.zip(now.as_ref()) {
        Some((own, now)) => own == now.superblock(),
        None => (d.file.mount_device()).is_none_or(|device| device == fs.device_at(&path, false)),
    };
    same.then_some((path, now))
}
/// Where a call that follows a link in `/proc/self/fd` (or one of `/dev`'s
/// links to it) gets to: Linux's link is a "magic link", which leads to the
/// descriptor's file itself, as `open` takes it ([`reopen`]).
pub(crate) enum Followed {
    /// A file a path still names, or a symbolic link itself, which an
    /// `O_PATH | O_NOFOLLOW` descriptor holds and which is not followed
    /// again (`follow` false).
    Path { path: Route, follow: bool },
    /// A file no path names: a removed one, a memfd, a pipe or a socket,
    /// which the call reaches through the descriptor's own file.
    File(Descriptor),
}
/// The place the descriptor was opened through whose link `p` is, for a
/// file the kernel generates that a mount showed.
fn descriptor_shown(c: &Context<'_>, p: &[u8], follow: bool) -> Result<Option<Vec<u8>>, Errno> {
    if !follow {
        return Ok(None);
    }
    Ok(linked_descriptor(c, p)?.and_then(|d| d.shown))
}
/// The descriptor whose link in a process's `fd` directory `p` is, the
/// caller's or that of another it may look at, or one of its program for its
/// `exe` link, which leads to that file whatever its name leads to by now:
/// `None` for any other path, and `ENOENT` for a descriptor that is not
/// open, whose link is not there, and for every one of a leader that has
/// ended, as a zombie's `fd` has none. It is a look alone: a call that goes on
/// from what the link leads to goes to its proc file system ([`enter_own`]).
fn linked_descriptor(c: &Context<'_>, p: &[u8]) -> Result<Option<Descriptor>, Errno> {
    let p = crate::devices::through_link(p).unwrap_or_else(|| p.to_vec());
    let p = match crate::devices::entry(&p) {
        Some(crate::devices::Entry::Link(target)) => target.to_vec(),
        _ => p,
    };
    match own_entry(c, &p) {
        Some(crate::proc::OwnEntry::Descriptor(n)) => {
            return own_numbered(c, n).map(Some);
        }
        Some(crate::proc::OwnEntry::Exe) => return Ok(c.group.program().descriptor()),
        Some(_) => return Ok(None),
        None => {}
    }
    let Some(task_path) = task_path(c, &p) else {
        return Ok(None);
    };
    use crate::proc::TaskEntry;
    let (TaskEntry::Descriptor(_) | TaskEntry::Exe) = task_path.entry else {
        return Ok(None);
    };
    let task = tasks::find(c, &task_path)?;
    tasks::check(c, &task, task_path.entry)?;
    match task_path.entry {
        TaskEntry::Descriptor(n) => tasks::descriptor(&task, n).ok_or(Errno::ENOENT).map(Some),
        _ => Ok(tasks::program(&task).ok_or(Errno::ENOENT)?.descriptor()),
    }
}
/// The open file that the link `p` of a process's directory leads to, and the
/// process that has it open: [`linked_descriptor`]'s, and that of a mapping for
/// a link of `map_files`, which the caller has to be let follow (`EPERM`).
fn linked_open_file(c: &Context<'_>, p: &[u8]) -> Result<Option<(Holder, Descriptor)>, Errno> {
    let path = task_path(c, p);
    if let Some(path) = &path
        && let crate::proc::TaskEntry::MappedFile(start, end) = path.entry
    {
        let task = tasks::find(c, path)?;
        tasks::check(c, &task, path.entry)?;
        let vma = tasks::mapped_file(&task, start, end).ok_or(Errno::ENOENT)?;
        tasks::may_follow_mapped(c)?;
        let d = tasks::mapped_open_file(&task, &vma).ok_or(Errno::ENOENT)?;
        tasks::ends_as_its_file(c, &d);
        return Ok(Some((tasks::holder(&task).ok_or(Errno::ENOENT)?, d)));
    }
    let Some(d) = linked_descriptor(c, p)? else {
        return Ok(None);
    };
    let holder = match path.filter(|_| own_entry(c, p).is_none()) {
        Some(path) => tasks::holder(&tasks::find(c, &path)?).ok_or(Errno::ENOENT)?,
        None => Holder::of(c),
    };
    Ok(Some((holder, d)))
}
/// Whether `p` is the `exe` link of the caller or of another process.
fn leads_to_program(c: &Context<'_>, p: &[u8]) -> bool {
    matches!(own_entry(c, p), Some(crate::proc::OwnEntry::Exe))
        || task_path(c, p).is_some_and(|path| matches!(path.entry, crate::proc::TaskEntry::Exe))
}
/// Whether the caller may follow the link at `p` of another process's `cwd`,
/// `root` or `exe` (`EACCES`), and whether it leads anywhere (`ENOENT`).
fn may_follow_task_link(c: &Context<'_>, p: &[u8]) -> Result<(), Errno> {
    use crate::proc::TaskEntry::{Cwd, Exe, Root};
    if own_entry(c, p).is_some() {
        return Ok(());
    }
    if let Some(path) = task_path(c, p).filter(|path| matches!(path.entry, Cwd | Root | Exe)) {
        let task = tasks::find(c, &path)?;
        tasks::check(c, &task, path.entry)?;
        tasks::link(&task, path.entry).ok_or(Errno::ENOENT)??;
    }
    Ok(())
}
/// A directory that a call named, its status, and where a descriptor led to it, the
/// mount that its place left, if it did.
type Entered = (Route, FileStat, Option<Option<Left>>);
/// The mount that the place of `d` left, if it did.
fn left_by(d: &Descriptor) -> Option<Left> {
    let (point, root) = d.file.left_mount()?;
    Some(Left { point, root })
}
/// The directory the path `raw` names, for a call that goes into it
/// (`chdir`, `chroot`): where it is, as the mount shows it that the walk
/// ends in, and its status. The caller tells `ENOTDIR` of another file.
fn directory_named(c: &Context<'_>, raw: Vec<u8>) -> Result<Entered, Errno> {
    let named = named_from(c, AT_FDCWD, &raw);
    let named = searched_first(c, AT_FDCWD, &raw, named)?;
    let shown = match generated_place(c, &named, true) {
        // A name past a link of a process is looked up as any other is.
        Some((file, _)) if !matches!(led_past(c, &file), Ok(None)) => None,
        shown => shown,
    };
    let p = match &shown {
        Some((file, _)) => {
            // The walk refuses a link of a `nosymfollow` mount, and asks each
            // directory on its way.
            let creds = &c.process.credentials;
            let view = crate::proc_mounts::current();
            no_generated_link_followed(c, AT_FDCWD, &raw, true)?;
            crate::permissions::may_follow_links(c.files, creds, AT_FDCWD, &raw, true)?;
            crate::permissions::search(c, creds, AT_FDCWD, &raw, true)?;
            // It may start in another proc file system.
            crate::proc_mounts::restore(view);
            file.clone()
        }
        None => lookup_linked(c, AT_FDCWD, raw, true)?.0,
    };
    // The links of processes are below `/proc`, and `/dev/fd` leads there:
    // the walk has ended at the file's own path, wherever it went through.
    let made = Generated::of(&p);
    let linked = made.mounted();
    // A descriptor's link leads to its directory, looked up once, as another
    // thread may put another file there.
    if linked && let Some(d) = linked_descriptor(c, &p)? {
        let left = left_by(&d);
        let (place, stat) = descriptor_entered(c, d)?;
        return Ok((place, stat, Some(left)));
    }
    // A magic link to a directory (`/proc/self/cwd`) is jumped through, so
    // the directory is where it leads.
    if linked && let Some(target) = magic_link_directory(c, &p) {
        let target = target?;
        let (file, place) = jumped_place(c, target);
        let stat = path_stat(c, &file, true)?;
        task_directory_entered(c, &file)?;
        return Ok((place.map_or(file, Route::from_root), stat, None));
    }
    if let Some((_, shown)) = shown {
        let (stat, ..) = generated_stat(c, &p, true)?.ok_or(Errno::ENOENT)?;
        if stat.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        task_directory_entered(c, &p)?;
        return Ok((Route::from_root(shown), stat, None));
    }
    let p = if p == b"/" || made.kernels() {
        p
    } else {
        // The directory itself, its `.`, `..` and links taken, as Linux
        // keeps the dentry the walk ends at and `getcwd` names it
        // (`d_path`).
        looked_up_at(c.files, &p).unwrap_or(p)
    };
    let stat = path_stat(c, &p, true)?;
    // A mount of the kernel's files takes every name in it for a directory, one with
    // no inode number: the lookup went no further there than its links let it.
    if stat.inode == 0 && !made.kernels() && c.files.namespaced().shows_generated() {
        return Err(Errno(40)); // ELOOP
    }
    Ok((p, stat, None))
}
/// The file at `target`, where a process's `cwd`, `root` or `exe` link
/// leads: for one the kernel makes, its own path and the place a mount
/// shows it at, in the proc file system of that mount, whichever one the
/// link was found in.
fn jumped_place(c: &Context<'_>, target: Route) -> (Route, Option<Vec<u8>>) {
    // The walk to it enters a mounted one alone.
    crate::proc_mounts::restore(None);
    match generated_place(c, &target, true) {
        Some((file, place)) => (file, Some(place)),
        None => (target, None),
    }
}
/// The directory descriptor `d` holds, for a call that goes into it: where
/// it is ([`directory_place`]), and its status now. `ENOTDIR` for another
/// file, a symbolic link an `O_PATH | O_NOFOLLOW` descriptor holds too.
fn descriptor_entered(c: &Context<'_>, d: Descriptor) -> Result<(Route, FileStat), Errno> {
    enter_own(&d);
    task_directory_entered(c, &d.path)?;
    let link = d.file.as_any().is_some_and(|v| v.is::<LinkPath>());
    if link || d.file.stat()?.mode & 0o170000 != 0o040000 {
        return Err(Errno::ENOTDIR);
    }
    let made = if Generated::of(&d.path).kernels() {
        crate::proc::by_open_file(held_inode(&d), || {
            generated_stat(c, &descriptor_at(c.files, &d), true)
        })?
    } else {
        None
    };
    let place = directory_place(c.files, d);
    let stat = match made {
        Some((stat, ..)) => stat,
        None => path_stat(c, &place, true)?,
    };
    Ok((place, stat))
}
/// Where the directory `d` holds is: the place it was opened through, for
/// one the kernel generates, or its path with its `.`, `..` and links taken,
/// as the descriptor holds the dentry its walk ended at.
fn directory_place(files: &Files, d: Descriptor) -> Route {
    match d.shown.clone() {
        Some(shown) => Route::from_root(shown),
        None if d.path.is_empty() || generated(&d.path) => Route::from_root(d.path),
        None if let Some(at) = removed_place(&files.fs(), &d) => at,
        None => d
            .file
            .stat()
            .ok()
            .and_then(|stat| current_path(files, &d, stat.inode))
            .unwrap_or_else(|| Route::from_root(d.path)),
    }
}
/// The link of descriptor `d` leads to the proc file system its file is of,
/// whichever one the link was found in.
fn enter_own(d: &Descriptor) {
    if in_proc(&d.path) {
        crate::proc_mounts::restore(d.proc_view.clone());
    }
}
/// The own descriptor `n`, by its number in a name of `fd`, as a look at it
/// takes it: the call stays in the proc file system the name is of. `ENOENT`
/// for one not open.
fn own_numbered(c: &Context<'_>, n: u32) -> Result<Descriptor, Errno> {
    match staying(|| c.files.starting_descriptor(u64::from(n))) {
        Ok(d) => Ok(*d),
        Err(_) => Err(Errno::ENOENT),
    }
}
/// [`own_numbered`] for a call that goes on from the file the link leads to: in that
/// one's proc file system from here on, the kernel's own `/proc` too.
fn own_followed(c: &Context<'_>, n: u32) -> Result<Descriptor, Errno> {
    let d = own_numbered(c, n)?;
    enter_own(&d);
    Ok(d)
}
/// `look`, which takes an open file by its number in a name of `fd` or
/// `fdinfo`: the call stays in the proc file system the name is of. One that
/// goes on from the file the link leads to does so in that of the file
/// ([`own_followed`]), as one that ends with reading the link may.
fn staying<T>(look: impl FnOnce() -> T) -> T {
    crate::proc_mounts::viewing(crate::proc_mounts::current(), look)
}
/// Where the file descriptor `d` holds is reached: by the path that still
/// names it, or through the descriptor itself.
fn descriptor_followed(files: &Files, d: Descriptor) -> Result<Followed, Errno> {
    descriptor_named(files, d).map(|(target, _)| target)
}
/// [`descriptor_followed`] for a call that changes mounts: the path that
/// names the file, also where another mount shows a file with its inode
/// number there by now, as such a call goes by the place and the mount
/// namespace a descriptor was opened in. None for a file no path names.
fn descriptor_place(files: &Files, d: Descriptor) -> Result<Option<Route>, Errno> {
    let d = match descriptor_followed(files, d)? {
        Followed::Path { path, .. } => return Ok(Some(path)),
        Followed::File(d) => d,
    };
    let any = d.file.as_any();
    if d.path.is_empty() || any.is_some_and(|v| v.is::<crate::memfd::Memfd>()) {
        return Ok(None);
    }
    Ok(current_path(files, &d, d.file.stat()?.inode))
}
/// [`descriptor_followed`], and the mount that the path which still names the
/// file is on now.
fn descriptor_named(
    files: &Files,
    d: Descriptor,
) -> Result<(Followed, Option<paludarium_vfs::HeldMount>), Errno> {
    let any = d.file.as_any();
    if any.is_some_and(|v| v.is::<LinkPath>()) {
        let path = Route::from_root(opened_path(&d));
        let now = files.fs().held_mount(&path, false);
        let follow = false;
        return Ok((Followed::Path { path, follow }, now));
    }
    if d.path.is_empty() || any.is_some_and(|v| v.is::<crate::memfd::Memfd>()) {
        return Ok((Followed::File(d), None));
    }
    if generated(&d.path) {
        let path = descriptor_at(files, &d);
        let follow = true;
        return Ok((Followed::Path { path, follow }, None));
    }
    let inode = d.file.stat()?.inode;
    Ok(match own_path_in(&files.fs(), &d, inode) {
        Some((path, now)) => {
            let follow = false;
            (Followed::Path { path, follow }, now)
        }
        None => (Followed::File(d), None),
    })
}
/// Whether `d` is a symbolic link's own descriptor and `path`, which it was
/// opened at and which is on the mount `on` now, names another file by now.
fn link_gone(
    files: &Files,
    d: &Descriptor,
    path: &Route,
    on: Option<&paludarium_vfs::HeldMount>,
) -> bool {
    let inode = |stat: Result<FileStat, Errno>| stat.ok().map(|stat| stat.inode);
    d.file.as_any().is_some_and(|v| v.is::<LinkPath>())
        && d.file.mount_superblock().is_some_and(|own| {
            on.map(paludarium_vfs::HeldMount::superblock) != Some(own)
                || inode(d.file.stat()) != inode(files.fs().metadata(path, false))
        })
}
/// The path `execveat(dir, raw, ..)` runs when a link on the way leads into
/// `/proc` or `/dev`, a magic link on the way leads out of them
/// ([`through_magic_links`]), or `raw` is a link of a process's `/proc`
/// directory:
/// Linux's walk jumps through `exe`, `cwd` and `root` (`nd_jump_link`) to
/// the file itself, whose directories it does not search, and follows a
/// symbolic link elsewhere into the generated files as it follows any.
/// `None` when the path stays on the file system as written, or ends in a
/// link of `/proc/<pid>/fd` (or `/dev/fd`), which [`exec_program`] follows.
/// A generated file is no regular file (`EACCES`, as `do_open_execat`
/// finds), and one that is not there `ENOENT`. Under a root of its own,
/// `/proc` and `/dev` are what the root holds, the generated files through
/// a bind mount of them. The path is from the machine's root.
fn exec_jumped(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    follow: bool,
) -> Result<Option<Route>, Errno> {
    if raw.is_empty() {
        return Ok(None);
    }
    // A magic link on the way (`/proc/self/fd/3/name`) is jumped through
    // first, as the walk of any call is.
    let through = through_magic_links(c, Route::from_root(raw))?;
    let mut jumped = through != *raw;
    let mut p = generated_dots(c, &path_from(c, dir, &through)?)?;
    generated_directories_on_the_way(c, &p, true)?;
    for _ in 0..40 {
        // A symbolic link may have led to a magic link on the way.
        let through = through_links_of(c, p.clone())?;
        if through != p {
            p = through;
            jumped = true;
        }
        if !Generated::of(&p).kernels() {
            // So may one that the path ends in, by a `/proc` mounted elsewhere.
            if follow && let Some(past) = last_link_past_magic(c, &p)? {
                p = past;
                jumped = true;
                continue;
            }
            let Err(error) = c.files.fs().metadata(&p, follow) else {
                return Ok(jumped.then_some(p));
            };
            match generated_target(c, &p, follow, error) {
                Ok(target) => {
                    p = target;
                    jumped = true;
                    continue;
                }
                // The call's own lookup reports it.
                Err(e) if e == error => return Ok(jumped.then_some(p)),
                Err(e) => return Err(e),
            }
        }
        let linked = crate::devices::through_link(&p).unwrap_or_else(|| p.to_vec());
        let linked = match crate::devices::entry(&linked) {
            Some(crate::devices::Entry::Link(target)) => target.to_vec(),
            _ => linked,
        };
        let descriptor = matches!(
            own_entry(c, &linked),
            Some(crate::proc::OwnEntry::Descriptor(_))
        ) || task_path(c, &linked)
            .is_some_and(|t| matches!(t.entry, crate::proc::TaskEntry::Descriptor(_)));
        if descriptor || follow && linked_descriptor(c, &linked)?.is_some() {
            return Ok(jumped.then_some(p));
        }
        if follow && let Some(target) = exec_link(c, &linked) {
            p = target?;
            jumped = true;
            continue;
        }
        // `AT_SYMLINK_NOFOLLOW` refuses the link itself (`ELOOP`).
        return match generated_stat(c, &p, follow)? {
            Some((stat, ..)) if stat.mode & 0o170000 == 0o120000 => Err(Errno(40)),
            Some(_) => Err(Errno::EACCES),
            None => Err(Errno::ENOENT),
        };
    }
    Err(Errno(40)) // ELOOP
}
/// Where the link of a process's `/proc` directory at `path` leads, for
/// [`exec_jumped`]: its `exe`, `cwd` or `root` ([`task_link`], which checks
/// that the reader may look at another's). `None` for any other file: the
/// rest of the generated links lead to directories and files that are no
/// regular file, which `execve` refuses as it finds them.
fn exec_link(c: &Context<'_>, path: &[u8]) -> Option<Result<Route, Errno>> {
    use crate::proc::{OwnEntry, TaskEntry};
    let own = own_entry(c, path)
        .is_some_and(|e| matches!(e, OwnEntry::Exe | OwnEntry::Cwd | OwnEntry::Root));
    let task = task_path(c, path)
        .is_some_and(|t| matches!(t.entry, TaskEntry::Exe | TaskEntry::Cwd | TaskEntry::Root));
    (own || task).then(|| task_link(c, path).map(Route::from_root))
}
/// The program `execveat(dir, raw, .., flags)` runs: a file a path names
/// (`dir` and `raw` taken as Linux's `do_open_execat` takes them, a link in
/// `/proc/self/fd` followed to the descriptor's file), or one no path names,
/// a memfd or a removed file, which runs from its descriptor. An empty `raw`
/// takes the file `dir` holds with `AT_EMPTY_PATH` (ENOENT without), and
/// `AT_SYMLINK_NOFOLLOW` refuses a symbolic link (ELOOP), as `may_open`
/// refuses the one an `O_PATH | O_NOFOLLOW` descriptor holds.
pub(crate) enum Program {
    Path(Route),
    File {
        file: Arc<dyn FileHandle>,
        /// What `/proc/self/exe` reads.
        name: Vec<u8>,
        /// The name of its directory entry, which names the process.
        entry: Vec<u8>,
        /// The path a removed file had, whose directories Landlock still
        /// walks from its dentry; none for a memfd.
        removed: Option<Vec<u8>>,
    },
}
pub(crate) fn exec_program(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    flags: u64,
) -> Result<Program, Errno> {
    if raw.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(Errno::ENOENT);
        }
        if dir as i32 == -100 {
            return Ok(Program::Path(c.files.path(dir, b".".to_vec())?));
        }
        let held = *c.files.starting_descriptor(dir)?;
        return program_of(c, descriptor_followed(c.files, held)?);
    }
    let raw = &single_slashes(raw.to_vec());
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    no_generated_link_followed(c, dir, raw, follow)?;
    let path = exec_jumped(c, dir, raw, follow).and_then(|path| match path {
        Some(path) => Ok(path),
        None => path_from(c, dir, raw),
    });
    let path = searched_first(c, dir, raw, path)?;
    no_led_link_followed(c, dir, raw, follow)?;
    if !follow {
        return if is_symlink(c.files, &path) {
            Err(Errno(40)) // ELOOP
        } else {
            Ok(Program::Path(path))
        };
    }
    match searched_first(c, dir, raw, followed(c, &path, true))? {
        Some(target) => program_of(c, target),
        None => Ok(Program::Path(path)),
    }
}
/// The interpreter `name` that a script or an ELF program asks for, found
/// as [`exec_program`] finds a program: a path, or a file no path names that
/// a descriptor's link leads to, as Linux's `open_exec` opens it.
pub(crate) fn exec_interpreter(c: &Context<'_>, name: &[u8]) -> Result<Program, Errno> {
    // Before the file is looked for, as for a program: a link it may not
    // follow is refused wherever that leads.
    crate::permissions::may_follow_links(c.files, &c.process.credentials, AT_FDCWD, name, true)?;
    exec_program(c, AT_FDCWD, name, 0)
}
/// Whether the path `path` names a symbolic link itself.
fn is_symlink(files: &Files, path: &Route) -> bool {
    files
        .fs()
        .metadata(path, false)
        .is_ok_and(|s| s.mode & 0o170000 == 0o120000)
}
/// The program a followed path or descriptor gives.
fn program_of(c: &Context<'_>, target: Followed) -> Result<Program, Errno> {
    const ELOOP: Errno = Errno(40);
    Ok(match target {
        Followed::Path {
            path,
            follow: false,
        } if is_symlink(c.files, &path) => return Err(ELOOP),
        Followed::Path { path, .. } => Program::Path(path),
        Followed::File(d) => {
            let memfd = d
                .file
                .as_any()
                .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>());
            let (name, entry) = match memfd {
                Some(memfd) => {
                    let name = memfd.link_target();
                    let entry = name
                        .strip_prefix(b"/")
                        .and_then(|n| n.strip_suffix(b" (deleted)"))
                        .unwrap_or(&name)
                        .to_vec();
                    (name, entry)
                }
                None => (
                    link_target(&Holder::of(c), &d)?,
                    d.path
                        .rsplit(|&b| b == b'/')
                        .next()
                        .unwrap_or(&d.path)
                        .to_vec(),
                ),
            };
            Program::File {
                removed: memfd.is_none().then(|| d.path.clone()),
                file: d.file,
                name,
                entry,
            }
        }
    })
}
/// What a call that follows path `p` (with `follow`) reaches, when `p` is a
/// descriptor's link ([`linked_descriptor`]): `None` for any other path, or
/// when the call does not follow.
fn followed(c: &Context<'_>, p: &[u8], follow: bool) -> Result<Option<Followed>, Errno> {
    if !follow {
        return Ok(None);
    }
    linked_descriptor(c, p)?
        .inspect(enter_own)
        .map(|d| descriptor_followed(c.files, d))
        .transpose()
}
/// Whether the reader's process leader ended before its other threads: then
/// `/proc/self` and `/proc/<pid>` are that zombie leader's directory, as on
/// Linux, which has no memory, descriptors or directories left.
fn own_leader_gone(c: &Context<'_>) -> bool {
    !c.group.has_member(c.process.pid)
}
/// [`crate::proc::own_entry`] for the reader's process, which has no entries
/// of its own once its leader has ended ([`own_leader_gone`]).
///
/// Through a proc file system `mount` made, the reader's number is the one
/// it has in that file system's PID namespace; a reader with none there has
/// no `self` ([`crate::proc_mounts`]).
fn own_entry(c: &Context<'_>, path: &[u8]) -> Option<crate::proc::OwnEntry> {
    if own_leader_gone(c) {
        return None;
    }
    let entry = crate::proc::own_entry(path, shown_number(c.process.pid).filter(|&n| n != 0)?)?;
    (!leaders_descriptors(c, entry)).then_some(entry)
}
/// Whether `entry` of the reader's process shows its first thread's
/// descriptors while the reader, another thread, has a table of its own
/// (`unshare`): it is found as another task's then ([`task_path`]).
fn leaders_descriptors(c: &Context<'_>, entry: crate::proc::OwnEntry) -> bool {
    use crate::proc::OwnEntry;
    c.tid != c.process.pid
        && matches!(
            entry,
            OwnEntry::Descriptors
                | OwnEntry::Descriptor(_)
                | OwnEntry::DescriptorInfos
                | OwnEntry::DescriptorInfo(_)
        )
        && c.group
            .descriptor_table(c.process.pid)
            .is_some_and(|(_, table)| table != c.files.table())
}
/// Whether the task of `path`, the reader's process's own, is found as
/// another's: its first thread ended, or [`leaders_descriptors`].
fn own_as_another(c: &Context<'_>, path: &[u8], own: u32) -> bool {
    own_leader_gone(c)
        || c.tid != c.process.pid
            && crate::proc::own_entry(path, own).is_some_and(|entry| leaders_descriptors(c, entry))
}
/// [`crate::proc::task_path`] for the reading thread. Through a proc file
/// system `mount` made, a number in the path is one of that file system's
/// PID namespace, and the task found its global ID, as Linux's
/// `proc_pid_lookup` finds it with `find_pid_ns`: none for a number no task
/// has there, or for `self` and `thread-self` of a reader outside it.
fn task_path(c: &Context<'_>, path: &[u8]) -> Option<crate::proc::TaskPath> {
    let Some(view) = crate::proc_mounts::current() else {
        let as_another = own_as_another(c, path, c.process.pid);
        return crate::proc::task_path(path, c.process.pid, c.tid, as_another);
    };
    let (own, own_tid) = (view.number(c.process.pid), view.number(c.tid));
    let mut found = crate::proc::task_path(path, own, own_tid, own_as_another(c, path, own))?;
    found.pid = view.task(found.pid)?;
    if let Some(tid) = found.tid {
        found.tid = Some(view.task(tid)?);
    }
    Some(found)
}
/// Whether `path` reads as the link of a descriptor of a task that
/// [`task_path`] finds, or would if it were there.
fn is_descriptor_link(c: &Context<'_>, path: &[u8]) -> bool {
    let shown = |id| shown_number(id).unwrap_or(0);
    let (own, own_tid) = (shown(c.process.pid), shown(c.tid));
    crate::proc::task_path(path, own, own_tid, own_as_another(c, path, own))
        .is_some_and(|path| matches!(path.entry, crate::proc::TaskEntry::Descriptor(_)))
}
/// [`crate::proc::dentry`] for the reading thread, its numbers taken as
/// [`task_path`] takes them.
fn dentry(c: &Context<'_>, path: &[u8]) -> Option<crate::proc::Dentry> {
    let Some(view) = crate::proc_mounts::current() else {
        return crate::proc::dentry(path, c.process.pid, c.tid);
    };
    let (pid, tid, rest) =
        crate::proc::dentry(path, view.number(c.process.pid), view.number(c.tid))?;
    let tid = match tid {
        Some(tid) => Some(view.task(tid)?),
        None => None,
    };
    Some((view.task(pid)?, tid, rest))
}
/// The reader's process's number where the running call's `/proc` shows
/// it ([`shown_number`]): `ENOENT` for none, as Linux's `proc_self_get_link`
/// finds none outside the PID namespace of a proc file system.
fn own_number(c: &Context<'_>) -> Result<u32, Errno> {
    shown_number(c.process.pid)
        .filter(|&n| n != 0)
        .ok_or(Errno::ENOENT)
}
/// The number the task with global ID `id` has where the running call's
/// `/proc` shows it: the ID itself in the kernel's own, its number in the
/// PID namespace of a proc file system `mount` made, 0 for none there
/// (`pid_nr_ns`).
pub(crate) fn shown_number(id: u32) -> Option<u32> {
    Some(crate::proc_mounts::current().map_or(id, |view| view.number(id)))
}
/// Whether the thread may search every directory on the way `raw` names
/// from `dir`: a call that makes the last name answers by that name only
/// then, and is left as it was where the walk has `EACCES` to give first.
fn way_searched(c: &Context<'_>, dir: u64, raw: &[u8]) -> bool {
    let searched = crate::permissions::search(c, &c.process.credentials, dir, raw, false);
    !matches!(searched, Err(Errno::EACCES))
}
/// Whether a directory on the way to the name `raw`, from `dir`, may not be
/// searched, asked before a call that makes, removes or moves the name
/// looks at it: without the slashes after the last name, which would have
/// a link there followed, where such a call follows none. A way that jumped
/// through a magic link is known by its text as read, so one with such
/// slashes is not asked here and is left to the call.
fn way_closed(c: &Context<'_>, dir: u64, raw: &[u8]) -> bool {
    let trimmed = match crate::permissions::trimmed(raw) {
        b"" => raw,
        trimmed => trimmed,
    };
    if trimmed.len() < raw.len() && c.files.jumped(raw).is_some() {
        return false;
    }
    !way_searched(c, dir, trimmed)
}
/// [`named_parent_through`] for a call that removes the name `raw` from
/// `dir`: one the call answers for by what is there ([`kernels_name`]) has
/// the way to it asked first (`EACCES`), as the walk of any other name is by
/// the call itself.
fn gone_parent_through(c: &Context<'_>, dir: u64, raw: &[u8]) -> Result<Route, Errno> {
    let p = named_parent_through(c, dir, raw.to_vec())?;
    if kernels_name(raw, &p) && way_closed(c, dir, raw) {
        return Err(Errno::EACCES);
    }
    Ok(p)
}
/// Whether a call that removes or moves `raw`, which leads to `p`, answers
/// for it by what is there before it walks the way itself: a name in a
/// directory the kernel generates or in `/dev/mqueue`, and a `.`, a `..`
/// or a root.
fn kernels_name(raw: &[u8], p: &[u8]) -> bool {
    // A name no directory can hold is in `/dev/mqueue` as it is written.
    let queues = queue_root(p) || queue_name(p).is_some() || p.starts_with(b"/dev/mqueue/");
    queues || !crate::permissions::last_is_name(raw) || generated_names::holds(raw, p)
}
/// The directory the last name of `p` is in is there (`ENOENT`) and a
/// directory (`ENOTDIR`), one in `/dev` or `/proc` the kernel's own. The way
/// to it was walked to find `p`, and is not searched again.
fn holder_there(c: &Context<'_>, p: &Route) -> Result<(), Errno> {
    // Without the slashes after the last name, which are not its directory.
    let holder = match crate::permissions::trimmed(p) {
        [] => p.parent(),
        name => p.prefix(name.len()).parent(),
    };
    if path_stat(c, &holder, true)?.mode & 0o170000 != 0o040000 {
        return Err(Errno::ENOTDIR);
    }
    Ok(())
}
/// [`named_parent_through`] for a call that makes the name `raw` from
/// `dir`: a name in a directory the kernel generates, or in `/dev/mqueue`,
/// is answered by what is there, so the way to it is searched first
/// (`EACCES`), as the walk of any other name is by the call that makes it.
fn new_parent_through(c: &Context<'_>, dir: u64, raw: &[u8]) -> Result<Route, Errno> {
    let p = named_parent_through(c, dir, raw.to_vec())?;
    // A name no directory can hold is in `/dev/mqueue` as it is written.
    let queues = queue_root(&p) || queue_name(&p).is_some() || p.starts_with(b"/dev/mqueue/");
    if (queues || generated_names::holds(raw, &p)) && way_closed(c, dir, raw) {
        return Err(Errno::EACCES);
    }
    Ok(p)
}
/// [`named_parent_through`] for the new name `raw`, from `dir`, of a `link`
/// of a queue's descriptor, whose way is searched (`EACCES`) before anything
/// is asked of the name.
fn linked_parent_through(c: &Context<'_>, dir: u64, raw: &[u8]) -> Result<Route, Errno> {
    let p = named_parent_through(c, dir, raw.to_vec())?;
    if way_closed(c, dir, raw) {
        return Err(Errno::EACCES);
    }
    Ok(p)
}
/// A path `raw` from `dir`, as written, whose first name in `/dev/mqueue` no
/// directory can hold: `ENAMETOOLONG` from the root's lookup, once the root
/// is searched (`EACCES`), whatever is written after the name, where the
/// way to it is searched ([`way_searched`]). The walk to
/// the last name's directory would say that the name is not there. Only a
/// path that is written through `/dev/mqueue` is seen, not one a link leads
/// there.
fn queue_long(c: &Context<'_>, dir: u64, raw: &[u8]) -> Result<(), Errno> {
    if raw.len() <= paludarium_vfs::NAME_MAX {
        return Ok(());
    }
    let Ok(p) = c.files.joined(&c.files.root(), dir, raw.to_vec()) else {
        return Ok(());
    };
    let first = p
        .strip_prefix(b"/dev/mqueue/")
        .and_then(|rest| rest.split(|&b| b == b'/').next());
    match first {
        Some(first) if first.len() > paludarium_vfs::NAME_MAX && way_searched(c, dir, raw) => {
            crate::mqueue::mounted_there(c, first).map(|_| ())
        }
        _ => Ok(()),
    }
}
/// The queue's name a call that makes the name `raw` (as written) finds at
/// `p` ([`queue_name`]), none for a path that is not one. A name that is not
/// there and ends in a slash is `ENOENT`, unless the call makes a directory
/// (`directory`) or the way to it, from `dir` as written, is not searched
/// ([`way_searched`]); the queues are asked whether it is there once the
/// root is searched (`EACCES`).
fn queue_new(
    c: &Context<'_>,
    (dir, raw): (u64, &[u8]),
    p: &[u8],
    directory: bool,
) -> Result<Option<Vec<u8>>, Errno> {
    let name = queue_name(p);
    if let Some(name) = &name
        && raw.ends_with(b"/")
        && !directory
        && way_searched(c, dir, raw)
        && !crate::mqueue::mounted_there(c, name)?
    {
        return Err(Errno::ENOENT);
    }
    Ok(name)
}
/// The queue's name a path in `/dev/mqueue` gives, where the `mqueue`
/// filesystem is mounted ([`crate::mqueue::mounted_name`]).
fn queue_name(p: &[u8]) -> Option<Vec<u8>> {
    paludarium_vfs::normalize_path(p)
        .ok()
        .and_then(|p| crate::mqueue::mounted_name(&p).map(<[u8]>::to_vec))
}
/// Whether `p` names `/dev/mqueue` itself, the `mqueue` root, which a new
/// name there finds in use (`EEXIST`).
fn queue_root(p: &[u8]) -> bool {
    paludarium_vfs::normalize_path(p).is_ok_and(|p| p == b"/dev/mqueue")
}
/// The check `filename_parentat` makes of the directory a path's last name
/// is in: it is there (`ENOENT`) and a directory (`ENOTDIR`).
fn parent_there(c: &Context<'_>, p: &Route) -> Result<(), Errno> {
    if c.files.fs().metadata(&p.parent(), true)?.mode & 0o170000 != 0o040000 {
        return Err(Errno::ENOTDIR);
    }
    Ok(())
}
/// The old name of a `link` with a name in `/dev/mqueue` is there
/// (`ENOENT`), once the way to it is searched (`EACCES`): a queue of `name`,
/// or the file `old_raw` leads to.
fn link_old_there(
    c: &Context<'_>,
    (old_dir, old_raw, follow): (u64, &[u8], bool),
    name: Option<&[u8]>,
) -> Result<(), Errno> {
    match name {
        Some(name) => {
            if way_closed(c, old_dir, old_raw) {
                return Err(Errno::EACCES);
            }
            if !crate::mqueue::mounted_there(c, name)? {
                return Err(Errno::ENOENT);
            }
        }
        None => {
            let (old, _) = lookup_linked(c, old_dir, old_raw.to_vec(), follow)?;
            if generated_stat(c, &old, follow)?.is_none() {
                c.files.fs().metadata(&old, follow)?;
            }
        }
    }
    Ok(())
}
/// `link` with a name in `/dev/mqueue`, the `mqueue` filesystem, as
/// `do_linkat` checks it: the old name is there (`ENOENT`), the new one is
/// not (`EEXIST`) and, not being there, ends in no slash (`ENOENT`, for an
/// old file that is `plain`: no queue and none of the kernel's), both are
/// on one mount (`EXDEV`), and the `mqueue` root has no `link` (`EPERM`).
fn link_queue(
    c: &Context<'_>,
    (old_dir, old_raw, follow): (u64, Vec<u8>, bool),
    (new_dir, new_raw): (u64, &[u8]),
    (old_name, new_name): (Option<Vec<u8>>, Option<Vec<u8>>),
    plain: bool,
) -> Result<u64, Errno> {
    link_old_there(c, (old_dir, &old_raw, follow), old_name.as_deref())?;
    let new = c.files.path(new_dir, new_raw.to_vec())?;
    match &new_name {
        Some(name) => {
            if crate::mqueue::mounted_there(c, name)? {
                return Err(Errno::EEXIST);
            }
            // A name that is not there ends in no slash.
            if plain && new_raw.ends_with(b"/") && way_searched(c, new_dir, new_raw) {
                return Err(Errno::ENOENT);
            }
        }
        None => new_name_free(c, new_dir, new_raw, &new)?,
    }
    let (Some(old_name), Some(new_name)) = (old_name, new_name) else {
        return Err(EXDEV);
    };
    let old_stat = crate::mqueue::mounted_stat(c, &old_name)?;
    // `may_linkat`.
    if c.processes.sysctls.protected_hardlinks() {
        crate::permissions::may_link(&c.process.credentials, &old_stat)?;
    }
    // Landlock's check (`hook_path_link`) within the root.
    crate::landlock::moved(
        c,
        crate::landlock::Move::Link,
        (&queue_path(&old_name), &old_stat),
        (&queue_path(&new_name), None),
    )?;
    // `vfs_link`'s `may_create` before the root's missing `link`.
    crate::mqueue::may_change_root(c)?;
    Err(Errno::EPERM)
}
/// The path of the queue `name` in `/dev/mqueue`.
fn queue_path(name: &[u8]) -> Route {
    Route::from_root("/dev/mqueue").join(name)
}
/// A path as a call's walk takes it: the directory it starts from
/// (`AT_FDCWD` or a descriptor) and the path as given.
type Walk<'a> = (u64, &'a [u8]);
/// What a rename gives when one of its paths ends in `.` or `..`, or is a root,
/// wherever it leads: the walks to the two directories come first, then two
/// mounts (`EXDEV`), and then the old path (`EBUSY`) and the new one, which is
/// there for `RENAME_NOREPLACE` (`EEXIST`).
fn renames_no_dots(c: &Context<'_>, old: Walk<'_>, new: Walk<'_>, flags: u32) -> Result<(), Errno> {
    use crate::permissions::last_is_name;
    // Copied before either is walked.
    if old.1.is_empty() || new.1.is_empty() {
        return Err(Errno::ENOENT);
    }
    if last_is_name(old.1) && last_is_name(new.1) {
        return Ok(());
    }
    let mount = |(dir, raw): Walk<'_>| -> Result<u64, Errno> {
        // The directory that holds the last name, as a walk comes to it.
        let raw = crate::permissions::trimmed(raw);
        let end = raw.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let holds = [&raw[..end], b"."].concat();
        let holds = if raw.is_empty() {
            b"/.".to_vec()
        } else {
            holds
        };
        let found =
            lookup_linked(c, dir, holds, true).and_then(|(p, _)| path_stat(c, &p, true).map(|_| p));
        match found {
            Ok(p) => Ok(c.files.fs().mount_id_at(&p, true)),
            // A directory that is gone still leads to itself and up.
            Err(Errno::ENOENT) => mount_of_a_gone_start(c, (dir, raw))?.ok_or(Errno::ENOENT),
            Err(e) => Err(e),
        }
    };
    if mount(old)? != mount(new)? {
        return Err(Errno(18));
    }
    if !last_is_name(old.1) || flags & 1 == 0 {
        return Err(Errno(16));
    }
    Err(Errno::EEXIST)
}
/// The mount of the directory a walk by `.` and `..` alone starts from, when
/// that directory was removed.
fn mount_of_a_gone_start(c: &Context<'_>, (dir, raw): Walk<'_>) -> Result<Option<u64>, Errno> {
    let mut names = raw.split(|&b| b == b'/');
    // The last name is not walked.
    names.next_back();
    if raw.first() == Some(&b'/') || !names.all(|name| matches!(name, b"" | b"." | b"..")) {
        return Ok(None);
    }
    let from = c.files.walk_from(dir)?;
    let path = match &from {
        WalkFrom::Cwd(cwd) => &cwd.path,
        WalkFrom::Descriptor(d) => &d.path,
    };
    if path_stat(c, &Route::from_root(path.clone()), true).is_ok() {
        return Ok(None);
    }
    // None for a mount that is nowhere in the caller's namespace.
    let (id, unique) = match &from {
        WalkFrom::Cwd(cwd) => (None, cwd.on),
        WalkFrom::Descriptor(d) => (d.file.mount_held(), None),
    };
    let mounts = c.files.namespaced().mounts();
    let own = mounts
        .iter()
        .find(|m| id == Some(m.id) || unique == Some(m.unique));
    Ok(own.map(|m| m.id))
}
/// `rename` with a name in `/dev/mqueue`, as `do_renameat2` checks it:
/// both directories are there, each path's walk may search its way
/// (`EACCES`), they are on one mount (`EXDEV`, before the names are
/// looked up), the old name is there (`ENOENT`), the new one too with
/// `RENAME_EXCHANGE` (`ENOENT`) and not with `RENAME_NOREPLACE`
/// (`EEXIST`); a name onto itself does nothing, and the `mqueue` root has
/// no `rename` (`EPERM`).
fn rename_queue(
    c: &Context<'_>,
    (old, new): (&Route, &Route),
    (old_walk, new_walk): (Walk<'_>, Walk<'_>),
    (old_name, new_name): (Option<Vec<u8>>, Option<Vec<u8>>),
    flags: u32,
) -> Result<u64, Errno> {
    // `filename_parentat` of each path in turn: the walk's search
    // permission (`EACCES`), which stops at the generated `/dev` on the
    // `mqueue` side, then the parent itself.
    for (p, (dir, raw), name) in [(old, old_walk, &old_name), (new, new_walk, &new_name)] {
        crate::permissions::search(c, &c.process.credentials, dir, raw, false)?;
        if name.is_none() {
            parent_there(c, p)?;
        }
    }
    let (Some(old_name), Some(new_name)) = (old_name, new_name) else {
        return Err(EXDEV);
    };
    if !crate::mqueue::mounted_there(c, &old_name)? {
        return Err(Errno::ENOENT);
    }
    let there = crate::mqueue::mounted_there(c, &new_name)?;
    if flags & 2 != 0 && !there {
        return Err(Errno::ENOENT);
    }
    if flags & 1 != 0 && there {
        return Err(Errno::EEXIST);
    }
    // A queue is no directory, which a slash after either name asks for.
    if old_walk.1.ends_with(b"/") || new_walk.1.ends_with(b"/") {
        return Err(Errno::ENOTDIR);
    }
    // Landlock's check (`hook_path_rename`) within the root.
    let old_stat = crate::mqueue::mounted_stat(c, &old_name)?;
    let new_stat = crate::mqueue::mounted_stat(c, &new_name).ok();
    crate::landlock::moved(
        c,
        crate::landlock::Move::renaming(flags),
        (&queue_path(&old_name), &old_stat),
        (&queue_path(&new_name), new_stat.as_ref()),
    )?;
    if old_name == new_name {
        return Ok(0);
    }
    // `vfs_rename`'s `may_delete` and `may_create` (or `may_delete` of a
    // name there), whose sticky check also refuses with `EPERM`, before the
    // root's missing `rename`.
    crate::mqueue::may_change_root(c)?;
    Err(Errno::EPERM)
}
/// The file a socket's address names, for `connect` and the calls that send
/// to a name: `raw` followed as any path of a call is, through the links of
/// `/proc` too, to a file the thread may write (`MAY_WRITE`). Gives its
/// path, its device and its `stat`; a file no path names any more is
/// reached by the descriptor that holds it.
pub(crate) fn addressed(c: &Context<'_>, raw: Vec<u8>) -> Result<(Route, u64, FileStat), Errno> {
    let (_, p) = jumped(
        raw,
        |raw| through_magic_links(c, Route::from_root(raw)).map(Route::into_shown),
        |raw| Ok(lookup_linked(c, AT_FDCWD, raw.to_vec(), true)?.0),
    )?;
    let (path, follow) = match followed(c, &p, true)? {
        Some(Followed::Path { path, follow }) => (path, follow),
        Some(Followed::File(d)) => {
            let stat = d.file.stat()?;
            crate::permissions::permission(&c.process.credentials, &stat, 2)?;
            // Its inode's own device: a socket of sockfs has a number a
            // socket file on the root may have too.
            let device = descriptor_device(c, &d);
            return Ok((Route::from_root(d.path), device, stat));
        }
        None => (p, true),
    };
    let (stat, device) = match generated_stat(c, &path, follow)? {
        Some((stat, device, _)) => (stat, device),
        None => c.files.fs().metadata_on(&path, follow)?,
    };
    crate::permissions::permission(&c.process.credentials, &stat, 2)?;
    Ok((path, device, stat))
}
/// `raw` with its magic links jumped through by `jump`, and the path from
/// the machine's root that `find` then finds. A symbolic link may lead to
/// `/proc`, and a link there out of it again, so both are done again while
/// there is a link to jump through in what was found; `ELOOP` past 40
/// times.
fn jumped(
    raw: Vec<u8>,
    jump: impl Fn(Vec<u8>) -> Result<Vec<u8>, Errno>,
    find: impl Fn(&[u8]) -> Result<Route, Errno>,
) -> Result<(Vec<u8>, Route), Errno> {
    let mut raw = jump(raw)?;
    for _ in 0..40 {
        let found = find(&raw)?;
        let next = jump(found.shown().to_vec())?;
        if found == next {
            return Ok((raw, found));
        }
        raw = next;
    }
    Err(Errno(40)) // ELOOP
}
/// Where `bind` makes the socket file `raw`: the path with the links of
/// `/proc` on the way to its last name jumped through, for the checks of
/// the walk there, and that path from the machine's root.
/// A name in a directory the kernel generates gives the error `mknod` gives
/// there.
pub(crate) fn new_socket_name(c: &Context<'_>, raw: Vec<u8>) -> Result<(Vec<u8>, Route), Errno> {
    let (raw, p) = jumped(
        raw,
        |raw| through_to_name(c, raw),
        |raw| new_parent_through(c, AT_FDCWD, raw),
    )?;
    let queue = queue_new(c, (AT_FDCWD, &raw), &p, false)?;
    if queue_root(&p) {
        return Err(Errno::EEXIST);
    }
    let access = crate::landlock::MAKE_SOCK;
    if let Some(name) = queue {
        crate::mqueue::make_mounted(c, &name, Err(Errno::EPERM), || landlock_name(c, &p, access))?;
        return Err(Errno::EPERM);
    }
    match generated_names::make(c, AT_FDCWD, &raw, &p, generated_names::New::Other, access) {
        Some(error) => Err(error),
        None => Ok((raw, p)),
    }
}
/// Whether the open file `d` is one of the kernel's own that knows the mount
/// it was opened on, which a change by its link asks: its path may lead to
/// another by now, or to none in the caller's mount namespace.
fn held_on_mount(d: &Descriptor) -> bool {
    d.keeps.is_some()
        && Generated::of(&d.path).kernels()
        && !d.file.as_any().is_some_and(|v| v.is::<LinkPath>())
}
/// Whether `truncate` by the link of the open file `d` asks the file it holds
/// ([`held_on_mount`]). Not these, which go by their path as before: the root
/// of a proc file system, which is a directory before Landlock is asked; a
/// message queue and their directory, as a queue's size is stored by its path;
/// and a thread's `comm` and an `fdinfo` file, which ask for their task.
fn truncated_as_held(c: &Context<'_>, d: &Descriptor) -> bool {
    use crate::proc::TaskEntry;
    if !held_on_mount(d)
        || crate::permissions::trimmed(&d.path) == b"/proc"
        || crate::mqueue::is_its(&*d.file)
    {
        return false;
    }
    let task = crate::proc_mounts::viewing(d.proc_view.clone(), || {
        crate::proc::task_path(&d.path, c.process.pid, c.tid, true)
    });
    !task.is_some_and(|held| match held.entry {
        TaskEntry::DescriptorInfo(_) => true,
        TaskEntry::Comm => held.tid.is_some(),
        _ => false,
    })
}
/// [`reached`] for a call that changes the file's mode, owner or times. The
/// link of a descriptor leads to its file, one of the kernel's own through the
/// descriptor if that knows its mount ([`held_on_mount`]). Another mount may
/// show the name of any other: `EROFS` when its own mount is read-only, and the
/// file through the descriptor when only the other one is. An open file of `/proc/net` is
/// reached through its descriptor for a new mode or owner (`inode`), as its
/// path may name that of another network namespace by now, and so is any
/// file of a task, whose open file has its inode, for the times too, and so is
/// an open setting or directory of `/proc/sys`, which keeps whose it is. A
/// symbolic link itself whose name is gone, or another file's, is reached
/// through its descriptor too. The link of the descriptor is looked up once:
/// the proc file system its file is in may have no `self` for the caller. With
/// a path that a descriptor's link led to comes the write access to that
/// descriptor's mount, which allows the change whatever shows the path.
fn reached_to_change(
    c: &Context<'_>,
    p: &[u8],
    follow: bool,
    inode: bool,
) -> Result<Option<(Followed, Option<MountPin>)>, Errno> {
    let d = if follow {
        linked_descriptor(c, p)?
    } else {
        None
    };
    let Some(d) = d else {
        return Ok(reached(c, p, false)?.map(|target| (target, None)));
    };
    enter_own(&d);
    let any = d.file.as_any();
    if held_on_mount(&d)
        || any.and_then(crate::proc::task_inode).is_some()
        || crate::sysctl::opened_gone(&*d.file).is_some()
        || inode
            && (crate::seq::keeps(&*d.file) || proc_task_gone(&d) || left_behind(c, &d).is_some())
    {
        return Ok(Some((Followed::File(d), None)));
    }
    let (target, named) = descriptor_named(c.files, d.clone())?;
    let Followed::Path { path, .. } = &target else {
        return Ok(Some((target, None)));
    };
    let gone = link_gone(c.files, &d, path, named.as_ref());
    Ok(Some(
        match crate::permissions::held_read_only(&*d.file, &d.path) {
            Some(true) => return Err(Errno(30)),
            Some(false)
                if gone
                    || named.is_some_and(|on| {
                        on.flags() & paludarium_vfs::mount_flags::READONLY != 0
                    }) =>
            {
                (Followed::File(d), None)
            }
            Some(false) => {
                let writes = crate::permissions::want_write_opened(c.files, &d)?;
                #[cfg(test)]
                crate::page_cache::between_steps();
                (target, writes)
            }
            None => (target, None),
        },
    ))
}
/// What a call that changes the file path `p` names reaches ([`followed`]),
/// or the file of the queue a path in `/dev/mqueue` names, which no
/// filesystem here holds ([`crate::mqueue::mounted_file`]).
fn reached(c: &Context<'_>, p: &[u8], follow: bool) -> Result<Option<Followed>, Errno> {
    if let Some(target) = followed(c, p, follow)? {
        return Ok(Some(target));
    }
    if queue_root(p) {
        return Ok(Some(Followed::File(Descriptor {
            shown: None,
            proc_view: None,
            keeps: None,
            told: None,
            opener: None,
            mount_namespace: None,
            file: Arc::new(crate::mqueue::MountedRoot::new(c)),
            path: b"/dev/mqueue".to_vec(),
            cloexec: false,
            opened: Some(0),
            listed: Arc::default(),
            landlock: crate::landlock::FS,
        })));
    }
    let Some(name) = queue_name(p) else {
        return Ok(None);
    };
    let file = crate::mqueue::mounted_file(c, &name)?;
    Ok(Some(Followed::File(Descriptor {
        shown: None,
        proc_view: None,
        keeps: None,
        told: None,
        opener: None,
        mount_namespace: None,
        file,
        path: p.to_vec(),
        cloexec: false,
        opened: Some(0),
        listed: Arc::default(),
        landlock: crate::landlock::FS,
    })))
}
/// What a link in `/proc/self/fd` reads: the path of a file on a mount
/// (marked ` (deleted)` once removed), `pipe:[<inode>]`, `socket:[<inode>]`,
/// `anon_inode:[<kind>]` for a file of no type (`anon_inode:inotify` and
/// `anon_inode:seccomp notify` without brackets), a memfd's own name, or a
/// POSIX message queue's path in its filesystem.
fn link_target(h: &Holder, d: &Descriptor) -> Result<Vec<u8>, Errno> {
    let path = named_target(h, d)?;
    // A file of a detached tree (`open_tree`) is named from that tree's
    // root, where Linux's `d_path` stops at its mount of no parent.
    Ok(match path.windows(2).position(|w| w == b"/\0") {
        Some(at) => match path[at + 2..].iter().position(|&b| b == b'/') {
            Some(end) => path[at + 2 + end..].to_vec(),
            None => b"/".to_vec(),
        },
        None => path,
    })
}
fn named_target(h: &Holder, d: &Descriptor) -> Result<Vec<u8>, Errno> {
    let any = d.file.as_any();
    if let Some(memfd) = any.and_then(|v| v.downcast_ref::<crate::memfd::Memfd>()) {
        return Ok(memfd.link_target());
    }
    if let Some(queue) = any.and_then(|v| v.downcast_ref::<crate::mqueue::QueueFile>()) {
        return Ok(queue.link_target());
    }
    if let Some(inode) = any.and_then(|v| v.downcast_ref::<MappedInode>()) {
        return Ok(inode.name.clone());
    }
    // A namespace file names its namespace, as its link in `ns` reads.
    // One opened on a mount of it has the mount's place.
    if let Some(namespace) = held_namespace(d) {
        return Ok(match &d.shown {
            Some(place) if d.path.starts_with(crate::namespaces::MOUNTED) => place.clone(),
            _ => namespace.link(),
        });
    }
    // `anon_inode_getfd("inotify", ...)` names it without brackets.
    if any.is_some_and(|v| v.is::<crate::inotify::Instance>()) {
        return Ok(b"anon_inode:inotify".to_vec());
    }
    // `anon_inode_getfile_fmode("[fanotify]", ...)` with them.
    if any.is_some_and(|v| v.is::<crate::fanotify::Group>()) {
        return Ok(b"anon_inode:[fanotify]".to_vec());
    }
    if any.is_some_and(|v| v.is::<crate::userfaultfd::UserfaultFile>()) {
        return Ok(b"anon_inode:[userfaultfd]".to_vec());
    }
    if any.is_some_and(|v| v.is::<crate::mounts::FsContext>()) {
        return Ok(b"anon_inode:[fscontext]".to_vec());
    }
    // A BPF map's, `anon_inode_getfd("bpf-map", ...)`.
    if any.is_some_and(|v| v.is::<crate::bpf::MapFile>()) {
        return Ok(b"anon_inode:bpf-map".to_vec());
    }
    // A BPF program's, `anon_inode_getfd("bpf-prog", ...)`.
    if any.is_some_and(|v| v.is::<crate::bpf_prog::ProgFile>()) {
        return Ok(b"anon_inode:bpf-prog".to_vec());
    }
    if any.is_some_and(|v| v.is::<crate::bpf_btf::BtfFile>()) {
        return Ok(b"anon_inode:btf".to_vec());
    }
    // So is a seccomp listener: "seccomp notify".
    if crate::seccomp::is_listener(&d.file) {
        return Ok(b"anon_inode:seccomp notify".to_vec());
    }
    if proc_task_gone(d) {
        let mut path = d.shown.clone().unwrap_or_else(|| opened_path(d));
        let task = any
            .and_then(|any| any.downcast_ref::<crate::proc::OwnDirectory>())
            .and_then(crate::proc::OwnDirectory::task);
        if below_task(&d.path).is_some_and(|below| {
            // As a file of the mount it was opened through, not of the one
            // the link is in.
            crate::proc_mounts::viewing(d.proc_view.clone(), || {
                unlinked_with_task(&below) || task.is_some_and(|task| task.unlinked(&below))
            })
        }) {
            path.extend_from_slice(b" (deleted)");
        }
        return Ok(path);
    }
    if any
        .and_then(crate::proc::task_inode)
        .is_some_and(|inode| inode.unlinked())
    {
        let path = d.shown.clone().unwrap_or_else(|| opened_path(d));
        return Ok([&path[..], b" (deleted)"].concat());
    }
    let stat = d.file.stat()?;
    let anonymous = |kind: &str| format!("anon_inode:[{kind}]").into_bytes();
    Ok(match stat.mode & 0o170000 {
        0o010000 if d.path.is_empty() => format!("pipe:[{}]", stat.inode).into_bytes(),
        0o140000 => format!("socket:[{}]", stat.inode).into_bytes(),
        0 => anonymous(match any {
            Some(v) if v.is::<crate::events::EventCounter>() => "eventfd",
            Some(v) if v.is::<crate::epoll::EpollInstance>() => "eventpoll",
            Some(v) if v.is::<crate::timerfd::TimerFile>() => "timerfd",
            Some(v) if v.is::<crate::signalfd::SignalFile>() => "signalfd",
            Some(v) if v.is::<crate::landlock::Ruleset>() => "landlock-ruleset",
            Some(v) if v.is::<crate::io_uring::Ring>() => "io_uring",
            Some(v) if v.is::<crate::perf::EventFile>() => "perf_event",
            // The last kind of no type; Linux 6.9 and later name it from
            // pidfs instead.
            _ => "pidfd",
        }),
        _ if let Some(shown) = &d.shown => shown.clone(),
        // `/proc` itself is procfs's root, which no other filesystem holds.
        _ if Generated::of(&d.path).kernels() => opened_path(d),
        // The descriptor of a symbolic link itself names the link.
        _ if any.is_some_and(|v| v.is::<LinkPath>()) => {
            paludarium_vfs::normalize_path(&d.path).unwrap_or_else(|_| d.path.clone())
        }
        // Out of the root of the mount it was opened through: `d_path`
        // stops at the file system's root, short of the mount's, and names
        // it `/`.
        _ if d.file.out_of_mount() => {
            let unlinked = d.file.dentry_path().is_some_and(|(_, unlinked)| unlinked);
            if unlinked || stat.links == 0 {
                b"/ (deleted)".to_vec()
            } else {
                b"/".to_vec()
            }
        }
        // On a mount that `MNT_DETACH` or its namespace's end detached:
        // `d_path` names it from that mount's root.
        _ if let Some((name, unlinked)) = d.file.detached_name() => {
            if unlinked || stat.links == 0 {
                [&name[..], b" (deleted)"].concat()
            } else {
                name
            }
        }
        _ if let Some(path) = current_path_in(&Walks::of(&*h.fs), d, stat.inode) => {
            path.into_shown()
        }
        _ => {
            // Its name is there still, below a mount that covers it.
            if stat.links != 0
                && let Some((path, false)) = d.file.dentry_path()
            {
                return Ok(path);
            }
            let mut path = opened_path(d);
            path.extend_from_slice(b" (deleted)");
            path
        }
    })
}
/// Where `p` is after a rename of `old` to `new` moved it, if it is at
/// `old` or under it; with `exchange`, one at `new` or under it moves to
/// `old`.
fn renamed_path(p: &[u8], old: &[u8], new: &[u8], exchange: bool) -> Option<Vec<u8>> {
    let under = |from: &[u8], to: &[u8]| {
        let rest = p.strip_prefix(from)?;
        (rest.is_empty() || rest.starts_with(b"/")).then(|| [to, rest].concat())
    };
    under(old, new).or_else(|| exchange.then(|| under(new, old)).flatten())
}
/// Where a walk of `p` from `from` goes, a directory out of the root of
/// the mount it was entered through ([`Left`]) or one below it, as far as
/// `..` is concerned.
enum OutWalk {
    /// It stays on that mount, every `..` on the way taken.
    Stays,
    /// A symbolic link's absolute target takes it to this path from the
    /// process's root, where it goes on as any path from there.
    Leaves(Vec<u8>),
}
/// Walks `p` from `from` (paths from the machine's root in `fs`), a
/// directory out of the root of its mount or one below it, one name at a
/// time, following the symbolic links on the way: a `..` there is
/// `ENOENT`, as Linux's `follow_dotdot` finds the parent not under the
/// mount's root (`path_connected`), but stays at the process's root
/// `root`. With `root_out`, where the root left its mount, a link's
/// absolute target starts at the root again; otherwise it leaves. The last
/// name's own link, which the call may not follow, is not looked at, nor
/// is a mount on the way.
fn walk_out(
    fs: &dyn FileSystem,
    root: &[u8],
    from: &[u8],
    p: &[u8],
    root_out: bool,
) -> Result<OutWalk, Errno> {
    let names = |p: &[u8]| -> Vec<Vec<u8>> {
        p.split(|&b| b == b'/')
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    };
    let mut queue: std::collections::VecDeque<Vec<u8>> = names(p).into();
    let mut at = from.to_vec();
    let mut links = 0;
    while let Some(name) = queue.pop_front() {
        match &name[..] {
            b"." => {}
            b".." if at == root => {}
            b".." => return Err(Errno::ENOENT),
            _ if queue.is_empty() => break,
            _ => {
                let next = under(&at, &[b"/", &name[..]].concat());
                // A walk that fails on the way fails as the call's does.
                let Ok(stat) = fs.metadata(&next, false) else {
                    break;
                };
                if stat.mode & 0o170000 != 0o120000 {
                    at = next;
                    continue;
                }
                links += 1;
                let Some(target) = (links <= 40).then(|| fs.follow_link(&next).ok()).flatten()
                else {
                    break;
                };
                if target.first() == Some(&b'/') {
                    if !root_out {
                        let mut path = target;
                        for name in queue {
                            path.push(b'/');
                            path.extend_from_slice(&name);
                        }
                        return Ok(OutWalk::Leaves(path));
                    }
                    at = root.to_vec();
                }
                for name in names(&target).into_iter().rev() {
                    queue.push_front(name);
                }
            }
        }
    }
    Ok(OutWalk::Stays)
}
/// `path` with `prefix` taken off its front, where `prefix` is `path` or
/// one of the directories above it.
fn below<'a>(path: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let rest = path.strip_prefix(prefix)?;
    (rest.is_empty() || rest.first() == Some(&b'/')).then_some(rest)
}
/// `rest`, a path below a directory or empty, below `at`.
fn under(at: &[u8], rest: &[u8]) -> Vec<u8> {
    if at == b"/" && !rest.is_empty() {
        rest.to_vec()
    } else {
        [at, rest].concat()
    }
}
/// The roots and working directories of processes that a rename moves
/// ([`Files::renaming`]), each with the paths, from the machine's root as
/// its mount namespace shows them, that move, and what the mount there
/// shows of where to.
pub(crate) struct Renaming {
    views: Vec<(FilesView, Vec<Move>)>,
}
/// The mounts that a rename of `old` to `new` takes away with the file there
/// ([`paludarium_vfs::NamespacedFs::mounts_replaced`]).
fn mounts_replaced(
    c: &Context<'_>,
    old: &Route,
    new: &Route,
) -> Vec<(paludarium_vfs::NamespacedFs, u64)> {
    let there = c.files.namespaced();
    if !old.keeps_start() && !new.keeps_start() {
        return there.mounts_replaced(old, new);
    }
    let on = there.starting_in(new).mounts_elsewhere(new);
    let one_file = || c.files.key_of(old) == c.files.key_of(new);
    if on.is_empty() || one_file() {
        Vec::new()
    } else {
        on
    }
}
/// A path that a rename moves.
#[derive(Clone)]
struct Move {
    /// From the machine's root.
    from: Vec<u8>,
    /// What the mount that shows it shows of where to.
    to: paludarium_vfs::Shown,
    /// That mount and those on it: none where that is not known.
    mounts: Option<paludarium_vfs::Along>,
    /// Whether the path leads to the file that moves, and not to one of a mount
    /// on top.
    visible: bool,
}
impl Move {
    /// Whether a directory on the mount `on` that has the path goes along, as a
    /// directory of the same path on another mount, covered or on top, does not:
    /// by what the path leads to where its mount is not known.
    fn takes(&self, on: Option<u64>) -> bool {
        match &self.mounts {
            Some(mounts) if on.is_some() => mounts.takes(on),
            _ => self.visible,
        }
    }
}
/// Moves `path`, a working directory or a root on the mount `on`, as the first of `moves`
/// under which it is takes it, into or out of the mount it was entered
/// through as `left` says: out of it once it is not under its root, where
/// another mount shows it, and back at the mount, which `mount_at` tells of its
/// point, once a rename brings it under that root again. One that is out has a path
/// on that other mount, and moves as what is seen there does. `false` if no move
/// takes it.
fn follow(
    path: &mut Vec<u8>,
    on: &mut Option<u64>,
    left: &mut Option<Left>,
    moves: &[Move],
    mount_at: impl Fn(&[u8]) -> Option<u64>,
) -> bool {
    use paludarium_vfs::Shown;
    // Where another mount shows the root of the mount it left goes along.
    if let Some(Left {
        root: Some(root), ..
    }) = left
        && let Some(new) = moves.iter().find_map(|taken| match &taken.to {
            Shown::At(to) if taken.visible => Some(under(to, below(root, &taken.from)?)),
            _ => None,
        })
    {
        *root = new;
    }
    let Some((rest, to)) = moves
        .iter()
        .filter(|taken| match left {
            Some(_) => taken.visible,
            None => taken.takes(*on),
        })
        .find_map(|taken| Some((below(path, &taken.from)?.to_vec(), &taken.to)))
    else {
        return false;
    };
    match to {
        Shown::At(new) => *path = under(new, &rest),
        Shown::Out(out) => {
            if let Some(at) = &out.at {
                *path = under(at, &rest);
            }
            // One already out stays out of the mount it was entered
            // through.
            if left.is_none() {
                *left = Some(Left {
                    point: out.point.clone(),
                    root: out.root.clone(),
                });
            }
        }
    }
    if let Some(Left {
        point,
        root: Some(root),
    }) = left
        && let Some(rest) = below(path, root)
    {
        *path = under(point, rest);
        *on = mount_at(point);
        *left = None;
    }
    true
}
impl Renaming {
    /// Moves them, once the rename is made: each keeps its holds, as the
    /// files and mounts they are on stay the same.
    pub(crate) fn apply(self) {
        for (view, moves) in &self.views {
            let (Some(space), Some(cell)) = (view.space.upgrade(), view.fs_struct.upgrade()) else {
                continue;
            };
            // No mount namespace is entered meanwhile: the caller keeps the
            // paths from being set ([`crate::page_cache::PageCaches::moving_paths`]).
            let (machine, namespaced) = {
                let space = space.lock().unwrap_or_else(PoisonError::into_inner);
                (Arc::clone(&space.machine), Arc::clone(&space.namespaced))
            };
            // The working directory, the root and what each left are of one
            // moment for a reader, from the first change to the last.
            let mut locked = cell.lock().unwrap_or_else(PoisonError::into_inner);
            let fs = &mut *locked;
            // What has the path of a removed one is another directory: only
            // those above it take it along.
            let there: Vec<Move> = (moves.iter())
                .filter(|taken| fs.removed.is_none() || taken.from != fs.cwd)
                .cloned()
                .collect();
            // Looked up with the two locked, as the root is below.
            let mount_at = |point: &[u8]| namespaced.mount_unique(point);
            let (cwd_on, cwd_left) = (&mut fs.on.cwd, &mut fs.left.cwd);
            follow(&mut fs.cwd, cwd_on, cwd_left, &there, mount_at);
            let mut at = (fs.root.as_ref()).map_or_else(|| b"/".to_vec(), |root| root.path.clone());
            let (root_on, root_left) = (&mut fs.on.root, &mut fs.left.root);
            let removed = fs.root.as_ref().is_some_and(|root| root.removed.is_some());
            let there: Vec<Move> = (moves.iter())
                .filter(|taken| !removed || taken.from != at)
                .cloned()
                .collect();
            if !follow(&mut at, root_on, root_left, &there, mount_at) {
                continue;
            }
            // A rename leaves it on its mount, whatever covers that, unless it
            // is out of that mount's root now.
            let on = fs.on.root.filter(|_| fs.left.root.is_none());
            let place = Root::moved(fs.root.as_ref(), on, &namespaced, at);
            let last = match Root::at(&machine, place) {
                Ok(root) => std::mem::replace(&mut fs.root, root),
                Err(_) => None,
            };
            // The old root is let go of with nothing locked.
            drop(locked);
            drop(last);
        }
    }
}
/// `path`, from the machine's root, as a path from `root`, a resolved path
/// from there: `None` when it is not under `root`.
pub(crate) fn seen_from(root: &[u8], path: &[u8]) -> Option<Vec<u8>> {
    if root == b"/" {
        return Some(path.to_vec());
    }
    let rest = path.strip_prefix(root)?;
    if rest.is_empty() {
        Some(b"/".to_vec())
    } else {
        rest.starts_with(b"/").then(|| rest.to_vec())
    }
}
/// The path `d` was opened by, made plain.
fn opened_path(d: &Descriptor) -> Vec<u8> {
    paludarium_vfs::normalize_path(&d.path).unwrap_or_else(|_| d.path.clone())
}
/// What a mapping of `d`'s file keeps of its description.
pub(crate) fn mapped(c: &Context<'_>, d: &Descriptor) -> crate::page_cache::VmFile {
    crate::page_cache::VmFile {
        name: mapped_name(c, d),
        _keyrings: d.opener.clone(),
    }
}
/// What a mapping of `d`'s file shows: where the file is now, as its
/// description tells it, which the mapping holds (`d_path` of `vm_file`'s
/// dentry), or a memfd's fixed name: no other file that maps is without a
/// place (those of the machine's file systems all have one, and no other
/// handle that reads at an offset maps).
fn mapped_name(c: &Context<'_>, d: &Descriptor) -> Option<crate::page_cache::FileName> {
    if d.file.dentry_path().is_some() {
        return Some(crate::page_cache::FileName::Moving);
    }
    mapped_path(c, d).map(crate::page_cache::FileName::Fixed)
}
/// The path of the file `d` holds, for a mapping of it to name: where the
/// file is now, or where it was opened if no name reaches it there (the
/// mapping marks that itself), or a memfd's own path. `None` if the file
/// cannot tell.
pub(crate) fn mapped_path(c: &Context<'_>, d: &Descriptor) -> Option<Vec<u8>> {
    if let Some(memfd) = d
        .file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::memfd::Memfd>())
    {
        return Some(memfd.mapped_name());
    }
    let stat = d.file.stat().ok()?;
    Some(current_path(c.files, d, stat.inode).map_or_else(|| opened_path(d), Route::into_shown))
}
/// The entries of `/proc/self/fd`: `.`, `..` and a link per descriptor, in
/// order, as Linux lists them.
/// The names in `fd`, links, or with `info` in `fdinfo`, regular files.
fn descriptor_entries(c: &Context<'_>, info: bool) -> Vec<paludarium_host::DirectoryEntry> {
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    const DT_LNK: u8 = 10;
    let kind = if info { DT_REG } else { DT_LNK };
    let fds = c.files.fds.lock().unwrap_or_else(PoisonError::into_inner);
    [b".".to_vec(), b"..".to_vec()]
        .into_iter()
        .map(|name| (name, DT_DIR))
        .chain(fds.keys().map(|n| (n.to_string().into_bytes(), kind)))
        .enumerate()
        .map(|(i, (name, kind))| paludarium_host::DirectoryEntry {
            name,
            inode: i as u64 + 1,
            kind,
        })
        .collect()
}
/// The `stat` of a file paludarium makes itself (`/dev`, `/proc`), with its
/// device and block size (devtmpfs's for `/dev`, devpts's for `/dev/pts`,
/// procfs's for `/proc`), or `None` for any other path and for a link to a
/// descriptor that is not open. A link in `/proc/self/fd` is followed to its
/// file, whose block size it takes, unless `follow` is false.
fn generated_stat(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
) -> Result<Option<(FileStat, u64, u32)>, Errno> {
    generated_stat_entered(c, path, follow, None)
}
/// [`generated_stat`], with what the task the file is of answers
/// ([`task_entered`]) in `entered`.
fn generated_stat_entered(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
    entered: Option<&mut Result<(), Errno>>,
) -> Result<Option<(FileStat, u64, u32)>, Errno> {
    let path = &generated_dots(c, path)?;
    generated_directories_on_the_way(c, path, true)?;
    let stat = generated_stat_of_last_entered(c, path, follow, entered)?;
    Ok(stat.map(|(stat, device, mode)| {
        // The device is of the proc file system the file is in already, which
        // for one that a link leads to may be another than the path's.
        let stat = crate::proc_nodes::changed(c.files, path, !follow, stat);
        (stat, device, mode)
    }))
}
/// The device of a file of `/proc` whose path is on `device`: as a proc file
/// system `mount` made has it, its own ([`crate::proc_mounts`]), when the
/// call came through one, and the kernel's own when it is covered. A link
/// may lead to a file on another device.
fn proc_device(c: &Context<'_>, device: u64) -> u64 {
    let view = crate::proc_mounts::current();
    let shown = crate::proc_mounts::device(c.files, view.as_deref());
    // The path is looked up only if the answer may be another device.
    if device == shown || device != c.files.fs().device(&Route::from_root("/proc")) {
        return device;
    }
    shown
}
/// `path` with each `.` and `..` taken as Linux's walk takes it, when it
/// goes through `/proc` or `/dev`, where no file system holds the names to
/// look at: a `.` stays and a `..` goes up, from a directory each, and at
/// the root a `..` stays. In the generated files a link before it is
/// followed first (a `..` after `/proc/thread-self` or `/dev/fd` goes up
/// from where it leads), a name on the way that is not there is `ENOENT`
/// and one that is no directory `ENOTDIR`. On the file system a `.` or
/// `..` is taken there only after a directory that is no symbolic link
/// (`/tmp/../dev/./null`); after anything else the path is left as it is,
/// for the file system's walk, and so is a path that never reaches
/// `/proc` or `/dev`.
fn generated_dots(c: &Context<'_>, path: &Route) -> Result<Route, Errno> {
    generated_dots_as(c, path, None)
}
/// [`generated_dots`], asking with `searched` for the search of each directory
/// of a mount in `/dev` that a dot comes after: the path given back has no
/// dots, so no walk of it would.
fn generated_dots_as(
    c: &Context<'_>,
    path: &Route,
    searched: Option<&crate::credentials::Credentials>,
) -> Result<Route, Errno> {
    const DIRECTORY: u32 = 0o040000;
    let dot = |name: &[u8]| name == b"." || name == b"..";
    let (mut at, rest) = path.parted();
    let names: Vec<&[u8]> = rest
        .split(|&b| b == b'/')
        .filter(|name| !name.is_empty())
        .collect();
    if path.first() != Some(&b'/') || !names.iter().any(|name| dot(name)) {
        return Ok(path.clone());
    }
    let root = c.files.root();
    let fs = c.files.fs();
    let mut reached = false;
    for name in &names {
        let generated = Generated::of(&at).kernels();
        reached |= generated;
        if !dot(name) {
            at = at.join(name);
            continue;
        }
        if generated {
            at = generated_directory(c, &at, 0)?;
        } else if at != root
            && at != b"/"
            && !fs.metadata(&at, false).is_ok_and(|stat| {
                stat.mode & 0o170000 == DIRECTORY && (*name == b"." || goes_up(&fs, &at, &stat))
            })
        {
            // A link or what is not there: the file system's walk.
            return Ok(path.clone());
        }
        if let Some(credentials) = searched
            && matches!(Generated::of(&at), Generated::Dev | Generated::Shm)
        {
            let (stat, ..) = named(c, &at, true)?;
            crate::permissions::permission(credentials, &stat, 1)?;
        }
        if *name == b".." && at != root && at != b"/" {
            at.climb();
        }
    }
    if !(reached || Generated::of(&at).kernels()) {
        return Ok(path.clone());
    }
    if path.ends_with(b"/") && at != b"/" {
        at.end_in_slash();
    }
    Ok(at)
}
/// Whether a `..` after `at`, a directory by its `stat`, goes up to the one its
/// text names. In a mount of the kernel's files each name is a directory, with
/// no inode number, and a link there leads elsewhere.
fn goes_up<F: OfFiles>(fs: &Walks<F>, at: &Route, stat: &FileStat) -> bool {
    stat.inode != 0 || fs.metadata(&at.join(b".."), false).is_ok()
}
/// The directory the generated path `at` names, a link at its end
/// followed (`depth` links so far), for [`generated_dots`]: `ENOENT` when
/// it is not there, `ENOTDIR` when it is no directory, `ELOOP` past 40
/// links.
fn generated_directory(c: &Context<'_>, at: &Route, depth: u32) -> Result<Route, Errno> {
    const DIRECTORY: u32 = 0o040000;
    if depth > 40 {
        return Err(Errno(40)); // ELOOP
    }
    generated_directories_on_the_way(c, at, false)?;
    if let Some(target) = magic_link_directory(c, at) {
        return target;
    }
    let own = own_proc(c, at);
    if *at != own {
        return generated_directory(c, &Route::from_root(own), depth + 1);
    }
    if let Some(target) = crate::devices::through_link(at) {
        return generated_directory(c, &Route::from_root(target), depth + 1);
    }
    if let Some(crate::devices::Entry::Link(target)) = crate::devices::entry(at) {
        let target = if target.first() == Some(&b'/') {
            target.to_vec()
        } else {
            let parent = at.iter().rposition(|&b| b == b'/').unwrap_or(0);
            child_of(&at[..parent.max(1)], target)
        };
        return generated_directory(c, &Route::from_root(target), depth + 1);
    }
    // `/proc/net` and `/proc/mounts` lead to the reader's own (`self/net`).
    if let Some(name) = at.strip_prefix(b"/proc/")
        && (name == b"net" || name == b"mounts")
    {
        let own = child_of(&own_proc(c, b"/proc/self"), name);
        return generated_directory(c, &Route::from_root(own), depth + 1);
    }
    // Another link (`ns`, `map_files`) leads to a file that is no
    // directory.
    let (stat, ..) = named(c, at, true)?;
    if stat.mode & 0o170000 != DIRECTORY {
        return Err(Errno::ENOTDIR);
    }
    Ok(at.clone())
}
/// `ENOTDIR` when a name before `path`'s last one is a file paludarium
/// makes that is not a directory, its link followed as the walk to the
/// last name follows each one: Linux's walk asks every name it goes on
/// from to be a directory it can look in. With `slash`, the last name
/// before a trailing slash counts too, as a call that goes on to the file
/// asks it to be a directory (a trailing slash follows a link even without
/// `follow`); an open that may make the last name leaves that to its own
/// lookup (`EISDIR`). A name on the way that is not there, or an error
/// finding it (a task that has ended), is left to the last name's lookup,
/// which reports it as the walk would.
fn generated_directories_on_the_way(
    c: &Context<'_>,
    path: &Route,
    slash: bool,
) -> Result<(), Errno> {
    const DIRECTORY: u32 = 0o040000;
    let end = if slash {
        path.len()
    } else {
        path.iter().rposition(|&b| b != b'/').map_or(0, |at| at + 1)
    };
    for at in (1..end).filter(|&at| path[at] == b'/' && path[at - 1] != b'/') {
        let before = &path[..at];
        // `/proc` itself is always a directory, and a lookup of it changes
        // nothing.
        if before == b"/proc" || !generated(before) {
            continue;
        }
        if let Ok(Some((stat, ..))) = generated_stat_of_last(c, &path.prefix(at), true)
            && stat.mode & 0o170000 != DIRECTORY
        {
            return Err(Errno::ENOTDIR);
        }
    }
    Ok(())
}
/// [`generated_stat`] of `path`'s last name, the names before it taken to
/// be directories.
fn generated_stat_of_last(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
) -> Result<Option<(FileStat, u64, u32)>, Errno> {
    generated_stat_of_last_entered(c, path, follow, None)
}
/// [`generated_stat_of_last`], as [`generated_stat_entered`].
fn generated_stat_of_last_entered(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
    entered: Option<&mut Result<(), Errno>>,
) -> Result<Option<(FileStat, u64, u32)>, Errno> {
    if outside_subset(c, path) {
        return Err(Errno::ENOENT);
    }
    // A `cwd` or `root` link to failfs, followed: its root refuses the
    // jump, once another task's may be looked at.
    if follow
        && path.starts_with(b"/proc/")
        && own_link_target(c, path).is_some_and(|target| target == FAILFS_NAME)
    {
        if own_entry(c, path).is_none()
            && let Some(task_path) = task_path(c, path)
        {
            let task = tasks::find(c, &task_path)?;
            tasks::check(c, &task, task_path.entry)?;
        }
        return Err(Errno::EOPNOTSUPP);
    }
    if path == crate::namespaces::MOUNTED {
        let device = crate::namespaces::DEVICE;
        return Ok(Some((crate::proc::directory_stat(), device, BLOCK_SIZE)));
    }
    if let Some(namespace) = namespace_at(c, path, false)? {
        let stat = crate::namespaces::file_stat(&namespace);
        return Ok(Some((stat, crate::namespaces::DEVICE, BLOCK_SIZE)));
    }
    // Under another process's directory or `task`: ENOENT for what is not
    // there, rather than whatever a mounted directory holds at the path.
    if let Some(task_path) = task_path(c, path) {
        let task = tasks::find(c, &task_path)?;
        let mut stat = tasks::stat(c, path, &task, task_path.entry, follow)?;
        if let Some(entered) = entered {
            *entered = task_entered(c, &task, &task_path);
        }
        let link = tasks::link(&task, task_path.entry).is_some();
        // `/proc/thread-self` itself is no file of the thread it leads to.
        let looked_up = !link || !follow && task_path.entry != crate::proc::TaskEntry::ThreadLink;
        if looked_up
            && let Some(number) = proc_looked_up(c, path, &stat.0)
            && stat.0.inode == 0
        {
            stat.0.inode = number;
        }
        // A link followed leads to a file with its own, but these, which
        // lead to a process's.
        let own = !link
            || !follow
            || matches!(
                task_path.entry,
                crate::proc::TaskEntry::ThreadLink
                    | crate::proc::TaskEntry::NetLink
                    | crate::proc::TaskEntry::MountsLink
            );
        if stat.0.inode == 0 && own {
            stat.0.inode = task_inode(c, path);
        }
        return Ok(Some(stat));
    }
    known_stat(c, path, follow)
}
/// Whether `path` is below a name at the top of `/proc` that the `/proc`
/// the call came through does not have, as one with `subset=pid` has only
/// the processes, `self` and `thread-self` ([`crate::proc_mounts::in_subset`]).
fn outside_subset(c: &Context<'_>, path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/proc/") else {
        return false;
    };
    let first = rest.split(|&b| b == b'/').next().unwrap_or_default();
    !first.is_empty()
        && !crate::proc_mounts::in_subset(first)
        && crate::proc_mounts::options(c.files).pid_only
}
/// Makes the directory at `p`, found and checked by `chroot` or `fchroot`,
/// the root of every task that shares it (`set_fs_root`), out of its mount as
/// [`FsStruct::left_at`] says of `out`. Any directory may
/// be the root, as on Linux: one the kernel generates (`/proc/sys`,
/// `/dev/pts`) has no place in the file system below it, and its files are
/// found by their own paths. `/proc/self` and `/proc/thread-self` lead to
/// the caller's own directory, which keeps its task: once that is gone, a
/// walk from the root is refused ([`walk_gone`]).
pub(crate) fn enter_root(
    c: &mut Context<'_>,
    p: &Route,
    out: Option<Option<Left>>,
) -> Result<u64, Errno> {
    let root = match resolved(c.files, p) {
        Some(root) => root,
        None => {
            let root = own_proc(c, &paludarium_vfs::normalize_path(p)?);
            if !generated(&root) {
                return Err(Errno::ENOENT);
            }
            Route::from_root(root)
        }
    };
    let task = held_task(c, &root);
    let _entering = c.files.entering();
    // The new root and its cleared mark are seen together.
    c.files.set_root_back(root, Some(out))?;
    c.files.set_root_task(task);
    Ok(0)
}
/// The task whose `/proc` directory `path` is in, kept for a working
/// directory or a root there, as Linux's `fs->pwd` and `fs->root` keep the
/// dentry and its `struct pid`: the caller's own process directory too.
fn held_task(c: &Context<'_>, path: &[u8]) -> Option<crate::proc::Held> {
    match task_path(c, path) {
        Some(path) => tasks::find(c, &path)
            .ok()
            .map(|task| tasks::held(c.processes, &task, path.pid)),
        None => (path == own_proc(c, b"/proc/self")).then(|| own_held(c)),
    }
}
/// What a directory of the caller's own process keeps of it.
fn own_held(c: &Context<'_>) -> crate::proc::Held {
    let owner = |stat| {
        let stat = own_stat(c, stat);
        (stat.uid, stat.gid)
    };
    crate::proc::Held::new(c.processes, c.process.pid, c.process.pid).owned_by([
        owner(crate::proc::directory_stat()),
        owner(crate::proc::descriptors_stat()),
    ])
}
/// Where `path`, a directory in the `/proc` directory of a task, is below
/// that process's directory, one name each: none for the process's own, `task`
/// and the thread's number for a thread's (`/proc/thread-self`). `None`
/// for a path outside one, or deeper than [`walk_gone`] knows (`net`'s
/// directories, which are not the task's).
fn below_task(path: &[u8]) -> Option<Vec<Vec<u8>>> {
    let path = paludarium_vfs::normalize_path(path).ok()?;
    let mut parts = path
        .strip_prefix(b"/proc/")?
        .split(|&b| b == b'/')
        .filter(|name| !name.is_empty());
    let mut below = match parts.next()? {
        b"thread-self" => vec![b"task".to_vec(), b"thread-self".to_vec()],
        b"self" => Vec::new(),
        head if head.iter().all(u8::is_ascii_digit) => Vec::new(),
        _ => return None,
    };
    below.extend(parts.map(<[u8]>::to_vec));
    let known = match &below[..] {
        [] | [_] => true,
        [task, ..] => task == b"task" && below.len() <= 3,
    };
    known.then_some(below)
}
/// A walk of `names` from `at`, a directory in the `/proc` directory of a
/// task that is gone, as Linux's `link_path_walk`: before each name it asks
/// for search permission on the directory it is in, which
/// `proc_pid_permission` refuses on the process's directory and its `task`
/// (`ESRCH`), `.` and `..` included. Elsewhere it is given, and a name is
/// not found (`proc_pident_lookup`, `ENOENT`), after which an open file of
/// that name is unlinked ([`crate::proc::Held::looked_up`]), while `..` goes up, though
/// not above the root (`at_root`). The root itself, a directory that only
/// `proc_pid_permission` lets in, is `ESRCH` too, as Linux's open and
/// `chdir` of it are. A walk that ends without a name goes on from the
/// path as it is.
fn walk_gone(
    task: Option<&crate::proc::Held>,
    at: &[u8],
    names: &[u8],
    at_root: bool,
) -> Result<(), Errno> {
    let Some(below) = below_task(at) else {
        return Ok(());
    };
    if at_root && names.split(|&b| b == b'/').all(<[u8]>::is_empty) && refused(&below) {
        return Err(Errno(3)); // ESRCH
    }
    let walked = gone_depth(&below, names, at_root);
    if let (Some(task), Err(Errno::ENOENT)) = (task, &walked) {
        // The name it stopped at, in the directory it had got to.
        let mut names = names.split(|&b| b == b'/').filter(|name| !name.is_empty());
        let up = |name: &&[u8]| matches!(*name, b"." | b"..");
        let before: Vec<_> = names.clone().take_while(up).collect();
        let depth = gone_depth(&below, &before.join(&b'/'), at_root)?;
        let name = names.find(|name| !up(name));
        // `net`'s files are the network namespace's.
        if let Some(name) = name
            && below[..depth].last().is_none_or(|last| last != b"net")
        {
            task.looked_up(&below[..depth], name);
        }
    }
    walked.map(drop)
}
/// Whether a directory `below` the process's is taken out of the dentry
/// cache once its task is gone, as Linux's `proc_flush_pid` does: the
/// process's and a thread's. Those below them, `fd` or `task`, stay.
fn unlinked_with_task(below: &[Vec<u8>]) -> bool {
    match below {
        [] => true,
        [task, _] => task == b"task",
        _ => false,
    }
}
/// Whether a directory `below` the process's refuses to be looked in once
/// its task is gone: the process's directory itself and its `task`
/// (`proc_pid_permission`), and an `fdinfo` (`proc_fdinfo_permission`).
fn refused(below: &[Vec<u8>]) -> bool {
    match below {
        [] => true,
        [name] => name == b"task" || name == b"fdinfo",
        [_, _, name] => name == b"fdinfo",
        _ => false,
    }
}
/// How far below the process's directory [`walk_gone`]'s walk of `names`
/// from `below` ends.
fn gone_depth(below: &[Vec<u8>], names: &[u8], at_root: bool) -> Result<usize, Errno> {
    let mut depth = below.len();
    let top = if at_root { depth } else { 0 };
    for name in names.split(|&b| b == b'/').filter(|name| !name.is_empty()) {
        if refused(&below[..depth]) {
            return Err(Errno(3)); // ESRCH
        }
        match name {
            b"." => {}
            b".." => depth = depth.saturating_sub(1).max(top),
            _ => return Err(Errno::ENOENT),
        }
    }
    Ok(depth)
}
/// Where a walk from a directory of a task that is gone ends when it names
/// nothing but `.` and `..` ([`Files::gone_end`]): at a directory of that
/// task, which Linux's walk holds without a lookup, so the call finds that
/// directory rather than what its path names now.
pub(crate) struct GoneEnd {
    /// Where it is below the process's directory ([`below_task`]).
    below: Vec<Vec<u8>>,
    /// The task, as the directory the walk started from kept it.
    task: crate::proc::Held,
    /// Its path.
    path: Vec<u8>,
}
impl GoneEnd {
    /// Its `stat` ([`tasks::gone_stat`]), none for a directory paludarium
    /// does not know there.
    fn stat(&self, c: &Context<'_>) -> Option<Result<(FileStat, u64, u32), Errno>> {
        tasks::gone_stat(
            c,
            &Route::from_root(&self.path[..]),
            &self.below,
            &self.task,
        )
    }
    /// The `stat` of its inode, for a permission check: an `fd` too, whose
    /// `getattr` is `ENOENT`.
    fn inode(&self, c: &Context<'_>) -> Option<FileStat> {
        if self.below.last().is_some_and(|name| name == b"fd") {
            let (uid, gid) = self.task.owner(crate::proc::descriptors_stat().mode);
            return Some(FileStat {
                inode: self.task.inode(&self.below),
                uid,
                gid,
                ..crate::proc::descriptors_stat()
            });
        }
        self.stat(c)?.ok().map(|(stat, ..)| stat)
    }
    /// What Linux's `may_open` and `chdir` ask of it, `mask` permission:
    /// `ESRCH` from `proc_pid_permission` for the process's directory and
    /// its `task`, the mode's answer for the rest.
    fn permission(&self, c: &Context<'_>, stat: &FileStat, mask: u32) -> Result<(), Errno> {
        if refused(&self.below) {
            return Err(Errno(3)); // ESRCH
        }
        if crate::permissions::unchecked(&c.process.credentials) {
            return Ok(());
        }
        crate::permissions::permission(&c.process.credentials, stat, mask)
    }
}
/// [`walk_gone`], or for a directory it does not know, `ENOENT` for a
/// path that `named` something.
fn walk_gone_or(
    task: Option<&crate::proc::Held>,
    at: &[u8],
    names: &[u8],
    at_root: bool,
    named: bool,
) -> Result<(), Errno> {
    if below_task(at).is_some() {
        walk_gone(task, at, names, at_root)
    } else if named {
        Err(Errno::ENOENT)
    } else {
        Ok(())
    }
}
/// Whether `d` is a task's `/proc` directory whose task is gone.
fn proc_task_gone(d: &Descriptor) -> bool {
    d.file
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::proc::OwnDirectory>())
        .is_some_and(crate::proc::OwnDirectory::task_gone)
}
/// A lookup of `path` in a process's `/proc` directory, which gives its
/// inode the owner `stat` has now ([`crate::proc::Owners`]): that inode,
/// for a file of one.
fn proc_lookup(c: &Context<'_>, path: &[u8], stat: &FileStat) -> Option<crate::proc::Owner> {
    let dentry = dentry(c, path)?;
    Some(c.processes.proc_owners().lookup(
        crate::proc::task_dentry(c.processes, dentry),
        (stat.uid, stat.gid),
    ))
}
/// The same lookup when no file is to be opened of it: that inode's number.
fn proc_looked_up(c: &Context<'_>, path: &[u8], stat: &FileStat) -> Option<u64> {
    let dentry = dentry(c, path)?;
    Some(c.processes.proc_owners().revalidate(
        crate::proc::task_dentry(c.processes, dentry),
        (stat.uid, stat.gid),
    ))
}
/// A lookup of `path` that found its name gone, though not its task.
fn proc_name_gone(c: &Context<'_>, path: &[u8]) {
    if let Some(dentry) = dentry(c, path) {
        let dentry = crate::proc::task_dentry(c.processes, dentry);
        c.processes.proc_owners().invalidate(dentry);
    }
}
/// [`generated_stat`] of the files that are always there. A name in
/// `/dev/pts` that no slave has is `ENOENT`, as devpts holds no other.
fn known_stat(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
) -> Result<Option<(FileStat, u64, u32)>, Errno> {
    if let Some(target) = crate::devices::through_link(path) {
        return known_stat(c, &Route::from_root(target), follow);
    }
    match crate::devices::entry(path) {
        Some(crate::devices::Entry::Link(target)) if follow => {
            known_stat(c, &Route::from_root(target), follow)
        }
        Some(crate::devices::Entry::Slave(number)) => {
            let stat = crate::pty::slave_stat(c, path, number.ok_or(Errno::ENOENT)?)?;
            Ok(Some((stat, device(c, path), SMALL_BLOCK_SIZE)))
        }
        Some(crate::devices::Entry::Mqueue) => Ok(Some((
            crate::mqueue::mounted_root_stat(c),
            device(c, path),
            BLOCK_SIZE,
        ))),
        Some(crate::devices::Entry::Queue) => {
            let name = crate::mqueue::mounted_name(path).ok_or(Errno::ENOENT)?;
            let stat = crate::mqueue::mounted_stat(c, name)?;
            Ok(Some((stat, device(c, path), BLOCK_SIZE)))
        }
        Some(
            entry @ (crate::devices::Entry::Pts | crate::devices::Entry::Ptmx { devpts: true }),
        ) => Ok(Some((
            c.files.nodes_of(path).stat(entry),
            device(c, path),
            SMALL_BLOCK_SIZE,
        ))),
        Some(crate::devices::Entry::Directory) => Ok(Some((
            dev_stat(&c.files.dev_nodes, &c.files.dev_names),
            device(c, path),
            BLOCK_SIZE,
        ))),
        Some(entry) => Ok(Some((
            c.files.dev_nodes.stat(entry),
            device(c, path),
            BLOCK_SIZE,
        ))),
        None => Ok(other_generated_stat(c, path, follow)),
    }
}
/// The owner of this process's files in `/proc`, as Linux's
/// `task_dump_owner` gives them: its effective user and group, or once it is
/// not dumpable, root's of the user namespace its program runs in
/// ([`tasks::dump_root`]).
fn own_owner(c: &Context<'_>) -> (u32, u32) {
    match c.processes.view(c.process.pid) {
        Some(view) if !view.dumpable.user() => tasks::dump_root(&view.exec_user),
        _ => (c.process.credentials.euid, c.process.credentials.egid),
    }
}
/// `stat` owned by this process's files' owner ([`own_owner`]).
fn own_stat(c: &Context<'_>, stat: FileStat) -> FileStat {
    // A directory any reader may read and look in is the process's
    // whether or not it is dumpable (`task_dump_owner`).
    let (uid, gid) = if stat.mode == tasks::OPEN_DIRECTORY {
        (c.process.credentials.euid, c.process.credentials.egid)
    } else {
        own_owner(c)
    };
    FileStat { uid, gid, ..stat }
}
/// The open of one of this process's regular files in `/proc` (`p`), as
/// Linux's `may_open` checks the inode's mode for its owner
/// (`generic_permission`): reading needs its read bit, writing its write
/// bit, or CAP_DAC_OVERRIDE (`EACCES`). `O_PATH` checks nothing, nor does
/// this a link (`exe`, `fd/<n>`), whose file its open checks.
fn own_open_check(c: &Context<'_>, p: &Route, flags: u32) -> Result<(), Errno> {
    if flags & O_PATH != 0 {
        return Ok(());
    }
    let Some((stat, ..)) = other_generated_stat(c, p, false) else {
        return Ok(());
    };
    if stat.mode & 0o170000 != 0o100000 {
        return Ok(());
    }
    let stat = crate::proc_nodes::changed(c.files, p, false, stat);
    crate::permissions::permission(&c.process.credentials, &stat, open_mask(flags))
}
/// The open for reading of `/proc` or its directory at `p`, any mode root
/// gave it checked as [`own_open_check`] checks a file's.
fn directory_open_check(c: &Context<'_>, p: &[u8], flags: u32) -> Result<(), Errno> {
    if flags & O_PATH != 0 {
        return Ok(());
    }
    let stat = crate::proc_nodes::changed(c.files, p, false, crate::proc::directory_stat());
    crate::permissions::permission(&c.process.credentials, &stat, open_mask(flags))
}
/// The `stat` of `d`'s open file, with what was changed of a file of
/// `/proc`'s own since ([`crate::proc_nodes`]).
fn descriptor_stat(c: &Context<'_>, d: &Descriptor) -> Result<FileStat, Errno> {
    let directory = d
        .file
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::proc::OwnDirectory>());
    if directory.is_some_and(crate::proc::OwnDirectory::uncounted) {
        return Err(Errno::ENOENT);
    }
    let stat = d.file.stat()?;
    Ok(if in_proc(&d.path) {
        crate::proc_mounts::viewing(d.proc_view.clone(), || {
            crate::proc_nodes::changed(c.files, &d.path, true, stat)
        })
    } else {
        stat
    })
}
/// The change `change` of the file `d` holds when it is one of `/proc`'s own
/// that keeps it: that of its path.
fn change_open(c: &Context<'_>, d: &Descriptor, change: Change) -> Option<Result<u64, Errno>> {
    let path = &descriptor_at(c.files, d);
    let keeps = match change {
        Change::Times { .. } => crate::proc_nodes::times_kept(path, true),
        _ => crate::proc_nodes::kept(path, true),
    };
    keeps.then(|| change_generated_file(c, path, false, Some(d), change))
}
/// The file of `namespace` as an open with `flags` gives it, which its mode
/// lets anyone read and nobody may write or truncate (`EPERM`).
fn opened_namespace(
    c: &Context<'_>,
    namespace: Arc<crate::namespaces::Namespace>,
    flags: u32,
) -> Result<crate::namespaces::NamespaceFile, Errno> {
    if flags & O_PATH == 0 {
        let creds = &c.process.credentials;
        let stat = crate::namespaces::file_stat(&namespace);
        crate::permissions::permission(creds, &stat, open_mask(flags))?;
        attributes::may_open(creds, &stat, flags)?;
    }
    Ok(crate::namespaces::NamespaceFile::new(namespace, flags))
}
/// What an open with `flags` asks of a file's mode: to read, to write, or
/// both.
fn open_mask(flags: u32) -> u32 {
    const O_TRUNC: u32 = 0o1000;
    let cut = if flags & O_TRUNC != 0 {
        crate::permissions::MAY_WRITE
    } else {
        0
    };
    cut | match flags & 3 {
        0 => crate::permissions::MAY_READ,
        1 => crate::permissions::MAY_WRITE,
        _ => crate::permissions::MAY_READ | crate::permissions::MAY_WRITE,
    }
}
/// Whether an open with `flags` asks to write the file, which no directory
/// allows (`EISDIR`).
pub(crate) fn opens_to_write(flags: u32) -> bool {
    open_mask(flags) & crate::permissions::MAY_WRITE != 0
}
/// `file_get_write_access` of an open to write of the file at `p`, once it
/// may be opened, on the mount `on` that its walk came to ([`mount_reached`]):
/// of a regular file, which in the kernel's own mounts
/// `/proc` alone has, and which is no directory (`ENOTDIR`) before either.
/// The open itself tells of a name that is not there and of a link it may
/// not follow (`ELOOP`).
///
/// It gives the flags to open with, and for a queue what the open holds of the
/// mount until it is over ([`crate::mqueue::before_open`]).
fn may_write_generated(
    c: &Context<'_>,
    p: &Route,
    flags: u32,
    on: Option<&paludarium_vfs::MountPin>,
) -> Result<(u32, Option<paludarium_vfs::MountPin>), Errno> {
    const O_DIRECTORY: u32 = 0o200000;
    if flags & O_PATH == 0
        && let (Some(name), Some(pin)) = (crate::mqueue::mounted_name(p), on)
    {
        return crate::mqueue::before_open(c, name, flags, &pin.mount());
    }
    if flags & O_PATH == 0
        && opens_to_write(flags)
        && in_proc(p)
        && let Ok(Some((stat, ..))) =
            generated_stat(c, p, crate::permissions::OpenIntent::of(flags).may_follow())
        && stat.mode & 0o170000 == 0o100000
    {
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::ENOTDIR);
        }
        // A link out of `/proc` leads to a file its own open checks.
        if crate::proc::leads_out(p) {
            return Ok((flags, None));
        }
        let read_only = match on {
            Some(pin) => pin.mount().read_only(),
            None => (c.files.generated_flags(p)).map_or_else(Default::default, |(_, ro)| ro),
        };
        generated_may_open(c, p, &stat, flags, read_only.superblock)?;
        if read_only.mount {
            return Err(Errno(30)); // EROFS
        }
    }
    Ok((flags, None))
}
/// `may_open` of the kernel's regular file at `p`, of `stat`, for an open
/// that writes, as far as it comes before the mount's own `EROFS`: that of
/// the superblock, where that is `read_only`, then the file's permission. One
/// that cuts the file asks the mount first (`mnt_want_write` of `O_TRUNC`).
fn generated_may_open(
    c: &Context<'_>,
    p: &[u8],
    stat: &FileStat,
    flags: u32,
    read_only: bool,
) -> Result<(), Errno> {
    const O_TRUNC: u32 = 0o1000;
    if flags & O_TRUNC != 0 {
        return Ok(());
    }
    if read_only {
        return Err(Errno(30)); // EROFS
    }
    let credentials = &c.process.credentials;
    match crate::sysctl::entry(c, p) {
        Some(entry) => crate::sysctl::permission(c, entry, credentials, open_mask(flags).into()),
        None => crate::permissions::permission(credentials, stat, open_mask(flags)),
    }
}
/// The `stat` of `/proc/sysvipc`.
pub(crate) fn sysvipc_stat() -> FileStat {
    FileStat {
        inode: crate::proc_inodes::top(b"sysvipc"),
        ..crate::proc::directory_stat()
    }
}
/// The number of the inode of the process's file at `path` in `/proc`
/// ([`crate::proc_inodes`]), 0 for none. Not for a file in `net`, which is a
/// network namespace's.
fn task_inode(c: &Context<'_>, path: &[u8]) -> u64 {
    proc_dentry(c, path).map_or(0, |(pid, tid, rest)| {
        let number = crate::proc_inodes::of_task((pid, tid, &rest));
        c.processes.proc_owners().now(number)
    })
}
/// The [`dentry`] of `path`, by the handings out of its numbers; `net` and
/// `mounts` at the top of `/proc` lead to the reading process's.
fn proc_dentry(c: &Context<'_>, path: &[u8]) -> Option<crate::proc::TaskDentry> {
    let own = path
        .strip_prefix(b"/proc/")
        .filter(|name| matches!(*name, b"net" | b"mounts") || name.starts_with(b"net/"))
        .map(|name| [&b"/proc/self/"[..], name].concat());
    let dentry = dentry(c, own.as_deref().unwrap_or(path))?;
    Some(crate::proc::task_dentry(c.processes, dentry))
}
/// What the entries of a directory of `/proc` are, whose inodes a listing
/// gives as `stat` does.
enum Numbered {
    Top,
    Sysvipc,
    /// The threads of a process.
    Threads(crate::processes::TaskRef),
    /// The files of the network namespace with this number.
    Net(u64),
    Task,
}
/// The numbers a listing of a directory of `/proc` gives.
struct ListedInodes {
    kind: Numbered,
    own: u64,
    above: u64,
}
impl ListedInodes {
    /// Those of the directory `path`, whose own is `own`: none for one that
    /// is not in `/proc`, or in `/proc/sys`, whose listing has them.
    fn of(c: &Context<'_>, path: &[u8], own: u64) -> Option<Self> {
        use crate::proc_inodes::ROOT;
        if own == 0 || !in_proc(path) {
            return None;
        }
        let top = |kind| {
            Some(Self {
                kind,
                own,
                above: ROOT,
            })
        };
        if tasks::is_root(path) {
            return top(Numbered::Top);
        }
        if crate::proc::is_sysvipc(path) {
            return top(Numbered::Sysvipc);
        }
        let dentry = proc_dentry(c, path)?;
        let above = crate::proc_inodes::above(&dentry);
        let (pid, _, rest) = dentry;
        let kind = match &rest[..] {
            b"task" => Numbered::Threads(pid),
            b"net" => {
                let task = tasks::find(c, &task_path(c, path)?).ok()?;
                let namespace = tasks::namespace(&task, crate::namespaces::Entry::Net)?;
                Numbered::Net(crate::namespaces::file_stat(&namespace).inode)
            }
            _ => Numbered::Task,
        };
        Some(Self { kind, own, above })
    }
    /// That of the entry `name`.
    fn get(&self, c: &Context<'_>, name: &[u8]) -> Option<u64> {
        use crate::proc_inodes as numbers;
        match name {
            b"." => return Some(self.own),
            b".." => return Some(self.above),
            _ => {}
        }
        // The process or thread that the reader's `/proc` numbers `name`.
        let task = || {
            let shown = std::str::from_utf8(name).ok()?.parse().ok()?;
            let id = match crate::proc_mounts::current() {
                Some(view) => view.task(shown)?,
                None => shown,
            };
            Some(c.processes.task_ref(id))
        };
        let system = |directory: &[u8]| {
            crate::proc::system_entry(&[directory, name].concat()).map(numbers::system)
        };
        match self.kind {
            Numbered::Task => {
                let number = numbers::child(self.own, name);
                Some(c.processes.proc_owners().now(number))
            }
            Numbered::Threads(pid) => Some(numbers::task(pid, Some(task()?))),
            Numbered::Net(namespace) => Some(numbers::of_net(namespace, name)),
            Numbered::Sysvipc => system(b"/proc/sysvipc/"),
            Numbered::Top => match name {
                b"self" | b"thread-self" | b"net" | b"mounts" | b"sysvipc" => {
                    Some(numbers::top(name))
                }
                b"sys" => Some(crate::sysctl::inode(crate::sysctl::Entry::Directory(
                    crate::sysctl::Directory::Sys,
                ))),
                [b'0'..=b'9', ..] => Some(numbers::task(task()?, None)),
                _ => system(b"/proc/"),
            },
        }
    }
}
/// [`generated_stat`] of a path outside `/dev`.
fn other_generated_stat(
    c: &Context<'_>,
    path: &Route,
    follow: bool,
) -> Option<(FileStat, u64, u32)> {
    // Of size 0, as Linux's seq files are, whatever their reads give.
    if crate::proc::mount_table(path).is_some() {
        return Some((
            FileStat {
                inode: task_inode(c, path),
                ..own_stat(c, crate::proc::stat(0))
            },
            device(c, path),
            SMALL_BLOCK_SIZE,
        ));
    }
    // `/proc/self` itself, not followed, is the link to this process's
    // directory; `/proc/self/` follows it.
    if path == b"/proc/self" && !follow {
        return Some((
            FileStat {
                inode: crate::proc_inodes::top(b"self"),
                ..crate::proc::self_link_stat()
            },
            device(c, path),
            SMALL_BLOCK_SIZE,
        ));
    }
    if let Some(entry) = crate::sysctl::entry(c, path) {
        return Some((
            crate::sysctl::stat(c, entry),
            device(c, path),
            SMALL_BLOCK_SIZE,
        ));
    }
    if crate::proc::is_sysvipc(path) {
        return Some((sysvipc_stat(), device(c, path), SMALL_BLOCK_SIZE));
    }
    if let Some(entry) = crate::proc::system_entry(path) {
        return Some((entry.stat(), device(c, path), SMALL_BLOCK_SIZE));
    }
    if tasks::is_root(path) {
        return Some((crate::proc::root_stat(), device(c, path), SMALL_BLOCK_SIZE));
    }
    let entry = own_entry(c, path)?;
    if let Some(target) = own_link(c, entry) {
        if follow {
            if let Ok(Some(d)) = linked_descriptor(c, path) {
                return Some((
                    descriptor_stat(c, &d).ok()?,
                    descriptor_device(c, &d),
                    descriptor_block_size(c, &d),
                ));
            }
            let target = own_led(c, entry, target).ok()?;
            let stat = c.files.fs().metadata(&target, true).ok()?;
            return Some((stat, device(c, &target), BLOCK_SIZE));
        }
        let stat = own_stat(c, crate::proc::self_link_stat());
        return Some((
            FileStat {
                inode: proc_looked_up(c, path, &stat).unwrap_or(0),
                ..stat
            },
            device(c, path),
            SMALL_BLOCK_SIZE,
        ));
    }
    let stat = match entry {
        crate::proc::OwnEntry::Directory => crate::proc::task_directory_stat(false),
        // As Linux's `proc_fd_getattr`: its size is the number of open
        // descriptors.
        crate::proc::OwnEntry::Descriptors => FileStat {
            size: c
                .files
                .fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len() as u64,
            ..crate::proc::descriptors_stat()
        },
        crate::proc::OwnEntry::DescriptorInfos => crate::proc::directory_stat(),
        // As Linux's, of size 0, while the descriptor is open.
        crate::proc::OwnEntry::DescriptorInfo(n) => {
            if staying(|| c.files.file_of(u64::from(n))).is_err() {
                proc_name_gone(c, path);
                return None;
            }
            crate::proc::stat(0)
        }
        // Of size 0, as another process's are and Linux's.
        crate::proc::OwnEntry::Status
        | crate::proc::OwnEntry::Stat
        | crate::proc::OwnEntry::Cmdline => crate::proc::stat(0),
        // 0644, which its owner may open for writing, as Linux's.
        crate::proc::OwnEntry::Comm => FileStat {
            mode: 0o100_644,
            ..crate::proc::stat(0)
        },
        crate::proc::OwnEntry::Environ => crate::proc::private_stat(0),
        crate::proc::OwnEntry::Exe | crate::proc::OwnEntry::Cwd | crate::proc::OwnEntry::Root => {
            return None;
        }
        crate::proc::OwnEntry::Maps
        | crate::proc::OwnEntry::Smaps
        | crate::proc::OwnEntry::SmapsRollup
        | crate::proc::OwnEntry::NumaMaps => crate::proc::stat(0),
        crate::proc::OwnEntry::Pagemap => crate::proc::private_stat(0),
        crate::proc::OwnEntry::Descriptor(n) => {
            if follow {
                let d = own_numbered(c, n).ok()?;
                return Some((
                    descriptor_stat(c, &d).ok()?,
                    descriptor_device(c, &d),
                    descriptor_block_size(c, &d),
                ));
            }
            let d = own_numbered(c, n).ok()?;
            crate::proc::link_stat(d.file.flags())
        }
    };
    let mut stat = own_stat(c, stat);
    stat.inode = proc_looked_up(c, path, &stat).unwrap_or(0);
    let stat = crate::proc::as_held(stat, || stat.inode);
    Some((stat, device(c, path), SMALL_BLOCK_SIZE))
}

/// The names in this process's /proc directory.
fn own_entries() -> Vec<paludarium_host::DirectoryEntry> {
    const DT_DIR: u8 = 4;
    [(&b"."[..], DT_DIR), (&b".."[..], DT_DIR)]
        .into_iter()
        .chain(crate::proc::OWN_NAMES)
        .enumerate()
        .map(|(i, (name, kind))| paludarium_host::DirectoryEntry {
            name: name.to_vec(),
            inode: i as u64 + 1,
            kind,
        })
        .collect()
}
/// What `readlink` reads of a link of a process's `/proc` directory that
/// leads to `target`: `/` for a working directory or a root that `left`
/// its mount, as Linux's `d_path` names one ([`Left`]).
fn link_name(c: &Context<'_>, target: Vec<u8>, left: bool) -> Vec<u8> {
    if left {
        b"/".to_vec()
    } else {
        from_reader(c, target)
    }
}
/// The `name` of a link's file, marked once that is `removed`, as Linux's
/// `d_path` marks it.
fn deleted(mut name: Vec<u8>, removed: bool) -> Vec<u8> {
    if removed {
        name.extend_from_slice(b" (deleted)");
    }
    name
}
/// Whether this process's `cwd` or `root`, if `entry` is one, was removed.
fn own_removed(c: &Context<'_>, entry: crate::proc::OwnEntry) -> bool {
    match entry {
        crate::proc::OwnEntry::Cwd => c.files.current_cwd().removed,
        crate::proc::OwnEntry::Root => {
            let root = c.files.current_root();
            root.is_some_and(|root| root.removed.is_some())
        }
        _ => false,
    }
}
/// Whether this process's `cwd` or `root` `entry` left its mount
/// ([`Left`]).
fn own_left(c: &Context<'_>, entry: crate::proc::OwnEntry) -> bool {
    match entry {
        crate::proc::OwnEntry::Cwd => c.files.current_cwd().left.is_some(),
        crate::proc::OwnEntry::Root => c.files.root_left().is_some(),
        _ => false,
    }
}
/// A `/proc` link's path as the reader reads it, as Linux's `d_path` gives
/// it: from the reader's root when it is under it, else from the machine's
/// root (unmarked, unlike `getcwd`'s). Other targets (`pipe:[…]`, a task's
/// directory) as they are.
fn from_reader(c: &Context<'_>, target: Vec<u8>) -> Vec<u8> {
    if target.first() != Some(&b'/') {
        return target;
    }
    c.files.seen_from_root(&target).unwrap_or(target)
}
/// Where this process's `exe`, `cwd` or `root` link leads: the program it
/// runs, its current directory and its root. `None` for any other entry.
fn own_link(c: &Context<'_>, entry: crate::proc::OwnEntry) -> Option<Vec<u8>> {
    match entry {
        crate::proc::OwnEntry::Exe => Some(c.group.executable()),
        crate::proc::OwnEntry::Cwd => Some(match c.files.current_cwd() {
            Cwd {
                in_failfs: true, ..
            } => FAILFS_NAME.to_vec(),
            cwd => cwd.path,
        }),
        crate::proc::OwnEntry::Root if c.files.root_in_failfs() => Some(FAILFS_NAME.to_vec()),
        crate::proc::OwnEntry::Root => Some(c.files.root()),
        _ => None,
    }
}
/// The entry of a process's directory that this process's own `entry` is,
/// for those an open makes at each read as another process's
/// ([`tasks::at_read_file`]).
fn own_at_read(entry: crate::proc::OwnEntry) -> Option<crate::proc::TaskEntry> {
    use crate::proc::{OwnEntry, TaskEntry};
    Some(match entry {
        OwnEntry::Status => TaskEntry::Status,
        OwnEntry::Stat => TaskEntry::Stat,
        OwnEntry::Cmdline => TaskEntry::Cmdline,
        OwnEntry::Environ => TaskEntry::Environ,
        OwnEntry::Comm => TaskEntry::Comm,
        OwnEntry::DescriptorInfo(n) => TaskEntry::DescriptorInfo(n),
        _ => return None,
    })
}
/// A table of descriptors, and its number, the owner of the POSIX record locks
/// set through it.
pub(crate) type FdTable = (Arc<Mutex<BTreeMap<u32, Descriptor>>>, u64);
/// What an `fdinfo` shows that stays as it is while its number is of the same
/// open file description, kept from one read of it to the next.
pub(crate) struct Lasting {
    file: std::sync::Weak<dyn FileHandle>,
    /// The lines of its mount and its inode, which it keeps whatever becomes
    /// of its path.
    lines: Vec<u8>,
    /// Its kind has lines of its own, made at each read.
    more: bool,
}
impl Lasting {
    /// What stays of `d`, a descriptor of the process of `holder`.
    fn of(holder: &Holder, d: &Descriptor) -> Self {
        let fs = &*holder.fs;
        let (ino, mode) = (d.file.stat()).map_or((0, 0), |stat| (stat.inode, stat.mode));
        let device = descriptor_device_in(fs, d);
        let mount = mount_id_in(fs, device, mode, &d.path, d.file.mount_held());
        Self {
            file: Arc::downgrade(&d.file),
            lines: format!("\nmnt_id:\t{mount}\nino:\t{ino}\n").into_bytes(),
            more: has_more_fdinfo(&d.file),
        }
    }
}
/// `/proc/self/fdinfo/<n>` while descriptor `n` is open, as Linux's
/// `seq_show` writes it, at the end of `out`: the description's position, its
/// flags in octal (`F_GETFL`'s, and `O_CLOEXEC` for the descriptor), the ID of
/// its mount (as `statx` gives it) and its inode; then a `lock:` line for the
/// description's `flock` lock and each record lock set through it
/// ([`crate::record_locks::Shown`]), and the lines of an inotify instance,
/// an eventfd, a signalfd, a timerfd, an epoll or a BPF map. The number is
/// looked up in `fds`, the table numbered `table` that `files` shows; `None`
/// when it is closed. All is as it is now, but what `lasting` keeps.
pub(crate) fn fdinfo(
    out: &mut Vec<u8>,
    locks: &crate::record_locks::Shown<'_>,
    n: u32,
    (fds, table): &FdTable,
    lasting: &mut Option<Lasting>,
    files: impl Fn() -> Option<FilesView>,
) -> Option<()> {
    const O_CLOEXEC: u32 = 0o2000000;
    let look = || {
        let fds = fds.lock().unwrap_or_else(PoisonError::into_inner);
        let d = fds.get(&n)?;
        Some((Arc::clone(&d.file), d.opened, d.cloexec))
    };
    let whole = || {
        let fds = fds.lock().unwrap_or_else(PoisonError::into_inner);
        fds.get(&n).cloned()
    };
    let (mut file, mut opened, mut cloexec) = look()?;
    let same = |kept: &Lasting, file| std::ptr::addr_eq(kept.file.as_ptr(), Arc::as_ptr(file));
    let kept = lasting.take().filter(|kept| same(kept, &file));
    let kept = lasting.insert(match kept {
        Some(kept) => kept,
        None => {
            let d = whole()?;
            let made = Lasting::of(&files()?.holder()?, &d);
            (file, opened, cloexec) = (d.file, d.opened, d.cloexec);
            made
        }
    });
    let flags = status_flags_of(&*file, opened) | if cloexec { O_CLOEXEC } else { 0 };
    out.extend_from_slice(b"pos:\t");
    // A file that cannot seek (a pipe, a socket) is at 0.
    number::<10>(out, file.seek(0, 1).unwrap_or(0));
    out.extend_from_slice(b"\nflags:\t0");
    number::<8>(out, u64::from(flags));
    out.extend_from_slice(&kept.lines);
    locks.fdinfo(out, &file, *table, || {
        let d = whole().filter(|d| Arc::ptr_eq(&d.file, &file))?;
        let device = descriptor_device_in(&*files()?.holder()?.fs, &d);
        Some((device, file.stat().ok()?.inode))
    });
    if kept.more {
        out.extend(more_fdinfo(&file, locks.space, files)?);
    }
    Some(())
}
/// Puts `value` at the end of `out`, in `BASE` (at most 10).
fn number<const BASE: u64>(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0; 64];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % BASE) as u8;
        value /= BASE;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}
/// Whether `file` is of a kind that [`more_fdinfo`] has lines of.
fn has_more_fdinfo(file: &Arc<dyn FileHandle>) -> bool {
    let any = file.as_any();
    crate::inotify::of(file).is_some()
        || crate::fanotify::of(file).is_some()
        || crate::processes::pidfd_of(&**file).is_some()
        || crate::userfaultfd::of(file).is_some()
        || any.is_some_and(|any| {
            any.is::<crate::events::EventCounter>()
                || any.is::<crate::signalfd::SignalFile>()
                || any.is::<crate::timerfd::TimerFile>()
                || any.is::<crate::epoll::EpollInstance>()
        })
        || crate::bpf::fdinfo(file).is_some()
        || crate::bpf_prog::fdinfo(file).is_some()
        || crate::bpf_btf::fdinfo(file).is_some()
        || crate::perf::fdinfo(file).is_some()
}
/// The lines an `fdinfo` ends with that only `file`'s kind has, a file of the
/// process of `files`.
fn more_fdinfo(
    file: &Arc<dyn FileHandle>,
    space: &crate::namespaces::Namespace,
    files: impl Fn() -> Option<FilesView>,
) -> Option<Vec<u8>> {
    let any = file.as_any();
    Some(if let Some(instance) = crate::inotify::of(file) {
        instance.fdinfo()
    } else if let Some(group) = crate::fanotify::of(file) {
        group.fdinfo()
    } else if let Some(pidfd) = crate::processes::pidfd_of(&**file) {
        pidfd.fdinfo(space)
    } else if let Some(uffd) = crate::userfaultfd::of(file) {
        crate::userfaultfd::fdinfo(uffd)
    } else if let Some(counter) = any.and_then(|a| a.downcast_ref::<crate::events::EventCounter>())
    {
        counter.fdinfo()
    } else if let Some(signals) = any.and_then(|a| a.downcast_ref::<crate::signalfd::SignalFile>())
    {
        signals.fdinfo()
    } else if let Some(timer) = any.and_then(|a| a.downcast_ref::<crate::timerfd::TimerFile>()) {
        timer.fdinfo()
    } else if let Some(epoll) = any.and_then(|a| a.downcast_ref::<crate::epoll::EpollInstance>()) {
        let files = files()?;
        epoll_fdinfo(&*files.holder()?.fs, epoll, &files.all())
    } else {
        let bpf = crate::bpf::fdinfo(file).or_else(|| crate::bpf_prog::fdinfo(file));
        let lines = bpf.or_else(|| crate::bpf_btf::fdinfo(file));
        lines.or_else(|| crate::perf::fdinfo(file))?
    })
}
/// An epoll's lines in `/proc/self/fdinfo`, as Linux's `ep_show_fdinfo`
/// writes one for each file it watches: the descriptor it was added with,
/// the events, the data, and the file's position, inode and device (the
/// device of a descriptor its process has of it, or 0). They come by
/// descriptor, where Linux's order follows its files' addresses.
fn epoll_fdinfo(
    fs: &dyn FileSystem,
    epoll: &crate::epoll::EpollInstance,
    descriptors: &[(u32, Descriptor)],
) -> Vec<u8> {
    let mut out = Vec::new();
    for (fd, events, data, file) in epoll.targets() {
        let pos = file.seek(0, 1).unwrap_or(0);
        let ino = file.stat().map_or(0, |stat| stat.inode);
        let device = descriptors
            .iter()
            .find(|(_, d)| Arc::ptr_eq(&d.file, &file))
            .map_or(0, |(_, d)| descriptor_device_in(fs, d));
        // `new_encode_dev` undone, then `MKDEV`.
        let (major, minor) = paludarium_types::device_numbers(device);
        out.extend_from_slice(
            format!(
                "tfd: {fd:8} events: {events:8x} data: {data:16x}  pos:{pos} ino:{ino:x} sdev:{:x}\n",
                u64::from(major) << 20 | u64::from(minor)
            )
            .as_bytes(),
        );
    }
    out
}
/// A system-wide /proc file, opened with `flags`: its contents from what
/// `sysinfo` reports and the virtual CPU's `cpuid`, or, for `/proc/sysvipc`'s, generated as they are read
/// from the opener's namespaces ([`crate::seq`]).
fn system_file(
    c: &Context<'_>,
    entry: crate::proc::SystemEntry,
    flags: u32,
) -> Arc<dyn FileHandle> {
    let content = match entry {
        crate::proc::SystemEntry::Cpuinfo => crate::cpuinfo::render(&crate::cpus::online(c.host)),
        crate::proc::SystemEntry::Loadavg => {
            // The last number the reader's PID namespace handed out in
            // turn (`idr_get_cursor` of `task_active_pid_ns`, less 1).
            let (tasks, last_id) = c.processes.task_counts();
            let last_pid = c
                .group
                .namespaces(c.tid)
                .pid
                .last_number()
                .unwrap_or(last_id);
            crate::proc::render_loadavg(c.processes.running_tasks(c.tid), tasks, last_pid)
        }
        crate::proc::SystemEntry::Meminfo => {
            let (memories, threads, committed) = c.processes.charged_memories();
            let used = crate::proc::memory_in_use(&memories, threads, committed);
            let ram = crate::syscalls::SYSINFO_RAM;
            let limit = c.processes.sysctls.commit_limit(ram / 4096);
            crate::proc::render_meminfo(ram, limit, &used)
        }
        crate::proc::SystemEntry::Stat => {
            let forks = c.processes.forks();
            let clock = |id| c.host.clock(id).unwrap_or(0);
            // The real time less the boot-time clock (`getboottime64`),
            // earlier by the reader's boot-time offset, as its clock reads.
            let boot = clock(paludarium_host::ClockId::Realtime)
                .saturating_sub(clock(paludarium_host::ClockId::Boottime))
                .saturating_add_signed(crate::syscalls::boottime_offset(c).saturating_neg());
            crate::proc::render_system_stat(&crate::proc::SystemStat {
                cpus: crate::cpus::online(c.host),
                boot_time: boot / 1_000_000_000,
                forks,
                running: c.processes.running_tasks(c.tid),
                times: c.processes.cpu_times(),
            })
        }
        crate::proc::SystemEntry::Cgroups => crate::proc::CGROUPS.to_vec(),
        crate::proc::SystemEntry::Cmdline => crate::proc::CMDLINE.to_vec(),
        crate::proc::SystemEntry::Devices => crate::proc::render_devices(),
        crate::proc::SystemEntry::Filesystems => crate::proc::render_filesystems(),
        crate::proc::SystemEntry::Misc => crate::proc::render_misc(),
        crate::proc::SystemEntry::Swaps => crate::proc::SWAPS.to_vec(),
        crate::proc::SystemEntry::Execdomains => crate::proc::EXECDOMAINS.to_vec(),
        crate::proc::SystemEntry::Consoles
        | crate::proc::SystemEntry::Diskstats
        | crate::proc::SystemEntry::Partitions => Vec::new(),
        crate::proc::SystemEntry::Version => crate::proc::render_version(),
        // The boot-time clock, in the opener's time namespace.
        crate::proc::SystemEntry::Uptime => crate::proc::render_uptime(
            c.host
                .clock(paludarium_host::ClockId::Boottime)
                .unwrap_or(0)
                .saturating_add_signed(crate::syscalls::boottime_offset(c)),
        ),
        crate::proc::SystemEntry::Locks => {
            return Arc::new(crate::record_locks::proc_file(c, flags).of_entry(entry));
        }
        crate::proc::SystemEntry::KeyUsers => {
            return Arc::new(crate::keys::proc_key_users(c, flags).of_entry(entry));
        }
        crate::proc::SystemEntry::Keys => {
            return Arc::new(crate::keys::proc_keys(c, flags).of_entry(entry));
        }
        crate::proc::SystemEntry::SysvipcMsg => {
            return Arc::new(crate::msg::proc_file(c, flags).of_entry(entry));
        }
        crate::proc::SystemEntry::SysvipcSem => {
            return Arc::new(crate::sem::proc_file(c, flags).of_entry(entry));
        }
        crate::proc::SystemEntry::SysvipcShm => {
            return Arc::new(crate::shm::proc_file(c, flags).of_entry(entry));
        }
    };
    Arc::new(crate::proc::GeneratedFile::open_entry(content, flags).of_entry(entry))
}
/// `mknod` and `mknodat`, as Linux's `do_mknodat`: a regular file (type 0
/// too), a FIFO or a socket node, with the permission bits of `mode` less
/// the umask. A directory's type is `EPERM` and an unknown one `EINVAL`. A
/// device needs a device to stand for, which paludarium has none of: `EPERM`,
/// as for a process without `CAP_MKNOD`, once its name is looked up and is
/// free. Landlock's check (`hook_path_mknod`) of a device, a whiteout too,
/// comes before that refusal, as in Linux.
fn mknod(c: &mut Context<'_>, dir: u64, raw: &[u8], mode: u32, dev: u32) -> Result<(), Errno> {
    const S_IFMT: u32 = 0o170000;
    let kind = mode & S_IFMT;
    // A name in `/dev/mqueue` is the `mqueue` filesystem's, which makes a
    // queue for a regular file and nothing else.
    if matches!(
        kind,
        0 | 0o100000 | 0o010000 | 0o140000 | 0o020000 | 0o060000
    ) {
        queue_long(c, dir, raw)?;
        let p = new_parent_through(c, dir, raw)?;
        let queue = queue_new(c, (dir, raw), &p, false)?;
        if queue_root(&p) {
            return Err(Errno::EEXIST);
        }
        if let Some(name) = queue {
            let device = matches!(kind, 0o020000 | 0o060000);
            let regular = matches!(kind, 0 | 0o100000)
                .then_some(mode)
                .ok_or(Errno::EPERM);
            return crate::mqueue::make_mounted(c, &name, regular, || {
                let dev = if device { u64::from(dev) } else { 0 };
                landlock_name(c, &p, crate::landlock::make_access(kind, dev))
            })
            .map(|_| ());
        }
        let access = crate::landlock::make_access(kind, u64::from(dev));
        let new = if matches!(kind, 0 | 0o100000) {
            generated_names::New::File
        } else {
            generated_names::New::Other
        };
        if let Some(error) = generated_names::make(c, dir, raw, &p, new, access) {
            return Err(error);
        }
    }
    match kind {
        0 | 0o100000 | 0o010000 | 0o140000 | 0o020000 | 0o060000 => {}
        0o040000 => return Err(Errno::EPERM),
        _ => return Err(Errno::EINVAL),
    }
    let p = named_parent_through(c, dir, raw.to_vec())?;
    crate::bpf_fs::lookup(c, &p)?;
    let created = crate::permissions::create(c, &c.process.credentials, dir, raw, false)?;
    let device = matches!(kind, 0o020000 | 0o060000);
    // A host that makes no node of the kind refuses it before its name.
    if !matches!(kind, 0 | 0o100000) {
        match c.files.fs().metadata(&p, false) {
            Ok(_) => return Err(Errno::EEXIST),
            Err(Errno::ENOENT) => {}
            Err(error) => return Err(error),
        }
        c.files.fs().metadata(&p.parent(), true)?;
    }
    if landlock_named(c, &p).is_some_and(|(_, there)| there.is_none()) {
        let dev = if device { u64::from(dev) } else { 0 };
        landlock_name(c, &p, crate::landlock::make_access(kind, dev))?;
    }
    // `vfs_mknod`'s, once the directory may be written.
    if device {
        return Err(Errno::EPERM);
    }
    let chosen = created.as_ref().map_or((mode & 0o7777).into(), |parent| {
        Chosen::of(&c.process.credentials, parent, mode & 0o7777)
    });
    let new = chosen.made_by(&c.process.credentials, c.files.umask());
    match kind {
        0o010000 => {
            c.files.fs().make_fifo(&p, new)?;
        }
        0o140000 => {
            c.files.fs().make_socket(&p, new)?;
        }
        _ => {
            // O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW: a new empty file.
            // Linux's `vfs_create` makes it without opening it.
            crate::inotify::unopened(|| {
                c.files
                    .fs()
                    .open_as(&p, 0o1 | 0o100 | 0o200 | 0o400000, new)
            })?;
        }
    }
    Ok(())
}
