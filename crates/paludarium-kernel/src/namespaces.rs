//! A thread's namespaces, as Linux's `nsproxy` with the user and PID
//! namespaces beside it: each thread has its own set, which `clone`,
//! `unshare` and `setns` change and `/proc/<pid>/ns` shows. The UTS
//! namespace holds the host and domain names that `uname` reports, the IPC
//! namespace the System V shared memory segments, and a PID namespace the
//! numbers it gives the tasks in it ([`Pids`]), and a nested network
//! namespace its own network, with only a loopback, and abstract socket
//! names ([`Sockets`]), and a mount namespace its own table of mounts
//! ([`Namespace::mounts`]), and a time namespace the offsets of its
//! monotonic and boot-time clocks ([`TimeOffsets`]); the cgroup namespace
//! has nothing in it that paludarium keeps apart (there is no cgroup file),
//! so a new one differs only in its identity.
use crate::credentials::Credentials;
use crate::namespace_counts::{Counted, Ledger};
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::Errno;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

pub(crate) const CLONE_NEWTIME: u64 = 0x80;
pub(crate) const CLONE_NEWNS: u64 = 0x2_0000;
pub(crate) const CLONE_NEWCGROUP: u64 = 0x200_0000;
pub(crate) const CLONE_NEWUTS: u64 = 0x400_0000;
pub(crate) const CLONE_NEWIPC: u64 = 0x800_0000;
pub(crate) const CLONE_NEWUSER: u64 = 0x1000_0000;
pub(crate) const CLONE_NEWPID: u64 = 0x2000_0000;
pub(crate) const CLONE_NEWNET: u64 = 0x4000_0000;
/// The namespaces a thread can have new ones of here.
pub(crate) const SUPPORTED: u64 = CLONE_NEWTIME
    | CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWPID
    | CLONE_NEWNET;
/// `NET_NS_INIT_ID`: the first network namespace's ID, which is its cookie.
pub(crate) const NET_NS_INIT_ID: u64 = 7;
pub(crate) use paludarium_vfs::next_namespace_id;
/// Every namespace flag; those not in [`SUPPORTED`] are `EINVAL`, as from a
/// kernel built without them.
pub(crate) const ALL: u64 = SUPPORTED | CLONE_NEWUSER;
/// `clone3`'s `CLONE_EMPTY_MNTNS`: a new mount namespace whose one mount
/// is an empty nullfs at its root ([`copy_mounts`]); it implies
/// `CLONE_NEWNS`.
pub(crate) const CLONE_EMPTY_MNTNS: u64 = 1 << 37;
/// `unshare`'s `UNSHARE_EMPTY_MNTNS`, the bit of `clone`'s
/// `CLONE_PARENT_SETTID`, which `unshare` has no use for: as
/// [`CLONE_EMPTY_MNTNS`].
pub(crate) const UNSHARE_EMPTY_MNTNS: u64 = 0x10_0000;
/// `clone3`'s `CLONE_NEWTIME`, which is a bit of the exit signal in
/// `clone`'s flags, as `clone3` passes it on to the `clone` it runs.
pub(crate) const CLONE3_NEWTIME: u64 = 1 << 40;

/// `copy_mnt_ns`'s check of [`CLONE_EMPTY_MNTNS`] in `flags`: the new
/// namespace's root becomes the caller's root and working directory, which
/// would take a chrooted caller out of its root, so it needs
/// `CAP_SYS_CHROOT` in the user namespace of its `credentials` (`EPERM`),
/// as `setns` does. It comes before the namespace is counted.
pub(crate) fn empty_mounts_allowed(
    flags: u64,
    credentials: &crate::credentials::Credentials,
    chrooted: bool,
) -> Result<(), Errno> {
    if flags & CLONE_EMPTY_MNTNS != 0 && chrooted && !credentials.may_chroot() {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// The namespace checks of `clone` and `unshare`, as Linux's
/// `copy_namespaces` and `unshare_nsproxy_namespaces` make them: a new
/// namespace but a user one needs CAP_SYS_ADMIN (`EPERM`) in the user
/// namespace the thread then has (`administers`), which a new user
/// namespace gives it.
pub(crate) fn check(flags: u64, administers: bool) -> Result<(), Errno> {
    if flags & SUPPORTED != 0 && !administers {
        return Err(Errno::EPERM);
    }
    Ok(())
}
/// The credentials a thread with `creds` has after `flags`: with
/// `CLONE_NEWUSER`, in a new user namespace in its own, which it owns and
/// has every capability in (Linux's `create_user_ns` and
/// `set_cred_user_ns`), which keeps the thread's `RLIMIT_MSGQUEUE` soft
/// limit `msgqueue` as the most its users' message queues may charge. A
/// thread whose root `chroot` moved (`chrooted`) may not make one, as its
/// `CAP_SYS_CHROOT` there would let it out (`EPERM`), nor one whose Landlock
/// domain does not leave it user namespaces.
pub(crate) fn user_for(
    namespaces: &Namespaces,
    creds: &crate::credentials::Credentials,
    flags: u64,
    most: crate::users::Most,
    chrooted: bool,
) -> Result<crate::credentials::Credentials, Errno> {
    if flags & CLONE_NEWUSER == 0 {
        return Ok(creds.clone());
    }
    let user = Namespace::new_user(
        &namespaces.ledger,
        &creds.user.0,
        namespaces.next_inode(),
        creds,
        most,
    )?;
    if chrooted {
        return Err(Errno::EPERM);
    }
    creds.landlock.namespaces(CLONE_NEWUSER)?;
    namespaces.made(&user);
    Ok(creds.in_user_namespace(crate::users::UserNs(user)))
}
/// `__NEW_UTS_LEN`: the longest host or domain name.
pub(crate) const NAME_LENGTH: usize = 64;

/// Linux's fixed inode numbers of the first namespaces (`PROC_*_INIT_INO`),
/// then the first ones it hands out (`PROC_DYNAMIC_FIRST`), which the first
/// network and mount namespaces take.
const IPC_INIT: u32 = 0xEFFF_FFFF;
const UTS_INIT: u32 = 0xEFFF_FFFE;
const USER_INIT: u32 = 0xEFFF_FFFD;
const PID_INIT: u32 = 0xEFFF_FFFC;
const CGROUP_INIT: u32 = 0xEFFF_FFFB;
const TIME_INIT: u32 = 0xEFFF_FFFA;
const DYNAMIC_FIRST: u32 = 0xF000_0000;
/// The first mount namespace's inode.
pub(crate) const FIRST_MOUNT_INODE: u32 = DYNAMIC_FIRST + 1;
/// `MAX_PID_NS_LEVEL`: how many PID namespaces nest below the first, which
/// is level 0, as Linux's `init_pid_ns`.
const MAX_PID_LEVEL: u32 = 32;

/// What kind of namespace one is, by its `CLONE_NEW*` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    Net,
    Uts,
    Ipc,
    Pid,
    User,
    Mnt,
    Cgroup,
    Time,
}
impl Kind {
    /// The ID of the first namespace of this kind (`enum init_ns_id`).
    fn first_id(self) -> u64 {
        match self {
            Kind::Ipc => 1,
            Kind::Uts => 2,
            Kind::User => 3,
            Kind::Pid => 4,
            Kind::Cgroup => 5,
            Kind::Time => 6,
            Kind::Net => NET_NS_INIT_ID,
            Kind::Mnt => paludarium_vfs::FIRST_NAMESPACE_ID,
        }
    }
    /// The flag `setns` and `clone` name it by (`ns->ops->type`).
    pub(crate) fn flag(self) -> u64 {
        match self {
            Kind::Net => CLONE_NEWNET,
            Kind::Uts => CLONE_NEWUTS,
            Kind::Ipc => CLONE_NEWIPC,
            Kind::Pid => CLONE_NEWPID,
            Kind::User => CLONE_NEWUSER,
            Kind::Mnt => CLONE_NEWNS,
            Kind::Cgroup => CLONE_NEWCGROUP,
            Kind::Time => CLONE_NEWTIME,
        }
    }
    /// The name its link reads with (`ns->ops->name`).
    fn name(self) -> &'static str {
        match self {
            Kind::Net => "net",
            Kind::Uts => "uts",
            Kind::Ipc => "ipc",
            Kind::Pid => "pid",
            Kind::User => "user",
            Kind::Mnt => "mnt",
            Kind::Cgroup => "cgroup",
            Kind::Time => "time",
        }
    }
}

/// The mounts of mount namespace `ns`: its own table, or for the first
/// namespace the first table, which `files` has.
pub(crate) fn mount_table(
    ns: &Namespace,
    files: &crate::files::Files,
) -> Arc<paludarium_vfs::MountTable> {
    ns.mounts
        .get()
        .map_or_else(|| Arc::clone(files.first_mounts()), Arc::clone)
}
/// A new mount namespace's mounts (`copy_mnt_ns`): a copy of those of
/// `old`, the thread's, locked when `owner`, the new one's user namespace,
/// is not the one that owns `old` (`lock_mnt_tree`); with `empty`
/// ([`CLONE_EMPTY_MNTNS`]) only an empty nullfs at its root
/// ([`paludarium_vfs::MountTable::emptied`]).
pub(crate) fn copy_mounts(
    new: &Namespace,
    old: &Namespace,
    owner: &Namespace,
    files: &crate::files::Files,
    empty: bool,
) -> Arc<paludarium_vfs::MountTable> {
    let locked = !std::ptr::eq(old.owner(), owner);
    // Copied and listed with no rename between, which moves the mounts of each
    // table listed ([`crate::page_cache::PageCaches::setting_path`]).
    let _setting = files.caches.setting_path();
    let table = if empty {
        // Its root is immutable, so root's walks check again.
        files
            .caches
            .flagged
            .store(true, std::sync::atomic::Ordering::Relaxed);
        mount_table(old, files).emptied(locked)
    } else {
        mount_table(old, files).copy(locked)
    };
    crate::files::mounts_to_fanotify(&table, &files.caches, new.inode);
    if let Some(owner) = &new.owner {
        table.set_owner(Arc::clone(owner) as Arc<dyn std::any::Any + Send + Sync>);
    }
    let _ = new.mounts.set(Arc::clone(&table));
    table
}

/// A mount namespace ends as the last task in it and the last descriptor
/// of it let go (`put_mnt_ns`): its mounts are detached
/// ([`paludarium_vfs::MountTable::end`]), though files still open through
/// them keep the table.
impl Drop for Namespace {
    fn drop(&mut self) {
        if let Some(table) = self.mounts.get() {
            table.end();
        }
    }
}

/// The host and domain names of a UTS namespace, as `sethostname` and
/// `setdomainname` set them: at most [`NAME_LENGTH`] bytes each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UtsNames {
    pub host: Vec<u8>,
    pub domain: Vec<u8>,
}

/// The fields of a UTS namespace's names that nothing changes, as `uname`
/// and `/proc/sys/kernel` show them: the host's kernel is not revealed.
pub(crate) const SYSNAME: &[u8] = b"Linux";
pub(crate) const RELEASE: &[u8] = paludarium_types::LINUX_RELEASE.as_bytes();
pub(crate) const VERSION: &[u8] = b"#1 SMP PREEMPT_DYNAMIC";
pub(crate) const MACHINE: &[u8] = b"x86_64";

/// One namespace: its kind, the inode number that names it, and, for a UTS
/// namespace, its names.
#[derive(Debug)]
pub(crate) struct Namespace {
    pub kind: Kind,
    pub inode: u32,
    /// See [`Namespace::id`], which a network and a mount namespace have
    /// from what they hold.
    id: u64,
    names: Mutex<UtsNames>,
    /// What an IPC namespace has.
    pub space: Arc<IpcSpace>,
    /// The numbers of a PID namespace.
    pids: Pids,
    /// A nested network namespace's sockets.
    pub sockets: Sockets,
    /// A mount namespace's mounts; the first one has none here, and its
    /// mounts are the files' first table ([`mount_table`]).
    pub mounts: OnceLock<Arc<paludarium_vfs::MountTable>>,
    /// What a user namespace holds ([`crate::users`]).
    pub users: crate::users::Users,
    /// The user namespace that owns it, whose capabilities act on it
    /// (Linux's `ns->user_ns`); none for one the first user namespace owns.
    owner: Option<Arc<Namespace>>,
    /// A time namespace's clock offsets.
    pub offsets: TimeOffsets,
    /// A time namespace's own page of `[vvar]` ([`Namespace::time_page`]),
    /// made as a process first enters it.
    vvar: TimePage,
    /// Its place in the counts of its maker's namespaces; a first one, which
    /// nobody made, has none.
    counted: Option<Arc<Counted>>,
    /// How many [`Entered`] there are of it.
    entered: AtomicUsize,
}

/// A namespace as what `listns` tells of it by has it (Linux's active
/// reference): a task that is in a user namespace, an open file of a
/// namespace's link and a mount of one. What else keeps a namespace, as the
/// credentials of an open file do, has it without one, and `listns` leaves
/// out a user namespace that nothing has so and that owns none it lists.
#[derive(Debug)]
pub(crate) struct Entered(Arc<Namespace>);
/// Shared while one is made or let go, which do not wait for each other, and
/// held alone while `listns` looks at them all.
static ENTERING: std::sync::RwLock<()> = std::sync::RwLock::new(());
thread_local! {
    /// Whether this thread is the one that looks ([`Still`]): what it lets
    /// go of meanwhile does not wait for itself.
    static LOOKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// While this is, no [`Entered`] is made or let go by another thread.
pub(crate) struct Still(Option<std::sync::RwLockWriteGuard<'static, ()>>);
impl Drop for Still {
    fn drop(&mut self) {
        if self.0.take().is_some() {
            LOOKING.with(|looking| looking.set(false));
        }
    }
}
impl Entered {
    pub(crate) fn new(namespace: Arc<Namespace>) -> Self {
        let _counted = Self::counting();
        namespace.entered.fetch_add(1, Ordering::SeqCst);
        Self(namespace)
    }
    fn counting() -> Option<std::sync::RwLockReadGuard<'static, ()>> {
        (!LOOKING.with(std::cell::Cell::get))
            .then(|| ENTERING.read().unwrap_or_else(PoisonError::into_inner))
    }
    /// For as long as `listns` takes its namespaces and their counts.
    pub(crate) fn still() -> Still {
        if LOOKING.with(std::cell::Cell::get) {
            return Still(None);
        }
        let held = ENTERING.write().unwrap_or_else(PoisonError::into_inner);
        LOOKING.with(|looking| looking.set(true));
        Still(Some(held))
    }
}
impl Clone for Entered {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.0))
    }
}
impl Drop for Entered {
    fn drop(&mut self) {
        let _counted = Self::counting();
        self.0.entered.fetch_sub(1, Ordering::SeqCst);
    }
}
impl std::ops::Deref for Entered {
    type Target = Arc<Namespace>;
    fn deref(&self) -> &Arc<Namespace> {
        &self.0
    }
}

/// What an IPC namespace has. The namespace holds it, and so does what Linux
/// has a reference to the namespace for without a task being able to enter it
/// by that (`get_ipc_ns`): attached shared memory and an open file of
/// `/proc/sysvipc`. It goes with the last of them, and counts for the
/// namespace's maker until then, while `listns` tells only of a
/// [`Namespace`]. What keeps neither has a [`Seen`] of it.
#[derive(Debug)]
pub(crate) struct IpcSpace {
    /// The System V shared memory segments, which go with it, as Linux's
    /// `shm_exit_ns` removes them.
    pub shm: crate::shm::Segments,
    /// Its System V semaphore sets, which go with it (`sem_exit_ns`).
    pub sem: crate::sem::Sets,
    /// Its System V message queues, which go with it (`msg_exit_ns`).
    pub msg: crate::msg::Queues,
    /// Its POSIX message queues, the names of its `mqueue` filesystem.
    pub mq: crate::mqueue::Queues,
    /// The namespace's.
    owner: Option<Arc<Namespace>>,
    _counted: Option<Arc<Counted>>,
}
impl IpcSpace {
    fn new(owner: Option<Arc<Namespace>>, counted: Option<Arc<Counted>>) -> Arc<Self> {
        Arc::new(Self {
            shm: crate::shm::Segments::default(),
            sem: crate::sem::Sets::default(),
            msg: crate::msg::Queues::default(),
            mq: crate::mqueue::Queues::default(),
            owner,
            _counted: counted,
        })
    }
    /// The user namespace that owns it.
    pub(crate) fn owner(&self) -> &Namespace {
        self.owner.as_deref().unwrap_or(crate::users::first())
    }
}
/// A namespace, or what it has, that this does not keep, as an open IPC or
/// network setting of `/proc/sys` does not: once the last that does lets go,
/// it is not there (`ENOENT`).
#[derive(Debug)]
pub(crate) struct Seen<T>(Weak<T>);
impl<T> Seen<T> {
    pub(crate) fn new(of: &Arc<T>) -> Self {
        Self(Arc::downgrade(of))
    }
    /// It, for as long as one call looks at it.
    pub(crate) fn now(&self) -> Result<Arc<T>, Errno> {
        self.0.upgrade().ok_or(Errno::ENOENT)
    }
    pub(crate) fn gone(&self) -> bool {
        self.0.strong_count() == 0
    }
}
/// A time namespace's own page of `[vvar]`, once made.
#[derive(Default)]
struct TimePage(OnceLock<paludarium_mmu::SharedPages>);
impl std::fmt::Debug for TimePage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TimePage")
            .field(&self.0.get().map(paludarium_mmu::SharedPages::id))
            .finish()
    }
}
/// Whether any time namespace has had an offset set: until one has, every
/// clock reads as the first namespace's, with no namespace to look up.
static ANY_OFFSET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The offsets a time namespace adds to `CLOCK_MONOTONIC` and
/// `CLOCK_BOOTTIME` (and their coarse, raw and alarm forms), in
/// nanoseconds, as `/proc/<pid>/timens_offsets` sets them before the first
/// task enters the namespace; that freezes them, as Linux's
/// `timens_commit` does. A new namespace starts with the offsets of the one
/// it was made from.
#[derive(Debug, Default)]
pub(crate) struct TimeOffsets {
    values: Mutex<(i64, i64)>,
    frozen: std::sync::atomic::AtomicBool,
}
impl TimeOffsets {
    /// The monotonic and boot-time offsets.
    pub(crate) fn get(&self) -> (i64, i64) {
        *self.values.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Freezes the offsets, as a task enters the namespace. It takes the
    /// offsets' lock, so a `set` that has already checked `frozen` finishes
    /// first and none can follow.
    pub(crate) fn freeze(&self) {
        let _values = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        self.frozen.store(true, Ordering::SeqCst);
    }
    /// Sets the offsets `change` gives from the ones there are, unless a
    /// task has entered the namespace (`EACCES`); `change` may refuse them.
    pub(crate) fn set(
        &self,
        change: impl FnOnce((i64, i64)) -> Result<(i64, i64), Errno>,
    ) -> Result<(), Errno> {
        let mut values = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        if self.frozen.load(Ordering::SeqCst) {
            return Err(Errno::EACCES);
        }
        let new = change(*values)?;
        if new != (0, 0) {
            ANY_OFFSET.store(true, Ordering::SeqCst);
        }
        *values = new;
        Ok(())
    }
    /// Takes `from`'s offsets, as a new namespace starts.
    fn copy(&self, from: &Self) {
        *self.values.lock().unwrap_or_else(PoisonError::into_inner) = from.get();
    }
}
/// The offsets of `namespaces`' time namespace, `(0, 0)` while no time
/// namespace has any.
pub(crate) fn time_offsets(namespaces: impl FnOnce() -> Arc<Namespaces>) -> (i64, i64) {
    if ANY_OFFSET.load(Ordering::SeqCst) {
        namespaces().time.offsets.get()
    } else {
        (0, 0)
    }
}
/// The offset of `offsets` that a time namespace adds to clock `id`, a
/// `clockid_t`: the monotonic one to `CLOCK_MONOTONIC`, `_RAW` and
/// `_COARSE`, the boot-time one to `CLOCK_BOOTTIME` and `_ALARM`, and none
/// to any other clock (`CLOCK_REALTIME` is the system's).
pub(crate) fn clock_offset((monotonic, boottime): (i64, i64), id: i32) -> i64 {
    match id {
        1 | 4 | 6 => monotonic,
        7 | 9 => boottime,
        _ => 0,
    }
}
/// `value`, an absolute time on clock `id` as a task of a time namespace
/// with `offsets` reads it, as the first namespace's clock reads it:
/// earlier by the clock's offset, from 0 up to `KTIME_MAX`. A wait to it
/// ends when the task's clock reaches it, as on Linux.
pub(crate) fn host_time(offsets: (i64, i64), id: i32, value: u64) -> u64 {
    let moved = i128::from(value) - i128::from(clock_offset(offsets, id));
    moved.clamp(0, i128::from(i64::MAX)) as u64
}
/// What the sockets of a nested network namespace are in: its own network,
/// and its abstract socket names once a socket looks for them. The first
/// namespace has none, and its sockets are in the session's.
#[derive(Default)]
pub(crate) struct Sockets {
    pub network: OnceLock<Arc<crate::inet::Network>>,
    pub unix: OnceLock<Arc<crate::unix::Names>>,
    /// The modes and owners the files in its `/proc/net` were given, by
    /// their names; the first namespace's too.
    pub proc_files: Arc<crate::proc_nodes::Nodes>,
}
impl std::fmt::Debug for Sockets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.network.get().is_some() {
            "Sockets(own)"
        } else {
            "Sockets(first)"
        })
    }
}
impl Namespace {
    fn new(kind: Kind, inode: u32, names: UtsNames) -> Arc<Self> {
        let ids = (inode, kind.first_id());
        Self::within(kind, ids, names, Pids::default(), None, None)
    }
    fn within(
        kind: Kind,
        (inode, id): (u32, u64),
        names: UtsNames,
        pids: Pids,
        owner: Option<Arc<Namespace>>,
        counted: Option<Arc<Counted>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            kind,
            inode,
            id,
            names: Mutex::new(names),
            space: IpcSpace::new(owner.clone(), counted.clone()),
            pids,
            sockets: Sockets::default(),
            mounts: OnceLock::new(),
            users: crate::users::Users::default(),
            owner,
            offsets: TimeOffsets::default(),
            vvar: TimePage::default(),
            counted,
            entered: AtomicUsize::new(0),
        })
    }
    /// The first user namespace ([`crate::users::first`]).
    pub(crate) fn first_user() -> Arc<Self> {
        Self::user(USER_INIT, crate::users::Users::default(), None)
    }
    /// A user namespace, which the namespace it is in owns.
    pub(crate) fn user(
        inode: u32,
        users: crate::users::Users,
        counted: Option<Arc<Counted>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            kind: Kind::User,
            inode,
            id: match users.parent() {
                Some(_) => next_namespace_id(),
                None => Kind::User.first_id(),
            },
            names: Mutex::new(UtsNames {
                host: Vec::new(),
                domain: Vec::new(),
            }),
            space: IpcSpace::new(None, None),
            pids: Pids::default(),
            sockets: Sockets::default(),
            mounts: OnceLock::new(),
            owner: users.parent().cloned(),
            users,
            offsets: TimeOffsets::default(),
            vvar: TimePage::default(),
            counted,
            entered: AtomicUsize::new(0),
        })
    }
    /// Whether an open file of its link or a mount of it has it, or, a user
    /// namespace, a task ([`Entered`]).
    pub(crate) fn entered(&self) -> bool {
        self.entered.load(Ordering::SeqCst) > 0
    }
    /// Its ID (`ns_id`), which no other namespace of any kind has had.
    pub(crate) fn id(&self) -> u64 {
        match self.kind {
            Kind::Mnt => self.mounts.get().map_or(self.id, |t| t.namespace_id()),
            Kind::Net => self.sockets.network.get().map_or(self.id, |n| n.cookie()),
            _ => self.id,
        }
    }
    /// The user namespace that owns it; a user namespace's is its parent,
    /// and the first one's itself.
    pub(crate) fn owner(&self) -> &Namespace {
        self.owner.as_deref().unwrap_or(crate::users::first())
    }
    /// The same, to hold.
    pub(crate) fn owner_shared(&self) -> Arc<Namespace> {
        Arc::clone(self.owner.as_ref().unwrap_or(crate::users::first()))
    }
    /// Whether it, a user namespace, is `other` or nested in it.
    fn is_user_within(&self, other: &Namespace) -> bool {
        let mut at = self;
        loop {
            if at.id() == other.id() {
                return true;
            }
            match at.users.parent() {
                Some(parent) => at = parent,
                None => return false,
            }
        }
    }
    /// What a bind mount of its file shows: the namespace itself, which the
    /// mount keeps, whatever task the file was found through.
    pub(crate) fn mounted(self: &Arc<Self>) -> paludarium_vfs::GeneratedSource {
        paludarium_vfs::GeneratedSource {
            kind: "nsfs",
            options: "",
            device: DEVICE,
            base: MOUNTED.to_vec(),
            path: [&b"/"[..], &self.link()].concat(),
            stat: file_stat(self),
            flags: 0,
            shallow: false,
            mount_namespace: (self.kind == Kind::Mnt).then(|| self.id()),
            instance: 0,
            kept: Some(paludarium_vfs::Kept(
                Arc::new(Entered::new(Arc::clone(self))) as Arc<dyn std::any::Any + Send + Sync>,
                None,
            )),
            backing: None,
        }
    }
    /// What its link in `/proc/<pid>/ns` reads, as Linux's `ns_get_name`.
    pub(crate) fn link(&self) -> Vec<u8> {
        format!("{}:[{}]", self.kind.name(), self.inode).into_bytes()
    }
    /// The names of a UTS namespace (and a copy of the first one's in any
    /// other).
    pub(crate) fn names(&self) -> UtsNames {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    pub(crate) fn set_host(&self, name: &[u8]) {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .host = name.to_vec();
    }
    pub(crate) fn set_domain(&self, name: &[u8]) {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .domain = name.to_vec();
    }
    /// Changes the names in one step, as a write to
    /// `/proc/sys/kernel/hostname` or `domainname` does: `change` gets the
    /// host's, or with `domain` the domain's.
    pub(crate) fn change_name<T>(&self, domain: bool, change: impl FnOnce(&mut Vec<u8>) -> T) -> T {
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        change(if domain {
            &mut names.domain
        } else {
            &mut names.host
        })
    }
}

/// `pid_max`, at its highest (`PID_MAX_LIMIT`): what a new PID namespace
/// starts with, as Linux's `create_pid_namespace` sets it, and the first
/// one too, as on a 64-bit Linux that systemd starts. `set_tid` takes
/// numbers below a namespace's.
pub(crate) const PID_MAX: u32 = 4_194_304;
/// The least `pid_max` a write takes (Linux's `pid_max_min`,
/// `RESERVED_PIDS + 1`).
pub(crate) const PID_MAX_MIN: u32 = RESERVED_PIDS + 1;
/// The numbers below which a namespace's numbering does not go back once
/// it has passed them (Linux's `RESERVED_PIDS`).
const RESERVED_PIDS: u32 = 300;

/// The number to hand out in turn in a PID namespace whose last one handed
/// out in turn was `last`, of those below `pid_max` that `used` does not
/// take, as Linux's `alloc_pid` has `idr_alloc_cyclic` find it: the first
/// after `last`, or, from the end, the first from 1, or from
/// `RESERVED_PIDS` once the numbering has passed it. `None` when every one
/// is taken.
pub(crate) fn next_number(last: u32, pid_max: u32, used: impl Fn(u32) -> bool) -> Option<u32> {
    let start = last.saturating_add(1);
    let least = if start > RESERVED_PIDS {
        RESERVED_PIDS
    } else {
        1
    };
    let free = |from: u32| (from.max(least)..pid_max).find(|&number| !used(number));
    free(start).or_else(|| if start > least { free(least) } else { None })
}

/// What a PID namespace numbers, as Linux's `struct pid` gives a task a
/// number in each namespace from its own up to the first. The first
/// namespace numbers every task by its ID in the emulator, which is what
/// the rest of the kernel names tasks by, so it keeps no table; a nested
/// one hands out its own numbers from 1, and its task 1 is its init.
#[derive(Debug)]
struct Pids {
    /// The namespace it was made in; none for the first.
    parent: Option<Arc<Namespace>>,
    /// How many namespaces it is beneath the first.
    depth: u32,
    numbers: Mutex<Numbers>,
    /// Its `kernel.pid_max`: the numbers it hands out are below it.
    pid_max: AtomicU32,
}
impl Default for Pids {
    fn default() -> Self {
        Self {
            parent: None,
            depth: 0,
            numbers: Mutex::default(),
            pid_max: AtomicU32::new(PID_MAX),
        }
    }
}
/// A task's number in each PID namespace it was in, by the namespace's
/// inode, taken as the task acted. A System V IPC object keeps these for
/// the last tasks to use it after they are gone, as it keeps their `struct
/// pid`, whose `numbers` Linux's `pid_nr_ns` reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeptPid(Vec<(u32, u32)>);

#[cfg(test)]
impl KeptPid {
    /// Task `number` of the namespace of inode `inode` alone.
    pub(crate) fn of(inode: u32, number: u32) -> Self {
        Self(vec![(inode, number)])
    }
}

#[derive(Debug, Default)]
struct Numbers {
    /// The last number handed out in turn, which `set_tid` does not move,
    /// as Linux's `idr_alloc` leaves the cursor of `idr_alloc_cyclic`.
    last: u32,
    /// Each task's number, by the task's ID in the emulator, and back.
    by_task: BTreeMap<u32, u32>,
    by_number: BTreeMap<u32, u32>,
    /// The task numbered 1, the namespace's init (Linux's
    /// `child_reaper`), once there is one; it stays after the init exits.
    init: Option<u32>,
    /// Its init has exited, so no task may join it (Linux clears
    /// `PIDNS_ADDING`).
    closed: bool,
    /// The signal its init ends with after `reboot` (Linux's
    /// `pid_ns->reboot`).
    reboot: Option<i32>,
}
impl Numbers {
    /// The number a new task is to have: `wanted`, which `set_tid` gives, or
    /// the next free one below `pid_max` ([`next_number`]; `EAGAIN` when
    /// there is none). `EEXIST` for a wanted one that a task has, and
    /// `EINVAL` for one other than 1 while there is no init. The numbering
    /// starts at 1 until there is, whatever was picked for a task that then
    /// failed.
    fn pick(&mut self, wanted: Option<u32>, pid_max: u32) -> Result<u32, Errno> {
        if self.init.is_none() {
            self.last = 0;
        }
        let used = |number| self.by_number.contains_key(&number);
        if let Some(number) = wanted {
            return if used(number) {
                Err(Errno::EEXIST)
            } else if number != 1 && self.init.is_none() {
                Err(Errno::EINVAL)
            } else {
                Ok(number)
            };
        }
        self.last = next_number(self.last, pid_max, used).ok_or(Errno::EAGAIN)?;
        Ok(self.last)
    }
}
/// The numbers picked for a task about to be made in the nested PID
/// namespaces it joins, from its own out, which stay locked until it has
/// them ([`Seats::fill`]). Dropped, they leave no task: only the numbers
/// handed out in turn have moved on.
pub(crate) struct Seats<'a>(Vec<(std::sync::MutexGuard<'a, Numbers>, u32)>);
impl Seats<'_> {
    /// Whether each namespace still takes tasks: not once its init has
    /// exited.
    pub(crate) fn open(&self) -> bool {
        self.0.iter().all(|(numbers, _)| !numbers.closed)
    }
    /// Gives task `id` its numbers; one numbered 1 is the init there.
    pub(crate) fn fill(self, id: u32) {
        for (mut numbers, number) in self.0 {
            numbers.by_task.insert(id, number);
            numbers.by_number.insert(number, id);
            if number == 1 {
                numbers.init = Some(id);
            }
        }
    }
}
impl Namespace {
    fn numbers(&self) -> std::sync::MutexGuard<'_, Numbers> {
        self.pids
            .numbers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// The page 0 of `[vvar]` of the processes in this time namespace,
    /// its own ([`paludarium_loader::vdso::time_namespace_page`]); none in
    /// the first one, whose processes show the machine's.
    pub(crate) fn time_page(&self) -> Option<paludarium_mmu::SharedPages> {
        self.counted.as_ref()?;
        Some(
            self.vvar
                .0
                .get_or_init(paludarium_loader::vdso::time_namespace_page)
                .clone(),
        )
    }
    /// Whether this is the first PID namespace.
    pub(crate) fn is_first(&self) -> bool {
        self.pids.parent.is_none()
    }
    /// The PID namespace this one was made in; none for the first.
    pub(crate) fn pid_parent(&self) -> Option<&Arc<Namespace>> {
        self.pids.parent.as_ref()
    }
    /// This PID namespace's `kernel.pid_max`.
    pub(crate) fn pid_max(&self) -> u32 {
        self.pids.pid_max.load(Ordering::SeqCst)
    }
    /// Sets this PID namespace's `kernel.pid_max`, which its numbers handed
    /// out from now on are below.
    pub(crate) fn set_pid_max(&self, value: u32) {
        self.pids.pid_max.store(value, Ordering::SeqCst);
    }
    /// The last number a nested PID namespace handed out in turn, which
    /// `/proc/loadavg` shows (`idr_get_cursor` less 1); `None` for the
    /// first, whose IDs the machine hands out.
    pub(crate) fn last_number(&self) -> Option<u32> {
        (!self.is_first()).then(|| self.numbers().last)
    }
    /// Sets the last number a nested PID namespace handed out in turn, after
    /// which it goes on (`kernel.ns_last_pid`'s `idr_set_cursor`).
    pub(crate) fn set_last_number(&self, number: u32) {
        self.numbers().last = number;
    }
    /// The number this PID namespace knows task `id` by (Linux's
    /// `pid_nr_ns`): 0 for a task outside it, and for 0.
    pub(crate) fn number(&self, id: u32) -> u32 {
        if self.is_first() {
            return id;
        }
        self.numbers().by_task.get(&id).copied().unwrap_or(0)
    }
    /// The task this PID namespace numbers `number`, by its ID in the
    /// emulator (`find_pid_ns`); `None` for 0 and for a number it has not
    /// handed out.
    pub(crate) fn task(&self, number: u32) -> Option<u32> {
        if number == 0 {
            return None;
        }
        if self.is_first() {
            return Some(number);
        }
        self.numbers().by_number.get(&number).copied()
    }
    /// Whether this PID namespace is `other` or nested within it, so that
    /// `other` numbers every task in it.
    pub(crate) fn is_within(&self, other: &Namespace) -> bool {
        let mut at = self;
        loop {
            if std::ptr::eq(at, other) {
                return true;
            }
            match &at.pids.parent {
                Some(parent) => at = parent,
                None => return false,
            }
        }
    }
    /// The init of this PID namespace, by its ID in the emulator: the first
    /// process for the first namespace, the task numbered 1 of another.
    pub(crate) fn init(&self) -> Option<u32> {
        if self.is_first() {
            return Some(1);
        }
        self.numbers().init
    }
    /// Its init has exited: no task may join it any more.
    pub(crate) fn close(&self) {
        self.numbers().closed = true;
    }
    /// `reboot` in it: its init ends with `signal`.
    pub(crate) fn set_reboot(&self, signal: i32) {
        self.numbers().reboot = Some(signal);
    }
    /// The signal its init ends with after `reboot`, if it was called.
    pub(crate) fn reboot(&self) -> Option<i32> {
        self.numbers().reboot
    }
    /// Task `id`'s numbers in this PID namespace, its own, and each one it
    /// is in; none for 0.
    pub(crate) fn keep(&self, id: u32) -> KeptPid {
        if id == 0 {
            return KeptPid::default();
        }
        KeptPid(
            self.levels()
                .into_iter()
                .map(|space| (space.inode, space.number(id)))
                .collect(),
        )
    }
    /// The number this PID namespace knew a kept task by: 0 for a task that
    /// was outside it, and for none.
    pub(crate) fn number_of(&self, pid: &KeptPid) -> u32 {
        pid.0
            .iter()
            .find(|(inode, _)| *inode == self.inode)
            .map_or(0, |&(_, number)| number)
    }
    /// Task `id`'s number here by the numbers `kept` of it, whether or not
    /// it is still there (`pid_nr_ns`): its ID in the first PID namespace.
    pub(crate) fn number_kept(&self, id: u32, kept: &KeptPid) -> u32 {
        if self.is_first() {
            id
        } else {
            self.number_of(kept)
        }
    }
    /// This PID namespace and each one it is in, from the first down to it,
    /// as Linux's `pid->numbers` holds a task's numbers by level.
    pub(crate) fn levels(&self) -> Vec<&Namespace> {
        let mut levels = vec![self];
        let mut at = self;
        while let Some(parent) = &at.pids.parent {
            levels.push(parent);
            at = parent;
        }
        levels.reverse();
        levels
    }
    /// Picks a new task's numbers in this PID namespace and each one it is in
    /// but the first: those `wanted`, from this one out, and then the next
    /// free ones ([`Numbers::pick`]).
    pub(crate) fn seats(&self, wanted: &[u32]) -> Result<Seats<'_>, Errno> {
        let wanted = wanted
            .iter()
            .copied()
            .map(Some)
            .chain(std::iter::repeat(None));
        std::iter::successors(Some(self), |space| space.pids.parent.as_deref())
            .filter(|space| !space.is_first())
            .zip(wanted)
            .map(|(space, wanted)| {
                let mut numbers = space.numbers();
                let number = numbers.pick(wanted, space.pid_max())?;
                Ok((numbers, number))
            })
            .collect::<Result<_, _>>()
            .map(Seats)
    }
    /// Makes `id` a task here, as [`crate::processes::Processes::allocate_in`]
    /// does.
    #[cfg(test)]
    pub(crate) fn enter(&self, id: u32, wanted: &[u32]) -> Result<(), Errno> {
        let seats = self.seats(wanted)?;
        if !seats.open() {
            return Err(Errno::ENOMEM);
        }
        seats.fill(id);
        Ok(())
    }
    /// Forgets task `id`, which is gone, in this PID namespace and in each
    /// one it is in (`free_pid`).
    pub(crate) fn leave(&self, id: u32) {
        let mut at = self;
        while let Some(parent) = &at.pids.parent {
            let mut numbers = at.numbers();
            if let Some(number) = numbers.by_task.remove(&id) {
                numbers.by_number.remove(&number);
            }
            drop(numbers);
            at = parent;
        }
    }
}

/// The entries of `/proc/<pid>/ns`, in the order Linux lists them
/// (`ns_entries`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    Net,
    Uts,
    Ipc,
    Pid,
    PidForChildren,
    User,
    Mnt,
    Cgroup,
    Time,
    TimeForChildren,
}
pub(crate) const ENTRIES: [Entry; 10] = [
    Entry::Net,
    Entry::Uts,
    Entry::Ipc,
    Entry::Pid,
    Entry::PidForChildren,
    Entry::User,
    Entry::Mnt,
    Entry::Cgroup,
    Entry::Time,
    Entry::TimeForChildren,
];
impl Entry {
    pub(crate) fn name(self) -> &'static [u8] {
        match self {
            Entry::Net => b"net",
            Entry::Uts => b"uts",
            Entry::Ipc => b"ipc",
            Entry::Pid => b"pid",
            Entry::PidForChildren => b"pid_for_children",
            Entry::User => b"user",
            Entry::Mnt => b"mnt",
            Entry::Cgroup => b"cgroup",
            Entry::Time => b"time",
            Entry::TimeForChildren => b"time_for_children",
        }
    }
    pub(crate) fn named(name: &[u8]) -> Option<Self> {
        ENTRIES.into_iter().find(|entry| entry.name() == name)
    }
}

/// A thread's namespaces. The ones a child takes (`pid_for_children` and
/// `time_for_children`) are kept apart from the thread's own, as Linux
/// keeps them.
#[derive(Clone, Debug)]
pub(crate) struct Namespaces {
    pub net: Arc<Namespace>,
    pub uts: Arc<Namespace>,
    pub ipc: Arc<Namespace>,
    pub pid: Arc<Namespace>,
    pub pid_for_children: Arc<Namespace>,
    pub user: Entered,
    pub mnt: Arc<Namespace>,
    pub cgroup: Arc<Namespace>,
    pub time: Arc<Namespace>,
    pub time_for_children: Arc<Namespace>,
    /// The next inode number to hand out, which every namespace made from
    /// the first ones shares.
    inodes: Arc<AtomicU32>,
    /// The first namespaces, which never end, and every other one made from
    /// them, which all of them share (`ns_unified_root`).
    first: Arc<[Arc<Namespace>; 8]>,
    made: Arc<Mutex<Vec<Weak<Namespace>>>>,
    /// How many of them each user made, which all of them share.
    pub ledger: Arc<Ledger>,
}

/// The first namespaces, which the first process starts in: the host name
/// `paludarium` and the domain name `(none)`, as Linux's default.
impl Default for Namespaces {
    fn default() -> Self {
        let names = UtsNames {
            host: b"paludarium".to_vec(),
            domain: b"(none)".to_vec(),
        };
        let new = |kind, inode| Namespace::new(kind, inode, names.clone());
        let pid = new(Kind::Pid, PID_INIT);
        let time = new(Kind::Time, TIME_INIT);
        // The first one has its tasks from the start.
        time.offsets.freeze();
        let mnt = new(Kind::Mnt, FIRST_MOUNT_INODE);
        let net = new(Kind::Net, DYNAMIC_FIRST);
        let uts = new(Kind::Uts, UTS_INIT);
        let ipc = new(Kind::Ipc, IPC_INIT);
        let user = Arc::clone(crate::users::first());
        let cgroup = new(Kind::Cgroup, CGROUP_INIT);
        Self {
            first: Arc::new([&ipc, &uts, &user, &pid, &cgroup, &time, &net, &mnt].map(Arc::clone)),
            made: Arc::default(),
            ledger: Arc::default(),
            net,
            uts,
            ipc,
            pid_for_children: pid.clone(),
            pid,
            user: Entered::new(user),
            mnt,
            cgroup,
            time_for_children: time.clone(),
            time,
            inodes: Arc::new(AtomicU32::new(DYNAMIC_FIRST + 2)),
        }
    }
}

impl Namespaces {
    /// The namespace an entry of `/proc/<pid>/ns` names.
    pub(crate) fn entry(&self, entry: Entry) -> &Arc<Namespace> {
        match entry {
            Entry::Net => &self.net,
            Entry::Uts => &self.uts,
            Entry::Ipc => &self.ipc,
            Entry::Pid => &self.pid,
            Entry::PidForChildren => &self.pid_for_children,
            Entry::User => &self.user,
            Entry::Mnt => &self.mnt,
            Entry::Cgroup => &self.cgroup,
            Entry::Time => &self.time,
            Entry::TimeForChildren => &self.time_for_children,
        }
    }
    /// Counts a namespace of `kind` that `maker`'s thread makes in user
    /// namespace `owner`, if its effective user may have one more there
    /// (`ENOSPC`) and then its Landlock domain leaves it the kind (`EPERM`).
    pub(crate) fn admit(
        &self,
        kind: Kind,
        owner: &Arc<Namespace>,
        maker: &Credentials,
    ) -> Result<Arc<Counted>, Errno> {
        let counted = self.ledger.count(kind, owner, maker.euid)?;
        maker.landlock.namespaces(kind.flag())?;
        Ok(counted)
    }
    /// A new namespace of `from`'s kind, which `maker`'s thread makes and its
    /// user namespace owns, once it may ([`Namespaces::admit`]).
    fn fresh(&self, from: &Namespace, maker: &Credentials) -> Result<Arc<Namespace>, Errno> {
        self.fresh_with(from, Pids::default(), maker)
    }
    fn fresh_with(
        &self,
        from: &Namespace,
        pids: Pids,
        maker: &Credentials,
    ) -> Result<Arc<Namespace>, Errno> {
        let owner = &maker.user.0;
        let counted = self.admit(from.kind, owner, maker)?;
        let id = match from.kind {
            // What they hold draws it.
            Kind::Mnt | Kind::Net => 0,
            _ => next_namespace_id(),
        };
        let new = Namespace::within(
            from.kind,
            (self.next_inode(), id),
            from.names(),
            pids,
            Some(Arc::clone(owner)),
            Some(counted),
        );
        self.made(&new);
        Ok(new)
    }
    /// Keeps `new` among the namespaces there are.
    fn made(&self, new: &Arc<Namespace>) {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        made.retain(|ns| ns.strong_count() > 0);
        made.push(Arc::downgrade(new));
    }
    /// The namespaces there are, in the order of their IDs.
    pub(crate) fn all(&self) -> Vec<Arc<Namespace>> {
        // Let go of outside the lock: the last holder of one ends it.
        let made: Vec<_> = self
            .made
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        // A mount or network namespace being made has no ID yet.
        let made = made.into_iter().filter(|ns| ns.id() != 0);
        let mut all: Vec<_> = self.first.iter().cloned().chain(made).collect();
        all.sort_by_key(|ns| ns.id());
        all
    }
    /// The namespace a mount shows at `path`, where the kernel finds it
    /// ([`MOUNTED`]).
    pub(crate) fn mounted_at(&self, path: &[u8]) -> Option<Arc<Namespace>> {
        let link = path.strip_prefix(MOUNTED)?.strip_prefix(b"/")?;
        self.all().into_iter().find(|ns| ns.link() == link)
    }
    /// The mount namespaces there are that have their mounts.
    pub(crate) fn mount_namespaces(&self) -> Vec<Arc<Namespace>> {
        let mut all = self.all();
        all.retain(|ns| ns.kind == Kind::Mnt);
        all
    }
    /// A new mount namespace that `owner` owns and `counted` counts, with
    /// `table`'s mounts, as `open_tree`'s `OPEN_TREE_NAMESPACE` makes one
    /// (`alloc_mnt_ns`).
    pub(crate) fn new_mount(
        &self,
        owner: &Arc<Namespace>,
        counted: Arc<Counted>,
        table: Arc<paludarium_vfs::MountTable>,
    ) -> Arc<Namespace> {
        let new = Namespace::within(
            Kind::Mnt,
            (self.next_inode(), 0),
            self.mnt.names(),
            Pids::default(),
            Some(Arc::clone(owner)),
            Some(counted),
        );
        self.made(&new);
        table.set_owner(Arc::clone(owner) as Arc<dyn std::any::Any + Send + Sync>);
        let _ = new.mounts.set(table);
        new
    }
    /// The next inode number, for a new user namespace.
    pub(crate) fn next_inode(&self) -> u32 {
        self.inodes.fetch_add(1, Ordering::SeqCst)
    }
    /// The namespaces with new ones for the [`SUPPORTED`] flags in `flags`:
    /// a new UTS namespace starts with a copy of the names, and new time and
    /// PID namespaces are the ones children take, made from the ones they
    /// took before. A new PID namespace is `EINVAL` while the children
    /// already take another than the thread's own, or where the thread's is
    /// not of `owner` or a user namespace above it, as after `setns` into
    /// another user namespace, and `ENOSPC` beyond [`MAX_PID_LEVEL`]. The
    /// new ones are of `maker`'s user namespace and count for its effective
    /// user, which may be at its limit of any (`ENOSPC`) or not be left a
    /// kind by its Landlock domain (`EPERM`). The first refusal in Linux's
    /// order of the kinds is the one told, and lets go of those already made.
    pub(crate) fn unshared(&self, flags: u64, maker: &Credentials) -> Result<Self, Errno> {
        let owner = &maker.user.0;
        let mut new = self.clone();
        if flags & CLONE_NEWNS != 0 {
            new.mnt = self.fresh(&self.mnt, maker)?;
        }
        if flags & CLONE_NEWUTS != 0 {
            new.uts = self.fresh(&self.uts, maker)?;
        }
        if flags & CLONE_NEWIPC != 0 {
            new.ipc = self.fresh(&self.ipc, maker)?;
        }
        if flags & CLONE_NEWPID != 0 {
            if !Arc::ptr_eq(&self.pid, &self.pid_for_children) {
                return Err(Errno::EINVAL);
            }
            // Its parent's owner is `owner` or above it.
            if !owner.is_user_within(self.pid.owner()) {
                return Err(Errno::EINVAL);
            }
            // The level Linux gives the new one, the first being 0.
            if self.pid.pids.depth + 1 > MAX_PID_LEVEL {
                return Err(Errno(28)); // ENOSPC
            }
            let pids = Pids {
                parent: Some(self.pid.clone()),
                depth: self.pid.pids.depth + 1,
                ..Pids::default()
            };
            new.pid_for_children = self.fresh_with(&self.pid, pids, maker)?;
        }
        if flags & CLONE_NEWCGROUP != 0 {
            new.cgroup = self.fresh(&self.cgroup, maker)?;
        }
        if flags & CLONE_NEWNET != 0 {
            new.net = self.fresh(&self.net, maker)?;
            // Its settings come from the first namespace's network, which
            // the caller has ([`crate::netconf::inherit_new`]).
            let network = Arc::new(crate::inet::Network::isolated(owner));
            if let Some(counted) = &new.net.counted {
                network.counts_as(counted);
            }
            let _ = new.net.sockets.network.set(network);
        }
        if flags & CLONE_NEWTIME != 0 {
            new.time_for_children = self.fresh(&self.time_for_children, maker)?;
            new.time_for_children
                .offsets
                .copy(&self.time_for_children.offsets);
        }
        Ok(new)
    }
    /// What is left of them to a task that has ended (Linux's
    /// `exit_nsproxy_namespaces`): its PID namespace, which still numbers
    /// it, and its user one, with the first ones in place of the others.
    pub(crate) fn of_ended(&self, first: &Self) -> Self {
        Self {
            pid: self.pid.clone(),
            pid_for_children: self.pid.clone(),
            user: self.user.clone(),
            ..first.clone()
        }
    }
    /// A child's namespaces, as Linux's `copy_namespaces`: new ones for
    /// `flags`; the PID namespace children take, which numbers the child;
    /// and, for a child that does not share the memory (`timens_on_fork`),
    /// the time namespace children take.
    pub(crate) fn for_child(
        &self,
        flags: u64,
        shares_memory: bool,
        maker: &Credentials,
    ) -> Result<Self, Errno> {
        let mut new = self.unshared(flags, maker)?;
        if !shares_memory {
            new.time = new.time_for_children.clone();
            new.time.offsets.freeze();
        }
        new.pid = new.pid_for_children.clone();
        Ok(new)
    }
    /// After exec, as Linux's `exec_task_namespaces`: the program runs in
    /// the time namespace children take.
    pub(crate) fn exec(&self) -> Self {
        let mut new = self.clone();
        new.time = new.time_for_children.clone();
        new.time.offsets.freeze();
        new
    }
}

/// Makes `mem`'s `[vvar]` that of a process that has entered the time
/// namespace `time`, as Linux's `vdso_join_timens`: its pages go, and its
/// page 0 is from then on the namespace's.
pub(crate) fn join_time(mem: &paludarium_mmu::AddressSpace, time: &Namespace) {
    let machine = paludarium_loader::vdso::machine_time_data();
    // The discard of `[vvar]`'s own pages finds no hole, and backing a
    // page of a VMA that is there fails for none.
    let joined = mem.join_time_namespace(time.time_page().as_ref(), &machine);
    debug_assert!(joined.is_ok(), "{joined:?}");
}

/// An open namespace file of `/proc/<pid>/ns` (Linux's nsfs): a handle
/// for `setns` and the requests of [`crate::nsfs`]. Reading or writing it is `EINVAL` (`EBADF` for an access
/// it was not opened for) and seeking `ESPIPE`.
pub(crate) struct NamespaceFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    pub namespace: Arc<Namespace>,
    _entered: Entered,
    flags: AtomicU32,
}
impl NamespaceFile {
    pub(crate) fn new(namespace: Arc<Namespace>, flags: u32) -> Self {
        Self {
            position_lock: Mutex::default(),
            _entered: Entered::new(Arc::clone(&namespace)),
            namespace,
            flags: AtomicU32::new(flags),
        }
    }
}
/// The device of namespace files, as Linux's nsfs has its own.
pub(crate) const DEVICE: u64 = crate::files::Internal::Nsfs.device();
/// Where the kernel finds the file of a namespace a bind mount shows, by
/// what its link reads: a name no path a program gives can have.
pub(crate) const MOUNTED: &[u8] = b"/proc/\0ns";
/// The `stat` of a namespace file: a 0444 regular file of no size, whose
/// inode is the namespace's number.
pub(crate) fn file_stat(namespace: &Namespace) -> FileStat {
    FileStat {
        mode: 0o100_444,
        links: 1,
        inode: u64::from(namespace.inode),
        attributes: crate::files::attributes::FS_IMMUTABLE_FL,
        ..FileStat::default()
    }
}
impl FileHandle for NamespaceFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Neither
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(if !self.opened_to_read() {
            Errno::EBADF
        } else {
            Errno::EINVAL
        })
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(if !self.opened_to_write() {
            Errno::EBADF
        } else {
            Errno::EINVAL
        })
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(file_stat(&self.namespace))
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::SeqCst)
    }
    /// `F_SETFL`: the access mode and the open flags stay (`setfl`).
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        let before = self.flags.load(Ordering::SeqCst);
        self.flags
            .store(crate::files::setfl(before, flags), Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_namespaces_read_as_linux_numbers_them() {
        let first = Namespaces::default();
        assert_eq!(first.uts.link(), b"uts:[4026531838]");
        assert_eq!(first.ipc.link(), b"ipc:[4026531839]");
        assert_eq!(first.user.link(), b"user:[4026531837]");
        assert_eq!(first.pid.link(), b"pid:[4026531836]");
        assert_eq!(first.cgroup.link(), b"cgroup:[4026531835]");
        assert_eq!(first.time.link(), b"time:[4026531834]");
        assert_eq!(first.net.link(), b"net:[4026531840]");
        assert_eq!(first.mnt.link(), b"mnt:[4026531841]");
        assert!(Arc::ptr_eq(&first.time, &first.time_for_children));
        assert!(Arc::ptr_eq(&first.pid, &first.pid_for_children));
    }

    #[test]
    fn unsharing_makes_new_namespaces_of_only_the_flags() {
        let first = Namespaces::default();
        let new = first
            .unshared(CLONE_NEWUTS | CLONE_NEWNS, &Credentials::default())
            .unwrap();
        assert!(!Arc::ptr_eq(&first.uts, &new.uts));
        assert!(!Arc::ptr_eq(&first.mnt, &new.mnt));
        assert!(Arc::ptr_eq(&first.ipc, &new.ipc));
        assert!(Arc::ptr_eq(&first.cgroup, &new.cgroup));
        assert_ne!(new.uts.inode, new.mnt.inode);
        // A new UTS namespace starts with the old names, then keeps its own.
        assert_eq!(new.uts.names(), first.uts.names());
        new.uts.set_host(b"inside");
        assert_eq!(first.uts.names().host, b"paludarium");
        assert_eq!(new.uts.names().host, b"inside");
    }

    #[test]
    fn a_new_time_namespace_is_for_children() {
        let first = Namespaces::default();
        let new = first
            .unshared(CLONE_NEWTIME, &Credentials::default())
            .unwrap();
        assert!(Arc::ptr_eq(&first.time, &new.time));
        assert!(!Arc::ptr_eq(&new.time, &new.time_for_children));
        // A fork enters it; a child sharing the memory (vfork, a thread)
        // does not, until it runs a program.
        let forked = new.for_child(0, false, &Credentials::default()).unwrap();
        assert!(Arc::ptr_eq(&forked.time, &new.time_for_children));
        let shared = new.for_child(0, true, &Credentials::default()).unwrap();
        assert!(Arc::ptr_eq(&shared.time, &first.time));
        assert!(Arc::ptr_eq(&shared.exec().time, &new.time_for_children));
    }

    #[test]
    fn pid_namespaces_nest_32_levels_below_the_first() {
        let mut at = Namespaces::default();
        for _ in 0..MAX_PID_LEVEL {
            at = at
                .for_child(CLONE_NEWPID, false, &Credentials::default())
                .unwrap();
        }
        assert_eq!(at.pid.pids.depth, 32);
        assert_eq!(
            at.unshared(CLONE_NEWPID, &Credentials::default())
                .unwrap_err(),
            Errno(28)
        );
    }

    #[test]
    fn a_task_has_a_number_in_each_namespace_it_is_in() {
        let outer = Namespaces::default()
            .for_child(CLONE_NEWPID, false, &Credentials::default())
            .unwrap();
        let inner = outer
            .for_child(CLONE_NEWPID, false, &Credentials::default())
            .unwrap();
        inner.pid.enter(7, &[]).unwrap();
        assert_eq!((inner.pid.number(7), outer.pid.number(7)), (1, 1));
        assert_eq!(inner.pid.init(), Some(7));
        inner.pid.enter(9, &[]).unwrap();
        assert_eq!(inner.pid.task(2), Some(9));
        inner.pid.leave(9);
        assert_eq!((inner.pid.number(9), outer.pid.number(9)), (0, 0));
        inner.pid.close();
        assert_eq!(inner.pid.enter(11, &[]), Err(Errno::ENOMEM));
        assert_eq!(outer.pid.number(11), 0);
    }

    /// A namespace made in another whose init has exited since takes no
    /// first task (Linux master, b64a9f67e082).
    #[test]
    fn a_namespace_below_one_whose_init_exited_takes_no_task() {
        let make = |within: &Namespaces| {
            within
                .for_child(CLONE_NEWPID, false, &Credentials::default())
                .unwrap()
        };
        let outer = make(&Namespaces::default());
        outer.pid.enter(7, &[]).unwrap();
        let unborn = make(&outer);
        outer.pid.leave(7);
        outer.pid.close();
        for _ in 0..2 {
            assert_eq!(unborn.pid.enter(9, &[]), Err(Errno::ENOMEM));
            assert_eq!((unborn.pid.number(9), outer.pid.number(9)), (0, 0));
            assert_eq!(unborn.pid.init(), None);
        }
    }

    /// A first task that fails leaves its namespace as new: the next one is
    /// its init, 1.
    #[test]
    fn a_failed_first_task_leaves_number_1_to_the_next() {
        let outer = Namespaces::default()
            .for_child(CLONE_NEWPID, false, &Credentials::default())
            .unwrap();
        outer.pid.enter(7, &[]).unwrap();
        let inner = outer
            .for_child(CLONE_NEWPID, false, &Credentials::default())
            .unwrap();
        // 1 in the new namespace, and one taken in the other.
        assert_eq!(inner.pid.enter(8, &[1, 1]), Err(Errno::EEXIST));
        assert_eq!(inner.pid.init(), None);
        // 1 picked in turn, and then none free in the other.
        outer.pid.set_pid_max(2);
        assert_eq!(inner.pid.enter(8, &[]), Err(Errno::EAGAIN));
        assert_eq!(inner.pid.number(8), 0);
        outer.pid.set_pid_max(PID_MAX);
        inner.pid.enter(9, &[]).unwrap();
        assert_eq!((inner.pid.number(9), inner.pid.init()), (1, Some(9)));
    }

    #[test]
    fn numbers_go_on_in_turn_and_wrap_to_300_below_pid_max() {
        let none = |_| false;
        assert_eq!(next_number(0, 400, none), Some(1));
        assert_eq!(next_number(5, 400, |n| n == 6), Some(7));
        // From the end back to 1 until the numbering passes 300, then to 300.
        assert_eq!(next_number(399, 400, none), Some(300));
        assert_eq!(next_number(299, 300, none), Some(1));
        assert_eq!(next_number(350, 400, |n| n < 400 && n != 320), Some(320));
        // A `pid_max` lowered below the last: from the start again.
        assert_eq!(next_number(1000, 400, none), Some(300));
        assert_eq!(next_number(10, 400, |_| true), None);
        let space = Namespaces::default()
            .for_child(CLONE_NEWPID, false, &Credentials::default())
            .unwrap()
            .pid;
        assert_eq!(space.pid_max(), PID_MAX);
        space.set_pid_max(301);
        for id in 1..=300 {
            space.enter(id, &[]).unwrap();
        }
        assert_eq!(space.enter(301, &[]), Err(Errno::EAGAIN));
        // Past 300, a number below it is not handed out again.
        space.leave(42);
        assert_eq!(space.enter(301, &[]), Err(Errno::EAGAIN));
        space.leave(300);
        space.enter(302, &[]).unwrap();
        assert_eq!((space.number(302), space.last_number()), (300, Some(300)));
        // `set_tid` still takes one.
        space.enter(303, &[42]).unwrap();
        assert_eq!(space.number(303), 42);
    }

    /// An open file of a namespace's link, a mount of it and a task's user
    /// namespace count for `listns`, each until it is let go.
    #[test]
    fn what_shows_a_namespace_has_entered_it() {
        let first = Namespaces::default();
        let uts = first.uts.clone();
        assert!(!uts.entered());
        let file = NamespaceFile::new(uts.clone(), 0);
        let mount = uts.mounted();
        assert!(uts.entered());
        drop(file);
        assert!(uts.entered());
        drop(mount);
        assert!(!uts.entered());
        // A task's user namespace, for as long as a task is in it.
        let user = Namespace::new_user(
            &Arc::default(),
            crate::users::first(),
            0xF000_4000,
            &crate::credentials::Credentials::default(),
            crate::users::Most::UNLIMITED,
        )
        .unwrap();
        let mut task = first.clone();
        assert!(!user.entered());
        task.user = Entered::new(user.clone());
        let thread = task.clone();
        drop(task);
        assert!(user.entered());
        drop(thread);
        assert!(!user.entered());
    }

    #[test]
    fn namespace_files_are_only_handles() {
        let first = Namespaces::default();
        let file = NamespaceFile::new(first.uts.clone(), 0);
        assert_eq!(file.read(&mut [0; 4]), Err(Errno::EINVAL));
        assert_eq!(file.write(b"x"), Err(Errno::EBADF));
        assert_eq!(file.seek(0, 0), Err(Errno::ESPIPE));
        let stat = file.stat().unwrap();
        assert_eq!((stat.mode, stat.inode), (0o100_444, 4_026_531_838));
        assert_eq!(
            Entry::named(b"time_for_children"),
            Some(Entry::TimeForChildren)
        );
        assert_eq!(Entry::named(b"nope"), None);
    }
}
