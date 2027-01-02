//! Mount namespaces: the mounts a process sees, over the machine's
//! filesystem ([`MountedFs`], whose mounts exist from start-up).
//!
//! A [`MountTable`] is one namespace's tree of mounts, as Linux's
//! `mnt_namespace` holds its `struct mount`s: the ones from start-up
//! ("boot" mounts, the lower filesystem's own) first, then those `mount`
//! made. A [`NamespacedFs`] is the filesystem seen through a table. While a
//! table has only boot mounts every call goes straight to the lower
//! filesystem; otherwise a path is walked one name at a time, as Linux's
//! `link_path_walk` does, stepping into the topmost mount on a directory
//! (`handle_mounts`) and out of a mount's root with `..`
//! (`follow_dotdot`).
use crate::spellings::{Names, Spellings, last_name, renamed_last};
use crate::*;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{OnceLock, RwLock};

/// Linux's per-mount flags (`MNT_*`), as a mount keeps them.
pub mod mount_flags {
    pub const NOSUID: u32 = 0x01;
    pub const NODEV: u32 = 0x02;
    pub const NOEXEC: u32 = 0x04;
    pub const NOATIME: u32 = 0x08;
    pub const NODIRATIME: u32 = 0x10;
    pub const RELATIME: u32 = 0x20;
    pub const READONLY: u32 = 0x40;
    pub const NOSYMFOLLOW: u32 = 0x80;
    /// The flags `mount` and a remount set (`MNT_USER_SETTABLE_MASK`).
    pub const SETTABLE: u32 = 0xff;
    /// The access-time flags (`MNT_ATIME_MASK`).
    pub const ATIME: u32 = NOATIME | NODIRATIME | RELATIME;
    /// What a copy into a less privileged mount namespace may not change
    /// (`MNT_LOCK_*`, set by `lock_mnt_tree`), kept apart from the flags.
    pub const LOCK_ATIME: u32 = 0x100;
    pub const LOCK_READONLY: u32 = 0x200;
    pub const LOCK_NODEV: u32 = 0x400;
    pub const LOCK_NOSUID: u32 = 0x800;
    pub const LOCK_NOEXEC: u32 = 0x1000;
}

/// A propagation type `mount` gives a mount (`MS_SHARED`, `MS_PRIVATE`,
/// `MS_SLAVE`, `MS_UNBINDABLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Propagation {
    Shared,
    Private,
    Slave,
    Unbindable,
}

/// `show_vfsmnt_opts`: the per-mount options `/proc/self/mountinfo` shows
/// after `rw`.
fn shown_flags(flags: u32) -> String {
    use mount_flags::*;
    [
        (NOSUID, ",nosuid"),
        (NODEV, ",nodev"),
        (NOEXEC, ",noexec"),
        (NOATIME, ",noatime"),
        (NODIRATIME, ",nodiratime"),
        (RELATIME, ",relatime"),
        (NOSYMFOLLOW, ",nosymfollow"),
    ]
    .iter()
    .filter(|(flag, _)| flags & flag != 0)
    .map(|(_, name)| *name)
    .collect()
}

/// The IDs, device minors and peer groups in use, which every table made
/// from the first one shares: Linux's `mnt_id_ida`, `unnamed_dev_ida` and
/// `mnt_group_ida`, each handing out the lowest free number. It also keeps
/// the superblocks of the boot mounts, by device, and every table, which a
/// change of a peer group reaches.
#[derive(Default)]
struct Numbers {
    ids: Mutex<BTreeSet<u64>>,
    minors: Mutex<BTreeSet<u64>>,
    groups: Mutex<BTreeSet<u64>>,
    boot: Mutex<BTreeMap<u64, Arc<SuperState>>>,
    tables: Mutex<Vec<std::sync::Weak<dyn Listed>>>,
    /// What is told of each mount ID once it is free ([`ReleaseHook`]).
    released: Mutex<Option<ReleaseHook>>,
    /// What is told of each tmpfs superblock as it goes ([`SuperblockHook`]).
    superblocks: Mutex<Option<SuperblockHook>>,
    /// What is told once a namespace's list of mounts changed
    /// ([`ListHook`]).
    listed: Mutex<Option<ListHook>>,
    /// The last unique mount ID handed out (`mnt_id_ctr`), from
    /// [`UNIQUE_OFFSET`].
    uniques: std::sync::atomic::AtomicU64,
    /// The names mounts are on that the host finds by other spellings too.
    spellings: Spellings,
    /// Whether a mount was ever made of a file or directory, which may be
    /// removed since ([`LastSeen`]).
    binds: AtomicBool,
}
/// `MNT_UNIQUE_ID_OFFSET`: the first unique mount ID is the one after it.
pub const UNIQUE_OFFSET: u64 = 1 << 31;
/// `MNT_NS_INIT_ID`: the first mount namespace's ID.
pub const FIRST_NAMESPACE_ID: u64 = 8;
/// The ID of a namespace made now, which all kinds draw in turn from after
/// the first namespaces' (`__ns_tree_gen_id`, after `NS_LAST_INIT_ID`, 8).
pub fn next_namespace_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(10);
    NEXT.fetch_add(1, Ordering::SeqCst)
}
/// A table [`Numbers`] keeps, behind a trait object, which keeps the
/// auto-trait checks of what holds a table shallow.
trait Listed: Send + Sync {
    fn table(&self) -> &MountTable;
    fn shared(self: Arc<Self>) -> Arc<MountTable>;
}
impl Listed for MountTable {
    fn table(&self) -> &MountTable {
        self
    }
    fn shared(self: Arc<Self>) -> Arc<MountTable> {
        self
    }
}
impl Numbers {
    /// The last mount of the superblock with the device minor `minor` is
    /// freed (`deactivate_super`), once no file system context keeps it
    /// either, nor a devpts that an open side of a terminal keeps: the hook hears of it before the device is free for another.
    fn superblock_gone(&self, minor: u64) {
        let hook = lock(&self.superblocks).clone();
        if let Some(hook) = hook {
            hook(minor & 0xff | (minor & !0xff) << 12);
        }
        lock(&self.minors).remove(&minor);
    }
    /// The next unique mount ID.
    fn unique(&self) -> u64 {
        UNIQUE_OFFSET + 1 + self.uniques.fetch_add(1, Ordering::SeqCst)
    }
    /// Every table that is still there.
    fn tables(&self) -> Vec<Arc<dyn Listed>> {
        let mut tables = lock(&self.tables);
        tables.retain(|t| t.strong_count() > 0);
        tables.iter().filter_map(std::sync::Weak::upgrade).collect()
    }
    /// The boot superblock of `device`.
    fn boot_state(&self, device: u64) -> Arc<SuperState> {
        Arc::clone(lock(&self.boot).entry(device).or_default())
    }
    /// Peer group `group`'s members have left: when none is left in any
    /// table its number is free again, and its slaves become slaves of
    /// `master` (`transfer_propagation`), or private for none.
    fn left(&self, group: u64, master: u64) {
        if group == 0 {
            return;
        }
        let tables = self.tables();
        if tables
            .iter()
            .any(|t| t.table().snapshot().iter().any(|e| e.group == group))
        {
            return;
        }
        lock(&self.groups).remove(&group);
        for table in &tables {
            let table = table.table();
            if table.snapshot().iter().any(|e| e.master == group) {
                let _ = table.update(|entries| {
                    for e in entries.iter_mut().filter(|e| e.master == group) {
                        e.master = master;
                    }
                    Ok(())
                });
            }
        }
    }
    /// The master of a member of peer group `group`, in any table.
    fn master_of(&self, group: u64) -> u64 {
        self.tables()
            .iter()
            .find_map(|t| {
                t.table()
                    .snapshot()
                    .iter()
                    .find(|e| e.group == group)
                    .map(|e| e.master)
            })
            .unwrap_or(0)
    }
    fn take(set: &Mutex<BTreeSet<u64>>, from: u64) -> u64 {
        let mut set = lock(set);
        let mut n = from;
        while set.contains(&n) {
            n += 1;
        }
        set.insert(n);
        n
    }
}

/// A superblock, kept whatever becomes of its mounts, as a file system
/// context keeps the one it was picked at: its flags, a tmpfs's files and
/// settings, and what [`Target`] tells of it ([`NamespacedFs::held`]).
/// [`NamespacedFs::reconfigure_held`] changes it with no mount of it.
#[derive(Clone)]
pub struct SuperHeld {
    state: Arc<SuperState>,
    memory: Option<Arc<Superblock>>,
    /// Its file system's type.
    pub kind: &'static str,
    /// The user namespace that owns it; none for the first.
    pub owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// What the kernel keeps with a file system it makes the files of.
    pub kept: Option<Kept>,
}
impl std::fmt::Debug for SuperHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SuperHeld({} {:p})", self.kind, Arc::as_ptr(&self.state))
    }
}

/// What every mount of a superblock shares, and every file open on one:
/// whether it is read-only (`SB_RDONLY`), and how many files are open for
/// writing on its mounts, which a remount read-only refuses
/// (`sb_prepare_remount_readonly`), its other flags, and for a
/// [`GeneratedSuper`] its device.
#[derive(Default)]
struct SuperState {
    read_only: AtomicBool,
    writers: AtomicUsize,
    /// [`CommonFlags::flags`], which `open` and `mmap` read with no lock, and
    /// [`CommonFlags::shown`].
    common: AtomicU64,
    shown: Mutex<String>,
    /// Held while a reconfiguration reads the flags and sets the new ones
    /// (`s_umount`): its mounts may be in tables of several namespaces. So
    /// too while its mounts' own flags are, and while a file opened for
    /// writing is counted ([`HeldMount::writer`]): a mount becomes read-only
    /// either before the open asks, which it refuses, or with the open
    /// counted, which refuses it. Taken after a table's lock, and those of
    /// several superblocks in the order of [`changing`].
    changing: Mutex<()>,
    device: Option<SuperDevice>,
}
impl SuperState {
    /// A new superblock's, read-only with `read_only` and with the other
    /// flags `common`.
    fn new(read_only: bool, common: CommonFlags) -> Arc<Self> {
        Arc::new(Self {
            read_only: AtomicBool::new(read_only),
            common: AtomicU64::new(common.flags),
            shown: Mutex::new(common.shown),
            ..Self::default()
        })
    }
}

/// The `error` of an open with `flags` that went on with `let_through`
/// ([`HeldMount::to_make`]): a file that was there and is gone since would be
/// made, which its read-only mount refuses (`EROFS`).
fn gone_since(flags: u32, let_through: u32, error: Errno) -> Errno {
    const O_CREAT: u32 = 0o100;
    if error == Errno::ENOENT && flags & !let_through & O_CREAT != 0 {
        Errno(30)
    } else {
        error
    }
}
/// The `file` that such an open gave: a regular one that took the place since of
/// one that `O_TRUNC` does nothing to would be emptied (`EROFS`).
fn replaced_since(
    flags: u32,
    let_through: u32,
    file: Arc<dyn FileHandle>,
) -> Result<Arc<dyn FileHandle>, Errno> {
    const O_TRUNC: u32 = 0o1000;
    if flags & !let_through & O_TRUNC != 0 && file.stat()?.mode & 0o170000 == 0o100000 {
        return Err(Errno(30));
    }
    Ok(file)
}

/// Holds [`SuperState::changing`] of each of `states` once, always in the same
/// order, so that two calls never wait for each other.
fn changing(states: &mut Vec<Arc<SuperState>>) -> Vec<std::sync::MutexGuard<'_, ()>> {
    states.sort_by_key(Arc::as_ptr);
    states.dedup_by_key(|state| Arc::as_ptr(state));
    states.iter().map(|state| lock(&state.changing)).collect()
}

/// The flags of a superblock ([`CommonFlags`]) that `statfs` reports, with
/// the bits it reports them as: `ST_SYNCHRONOUS` and `ST_MANDLOCK`.
pub const ST_OF_SUPERBLOCK: u64 = 0x10 | 0x40;

/// One mount's identity: its ID, held until the last [`MountPin`] and
/// the table both let go of it, as Linux frees a mount's ID with it.
struct Token {
    id: u64,
    /// Its ID unique until the machine ends (`mnt_id_unique`).
    unique: u64,
    numbers: Arc<Numbers>,
    /// What its file system holds, which its open files keep.
    holds: Holds,
    /// How many [`MountPin`]s hold it: Linux's `mnt_count` less the
    /// parent's and the lookup's own references.
    pins: AtomicUsize,
    /// How many of them are files open for writing (`mnt_writers`).
    writers: AtomicUsize,
    state: Arc<SuperState>,
    /// The flags the mount has ([`Entry::flags`]), and keeps once it left its
    /// table: those a file opened on it goes by, wherever the mount is.
    flags: AtomicU32,
    /// `MNT_EXPIRE`'s mark (`mnt_expiry_mark`), which any use of the
    /// mount clears (`mntput`).
    expiry: AtomicBool,
    /// Unmounted while held, and alone since: in no tree that it could be
    /// attached with or that takes a mount (Linux's `is_mounted`).
    unmounted: AtomicBool,
    /// What the root of a detached tree keeps until it is attached or its
    /// last pin goes ([`MountPin::keep_while_detached`]).
    kept: Mutex<Option<WhileDetached>>,
    /// For a mount made of a file or directory, what `stat` tells of its
    /// root once that is removed.
    last: std::sync::OnceLock<Arc<LastSeen>>,
    /// For a mount of files the kernel makes, the kernel's own path of its
    /// root, which it keeps wherever it is.
    shows: std::sync::OnceLock<Vec<u8>>,
}
/// Anything a detached tree keeps.
type WhileDetached = Arc<dyn std::any::Any + Send + Sync>;
thread_local! {
    /// Whether this thread's lookups now leave expiry marks ([`keeping_expiry`]).
    static KEEPING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Runs `f`, whose lookups leave the mounts' expiry marks, as `umount2`'s
/// own lookup does (`path_umount` drops it without `mntput`).
pub fn keeping_expiry<T>(f: impl FnOnce() -> T) -> T {
    let was = KEEPING.with(|keeping| keeping.replace(true));
    let value = f();
    KEEPING.with(|keeping| keeping.set(was));
    value
}
thread_local! {
    /// What the socket file that this thread made last held of its mount,
    /// while [`keeping_writer`] runs.
    static WROTE: std::cell::RefCell<Option<Option<MountPin>>> =
        const { std::cell::RefCell::new(None) };
}
/// Runs `f`, which makes a socket's file, and gives what that held of the
/// file's mount too: with it held on, the mount stays writable for a step that
/// takes the file away again. None if `f` made none, or on no mount that is
/// asked.
pub fn keeping_writer<T>(f: impl FnOnce() -> T) -> (T, Option<MountPin>) {
    let outer = WROTE.with(|wrote| wrote.replace(Some(None)));
    let value = f();
    let wrote = WROTE.with(|wrote| wrote.replace(outer));
    (value, wrote.flatten())
}
impl Token {
    /// `mntput`: a use of the mount ends, which clears its expiry mark.
    fn used(&self) {
        if self.expiry.load(Ordering::Relaxed) && !KEEPING.with(std::cell::Cell::get) {
            self.expiry.store(false, Ordering::SeqCst);
        }
    }
    fn new(id: u64, numbers: &Arc<Numbers>, holds: Holds, state: Arc<SuperState>) -> Arc<Self> {
        Self::numbered(id, numbers.unique(), numbers, holds, state)
    }
    /// [`Self::new`] with the unique ID `unique`.
    fn numbered(
        id: u64,
        unique: u64,
        numbers: &Arc<Numbers>,
        holds: Holds,
        state: Arc<SuperState>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            unique,
            numbers: Arc::clone(numbers),
            holds,
            pins: AtomicUsize::new(0),
            writers: AtomicUsize::new(0),
            state,
            flags: AtomicU32::new(0),
            expiry: AtomicBool::new(false),
            unmounted: AtomicBool::new(false),
            kept: Mutex::default(),
            last: std::sync::OnceLock::new(),
            shows: std::sync::OnceLock::new(),
        })
    }
}
/// What the file system of a mount holds, as far as the mount keeps it: what
/// `statfs` tells of a file wherever its mount is.
#[derive(Clone)]
enum Holds {
    /// That of a mount which is always there, or of one whose files the
    /// kernel makes and holds no others.
    Nothing,
    /// A tmpfs's, or that of another kept in memory.
    Memory(Arc<Superblock>),
    /// The names the kernel does not make ([`GeneratedSource::backing`]).
    Generated(GeneratedBacking),
    /// What the kernel keeps with a file system it makes all the files of
    /// ([`GeneratedSource::kept`]): a file open on a mount of it keeps that
    /// as the mount does, once the mount is gone too.
    Kept { _held: Kept },
}
impl Drop for Token {
    fn drop(&mut self) {
        lock(&self.numbers.ids).remove(&self.id);
        // The mount below the root (numbered 1) is never handed out.
        if self.id >= 21 {
            let hook = lock(&self.numbers.released).clone();
            if let Some(hook) = hook {
                hook(self.id);
            }
        }
    }
}

/// What keeps a mount in use (`EBUSY` for `umount2` without
/// `MNT_DETACH`): an open file on it, or a working directory or a root in
/// it. It keeps a detached mount's file system too. Its mount is behind a
/// trait object, which keeps the auto-trait checks of the files that hold
/// one shallow.
pub struct MountPin(Arc<dyn Pinned>, bool);
/// A mount a [`MountPin`] holds.
trait Pinned: Send + Sync {
    fn token(&self) -> &Token;
}
impl Pinned for Token {
    fn token(&self) -> &Token {
        self
    }
}
impl MountPin {
    /// The unique ID of the mount it pins.
    #[must_use]
    pub fn unique(&self) -> u64 {
        self.0.token().unique
    }
    /// Whether it keeps the mount from becoming read-only
    /// ([`HeldMount::writer`]).
    #[must_use]
    pub fn writes(&self) -> bool {
        self.1
    }
    /// Whether it was unmounted while a working directory or a root was on it,
    /// and is alone since: nothing is above its root.
    #[must_use]
    pub fn unmounted(&self) -> bool {
        self.0.token().unmounted.load(Ordering::SeqCst)
    }
    /// A pin of `token`'s mount.
    fn new(token: &Arc<Token>) -> Self {
        let pin = Self(Arc::clone(token) as Arc<dyn Pinned>, false);
        pin.take();
        pin
    }
    /// Keeps `what` with the detached tree whose root this is a pin of
    /// ([`NamespacedFs::clone_tree`]), until it is attached to a namespace
    /// or its last pin goes.
    pub fn keep_while_detached(&self, what: Arc<dyn std::any::Any + Send + Sync>) {
        *lock(&self.0.token().kept) = Some(what);
    }
    /// The mount it is on.
    #[must_use]
    pub fn mount(&self) -> HeldMount {
        HeldMount(Arc::clone(&self.0))
    }
    /// Leaves this to [`keeping_writer`] where that runs.
    fn keep_writer(self) {
        WROTE.with(|wrote| {
            if let Some(kept) = &mut *wrote.borrow_mut() {
                *kept = Some(self);
            }
        });
    }
    fn take(&self) {
        let token = self.0.token();
        token.pins.fetch_add(1, Ordering::SeqCst);
        if self.1 {
            token.writers.fetch_add(1, Ordering::SeqCst);
            token.state.writers.fetch_add(1, Ordering::SeqCst);
        }
    }
}
impl Clone for MountPin {
    fn clone(&self) -> Self {
        let pin = Self(Arc::clone(&self.0), self.1);
        pin.take();
        pin
    }
}
impl Drop for MountPin {
    fn drop(&mut self) {
        let token = self.0.token();
        token.used();
        if token.pins.fetch_sub(1, Ordering::SeqCst) == 1 {
            let kept = lock(&token.kept).take();
            drop(kept);
            if token.unmounted.load(Ordering::SeqCst) {
                for table in token.numbers.tables() {
                    table.table().let_go(token.id);
                }
            }
        }
        if self.1 {
            token.writers.fetch_sub(1, Ordering::SeqCst);
            token.state.writers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
impl std::fmt::Debug for MountPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MountPin({})", self.0.token().id)
    }
}

#[cfg(test)]
thread_local! {
    /// Run once by this thread's next [`HeldMount::writer`], between its look
    /// at the mount and its count; or by its next open on a read-only mount,
    /// after its look at the file ([`HeldMount::to_make`]).
    static BETWEEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The mount an open found its file on, on its own way there: a lookup after
/// it could find one that was mounted there meanwhile.
pub struct FoundMount {
    /// The mount.
    pub mount: HeldMount,
    /// A pin of it, which tells its unique number: none for one from start-up.
    pub pin: Option<MountPin>,
    /// Its device ([`FileSystem::device`]).
    pub device: u64,
    /// What an open that may make or empty its file holds of the mount since
    /// before it did (`mnt_want_write`), so that no remount read-only comes
    /// between that and the write access of its description.
    pub making: Option<MountPin>,
}

/// The mount a file was opened on, which stays its own once the mount is
/// covered, moved, detached or in another mount namespace. It does not keep
/// the mount in use, as a [`MountPin`] does.
#[derive(Clone)]
pub struct HeldMount(Arc<dyn Pinned>);
impl HeldMount {
    /// The mount's number.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.0.token().id
    }
    /// Its unique ID, which no other mount ever has.
    #[must_use]
    pub fn unique(&self) -> u64 {
        self.0.token().unique
    }
    /// A number that the mounts of one file system have in common, copies in
    /// another namespace too, and no others while this one is held.
    #[must_use]
    pub fn superblock(&self) -> usize {
        Arc::as_ptr(&self.0.token().state).addr()
    }
    /// The mount's flags now ([`mount_flags`]), or those it left its
    /// namespace with, `READONLY` for a read-only superblock too.
    #[must_use]
    pub fn flags(&self) -> u32 {
        let token = self.0.token();
        let mut flags = token.flags.load(Ordering::SeqCst);
        if token.state.read_only.load(Ordering::SeqCst) {
            flags |= mount_flags::READONLY;
        }
        flags
    }
    /// Whether it is read-only now, wherever it is.
    #[must_use]
    pub fn read_only(&self) -> ReadOnly {
        ReadOnly {
            mount: self.flags() & mount_flags::READONLY != 0,
            superblock: self.0.token().state.read_only.load(Ordering::SeqCst),
        }
    }
    /// Its superblock's other flags now ([`CommonFlags::flags`]), wherever
    /// it is.
    #[must_use]
    pub fn common(&self) -> u64 {
        self.0.token().state.common.load(Ordering::SeqCst)
    }
    /// The device of its superblock, for one of a file system the kernel
    /// makes the files of that has a device of its own
    /// ([`GeneratedSuper::device`]), wherever the mount is.
    #[must_use]
    pub fn generated_device(&self) -> Option<u64> {
        GeneratedSuper::of(&self.0.token().state).map(|superblock| superblock.device())
    }
    /// For a mount of files the kernel makes, the kernel's own path of the one
    /// at its root, wherever the mount is.
    #[must_use]
    pub fn kernels_root(&self) -> Option<&[u8]> {
        self.0.token().shows.get().map(Vec::as_slice)
    }
    /// What `statfs` reports of it, wherever it is: the statistics of its
    /// file system, none for one of the lower filesystem or whose files the
    /// kernel alone makes, and its `f_flags`.
    #[must_use]
    pub fn statfs(&self) -> (Option<FsStats>, u64) {
        let token = self.0.token();
        let stats = match &token.holds {
            Holds::Nothing | Holds::Kept { .. } => None,
            Holds::Memory(sb) => sb.stats(sb.fs.statfs(b"/")).ok(),
            Holds::Generated(names) => names.0.statfs(b"/").ok(),
        };
        let common = token.state.common.load(Ordering::SeqCst);
        (stats, statfs_bits(self.flags(), common))
    }
    /// A copy of the mount, as `open_tree(OPEN_TREE_CLONE)` makes of one: a
    /// mount in no namespace, with the flags this one has now and the same
    /// superblock.
    #[must_use]
    pub fn copy(&self) -> Self {
        let token = self.0.token();
        let copy = Token::new(
            Numbers::take(&token.numbers.ids, 21),
            &token.numbers,
            token.holds.clone(),
            Arc::clone(&token.state),
        );
        let flags = token.flags.load(Ordering::SeqCst);
        copy.flags.store(flags, Ordering::SeqCst);
        if let Some(root) = token.shows.get() {
            let _ = copy.shows.set(root.clone());
        }
        Self(copy)
    }
    /// The kernel's own mount of its file system, numbered `id`, which is in no
    /// namespace and has no flags of its own (`kern_mount`): the superblock
    /// alone makes it read-only.
    #[must_use]
    pub fn internal(&self, id: u64) -> Self {
        let token = self.0.token();
        let (holds, state) = (token.holds.clone(), Arc::clone(&token.state));
        // Its unique ID is below all that mounts of a namespace are given.
        let numbers = &token.numbers;
        Self(Token::numbered(id, id, numbers, holds, state))
    }
    /// What an open file on it holds while it lasts.
    #[must_use]
    pub fn pin(&self) -> MountPin {
        let pin = MountPin(Arc::clone(&self.0), false);
        pin.take();
        pin
    }
    /// What a file open for writing on it holds while it lasts
    /// (`mnt_get_write_access`), wherever the mount is: `EROFS` where the
    /// mount or its superblock is read-only.
    pub fn writer(&self) -> Result<MountPin, Errno> {
        let _changing = lock(&self.0.token().state.changing);
        if self.flags() & mount_flags::READONLY != 0 {
            return Err(Errno(30)); // EROFS
        }
        #[cfg(test)]
        if let Some(run) = BETWEEN.with(|between| between.borrow_mut().take()) {
            run();
        }
        let pin = MountPin(Arc::clone(&self.0), true);
        pin.take();
        Ok(pin)
    }
    /// What an open with `flags` that may make or empty a file on the mount
    /// holds of it until its description does, taken before it looks at the
    /// file, and the flags to go on with. On a read-only mount those let it do
    /// neither: one that is `there` is opened, but for a directory (`EISDIR`)
    /// or a regular file to empty (`EROFS`), and none is made (`EROFS`) where
    /// its last name alone is missing (`None`). A walk that fails before that
    /// tells its own error.
    fn to_make(
        &self,
        flags: u32,
        there: impl FnOnce() -> Result<Option<FileStat>, Errno>,
    ) -> Result<(u32, Option<MountPin>), Errno> {
        const O_CREAT: u32 = 0o100;
        const O_EXCL: u32 = 0o200;
        const O_TRUNC: u32 = 0o1000;
        const O_PATH: u32 = 0o10000000;
        if flags & (O_CREAT | O_TRUNC) == 0 || flags & O_PATH != 0 {
            return Ok((flags, None));
        }
        let makes = flags & O_CREAT != 0;
        let error = match self.writer() {
            Ok(held) => return Ok((flags, Some(held))),
            Err(error) => error,
        };
        let found = there()?.ok_or(if makes { error } else { Errno::ENOENT })?;
        if makes && flags & O_EXCL != 0 {
            Err(Errno::EEXIST)
        } else if is_directory(&found) {
            Err(Errno::EISDIR)
        } else if flags & O_TRUNC != 0 && found.mode & 0o170000 == 0o100000 {
            Err(error)
        } else {
            #[cfg(test)]
            if let Some(run) = BETWEEN.with(|between| between.borrow_mut().take()) {
                run();
            }
            Ok((flags & !(O_CREAT | O_TRUNC), None))
        }
    }
}

/// A tmpfs superblock: its files, its device, and what `statfs` and
/// mountinfo report of it. Its device minor is free again once it goes,
/// as `kill_anon_super` frees it.
struct Superblock {
    /// Behind a trait object, which keeps the auto-trait checks of what
    /// holds a table shallow.
    fs: Arc<dyn FileSystem>,
    /// The same files as a [`MemFs`], for [`NamespacedFs::memory_at`],
    /// behind a trait object for the same reason.
    memory: Arc<dyn std::any::Any + Send + Sync>,
    /// Its file system's type: `tmpfs`, or `bpf` for a BPF file system.
    kind: &'static str,
    minor: u64,
    numbers: Arc<Numbers>,
    settings: Mutex<Settings>,
    /// What its files take, held to the settings' size and inodes.
    usage: Arc<crate::Usage>,
    owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
}
/// What a tmpfs superblock was mounted or last remounted with.
#[derive(Clone)]
pub struct Settings {
    /// Its size in 4 KiB blocks and its inodes, 0 for no limit, which
    /// `statfs` reports and its files are held to (`ENOSPC`).
    pub blocks: u64,
    pub inodes: u64,
    /// What mountinfo shows of the superblock after `rw` and the common
    /// options: tmpfs's own (`,size=1024k,inode64`).
    pub super_options: String,
    /// The options as the kernel parsed them, which a remount starts from.
    pub parsed: Arc<dyn std::any::Any + Send + Sync>,
    /// What shows the file system's own options from the status of a
    /// mount's root as it is now, in place of `super_options`, for one whose
    /// `show_options` reads its root inode (`bpf_show_options`).
    pub show: Option<Show>,
}
/// [`Settings::show`].
pub type Show = Arc<dyn Fn(&FileStat) -> String + Send + Sync>;
/// What a remount reconfigures from: a tmpfs superblock's settings and the
/// blocks and inodes its files use, none for the lower file system's.
pub type InUse<'a> = Option<(&'a Settings, u64, u64)>;
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Settings({} {} {:?})",
            self.blocks, self.inodes, self.super_options
        )
    }
}
impl Drop for Superblock {
    fn drop(&mut self) {
        self.numbers.superblock_gone(self.minor);
    }
}
impl Superblock {
    fn device(&self) -> u64 {
        self.minor & 0xff | (self.minor & !0xff) << 12
    }
    /// `stats` of its files, as `statfs` reports them: with the size and the
    /// inodes it has now, and its own type.
    fn stats(&self, stats: Result<FsStats, Errno>) -> Result<FsStats, Errno> {
        let mut stats = stats?;
        let used = stats.blocks - stats.blocks_free;
        let files = stats.files - stats.files_free;
        let settings = lock(&self.settings);
        stats.blocks = settings.blocks;
        stats.blocks_free = settings.blocks.saturating_sub(used);
        stats.blocks_available = stats.blocks_free;
        stats.files = settings.inodes;
        stats.files_free = settings.inodes.saturating_sub(files);
        // A BPF file system's `simple_statfs`, with no size or inodes.
        if self.kind == "bpf" {
            stats.kind = crate::BPF_FS_MAGIC;
        }
        // nullfs's `simple_statfs`.
        if self.kind == "nullfs" {
            stats.kind = crate::NULL_FS_MAGIC;
        }
        Ok(stats)
    }
}
/// `statfs`'s `f_flags` for a mount with `flags` ([`mount_flags`]), whose
/// superblock has the others `common`: `ST_VALID` and theirs.
fn statfs_bits(flags: u32, common: u64) -> u64 {
    use mount_flags::*;
    [
        (READONLY, 0x1),
        (NOSUID, 0x2),
        (NODEV, 0x4),
        (NOEXEC, 0x8),
        (NOATIME, 0x400),
        (NODIRATIME, 0x800),
        (RELATIME, 0x1000),
        (NOSYMFOLLOW, 0x2000),
    ]
    .into_iter()
    .filter(|(flag, _)| flags & flag != 0)
    .fold(0x20 | common & ST_OF_SUPERBLOCK, |out, (_, bit)| out | bit)
}

/// A new tmpfs to mount, as the kernel parsed its options.
pub struct NewTmpfs {
    /// Its files: an empty tree whose root has the mode and owner asked
    /// for.
    pub fs: MemFs,
    pub settings: Settings,
    /// Its superblock is read-only (`ro`, `MS_RDONLY`), and its other
    /// flags (`sync`).
    pub read_only: bool,
    pub common: CommonFlags,
    /// The per-mount flags ([`mount_flags`]).
    pub flags: u32,
    /// What it was mounted from, `none` if nothing.
    pub source: Vec<u8>,
    /// The user namespace that owns the superblock, which the kernel keeps
    /// (`s_user_ns`).
    pub owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// Its file system's type, as mountinfo and `statmount` name it:
    /// `tmpfs`, or `bpf` for a BPF file system, whose files the kernel
    /// makes ([`NamespacedFs::memory_at`]).
    pub kind: &'static str,
}

/// The files of a memory mount a path is in, and the path within them
/// ([`NamespacedFs::memory_at`]).
pub struct MemoryAt {
    pub fs: MemFs,
    pub path: Vec<u8>,
    /// The mount's file system's type ([`NewTmpfs::kind`]).
    pub kind: &'static str,
}

#[derive(Clone)]
enum Backing {
    /// A mount from start-up, the `index`th of the lower filesystem's.
    Boot {
        kind: &'static str,
        device: u64,
    },
    Memory(Arc<Superblock>),
    /// A bind mount of the lower filesystem's files, in the boot mount at
    /// `base`, whose type and device it shows. It shows what that boot
    /// mount holds, with the directories its boot mounts below cover
    /// (`view`, [`FileSystem::uncovered`]), as `clone_mnt` copies one
    /// mount: those that a bind with `MS_REC` takes are its own entries.
    Lower {
        kind: &'static str,
        device: u64,
        base: Vec<u8>,
        view: Arc<OnceLock<Arc<dyn FileSystem>>>,
    },
    /// A bind mount of a file the kernel generates
    /// ([`GeneratedSource`]).
    Generated(Arc<generated::GeneratedFs>),
}

/// What `propagate_mnt` adds to one table ([`NamespacedFs::propagated`]):
/// the copies, and each mount already where a copy goes, with the copy it
/// now goes on (`mnt_change_mountpoint`).
struct Spread {
    table: Arc<MountTable>,
    added: Vec<Entry>,
    tucked: Vec<(u64, u64)>,
}
impl Spread {
    fn apply(self, entries: &mut Vec<Entry>) {
        for (child, root) in self.tucked {
            for e in entries.iter_mut().filter(|e| e.id() == child) {
                e.parent = root;
            }
        }
        entries.extend(self.added);
    }
}
/// What `propagate_umount` takes from one table ([`NamespacedFs::umount_spread`]):
/// the table's mounts before, the ones that go, and each mount that moves
/// down onto the parent of one that goes, with that parent.
#[derive(Clone)]
struct Unmounted {
    table: Arc<MountTable>,
    entries: Arc<Vec<Entry>>,
    gone: BTreeSet<u64>,
    moved: Vec<(u64, u64)>,
}
/// The flags a copy into a less privileged mount namespace may not change
/// (`lock_mnt_tree`): the access-time ones, and each of the others it has.
fn lock_flags(flags: u32, locks: u32) -> u32 {
    use mount_flags::*;
    let mut locks = locks | LOCK_ATIME;
    for (flag, lock) in [
        (READONLY, LOCK_READONLY),
        (NODEV, LOCK_NODEV),
        (NOSUID, LOCK_NOSUID),
        (NOEXEC, LOCK_NOEXEC),
    ] {
        if flags & flag != 0 {
            locks |= lock;
        }
    }
    locks
}

#[derive(Clone)]
struct Entry {
    token: Arc<Token>,
    parent: u64,
    point: Vec<u8>,
    backing: Backing,
    /// Where its root is in its file system (`mnt_root`): `/` for a new
    /// tmpfs, the directory or file a bind mount was made from, a path
    /// from the machine's root for one of the lower filesystem's.
    root: Vec<u8>,
    flags: u32,
    /// The flags it may not change ([`mount_flags`]'s `LOCK_*`).
    locks: u32,
    locked: bool,
    source: Vec<u8>,
    /// Its peer group (`mnt_group_id`), 0 for none: a mount in one is
    /// shared.
    group: u64,
    /// The peer group it is a slave of (its `mnt_master`'s), 0 for none.
    master: u64,
    unbindable: bool,
    /// The mount below the namespace's root that `pivot_root` and a move
    /// of a mount from start-up leave (Linux's rootfs): the lower
    /// filesystem from its root, which no list shows and no walk enters.
    hidden: bool,
    /// One the first namespace had from start-up, or its copy in another,
    /// whose files are opened with no [`FoundMount::pin`] while no other mount is
    /// on their way; still so once [`NamespacedFs::materialize`] makes it
    /// movable.
    start_up: bool,
}
/// The status of a bind mount's root, for once its name is gone: that from
/// when the mount was made, or, where a call of the guest took the name from
/// the file, from then. Shared by the mounts copied from one of the same root.
/// The mount does not keep the file, so nothing else of it is there, and from
/// the first time the name is gone nothing changes this: no file that is there
/// later, by whatever name or number, is taken for the one that was bound.
struct LastSeen {
    stat: Mutex<FileStat>,
    /// Whether nothing was by its name when that was last looked for.
    gone: AtomicBool,
    /// Whether the name was once gone or taken.
    kept: AtomicBool,
}
impl LastSeen {
    fn new(stat: FileStat) -> Arc<Self> {
        Arc::new(Self {
            stat: Mutex::new(less_one_name(stat)),
            gone: AtomicBool::new(false),
            kept: AtomicBool::new(false),
        })
    }
    /// Takes `now`, the status of the file by the root's name, for the root's
    /// own, unless that name was once gone or the host does not tell that it is
    /// the file that was bound.
    fn see(&self, now: FileStat) {
        let mut stat = lock(&self.stat);
        if !self.kept.load(Ordering::SeqCst) && stat.inode != 0 && stat.inode == now.inode {
            *stat = now;
        }
    }
    /// Nothing is by the root's name now.
    fn is_gone(&self) {
        self.gone.store(true, Ordering::SeqCst);
        self.kept.store(true, Ordering::SeqCst);
    }
}
/// What a call is to take a name from, one that bind mounts show or that is
/// among the [`Names`].
struct Losing {
    /// The file's status, once it did.
    stat: FileStat,
    shown: Vec<Arc<LastSeen>>,
    /// Its mount's base and the path in it, where the names have it.
    named: Option<(Vec<u8>, Vec<u8>)>,
}
/// `stat` of a file or directory once one of its names is removed.
fn less_one_name(stat: FileStat) -> FileStat {
    FileStat {
        links: if is_directory(&stat) {
            0
        } else {
            stat.links.saturating_sub(1)
        },
        ..stat
    }
}
impl Entry {
    fn id(&self) -> u64 {
        self.token.id
    }
    fn memory(&self) -> Option<&Arc<Superblock>> {
        match &self.backing {
            Backing::Memory(sb) => Some(sb),
            Backing::Boot { .. } | Backing::Lower { .. } | Backing::Generated(_) => None,
        }
    }
    /// The root of a namespace that is on no other mount, an empty
    /// namespace's nullfs: its own parent, as a detached tree's root is.
    fn on_nothing(&self) -> bool {
        self.parent == self.id() && !detached(&self.point)
    }
    /// Made after start-up, by `mount`: a walk steps into it itself.
    fn runtime(&self) -> bool {
        !matches!(self.backing, Backing::Boot { .. })
    }
    /// Whether it is a mount of a mount namespace's file, which no new
    /// namespace takes a copy of: they could keep each other.
    fn shows_mount_namespace(&self) -> bool {
        self.mount_namespace().is_some()
    }
    /// The mount namespace whose file it shows, by ID.
    fn mount_namespace(&self) -> Option<u64> {
        match &self.backing {
            Backing::Generated(fs) => fs.0.mount_namespace,
            _ => None,
        }
    }
    /// Has its mount know what it shows ([`HeldMount::kernels_root`]).
    fn tell_shown(&self) {
        if let Backing::Generated(fs) = &self.backing {
            let _ = self.token.shows.set(joined(&fs.0.base, &self.root));
        }
    }
    /// The path in its file system of `path`, a path in the mount.
    fn inside(&self, path: &[u8]) -> Vec<u8> {
        joined(&self.root, &relative(&self.point, path))
    }
    /// Whether an open file, a working directory or a root keeps it in use.
    fn pinned(&self) -> bool {
        self.token.pins.load(Ordering::SeqCst) != 0
    }
    /// Whether a file is open for writing on it, which keeps it from becoming
    /// read-only. Asked, and the flags set, with [`SuperState::changing`] held.
    fn has_writers(&self) -> bool {
        self.token.writers.load(Ordering::SeqCst) != 0
    }
    /// Gives it `flags`, which its open files go by at once.
    fn set_flags(&mut self, flags: u32) {
        self.flags = flags;
        self.token.flags.store(flags, Ordering::SeqCst);
    }
    fn read_only(&self) -> ReadOnly {
        let superblock = self.token.state.read_only.load(Ordering::SeqCst);
        ReadOnly {
            mount: superblock || self.flags & mount_flags::READONLY != 0,
            superblock,
        }
    }
    /// A copy of it made by `clone_mnt`, with a new ID, rooted at `root` in
    /// its file system and mounted at `point` on the mount `parent`: a
    /// peer of it, and a slave of its master. With `slave` (`CL_SLAVE`) it
    /// is no peer, but a slave of its peer group if it has one.
    fn cloned(
        &self,
        numbers: &Arc<Numbers>,
        root: Vec<u8>,
        parent: u64,
        point: Vec<u8>,
        slave: bool,
        last: Option<&Arc<LastSeen>>,
    ) -> Self {
        let (group, master) = match (slave, self.group) {
            (true, 0) => (0, self.master),
            (true, group) => (0, group),
            (false, group) => (group, self.master),
        };
        let copy = Self {
            token: Token::new(
                Numbers::take(&numbers.ids, 21),
                numbers,
                self.token.holds.clone(),
                Arc::clone(&self.token.state),
            ),
            parent,
            point,
            backing: match &self.backing {
                Backing::Boot { kind, device } => Backing::Lower {
                    kind,
                    device: *device,
                    base: self.point.clone(),
                    view: Arc::default(),
                },
                other => other.clone(),
            },
            root,
            group,
            master,
            start_up: false,
            ..self.clone()
        };
        if let Some(last) = last {
            let _ = copy.token.last.set(Arc::clone(last));
        }
        copy.tell_shown();
        copy
    }
    /// Whether it shows the same file system as `other`.
    fn same_files(&self, other: &Self) -> bool {
        self.backing.same_files(&other.backing) && self.base() == other.base()
    }
    /// The mount from start-up whose files it shows, by its place: each has
    /// files of its own, also at a path that another one covers.
    fn base(&self) -> Option<&[u8]> {
        match &self.backing {
            Backing::Boot { .. } => Some(&self.point),
            Backing::Lower { base, .. } => Some(base),
            Backing::Memory(_) | Backing::Generated(_) => None,
        }
    }
    /// Whether the file at `path` in it is the one at `at` in `other`.
    fn same_file(&self, path: &[u8], other: &Self, at: &[u8]) -> bool {
        self.same_files(other) && self.inside(path) == other.inside(at)
    }
}
impl Backing {
    /// Whether it is the same file system as `other`, or both are of the
    /// lower file system, whose mounts from start-up [`Entry::base`] tells
    /// apart.
    fn same_files(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Memory(a), Self::Memory(b)) => Arc::ptr_eq(a, b),
            (Self::Generated(a), Self::Generated(b)) => {
                a.0.kind == b.0.kind && a.0.device == b.0.device
            }
            (Self::Memory(_) | Self::Generated(_), _)
            | (_, Self::Memory(_) | Self::Generated(_)) => false,
            _ => true,
        }
    }
}
/// A directory (or file) on the way up from a file ([`NamespacedFs::above`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Level {
    /// Its device and inode, as its file system has them.
    pub found: Option<(u64, u64)>,
    /// For one the kernel makes, its own path for it and its device.
    pub kernels: Option<(Vec<u8>, u64)>,
}
/// Where a file is in its file system ([`NamespacedFs::place_of`]), which
/// another table may show at other paths
/// ([`NamespacedFs::paths_showing`]).
#[derive(Clone)]
pub struct Place {
    backing: Backing,
    /// The mount from start-up whose files it is among ([`Entry::base`]).
    base: Option<Vec<u8>>,
    path: Vec<u8>,
}
impl Place {
    /// `path` in the file system of the mount `e`.
    fn on(e: &Entry, path: Vec<u8>) -> Self {
        Place {
            backing: e.backing.clone(),
            base: e.base().map(<[u8]>::to_vec),
            path,
        }
    }
    /// Whether both are in one file system.
    fn same_files(&self, other: &Self) -> bool {
        self.backing.same_files(&other.backing) && self.base == other.base
    }
    /// Whether it is the same file as `other`, by where each is.
    #[must_use]
    pub fn is(&self, other: &Self) -> bool {
        self.same_files(other) && self.path == other.path
    }
    /// Where it is once a rename moved `old` to `new` (places on one file
    /// system), if it is `old` or below it: what Linux's `d_move` does to
    /// the dentries there.
    #[must_use]
    pub fn renamed(&self, old: &Place, new: &Place) -> Option<Place> {
        (self.same_files(old) && within(&self.path, &old.path)).then(|| Place {
            backing: new.backing.clone(),
            base: new.base.clone(),
            path: joined(&new.path, &relative(&old.path, &self.path)),
        })
    }
    /// Its path from the root of its file system.
    #[must_use]
    pub fn path(&self) -> &[u8] {
        &self.path
    }
    /// How many names it is below `root`, if it is `root` or below it.
    #[must_use]
    pub fn depth_below(&self, root: &Place) -> Option<usize> {
        let rest = self.rest_from(root)?;
        Some(rest.split(|&b| b == b'/').filter(|n| !n.is_empty()).count())
    }
    /// The path of the directory `up` names above it.
    fn climbed(&self, up: usize) -> &[u8] {
        let mut path = &self.path[..];
        for _ in 0..up {
            let end = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
            path = &path[..end];
        }
        if path.is_empty() { b"/" } else { path }
    }
    /// Whether what is `up` names above it is `other`.
    #[must_use]
    pub fn is_below(&self, up: usize, other: &Self) -> bool {
        self.climbed(up) == other.path && self.same_files(other)
    }
    /// [`Self::renamed`], where the last `up` names are gone, so that a rename of
    /// one there now moves only what another file has.
    #[must_use]
    pub fn renamed_above(&self, up: usize, old: &Place, new: &Place) -> Option<Place> {
        within(self.climbed(up), &old.path).then(|| self.renamed(old, new))?
    }
    /// The path from `root` to it, `/` for `root` itself, if it is `root`
    /// or below it.
    #[must_use]
    pub fn rest_from(&self, root: &Place) -> Option<Vec<u8>> {
        (self.same_files(root) && within(&self.path, &root.path))
            .then(|| relative(&root.path, &self.path))
    }
    /// The place `rest` (a path from it, or `/` for itself) is at below it.
    #[must_use]
    pub fn below(&self, rest: &[u8]) -> Place {
        Place {
            backing: self.backing.clone(),
            base: self.base.clone(),
            path: joined(&self.path, rest),
        }
    }
}
impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place")
            .field("path", &String::from_utf8_lossy(&self.path))
            .finish_non_exhaustive()
    }
}
impl PartialEq for Place {
    fn eq(&self, other: &Self) -> bool {
        self.is(other)
    }
}
impl Eq for Place {}

/// What a mount shows of a place a rename moves a file to
/// ([`NamespacedFs::paths_showing`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    /// The path at which it shows it.
    At(Vec<u8>),
    /// None: the place is not under the mount's root, out of which Linux's
    /// `d_move` moves the dentry, and `d_path` names it `/` until a rename
    /// brings it back.
    Out(Escape),
}

/// A mount that shows a place ([`NamespacedFs::showings`]).
#[derive(Clone, Debug)]
pub struct Showing {
    /// The path at which it shows it, where a mount on top may show
    /// another file.
    pub path: Vec<u8>,
    /// What it shows of the place a rename moves that to.
    pub shown: Shown,
    /// Which mounts go along.
    pub mounts: Along,
}
/// The mount that shows a place, and those on that place or below it, which
/// a rename of the place takes along.
#[derive(Clone, Debug)]
pub struct Along {
    mount: u64,
    start_up: bool,
    on_it: Vec<u64>,
}
impl Along {
    /// Whether the mount that shows the place is the one of unique ID `on`,
    /// or one from start-up for none, as [`FileSystem::mount_pin`] gives
    /// none there.
    #[must_use]
    pub fn shown_on(&self, on: Option<u64>) -> bool {
        on.map_or(self.start_up, |on| on == self.mount)
    }
    /// [`Self::shown_on`], or whether `on` is one of those that go along.
    #[must_use]
    pub fn takes(&self, on: Option<u64>) -> bool {
        self.shown_on(on) || on.is_some_and(|on| self.on_it.contains(&on))
    }
}

/// A file a rename moved out of the root of the mount that showed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Escape {
    /// Where the mount is.
    pub point: Vec<u8>,
    /// Where another mount of the table shows the mount's root, if one does.
    pub root: Option<Vec<u8>>,
    /// Where another mount shows the file, if one does: the one that shows
    /// the mount's root, if that one shows it too.
    pub at: Option<Vec<u8>>,
    /// Where the mount's root is in its file system, which a rename moves
    /// as it moves any directory, and under which the file is at the
    /// mount again whether or not another mount shows it.
    pub mount_root: Place,
}

/// Where `statmount` and `listmount` look from ([`NamespacedFs::reaches`]):
/// a path, as a process's root, or the root of the mount with that unique
/// ID.
#[derive(Clone, Copy, Debug)]
pub enum Reach<'a> {
    Path(&'a [u8]),
    Mount(u64),
}

/// What a mount did to the namespace it is in, as Linux's `mnt_notify`
/// tells fanotify of it: it came in (`FS_MNT_ATTACH`), went out
/// (`FS_MNT_DETACH`), or was moved within it (`FS_MNT_MOVE`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MountChange {
    Attach,
    Detach,
    Move,
}

/// What a table tells of the mounts a change took into its namespace, out
/// of it or within it, after the change: each by its unique ID
/// (`mnt_id_unique`), in the order Linux queues them on `notify_list`
/// (`mnt_notify_add`). A new mount, a bind and a copy a propagation makes
/// come in, each mount before those on it; an unmount, a propagated one
/// too, takes each out, after the mounts it slides down onto their parent
/// (`reparent`) move; `move_mount` moves the root of the tree it moves, or
/// takes in each mount of a detached tree; `pivot_root` moves the old root,
/// then the new one. A detached tree is in no namespace and tells nothing,
/// and a copy of a namespace tells nothing of its first mounts. A table
/// that goes (`put_mnt_ns`) takes out every mount, from the one below its
/// root (`umount_tree(ns->root)`), and the second argument then says the
/// namespace has ended. A hook point for fanotify's mount events.
pub type MountHook = Arc<dyn Fn(&[(u64, MountChange)], bool) + Send + Sync>;

/// What a table tells once its mount namespace has ended
/// ([`MountTable::end`]), its mounts then detached: the table itself,
/// whose entries still say where each mount was. A hook point for the
/// names of the files open through them, which Linux's `d_path` then gives
/// from the root of the mount each is in.
pub type EndHook = Arc<dyn Fn(&MountTable) + Send + Sync>;

/// What a machine's tables tell of a mount once it is freed, as Linux's
/// last `mntput` does (`cleanup_mnt`, `fsnotify_vfsmount_delete`): its ID,
/// free again, once no table and nothing open holds the mount, whichever
/// way it went (an unmount, a detached tree, a namespace that ended). A
/// hook point for fanotify's marks on mounts, which are kept by mount ID.
/// It may run while a table is being changed, so it must not use one.
pub type ReleaseHook = Arc<dyn Fn(u64) + Send + Sync>;

/// What a machine's tables tell of a tmpfs superblock or a
/// [`GeneratedSuper`] as it goes, as
/// Linux's `generic_shutdown_super` calls `fsnotify_sb_delete`: its
/// device, once its last mount is freed ([`ReleaseHook`]) and nothing else
/// keeps it ([`SuperHeld`]), before the device is free for another. A hook point for inotify's `IN_UNMOUNT`. It
/// may run while a table is being changed, so it must not use one.
pub type SuperblockHook = Arc<dyn Fn(u64) + Send + Sync>;

/// What a machine's tables tell once the mounts of one changed
/// ([`MountTable::changes`]), after the change. A hook point for waking
/// those who poll a list of mounts.
pub type ListHook = Arc<dyn Fn() + Send + Sync>;

/// Mounts by ID, each with a new path (a mount point or a root).
type MountPaths = Vec<(u64, Vec<u8>)>;

/// Which mounts [`NamespacedFs::copies`] takes along.
#[derive(Clone, Copy, Default)]
struct Copied {
    /// Those below the source too.
    recurse: bool,
    /// For another user namespace: slaves, the unbindable ones too.
    foreign: bool,
    /// None of a mount namespace's file ([`Entry::shows_mount_namespace`]).
    drops: bool,
}
/// One mount namespace's mounts.
pub struct MountTable {
    entries: RwLock<Arc<Vec<Entry>>>,
    /// Whether every mount is a boot one, so calls go straight through.
    boot_only: AtomicBool,
    /// Whether a mount is a bind mount of a file the kernel generates, so
    /// the kernel asks where its paths lead ([`NamespacedFs::generated`]).
    generated: AtomicBool,
    /// Whether a mount of files the kernel generates is `nosymfollow`, so
    /// the kernel checks the links it follows
    /// ([`NamespacedFs::generated_nosymfollow`]).
    generated_nosymfollow: AtomicBool,
    /// Whether every mount but the boot ones is at `/proc`, `/dev` or `/sys`
    /// or below them, as from start-up (the kernel's `/proc`, `/dev` and
    /// `/sys` and the tmpfs on `/dev/shm`), so a call on a path elsewhere
    /// still goes straight through
    /// ([`NamespacedFs::fast_for`]).
    devices_only: AtomicBool,
    /// Where the lower filesystem has its mounts, which it shows itself.
    lower_points: Arc<Vec<Vec<u8>>>,
    /// What is told of mounts that come in, go or move ([`MountHook`]).
    mount_hook: Mutex<Option<MountHook>>,
    /// What is told once the namespace has ended ([`EndHook`]).
    end_hook: Mutex<Option<EndHook>>,
    /// How often its mounts changed ([`MountTable::changes`]).
    changes: std::sync::atomic::AtomicU64,
    /// Whether the namespace has ended ([`MountTable::end`]).
    ended: AtomicBool,
    /// Whether a rename ever took what one of its mounts is on out of what
    /// shows it ([`MountTable::strayed`]). It stays set.
    strayed: AtomicBool,
    /// The unique IDs of its mounts by those of the mounts they were copied
    /// from ([`MountTable::copy_of`]).
    copies: BTreeMap<u64, u64>,
    /// The unique ID of the mount below its root (Linux's rootfs), and the
    /// namespace's ID (`ns_id`).
    below: u64,
    namespace: u64,
    /// The user namespace that owns the mount namespace, set by the kernel
    /// (`mnt_ns->user_ns`); none for the first.
    owner: Mutex<Option<Arc<dyn std::any::Any + Send + Sync>>>,
    numbers: Arc<Numbers>,
}
impl std::fmt::Debug for MountTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<u64> = self.snapshot().iter().map(Entry::id).collect();
        write!(f, "MountTable{ids:?}")
    }
}
impl MountTable {
    /// The first namespace's table: the mounts of `lower`, with the IDs,
    /// parents and devices it gives them.
    pub fn new(lower: &dyn FileSystem) -> Arc<Self> {
        let numbers = Arc::new(Numbers::default());
        let below = numbers.unique();
        let namespace = FIRST_NAMESPACE_ID;
        let mounts = lower.mounts();
        let entries = mounts
            .iter()
            .map(|m| {
                lock(&numbers.ids).insert(m.id);
                lock(&numbers.minors)
                    .insert(u64::from(paludarium_types::device_numbers(m.device).1));
                Entry {
                    token: Token::new(m.id, &numbers, Holds::Nothing, numbers.boot_state(m.device)),
                    parent: m.parent,
                    point: m.path.clone(),
                    backing: Backing::Boot {
                        kind: m.kind,
                        device: m.device,
                    },
                    root: m.path.clone(),
                    flags: mount_flags::RELATIME,
                    locks: 0,
                    locked: false,
                    source: m.source.clone(),
                    group: 0,
                    master: 0,
                    unbindable: false,
                    hidden: false,
                    start_up: true,
                }
            })
            .collect();
        Self::registered(Self {
            entries: RwLock::new(Arc::new(entries)),
            boot_only: AtomicBool::new(true),
            generated: AtomicBool::new(false),
            generated_nosymfollow: AtomicBool::new(false),
            devices_only: AtomicBool::new(false),
            lower_points: Arc::new(mounts.iter().map(|m| m.path.clone()).collect()),
            mount_hook: Mutex::default(),
            end_hook: Mutex::default(),
            changes: Default::default(),
            ended: AtomicBool::new(false),
            strayed: AtomicBool::new(false),
            copies: BTreeMap::new(),
            below,
            namespace,
            owner: Mutex::default(),
            numbers,
        })
    }
    /// The ID of the mount at the namespace's root: the first one listed
    /// after the hidden ones below it.
    #[must_use]
    pub fn root_mount(&self) -> Option<u64> {
        let entries = self.snapshot();
        entries.iter().find(|e| !e.hidden).map(Entry::id)
    }
    /// `table`, which the changes of a peer group now reach.
    fn registered(table: Self) -> Arc<Self> {
        let table = Arc::new(table);
        Self::flags_kept(&table.snapshot());
        let listed: Arc<dyn Listed> = Arc::clone(&table) as Arc<dyn Listed>;
        lock(&table.numbers.tables).push(Arc::downgrade(&listed));
        table
    }
    /// A new namespace's copy of this one (`copy_mnt_ns`): every mount
    /// again, with a new ID, on the same file systems, unbindable ones too,
    /// each a peer of the one it copies and a slave of its master. With
    /// `locked` (the new namespace has another user namespace) each copy
    /// is locked, as `lock_mnt_tree` locks all but the copy's root (here
    /// the root is locked too, standing for Linux's `/`, which sits on its
    /// rootfs), its flags are locked, and it is a slave of the one it
    /// copies instead of a peer (`CL_SLAVE`).
    #[must_use]
    pub fn copy(&self, locked: bool) -> Arc<Self> {
        let snapshot = self.snapshot();
        // In the order `copy_tree` takes them from the namespace's root
        // (rootfs, then each mount before those on it), which their unique
        // IDs and their order in the list follow; a detached tree stays
        // with the table it was made from.
        let below = self.numbers.unique();
        let namespace = next_namespace_id();
        let root = snapshot[NamespacedFs::root_index(&snapshot)].id();
        let mut order: Vec<u64> = snapshot
            .iter()
            .filter(|e| e.hidden)
            .map(Entry::id)
            .collect();
        order.extend(NamespacedFs::tree(&snapshot, root, true));
        // A mount of a mount namespace's file stays behind, with those on it.
        for e in snapshot.iter().filter(|e| e.shows_mount_namespace()) {
            let left = NamespacedFs::tree(&snapshot, e.id(), true);
            order.retain(|id| !left.contains(id));
        }
        let old: Vec<&Entry> = order
            .iter()
            .filter_map(|id| snapshot.iter().find(|e| e.id() == *id))
            .filter(|e| !detached(&e.point))
            .collect();
        // Each copy's ID first, as a parent may come after a mount on it
        // once a `pivot_root` moved them; the mount below the root keeps
        // the number it is shown by.
        let ids: BTreeMap<u64, u64> = old
            .iter()
            .map(|e| {
                let id = if e.hidden {
                    e.id()
                } else {
                    Numbers::take(&self.numbers.ids, 21)
                };
                (e.id(), id)
            })
            .collect();
        let mut entries = Vec::with_capacity(old.len());
        let mut copies = BTreeMap::new();
        for e in &old {
            let id = ids[&e.id()];
            let (group, master) = match (locked, e.group) {
                (true, 0) => (0, e.master),
                (true, group) => (0, group),
                (false, group) => (group, e.master),
            };
            let locks = if locked {
                lock_flags(e.flags, e.locks)
            } else {
                e.locks
            };
            entries.push(Entry {
                token: Token::numbered(
                    id,
                    if e.hidden {
                        below
                    } else {
                        self.numbers.unique()
                    },
                    &self.numbers,
                    e.token.holds.clone(),
                    Arc::clone(&e.token.state),
                ),
                parent: ids.get(&e.parent).copied().unwrap_or(e.parent),
                locked: e.locked || locked,
                locks,
                group,
                master,
                ..(*e).clone()
            });
            if let (Some(copy), Some(last)) = (entries.last(), e.token.last.get()) {
                let _ = copy.token.last.set(Arc::clone(last));
            }
            entries.last().inspect(|copy| copy.tell_shown());
            copies.extend(
                entries
                    .last()
                    .map(|copy| (e.token.unique, copy.token.unique)),
            );
        }
        Self::registered(Self {
            entries: RwLock::new(Arc::new(entries)),
            boot_only: AtomicBool::new(self.boot_only.load(Ordering::SeqCst)),
            generated: AtomicBool::new(self.generated.load(Ordering::SeqCst)),
            generated_nosymfollow: AtomicBool::new(
                self.generated_nosymfollow.load(Ordering::SeqCst),
            ),
            devices_only: AtomicBool::new(self.devices_only.load(Ordering::SeqCst)),
            lower_points: Arc::clone(&self.lower_points),
            mount_hook: Mutex::default(),
            end_hook: Mutex::default(),
            changes: Default::default(),
            ended: AtomicBool::new(false),
            strayed: AtomicBool::new(self.strayed()),
            copies,
            below,
            namespace,
            owner: Mutex::default(),
            numbers: Arc::clone(&self.numbers),
        })
    }
    /// A pin of this namespace's copy of the mount whose unique ID is
    /// `unique` in the namespace it was copied from ([`Self::copy`]).
    #[must_use]
    pub fn copy_of(&self, unique: u64) -> Option<MountPin> {
        let copy = *self.copies.get(&unique)?;
        let entries = self.snapshot();
        let e = entries.iter().find(|e| e.token.unique == copy)?;
        Some(MountPin::new(&e.token))
    }
    /// A new empty namespace's table (`copy_mnt_ns` with
    /// `CLONE_EMPTY_MNTNS`): one mount, its root, of a nullfs, an empty
    /// directory that nothing changes (`EPERM`) and whose reads leave no
    /// access time. It is the copy of what Linux keeps below each
    /// namespace's root, made with the mount's flags; with `locked` (the new
    /// namespace has another user namespace) it is locked, as the root
    /// here is.
    #[must_use]
    pub fn emptied(&self, locked: bool) -> Arc<Self> {
        let numbers = &self.numbers;
        let sb = nullfs(numbers);
        let id = Numbers::take(&numbers.ids, 21);
        let root = Entry {
            token: Token::new(
                id,
                numbers,
                Holds::Memory(Arc::clone(&sb)),
                Arc::new(SuperState::default()),
            ),
            parent: id,
            point: b"/".to_vec(),
            backing: Backing::Memory(sb),
            root: b"/".to_vec(),
            flags: 0,
            locks: if locked { lock_flags(0, 0) } else { 0 },
            locked,
            source: b"nullfs".to_vec(),
            group: 0,
            master: 0,
            unbindable: false,
            hidden: false,
            start_up: false,
        };
        Self::registered(Self {
            entries: RwLock::new(Arc::new(vec![root])),
            boot_only: AtomicBool::new(false),
            generated: AtomicBool::new(false),
            generated_nosymfollow: AtomicBool::new(false),
            devices_only: AtomicBool::new(false),
            lower_points: Arc::clone(&self.lower_points),
            mount_hook: Mutex::default(),
            end_hook: Mutex::default(),
            changes: Default::default(),
            ended: AtomicBool::new(false),
            strayed: AtomicBool::new(false),
            copies: BTreeMap::new(),
            below: numbers.unique(),
            namespace: next_namespace_id(),
            owner: Mutex::default(),
            numbers: Arc::clone(numbers),
        })
    }
    /// The mount namespace's ID (`ns_id`): [`FIRST_NAMESPACE_ID`] for the
    /// first, then each copy's in turn.
    #[must_use]
    pub fn namespace_id(&self) -> u64 {
        self.namespace
    }
    /// The table of the namespace numbered `id`, of those made from the
    /// same first table that are still there (`lookup_mnt_ns`).
    #[must_use]
    pub fn by_namespace_id(&self, id: u64) -> Option<Arc<MountTable>> {
        self.numbers
            .tables()
            .into_iter()
            .find(|t| t.table().namespace == id)
            .map(Listed::shared)
    }
    /// Keeps `owner`, the user namespace that owns the mount namespace.
    pub fn set_owner(&self, owner: Arc<dyn std::any::Any + Send + Sync>) {
        *lock(&self.owner) = Some(owner);
    }
    /// The user namespace that owns it, if one was set.
    #[must_use]
    pub fn owner(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        lock(&self.owner).clone()
    }
    /// Tells `hook` of each mount freed from now on, in this table or any
    /// made from it ([`ReleaseHook`]), in place of any hook before.
    pub fn set_release_hook(&self, hook: Option<ReleaseHook>) {
        *lock(&self.numbers.released) = hook;
    }
    /// Tells `hook` of each tmpfs superblock that goes from now on, in this
    /// table or any made from it ([`SuperblockHook`]), in place of any hook
    /// before.
    pub fn set_superblock_hook(&self, hook: Option<SuperblockHook>) {
        *lock(&self.numbers.superblocks) = hook;
    }
    /// Tells `hook` of each change of a list of mounts from now on
    /// ([`ListHook`]), in this table or any made from it, in place of any
    /// hook before.
    pub fn set_list_hook(&self, hook: Option<ListHook>) {
        *lock(&self.numbers.listed) = hook;
    }
    /// How often the mounts of this namespace changed, as a poll of its
    /// `mounts` and `mountinfo` tells: a mount came in, went or moved, or
    /// was given its flags or propagation, the ones it had too. A rename
    /// that moves a mount point is no change, nor is one of a superblock's
    /// options alone, or of a detached tree.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }
    /// Whether a rename ever took a directory that a mount of this namespace is
    /// on or below out of what shows it: by a name that is not below the root
    /// of the mount the directory is seen through. That mount is on its
    /// directory still, where no path of the namespace leads and its point no
    /// longer tells. The namespaces copied from this one since have the mark
    /// too. Every other change leaves each point telling where its mount is.
    ///
    /// Set by a rename ([`NamespacedFs::renamed`]) alone, and carried by a copy
    /// of the namespace ([`Self::copy`], [`NamespacedFs::new_namespace`]).
    #[must_use]
    pub fn strayed(&self) -> bool {
        self.strayed.load(Ordering::Acquire)
    }
    /// Counts a change of its mounts, once it is made, and tells of it.
    fn changed(&self) {
        self.changes.fetch_add(1, Ordering::SeqCst);
        let hook = lock(&self.numbers.listed).clone();
        if let Some(hook) = hook {
            hook();
        }
    }
    /// Tells `hook` of the mounts that come into this namespace, go or
    /// move from now on ([`MountHook`]), in place of any hook before.
    pub fn set_mount_hook(&self, hook: Option<MountHook>) {
        *lock(&self.mount_hook) = hook;
    }
    /// Tells `hook` once this namespace ends ([`EndHook`]), in place of any
    /// hook before.
    pub fn set_end_hook(&self, hook: Option<EndHook>) {
        *lock(&self.end_hook) = hook;
    }
    /// The namespace has ended (`put_mnt_ns`, once no task is in it and
    /// nothing else holds it): `umount_tree(ns->root, 0)` takes out every
    /// mount, from the one below its root, each private first
    /// (`bulk_make_private`), and the mount hook hears each go. Then the
    /// end hook is told. Once only; a table let go of without it ends as it
    /// goes. Its entries stay, for the files still open through them.
    pub fn end(&self) {
        if self.ended.swap(true, Ordering::SeqCst) {
            return;
        }
        let entries = self.snapshot();
        let hook = lock(&self.mount_hook).take();
        if let Some(hook) = hook
            && !entries.is_empty()
        {
            let mut changes = Vec::new();
            let top = match entries.iter().find(|e| e.hidden) {
                Some(below) => below.id(),
                None => {
                    changes.push((self.below, MountChange::Detach));
                    entries[NamespacedFs::root_index(&entries)].id()
                }
            };
            changes.extend(
                NamespacedFs::tree(&entries, top, true)
                    .into_iter()
                    .filter_map(|id| NamespacedFs::by_id(&entries, id))
                    .filter(|e| !detached(&e.point))
                    .map(|e| (e.token.unique, MountChange::Detach)),
            );
            hook(&changes, true);
        }
        // Private first, so that no other table's group counts these.
        let _ = self.update(|entries| {
            for e in entries.iter_mut() {
                e.group = 0;
                e.master = 0;
            }
            Ok(())
        });
        for e in entries.iter() {
            self.numbers.left(e.group, e.master);
        }
        let hook = lock(&self.end_hook).take();
        if let Some(hook) = hook {
            hook(self);
        }
    }
    /// Whether the namespace has ended ([`Self::end`]).
    pub fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }
    /// Where the file at the resolved `path` is in its file system, as the
    /// mount with the unique ID `on` shows it, also below what covers it, and
    /// with no walk: none where this namespace has no such mount there.
    #[must_use]
    pub fn place_on(&self, on: u64, path: &[u8]) -> Option<Place> {
        let entries = self.snapshot();
        let mount = entries.iter().find(|e| e.token.unique == on)?;
        within(path, &mount.point).then(|| Place::on(mount, mount.inside(path)))
    }
    /// Where the mount whose root a file at `path` is named from is, once
    /// the namespace has ended: the mount `path` is in, locked or not, as
    /// the kernel the comparisons run on detaches each. None where that is
    /// the namespace's root, whose names are those they were.
    #[must_use]
    pub fn detached_point(&self, path: &[u8]) -> Option<Vec<u8>> {
        let entries = self.snapshot();
        let root = entries.get(NamespacedFs::root_index(&entries))?.id();
        let at = entries
            .iter()
            .filter(|e| !e.hidden && !detached(&e.point) && within(path, &e.point))
            .max_by_key(|e| e.point.len())?;
        (at.id() != root && at.point != b"/").then(|| at.point.clone())
    }
    /// Counts `changes` as one ([`Self::changes`]) and tells the hook of
    /// them, if there are any.
    fn tell(&self, changes: &[(u64, MountChange)]) {
        if changes.is_empty() {
            return;
        }
        self.changed();
        let hook = lock(&self.mount_hook).clone();
        if let Some(hook) = hook {
            hook(changes, false);
        }
    }
    /// Notes what the mounts `entries` say of the calls on the table: which
    /// of them go straight through ([`NamespacedFs::fast_for`]), and what
    /// the kernel asks of the files it generates. Each change of the table
    /// does ([`Self::update`]).
    ///
    /// A table does not start with what its own mounts say. The first has
    /// `devices_only` unset though it holds boot mounts alone, and a copy
    /// takes what the table it copies has noted ([`Self::copy`]), also of
    /// the mounts it leaves behind: a path into a detached tree left behind
    /// is walked here, where the lower filesystem would answer otherwise.
    /// Both are so until the table's first change.
    fn shortcuts_kept(&self, entries: &[Entry]) {
        // The lower filesystem follows every link, so a mount that follows
        // none has each call walk here.
        let follows = entries
            .iter()
            .all(|e| e.flags & mount_flags::NOSYMFOLLOW == 0);
        self.boot_only.store(
            follows && entries.iter().all(|e| !e.runtime()),
            Ordering::SeqCst,
        );
        // The kernel's own `/dev` where it is shows each file at its own
        // path, so the kernel need not ask; a proc file system on `/proc`
        // does not, as its files are its own.
        self.generated.store(
            entries.iter().any(|e| match &e.backing {
                Backing::Generated(fs) => fs.0.machine_path(b"/") != e.point || fs.0.instance != 0,
                _ => false,
            }),
            Ordering::SeqCst,
        );
        self.generated_nosymfollow.store(
            entries.iter().any(|e| {
                matches!(e.backing, Backing::Generated(_))
                    && e.flags & mount_flags::NOSYMFOLLOW != 0
            }),
            Ordering::SeqCst,
        );
        self.devices_only.store(
            follows
                && entries
                    .iter()
                    .filter(|e| e.runtime())
                    .all(|e| !e.hidden && generated_place(&e.point) && e.point != b"/"),
            Ordering::SeqCst,
        );
    }
    /// Gives each mount's identity the flags the mount has ([`HeldMount`]).
    fn flags_kept(entries: &[Entry]) {
        for e in entries {
            e.token.flags.store(e.flags, Ordering::SeqCst);
        }
    }
    fn snapshot(&self) -> Arc<Vec<Entry>> {
        Arc::clone(&self.entries.read().unwrap_or_else(PoisonError::into_inner))
    }
    fn update<T>(&self, f: impl FnOnce(&mut Vec<Entry>) -> Result<T, Errno>) -> Result<T, Errno> {
        let mut guard = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        let mut entries = (**guard).clone();
        let out = f(&mut entries)?;
        self.shortcuts_kept(&entries);
        Self::flags_kept(&entries);
        *guard = Arc::new(entries);
        self.numbers.spellings.changed();
        Ok(out)
    }
    /// The unmounted mount `id` goes, if it is here and nothing keeps it in use any
    /// more (`mntput_no_expire`'s `cleanup_mnt`), and so may its file system.
    fn let_go(&self, id: u64) {
        // What goes is dropped with the table unlocked.
        let before = self.snapshot();
        let gone =
            |e: &Entry| e.id() == id && e.token.unmounted.load(Ordering::SeqCst) && !e.pinned();
        if before.iter().any(gone) {
            let _ = self.update(|entries| {
                entries.retain(|e| !gone(e));
                Ok(())
            });
        }
    }
    /// A peer group's number, the lowest free one (`mnt_alloc_group_id`).
    fn new_group(&self) -> u64 {
        Numbers::take(&self.numbers.groups, 1)
    }
    /// The boot mount holding `path`: the longest mount point.
    fn boot_index(&self, entries: &[Entry], path: &[u8]) -> usize {
        entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.runtime() && within(path, &e.point))
            .max_by_key(|(_, e)| e.point.len())
            .map_or(0, |(i, _)| i)
    }
}

impl Drop for MountTable {
    /// A table let go of before its namespace ended ends now
    /// ([`Self::end`]).
    fn drop(&mut self) {
        self.end();
    }
}

/// Whether `path` is `point` or below it.
pub(crate) fn within(path: &[u8], point: &[u8]) -> bool {
    point == b"/"
        || path == point
        || path.starts_with(point) && path.get(point.len()) == Some(&b'/')
}
/// `path` from the root of the mount at `point`.
fn relative(point: &[u8], path: &[u8]) -> Vec<u8> {
    if path == point {
        b"/".to_vec()
    } else if point == b"/" {
        path.to_vec()
    } else {
        path[point.len()..].to_vec()
    }
}
/// `rest`, a path from a directory, from where the directory is, `at`.
fn joined(at: &[u8], rest: &[u8]) -> Vec<u8> {
    if rest == b"/" {
        at.to_vec()
    } else if at == b"/" {
        rest.to_vec()
    } else {
        [at, rest].concat()
    }
}
/// A new nullfs: an empty directory that nothing changes (`EPERM`) and
/// whose reads leave no access time.
fn nullfs(numbers: &Arc<Numbers>) -> Arc<Superblock> {
    let fs = MemFs::new();
    let _ = fs.set_mode(b"/", 0o555);
    // `S_IMMUTABLE | S_NOATIME`, as `FS_IMMUTABLE_FL` and `FS_NOATIME_FL`.
    let _ = fs.with_attributes(b"/", true, &mut |flags| *flags |= 0x10 | 0x80);
    let usage = fs.usage();
    Arc::new(Superblock {
        memory: Arc::new(fs.shared()),
        kind: "nullfs",
        fs: Arc::new(fs),
        minor: Numbers::take(&numbers.minors, 1),
        numbers: Arc::clone(numbers),
        usage,
        settings: Mutex::new(Settings {
            blocks: 0,
            inodes: 0,
            super_options: String::new(),
            parsed: Arc::new(()),
            show: None,
        }),
        owner: None,
    })
}
/// Where the mount `id` is once it is a detached tree of its own.
fn alone(id: u64) -> Vec<u8> {
    [&b"/\0"[..], id.to_string().as_bytes()].concat()
}
/// Whether `point` is in a detached tree ([`NamespacedFs::clone_tree`]),
/// whose names start with a 0 that no path a program gives can hold.
pub(crate) fn detached(point: &[u8]) -> bool {
    point.starts_with(b"/\0")
}
/// Whether `stat` is a directory's.
fn is_directory(stat: &FileStat) -> bool {
    stat.mode & S_IFMT == S_IFDIR
}
/// `name` in the directory `dir`.
fn child_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = dir.to_vec();
    if out.last() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}
fn parent_path(path: &[u8]) -> Vec<u8> {
    let at = path.iter().rposition(|b| *b == b'/').unwrap_or(0);
    path[..at.max(1)].to_vec()
}
/// The file at `path`, where a walk ended to make one, by a new look with
/// `stat`: `None` where the name alone is missing. What is wrong with its
/// directory by now is an error, as any other the lookup of the name tells.
fn looked_up_new(
    path: &[u8],
    stat: impl Fn(&[u8], bool) -> Result<FileStat, Errno>,
) -> Result<Option<FileStat>, Errno> {
    match stat(path, false) {
        Err(Errno::ENOENT) => stat(&parent_path(path), true).map(|_| None),
        found => found.map(Some),
    }
}
/// What a call tells that makes the name `path` where the mount refuses it with
/// `error`: what the lookup of the name does comes first, `EEXIST` for one that
/// is taken. `stat` looks at a path, and follows a last link if told to.
fn refused_new(
    error: Errno,
    path: &[u8],
    stat: impl Fn(&[u8], bool) -> Result<FileStat, Errno>,
) -> Errno {
    match looked_up_new(path, stat) {
        Ok(None) => error,
        Ok(Some(_)) => Errno::EEXIST,
        Err(told) => told,
    }
}
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const EBUSY: Errno = Errno(16);
const EXDEV: Errno = Errno(18);
const ELOOP: Errno = Errno(40);

/// Where a walk got to: a path from the machine's root, and the tmpfs
/// mount it is on (an index into the table), or none for the lower
/// filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Loc {
    at: Option<usize>,
    path: Vec<u8>,
}

/// The mounts of one table that `MNT_DETACH` of a mount takes
/// ([`NamespacedFs::leaving`]).
pub struct Leaving {
    table: Arc<MountTable>,
    entries: Arc<Vec<Entry>>,
    tree: BTreeSet<u64>,
}
impl Leaving {
    /// The table they are in.
    #[must_use]
    pub fn table(&self) -> &Arc<MountTable> {
        &self.table
    }
    /// Where `path`, a file's on the mount with the unique ID `unique`
    /// (none known: the deepest there), is once that mount is alone: the
    /// mount's root and the file below it. None for a file on a mount that
    /// stays.
    #[must_use]
    pub fn alone(&self, path: &[u8], unique: Option<u64>) -> Option<(Vec<u8>, Vec<u8>)> {
        let e = NamespacedFs::held_on(&self.entries, &self.tree, path, unique)?;
        let root = alone(e.id());
        let file = joined(&root, &relative(&e.point, path));
        Some((root, file))
    }
    /// Those that stay, each alone: what an open file keeps in use, and what a
    /// path of `paths` is on, the root and
    /// working directory of each process on the table, from the machine's
    /// root; `on` are the unique IDs of the mounts they are on
    /// ([`NamespacedFs::held_on`]).
    #[must_use]
    pub fn staying(&self, paths: &[Vec<u8>], on: &[Option<u64>]) -> Staying {
        let on = on.iter().copied().chain(std::iter::repeat(None));
        let mut held: Vec<Entry> = (self.entries.iter())
            .filter(|e| self.tree.contains(&e.id()) && e.pinned())
            .cloned()
            .collect();
        let mut placed = Vec::with_capacity(paths.len());
        for (path, unique) in paths.iter().zip(on) {
            let e = NamespacedFs::held_on(&self.entries, &self.tree, path, unique);
            placed.push(e.map_or_else(
                || path.clone(),
                |e| joined(&alone(e.id()), &relative(&e.point, path)),
            ));
            if let Some(e) = e
                && !held.iter().any(|h| h.id() == e.id())
            {
                held.push(e.clone());
            }
        }
        Staying {
            table: Arc::clone(&self.table),
            held,
            placed,
        }
    }
}
/// What `MNT_DETACH` of a mount, or the removal of the file it is on, takes
/// ([`NamespacedFs::leaving`]): found once, so that a change of what
/// propagates where, made meanwhile, changes nothing of it.
pub struct Departure {
    id: u64,
    spread: Vec<Unmounted>,
    /// What goes from each table.
    pub tables: Vec<Leaving>,
}
/// The mounts of a [`Leaving`] that processes are on
/// ([`Leaving::staying`]).
pub struct Staying {
    table: Arc<MountTable>,
    held: Vec<Entry>,
    /// Where the paths given are once those mounts are alone.
    pub placed: Vec<Vec<u8>>,
}
/// What `umount2` and `mount` learn of the mount a path is in.
#[derive(Debug, Clone)]
pub struct Target {
    pub id: u64,
    /// The path is the mount's root (Linux's `path_mounted`).
    pub root: bool,
    /// The mount is one from start-up that the lower filesystem shows
    /// where it is, so taking it away would show that again, not the
    /// directory under it: it cannot be unmounted or moved.
    pub boot: bool,
    /// The kernel's own `/proc` or `/dev` from start-up
    /// ([`GeneratedSource::shallow`]), which stays.
    pub kernel_own: bool,
    /// The namespace's own root, which has no parent.
    pub namespace_root: bool,
    /// It is in no namespace: in a detached tree, or left alone by
    /// `MNT_DETACH`.
    pub detached: bool,
    /// It was unmounted, and is only held.
    pub unmounted: bool,
    pub locked: bool,
    /// It is in a peer group (`IS_MNT_SHARED`).
    pub shared: bool,
    /// Other mounts are on it.
    pub covered: bool,
    /// The user namespace that owns its superblock; none for the first.
    pub owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// Its flags, and those it may not change ([`mount_flags`]).
    pub flags: u32,
    pub locks: u32,
    /// Its file system's type.
    pub kind: &'static str,
    /// A tmpfs superblock's settings; none for the lower file system.
    pub settings: Option<Settings>,
    /// What the kernel keeps with a file system it makes the files of
    /// ([`GeneratedSource::kept`]).
    pub kept: Option<Kept>,
    /// Its superblock, for one of the kernel's that mounts share.
    pub generated: Option<GeneratedSuper>,
    pub read_only: ReadOnly,
}

/// The filesystem through a mount namespace's table.
#[derive(Clone)]
pub struct NamespacedFs {
    /// The machine's filesystem from its root.
    lower: Arc<dyn FileSystem>,
    /// The same from `root`, which the calls of a table of boot mounts go to.
    view: Arc<dyn FileSystem>,
    /// The same for the paths where a walk of `view` or `lower` ended
    /// ([`FileSystem::settled`]).
    settled: Option<Arc<dyn FileSystem>>,
    table: Arc<MountTable>,
    root: Vec<u8>,
    /// The directory that the walk to the root started in, below what covers
    /// it ([`FileSystem::rooted`]): none for a root by its path.
    root_from: Option<Below>,
    /// Whether the root is failfs's, where no link's absolute target is
    /// found ([`FileSystem::failfs_rooted`]).
    failfs: bool,
    /// Whether the lower filesystem has a `/proc`, a `/dev` or a `/sys` of
    /// its own, where a link into them would lead a call that went straight
    /// through.
    lower_devices: bool,
    /// What the kernel told of the types of its own files
    /// ([`Self::telling`]).
    types: Vec<ToldType>,
    /// The directory that paths into it start in, below what covers it
    /// ([`FileSystem::below`]).
    below: Option<Below>,
    /// The same for the source of a call that also has a target, whose paths start
    /// in `below` ([`Self::between`]).
    source_below: Option<Below>,
    /// The writer that allows changes ([`FileSystem::allowed_by`]).
    allowed: Option<MountPin>,
}
/// What the kernel told of the type of a file of its own: the unique ID of the
/// mount that shows it, its resolved path there, and whether it is a directory.
pub type ToldType = (u64, Vec<u8>, bool);
/// A directory by its mount, which something may cover.
#[derive(Clone)]
struct Below {
    /// The mount's unique ID.
    on: u64,
    path: Vec<u8>,
    /// Another directory on that mount, where the other path of a call starts.
    other: Option<Vec<u8>>,
    /// The number of the directory, where it is one that was removed.
    removed: Option<u64>,
}
impl Below {
    /// What is left of `path` from the directory: none if it does not start
    /// there.
    fn rest<'a>(&self, path: &'a [u8]) -> Option<&'a [u8]> {
        if self.path == b"/" {
            return Some(path);
        }
        let rest = path.strip_prefix(&self.path[..])?;
        (rest.is_empty() || rest[0] == b'/').then_some(rest)
    }
    /// The one of the two directories that `path` starts in, the deeper where it
    /// could be in both.
    fn of(&self, path: &[u8]) -> Self {
        let other = self.other.as_ref().map(|other| Self {
            on: self.on,
            path: other.clone(),
            other: None,
            removed: None,
        });
        let deeper = other.filter(|other| {
            other.rest(path).is_some()
                && (self.rest(path).is_none() || other.path.len() > self.path.len())
        });
        deeper.unwrap_or_else(|| self.clone())
    }
    fn found(&self, entries: &[Entry]) -> Option<Loc> {
        let i = (entries.iter())
            .position(|e| e.token.unique == self.on && within(&self.path, &e.point))?;
        Some(Loc {
            at: entries[i].runtime().then_some(i),
            path: self.path.clone(),
        })
    }
}
/// Where the kernel's own files are, the only places mounts from start-up
/// other than the lower filesystem's are, and the names of them.
const GENERATED_PLACES: [&[u8]; 3] = [b"/proc", b"/dev", b"/sys"];
const GENERATED_NAMES: [&[u8]; 3] = [b"proc", b"dev", b"sys"];
/// Whether `path` is one of [`GENERATED_PLACES`] or below it.
fn generated_place(path: &[u8]) -> bool {
    GENERATED_PLACES.iter().any(|place| within(path, place))
}
impl NamespacedFs {
    #[must_use]
    pub fn new(lower: Arc<dyn FileSystem>, table: Arc<MountTable>) -> Self {
        Self {
            view: Arc::clone(&lower),
            settled: lower.settled(),
            lower_devices: GENERATED_PLACES
                .iter()
                .any(|place| lower.metadata(place, false).is_ok()),
            lower,
            table,
            root: b"/".to_vec(),
            root_from: None,
            failfs: false,
            types: Vec::new(),
            below: None,
            source_below: None,
            allowed: None,
        }
    }
    #[must_use]
    pub fn table(&self) -> &Arc<MountTable> {
        &self.table
    }
    /// This one for paths into the directory of `below`.
    fn starting(&self, below: Below) -> Self {
        Self {
            below: Some(below),
            source_below: None,
            allowed: None,
            ..self.clone()
        }
    }
    /// This one for the source's path of a call that also has a target
    /// ([`Self::between`]).
    fn of_source(&self) -> Self {
        Self {
            below: self.source_below.clone(),
            ..self.clone()
        }
    }
    fn fast(&self) -> bool {
        self.below.is_none() && self.table.boot_only.load(Ordering::SeqCst)
    }
    /// Whether a call on `path` goes straight through, where every mount
    /// follows links: with boot mounts alone, or with mounts only in
    /// `/proc`, `/dev` and `/sys` (as from start-up) for a path that names
    /// no `proc`, no `dev`, no `sys` and no `..`, under a root outside them,
    /// where the lower filesystem has no `/proc`, `/dev` or `/sys` a link
    /// could lead into (a link into the kernel's then fails there, and
    /// [`Self::quick`] walks it).
    fn fast_for(&self, path: &[u8]) -> bool {
        if self.fast() {
            return true;
        }
        if self.below.is_some() || !self.table.devices_only.load(Ordering::SeqCst) {
            return false;
        }
        if self.root != b"/" {
            return !generated_place(&self.root);
        }
        !self.lower_devices
            && !path
                .split(|b| *b == b'/')
                .any(|name| GENERATED_NAMES.contains(&name) || name == b"..")
    }
    /// Whether a call that cannot fail (a device, a mount's ID) on `path`
    /// goes straight through: as [`Self::fast_for`], where the lower
    /// filesystem finds the file, so no link on the way went into `/proc`,
    /// `/dev` or `/sys`.
    fn fast_found(&self, path: &[u8], follow: bool) -> bool {
        self.fast()
            || self.fast_for(path)
                && (self.root != b"/" || self.lower.metadata(path, follow).is_ok())
    }
    /// [`HostFs::open`] through the mounts, one name at a time, and the mount
    /// its walk ends on.
    fn open_walked(
        &self,
        path: &[u8],
        flags: u32,
        new: New,
    ) -> Result<(Arc<dyn FileHandle>, FoundMount), Errno> {
        const O_CREAT: u32 = 0o100;
        const O_EXCL: u32 = 0o200;
        const O_DIRECTORY: u32 = 0o200000;
        const O_NOFOLLOW: u32 = 0o400000;
        if flags & (O_CREAT | O_DIRECTORY) == O_CREAT | O_DIRECTORY {
            return Err(Errno::EINVAL);
        }
        let entries = self.table.snapshot();
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL
            && self.walk(&entries, path, false, false, true).is_ok()
        {
            return Err(Errno::EEXIST);
        }
        let loc = self.walk_noting(
            &entries,
            path,
            flags & O_NOFOLLOW == 0,
            Last::opened(flags),
            true,
            &mut Noted::default(),
        )?;
        if let Some(i) = loc.at {
            entries[i].token.used();
        }
        let (fs, at) = self.backing(&entries, &loc);
        let mount = HeldMount(Arc::clone(&self.entry(&entries, &loc).token) as Arc<dyn Pinned>);
        // The walk found the directory it is in.
        let there = || match fs.metadata(&at, false) {
            Err(Errno::ENOENT) => Ok(None),
            found => found.map(Some),
        };
        let (let_through, making) = mount.to_make(flags, there)?;
        let file = fs
            .open_as(&at, let_through, new)
            .map_err(|error| gone_since(flags, let_through, error))?;
        let file = replaced_since(flags, let_through, file)?;
        let pin = loc.at.is_some().then(|| mount.pin());
        let device = self.device_of(&entries, &loc);
        let found = FoundMount {
            mount,
            pin,
            device,
            making,
        };
        Ok((file, found))
    }
    /// The boot mount a call on `path` that goes straight through
    /// ([`Self::fast_found`]) reaches, a link into another one followed: the
    /// only one there is without a lookup.
    fn boot_reached(&self, entries: &[Entry], path: &[u8], follow: bool) -> usize {
        let one = entries.iter().filter(|e| !e.runtime()).nth(1).is_none();
        let reached = (!one).then(|| self.view.device_at(path, follow));
        let reached = reached.and_then(|reached| {
            (entries.iter()).position(
                |e| matches!(e.backing, Backing::Boot { device, .. } if device == reached),
            )
        });
        reached.unwrap_or_else(|| self.table.boot_index(entries, path))
    }
    /// The device of the mount that holds `loc`.
    fn device_of(&self, entries: &[Entry], loc: &Loc) -> u64 {
        match loc.at.map(|i| &entries[i].backing) {
            Some(
                backing @ (Backing::Memory(_) | Backing::Generated(_) | Backing::Lower { .. }),
            ) => self.device_in(backing, b"/"),
            _ => self.lower.device(&self.backing(entries, loc).1),
        }
    }
    /// The device of the file at `path` in the file system of `backing`.
    fn device_in(&self, backing: &Backing, path: &[u8]) -> u64 {
        match backing {
            Backing::Memory(sb) => sb.device(),
            Backing::Generated(fs) => fs.0.device,
            // Its own boot mount's, whose files it shows (not those below).
            Backing::Lower { device, .. } => *device,
            Backing::Boot { .. } => self.lower.device(path),
        }
    }
    /// `call` straight through when [`Self::fast_for`] `paths`: its result,
    /// but for a missing file (`ENOENT`, `ENOTDIR`) with mounts in `/proc`,
    /// `/dev` or `/sys`,
    /// which a link may lead into, so the call walks again (`None`).
    fn quick<T>(
        &self,
        paths: &[&[u8]],
        call: impl FnOnce() -> Result<T, Errno>,
    ) -> Option<Result<T, Errno>> {
        if !paths.iter().all(|p| self.fast_for(p)) {
            return None;
        }
        let out = call();
        match out {
            Err(e) if (e == Errno::ENOENT || e == Errno::ENOTDIR) && !self.fast() => None,
            out => Some(out),
        }
    }
    /// Whether every path in the files of the mount `on` is on that mount. The
    /// files of one from start-up are not where the lower filesystem has several
    /// and chooses between them by a walk of its own.
    fn alone(&self, on: &Entry) -> bool {
        on.base().is_none() || self.lower.alone()
    }
    /// What a change at `loc` holds of the mount there until it is made: none
    /// where the change may end on another one ([`Self::alone`]), for which the
    /// caller has asked before.
    fn writer(&self, entries: &[Entry], loc: &Loc) -> Result<Option<MountPin>, Errno> {
        #[cfg(test)]
        tests::after_a_walk();
        let on = self.entry(entries, loc);
        self.alone(on).then(|| self.writer_on(on)).transpose()
    }
    /// [`Self::writer`] for a new name, by the rule of [`refused_new`].
    fn new_writer(&self, entries: &[Entry], loc: &Loc) -> Result<Option<MountPin>, Errno> {
        self.writer(entries, loc).map_err(|error| {
            let (fs, at) = self.backing(entries, loc);
            refused_new(error, &at, |path, follow| fs.metadata(path, follow))
        })
    }
    fn writer_on(&self, on: &Entry) -> Result<MountPin, Errno> {
        let mount = HeldMount(Arc::clone(&on.token) as Arc<dyn Pinned>);
        let allowed = self.allowed.as_ref();
        let allowed = allowed.filter(|w| w.mount().superblock() == mount.superblock());
        allowed.map_or_else(|| mount.writer(), |writer| Ok(writer.clone()))
    }
    /// [`Self::quick`] for a change, on a mount held writable meanwhile where
    /// there is one alone from start-up. One that is read-only is left to the
    /// walk, which tells what else is wrong first.
    fn quick_change<T>(
        &self,
        paths: &[&[u8]],
        call: impl FnOnce() -> Result<T, Errno>,
    ) -> Option<Result<T, Errno>> {
        self.quick_held(paths, call, false)
    }
    /// [`Self::quick_change`], which with `kept` leaves what it held to
    /// [`keeping_writer`] if the change was made.
    fn quick_held<T>(
        &self,
        paths: &[&[u8]],
        call: impl FnOnce() -> Result<T, Errno>,
        kept: bool,
    ) -> Option<Result<T, Errno>> {
        if !self.lower.alone() {
            return self.quick(paths, call);
        }
        if !paths.iter().all(|path| self.fast_for(path)) {
            return None;
        }
        let entries = self.table.snapshot();
        let on = &entries[self.table.boot_index(&entries, b"/")];
        let writes = self.writer_on(on).ok()?;
        let out = self.quick(paths, call)?;
        if kept && out.is_ok() {
            writes.keep_writer();
        }
        Some(out)
    }
    /// The index of the mount numbered `id` that `mount` made, none for a
    /// boot one.
    fn runtime_index(entries: &[Entry], id: u64) -> Option<usize> {
        entries
            .iter()
            .position(|e| e.id() == id)
            .filter(|&i| entries[i].runtime())
    }
    fn id_of(&self, entries: &[Entry], loc: &Loc) -> u64 {
        match loc.at {
            Some(i) => entries[i].id(),
            None => entries[self.table.boot_index(entries, &loc.path)].id(),
        }
    }
    fn entry<'a>(&self, entries: &'a [Entry], loc: &Loc) -> &'a Entry {
        match loc.at {
            Some(i) => &entries[i],
            None => &entries[self.table.boot_index(entries, &loc.path)],
        }
    }
    /// The mount on `loc`, if any: not the mount itself, as a namespace's
    /// root on no other mount is its own parent.
    fn covering(&self, entries: &[Entry], loc: &Loc) -> Option<usize> {
        let id = self.id_of(entries, loc);
        entries
            .iter()
            .position(|e| e.runtime() && e.parent == id && e.id() != id && e.point == loc.path)
    }
    /// Whether something is mounted on the file at `loc`, there or where
    /// another mount in this namespace shows it (`is_local_mountpoint`, as
    /// each mount of a file system has its one dentry of the file).
    fn mounted_on(&self, entries: &[Entry], loc: &Loc) -> bool {
        if self.covering(entries, loc).is_some() {
            return true;
        }
        let on = self.entry(entries, loc);
        Self::mounts_on(entries, on, &loc.path).any(|e| !detached(&e.point))
    }
    /// The statistics of the lower filesystem's one on `device`, whatever is
    /// mounted over its mounts now, or the machine's root's for another.
    pub fn statfs_on(&self, device: u64) -> Result<FsStats, Errno> {
        let mounts = self.lower.mounts();
        let on = mounts.iter().find(|m| m.device == device);
        self.lower.statfs(on.map_or(b"/", |m| &m.path))
    }
    /// The mounts among `entries`, a table's, on the file at `path` in the
    /// mount `on` of any table, wherever a mount there shows that file.
    fn mounts_on<'a>(
        entries: &'a [Entry],
        on: &'a Entry,
        path: &'a [u8],
    ) -> impl Iterator<Item = &'a Entry> {
        entries
            .iter()
            .filter(|e| e.runtime() && e.parent != e.id())
            .filter(move |e| {
                Self::by_id(entries, e.parent)
                    .is_some_and(|parent| parent.same_file(&e.point, on, path))
            })
    }
    /// The mount the file at `path` is on and its path from the machine's
    /// root, its last name not followed and perhaps missing: for what a
    /// rename changes in other tables, or in this one where a mount made since
    /// start-up shows the lower file system's files again, so none without
    /// either: no mount is on or below a name that such a rename can take then.
    fn seen_elsewhere(&self, path: &[u8]) -> Option<(Entry, Vec<u8>)> {
        let entries = self.table.snapshot();
        let again = |e: &Entry| matches!(e.backing, Backing::Lower { .. });
        if self.table.numbers.tables().len() < 2 && !entries.iter().any(again) {
            return None;
        }
        let loc = self.walk(&entries, path, false, true, false).ok()?;
        Some((self.entry(&entries, &loc).clone(), loc.path))
    }
    /// The mounts on the file at `path` that keep it from no removal: those
    /// of the other namespaces and of detached trees, as one in this
    /// namespace is `EBUSY`. Each is given with its table's file system, to
    /// take it away ([`Self::umount_keeping`]) once the file is removed or
    /// replaced, as Linux 7.4 does. The last name of `path` is not followed.
    #[must_use]
    pub fn mounts_elsewhere(&self, path: &[u8]) -> Vec<(Self, u64)> {
        let entries = self.table.snapshot();
        if self.table.numbers.tables().len() < 2 && !entries.iter().any(|e| detached(&e.point)) {
            return Vec::new();
        }
        let Ok(loc) = self.walk(&entries, path, false, false, false) else {
            return Vec::new();
        };
        let on = self.entry(&entries, &loc);
        let mut out = Vec::new();
        for table in self.table.numbers.tables() {
            let table = table.shared();
            let own = Arc::ptr_eq(&table, &self.table);
            let theirs = table.snapshot();
            for e in Self::mounts_on(&theirs, on, &loc.path) {
                if !own || detached(&e.point) {
                    let there = Self::new(Arc::clone(&self.lower), Arc::clone(&table));
                    out.push((there, e.id()));
                }
            }
        }
        out
    }
    /// [`Self::mounts_elsewhere`] on the file `new` that a rename of `old`
    /// replaces: none where the two name one file, as nothing is renamed.
    #[must_use]
    pub fn mounts_replaced(&self, old: &[u8], new: &[u8]) -> Vec<(Self, u64)> {
        let mut on = self.mounts_elsewhere(new);
        if !on.is_empty() && self.one_file(old, new) {
            on.clear();
        }
        on
    }
    /// Into the topmost mount on `loc` (`handle_mounts`).
    fn cross(&self, entries: &[Entry], mut loc: Loc) -> Loc {
        while let Some(i) = self.covering(entries, &loc) {
            loc.at = Some(i);
        }
        loc
    }
    /// The file system `loc` is on and its path there.
    fn backing<'a>(&'a self, entries: &'a [Entry], loc: &Loc) -> (&'a dyn FileSystem, Vec<u8>) {
        // A removed directory's path leads nowhere, or to another by now.
        if let Some(below) = &self.below
            && let Some(removed) = below.removed
            && let Some(rest) = below.rest(&loc.path)
            && self.entry(entries, loc).token.unique == below.on
        {
            let (fs, _) = self.files_at(entries, loc);
            return (fs, [&crate::removed_path(removed)[..], rest].concat());
        }
        self.files_at(entries, loc)
    }
    fn files_at<'a>(&'a self, entries: &'a [Entry], loc: &Loc) -> (&'a dyn FileSystem, Vec<u8>) {
        // A walk is only ever on a mount `mount` made or the lower
        // filesystem.
        match loc.at.map(|i| &entries[i]) {
            Some(e) => (self.files_of(e), e.inside(&loc.path)),
            None => (&*self.lower, loc.path.clone()),
        }
    }
    /// The file system whose files the mount `e` shows.
    fn files_of<'a>(&'a self, e: &'a Entry) -> &'a dyn FileSystem {
        self.files_in(&e.backing)
    }
    /// The files of the file system of `backing`.
    fn files_in<'a>(&'a self, backing: &'a Backing) -> &'a dyn FileSystem {
        match backing {
            Backing::Generated(fs) => &**fs,
            Backing::Lower { base, view, .. } => &**view.get_or_init(|| {
                self.lower
                    .uncovered(base)
                    .unwrap_or_else(|| Arc::clone(&self.lower))
            }),
            Backing::Memory(sb) => &*sb.fs,
            Backing::Boot { .. } => &*self.lower,
        }
    }
    fn lstat(&self, entries: &[Entry], loc: &Loc) -> Result<FileStat, Errno> {
        let (fs, path) = self.backing(entries, loc);
        match fs.metadata(&path, false) {
            Err(e) if e == Errno::ENOENT || e == Errno::ENOTDIR => {
                self.last_status(entries, loc).ok_or(e)
            }
            found => found,
        }
    }
    /// The status kept for `loc`, whose name is gone, if it is the root of a
    /// bind mount.
    #[cold]
    fn last_status(&self, entries: &[Entry], loc: &Loc) -> Option<FileStat> {
        let last = self.last_seen(entries, loc)?;
        last.is_gone();
        Some(*lock(&last.stat))
    }
    /// The status to give if `loc` is the root of a bind mount and what the
    /// mount was made of is gone, so that a walk still gets to the mount.
    fn last_seen<'a>(&self, entries: &'a [Entry], loc: &Loc) -> Option<&'a Arc<LastSeen>> {
        let e = &entries[loc.at?];
        e.token.last.get().filter(|_| e.point == loc.path)
    }
    /// Whether the root of `e`, whose files `fs` has, is still by its name.
    fn root_is_there(fs: &dyn FileSystem, e: &Entry) -> bool {
        !matches!(fs.metadata(&e.root, false), Err(e) if e == Errno::ENOENT || e == Errno::ENOTDIR)
    }
    /// Whether the root of `e`, which was found gone, still is, for a list of
    /// the mounts.
    #[cold]
    fn is_gone_still(&self, e: &Entry) -> bool {
        !Self::root_is_there(self.files_of(e), e)
    }
    /// Whether `loc` is the root of a bind mount whose source is gone. It can
    /// still be looked at, changed as a mount and unmounted; but nothing is
    /// mounted on it, and it is neither bound nor moved (`ENOENT`).
    /// So it is with a removed directory that a path starts in.
    fn root_is_gone(&self, entries: &[Entry], loc: &Loc) -> bool {
        let on = self.entry(entries, loc);
        if self.is_removed(&loc.path) {
            return true;
        }
        let Some(last) = self.last_seen(entries, loc) else {
            return false;
        };
        let gone = !Self::root_is_there(self.files_of(on), on);
        if gone {
            last.is_gone();
        }
        gone
    }
    /// Whether a bind mount may show the file at `path`, told without a walk:
    /// by its last name, or, where the host may take that for the name of a
    /// mount's root, by the file's number.
    fn may_be_shown(&self, path: &[u8]) -> bool {
        if !self.table.numbers.binds.load(Ordering::SeqCst) {
            return false;
        }
        let name = last_name(path);
        let names = self.names();
        let mut spelled = false;
        for table in self.table.numbers.tables() {
            for e in table.table().snapshot().iter() {
                if e.token.last.get().is_none() {
                    continue;
                }
                if name.is_none() || last_name(&e.root) == name {
                    return true;
                }
                let known = names.as_ref().zip(e.base());
                spelled |= known.is_some_and(|(names, base)| names.takes_spellings(base));
            }
        }
        let Some(names) = names.filter(|_| spelled) else {
            return false;
        };
        match self.quick(&[path], || self.view.metadata(path, false)) {
            Some(found) => found.is_ok_and(|stat| names.has_number(stat.inode)),
            None => true,
        }
    }
    /// [`Self::losing`] for a `path` that goes straight through: no mount here
    /// is near it, but one of another namespace may show the file.
    fn losing_elsewhere(&self, path: &[u8]) -> Option<Losing> {
        if !self.may_be_shown(path) {
            return None;
        }
        let entries = self.table.snapshot();
        let loc = self.walk_keeping(&entries, path, false, false, false);
        self.losing(&entries, &loc.ok()?)
    }
    /// What the file at `loc` is to mounts, of every table, as a call is to
    /// remove or replace it.
    fn losing(&self, entries: &[Entry], loc: &Loc) -> Option<Losing> {
        if !self.table.numbers.binds.load(Ordering::SeqCst) {
            return None;
        }
        let on = self.entry(entries, loc);
        let at = on.inside(&loc.path);
        let mut shown = Vec::new();
        for table in self.table.numbers.tables() {
            for e in table.table().snapshot().iter() {
                if let Some(last) = e.token.last.get()
                    && e.root == at
                    && e.same_files(on)
                {
                    shown.push(Arc::clone(last));
                }
            }
        }
        let named = self.names().zip(on.base());
        let named = named.filter(|(names, base)| names.has_path(base, &at));
        let named = named.map(|(_, base)| (base.to_vec(), at));
        if shown.is_empty() && named.is_none() {
            return None;
        }
        let stat = self.lstat(entries, loc).ok()?;
        Some(Losing {
            stat: less_one_name(stat),
            shown,
            named,
        })
    }
    /// [`Self::lost`] once `old`, a path in `fs`, was renamed to that name. If
    /// something still is by `old`, that was the same file, also on a host that
    /// gives it no number, and the rename took nothing.
    fn lost_by_rename(&self, losing: Option<Losing>, fs: &dyn FileSystem, old: &[u8]) {
        if losing.is_some() && fs.metadata(old, false).is_err() {
            self.lost(losing);
        }
    }
    /// The file [`Self::losing`] found has lost its name now.
    fn lost(&self, losing: Option<Losing>) {
        let Some(losing) = losing else {
            return;
        };
        for last in losing.shown {
            last.see(losing.stat);
            last.is_gone();
        }
        if let Some((base, path)) = losing.named {
            self.spellings().forget(&base, [&path, &path]);
        }
    }
    /// The namespace's root mount: the first, or once a `pivot_root` or a
    /// move left the mount below it, the first on that one's root.
    fn root_index(entries: &[Entry]) -> usize {
        entries
            .iter()
            .find(|e| e.hidden)
            .and_then(|below| {
                entries
                    .iter()
                    .position(|e| !e.hidden && e.parent == below.id() && e.point == b"/")
            })
            .unwrap_or(0)
    }
    /// Where a walk starts: the machine's root, on the namespace's root
    /// mount.
    fn start(entries: &[Entry]) -> Loc {
        let i = Self::root_index(entries);
        Loc {
            at: entries.get(i).filter(|e| e.runtime()).map(|_| i),
            path: b"/".to_vec(),
        }
    }
    /// Where the process's root is: its path walked from the machine's
    /// root, or from the directory it was found from ([`Self::root_from`]),
    /// stepping into each mount on the way.
    fn root_loc(&self, entries: &[Entry]) -> Loc {
        let names = self.names();
        let from = (self.root_from.as_ref())
            .and_then(|from| Some((from.found(entries)?, from.rest(&self.root)?)));
        let (mut loc, rest) = from.unwrap_or_else(|| (Self::start(entries), &self.root));
        for part in rest.split(|b| *b == b'/').filter(|p| !p.is_empty()) {
            loc.path = child_path(&loc.path, part);
            if let Some(names) = &names
                && let Ok(stat) = self.lstat(entries, &loc)
            {
                self.respell(entries, names, &mut loc, stat.inode);
            }
            loc = self.cross(entries, loc);
        }
        loc
    }
    /// Walks `path` one name at a time, as [`MountedFs`] does, through the
    /// mounts: with `follow` a last symbolic link is followed, with
    /// `missing` a missing last name is where it would be, and with `cross`
    /// a mount on the last name is stepped into. The mount it ends on is
    /// used, which clears its expiry mark (`path_put`).
    fn walk(
        &self,
        entries: &[Entry],
        path: &[u8],
        follow: bool,
        missing: bool,
        cross: bool,
    ) -> Result<Loc, Errno> {
        let loc = self.walk_keeping(entries, path, follow, missing, cross)?;
        if let Some(i) = loc.at {
            entries[i].token.used();
        }
        Ok(loc)
    }
    /// [`Self::walk`], leaving the expiry mark, as `umount2`'s lookup does.
    fn walk_keeping(
        &self,
        entries: &[Entry],
        path: &[u8],
        follow: bool,
        missing: bool,
        cross: bool,
    ) -> Result<Loc, Errno> {
        let last = Last::of(missing);
        self.walk_noting(entries, path, follow, last, cross, &mut Noted::default())
    }
    /// [`Self::walk_keeping`], with what [`Noted`] tells of it.
    fn walk_noting(
        &self,
        entries: &[Entry],
        path: &[u8],
        follow: bool,
        last: Last,
        cross: bool,
        noted: &mut Noted,
    ) -> Result<Loc, Errno> {
        validate(path)?;
        if path[0] != b'/' {
            return Err(Errno::ENOENT);
        }
        let trailing = path.last() == Some(&b'/');
        let mut queue = Pending::new(path);
        let mut current = Self::start(entries);
        // Below what covers the directory it starts in.
        let below = self.below.as_ref().map(|below| below.of(path));
        if let Some(below) = &below
            && let Some(rest) = below.rest(path)
        {
            current = below.found(entries).ok_or(Errno::ENOENT)?;
            queue = Pending::new(rest);
        }
        // Its root as the walk spells it.
        let names = self.names();
        let respelled = names.is_some() && self.root != b"/";
        let own_root = respelled.then(|| self.root_loc(entries).path);
        let own_root = own_root.as_ref().unwrap_or(&self.root);
        let mut links = 0;
        // Whether the path, or a last link's text, ends in slashes, however
        // many: they ask for a directory.
        let mut slashed = trailing;
        while let Some(part) = queue.pop_front() {
            if self.lstat(entries, &current)?.mode & S_IFMT != S_IFDIR {
                return Err(Errno::ENOTDIR);
            }
            if *part == *b"." {
                continue;
            }
            // The root of a detached tree, by its name.
            if part.first() == Some(&0) {
                let point = [&b"/"[..], &part].concat();
                let i = entries
                    .iter()
                    .position(|e| e.point == point && e.parent == e.id())
                    .ok_or(Errno::ENOENT)?;
                current = Loc {
                    at: Some(i),
                    path: point,
                };
                continue;
            }
            if *part == *b".." {
                // A detached tree's root has no parent to go up to.
                let tree_root = detached(&current.path) && !current.path[2..].contains(&b'/');
                noted.climbed |= current
                    .at
                    .is_some_and(|i| matches!(entries[i].backing, Backing::Generated(_)));
                // From a link of the kernel's a walk goes up from where the
                // link leads, which only the kernel knows.
                if let Some(i) = current.at
                    && entries[i].point != current.path
                    && let Backing::Generated(fs) = &entries[i].backing
                    && fs.may_lead_elsewhere(&entries[i].inside(&current.path))
                {
                    noted.up_from_link = true;
                    return Err(Errno::ENOENT);
                }
                if current.path != b"/" && current.path != *own_root && !tree_root {
                    // Out of each mount whose root this is, to where it
                    // is mounted, then up (`follow_dotdot`).
                    while let Some(i) = current.at
                        && entries[i].point == current.path
                    {
                        current.at = Self::runtime_index(entries, entries[i].parent);
                    }
                    current.path = parent_path(&current.path);
                }
                // Only the start is below a cover (`step_into`), or the root
                // that an absolute link started at.
                let at_root = self.root_from.is_some() && current.path == *own_root;
                if (self.below.is_some() || at_root) && !tree_root {
                    let on = current.at;
                    current = self.cross(entries, current);
                    noted.left |= current.at != on
                        || (below.as_ref())
                            .is_some_and(|below| !within(&current.path, &below.path));
                }
                continue;
            }
            if last == Last::Made && slashed && queue.is_empty() {
                return Err(Errno::EISDIR);
            }
            validate_name(&part)?;
            let mut next = Loc {
                at: current.at,
                path: child_path(&current.path, &part),
            };
            let stat = match self.lstat(entries, &next) {
                Ok(stat) => stat,
                // A mount on a name the file system below has not (`/dev`
                // from start-up, on a root with none) is gone into.
                Err(e)
                    if e == Errno::ENOENT
                        && (cross || !queue.is_empty())
                        && self.covering(entries, &next).is_some() =>
                {
                    current = self.cross(entries, next);
                    continue;
                }
                Err(e) if e == Errno::ENOENT && queue.is_empty() && last != Last::There => {
                    noted.missing = true;
                    return Ok(next);
                }
                Err(e) => return Err(e),
            };
            if let Some(names) = &names {
                self.respell(entries, names, &mut next, stat.inode);
            }
            if stat.mode & S_IFMT == S_IFLNK && (follow || !queue.is_empty() || trailing) {
                links += 1;
                if links > 40 {
                    return Err(ELOOP);
                }
                // The mount the link is on, not the one it leads to
                // (`pick_link`).
                if self.entry(entries, &next).flags & mount_flags::NOSYMFOLLOW != 0 {
                    return Err(ELOOP);
                }
                let (fs, at) = self.backing(entries, &next);
                let target = fs.readlink(&at)?;
                validate_text(&target)?;
                if target[0] == b'/' {
                    if self.failfs {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    current = self.root_loc(entries);
                    noted.left = true;
                }
                slashed |= queue.is_empty() && target.last() == Some(&b'/');
                for component in target.split(|b| *b == b'/').filter(|p| !p.is_empty()).rev() {
                    queue.push_front(component.to_vec());
                }
            } else {
                current = if cross || !queue.is_empty() {
                    self.cross(entries, next)
                } else {
                    next
                };
            }
        }
        if slashed && self.lstat(entries, &current)?.mode & S_IFMT != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        Ok(current)
    }
    fn spellings(&self) -> &Spellings {
        &self.table.numbers.spellings
    }
    /// The names the mounts of every table are on, once one was in a
    /// directory that takes several spellings.
    fn names(&self) -> Option<Arc<Names>> {
        let spellings = self.spellings();
        if !spellings.any() {
            return None;
        }
        if let Some(names) = spellings.current() {
            return Some(names);
        }
        let at = spellings.changes();
        // Let go of once the names are made, as the last to hold a mount
        // tells of its end.
        let tables = self.table.numbers.tables();
        let tables: Vec<_> = tables.iter().map(|t| t.table().snapshot()).collect();
        Some(spellings.made(at, |old, new| {
            let early = &self.table.lower_points;
            for point in early.iter() {
                let above = parent_path(point);
                let around = early.iter().filter(|on| within(&above, on));
                if let Some(base) = around.max_by_key(|on| on.len()) {
                    new.fix(old, &*self.lower, base, &above);
                }
            }
            for entries in &tables {
                let on: BTreeMap<u64, &Entry> = entries.iter().map(|e| (e.id(), e)).collect();
                for e in entries.iter() {
                    let above = |on: &&&Entry| on.id() != e.id() && within(&e.point, &on.point);
                    if let Some(on) = on.get(&e.parent).filter(above)
                        && let Some(base) = on.base()
                    {
                        let point = on.inside(&e.point);
                        // Not one from start-up that is where it was, on the
                        // files of its parent or of another in them. Where a
                        // bind mount shows that place, the files are those
                        // that it covered.
                        let stays = e.start_up && on.start_up && e.base() == Some(&point);
                        if !stays {
                            new.add(old, self.files_of(on), base, &point);
                        }
                    }
                    if let Some(base) = e.base().filter(|_| e.runtime()) {
                        new.add_shown(old, self.files_of(e), base, &e.root);
                    }
                }
            }
        }))
    }
    /// Has the last name of `loc`, a file there whose inode is `inode`, be
    /// the one a mount knows it by, if the host takes the two for one name.
    fn respell(&self, entries: &[Entry], names: &Names, loc: &mut Loc, inode: u64) {
        let on = self.entry(entries, loc);
        let Some(base) = on.base() else {
            return;
        };
        let inside = on.inside(&loc.path);
        let kept = names.kept(self.files_of(on), base, &inside, inode);
        if let Some(name) = kept {
            loc.path = renamed_last(&loc.path, &name);
        }
    }
    /// Where the resolved `path` leads, where a mount goes or whose files one
    /// is to show: by the names that mounts are on already, also when this is
    /// the first in a directory that takes several spellings.
    /// Neither may be a mount's root that is gone (`ENOENT`).
    fn walk_to_mount(&self, entries: &[Entry], path: &[u8], follow: bool) -> Result<Loc, Errno> {
        let loc = self.walk(entries, path, follow, false, true)?;
        let on = self.entry(entries, &loc);
        if self.root_is_gone(entries, &loc) {
            return Err(Errno::ENOENT);
        }
        let first = on.base().is_some_and(|base| {
            (self.spellings()).seen(self.files_of(on), base, &on.inside(&loc.path))
        });
        // A name whose file was gone when the names were made may have one.
        let names = self.names().zip(on.base());
        let missing = names.is_some_and(|(names, base)| names.missing(base, &on.inside(&loc.path)));
        if missing {
            self.spellings().changed();
        }
        if first || missing {
            return self.walk(entries, path, follow, false, true);
        }
        Ok(loc)
    }
    /// [`Self::walk_to_mount`] of where a mount goes: on top of what is on the
    /// directory that the path starts in too, as `do_lock_mount` finds it.
    fn walk_to_point(&self, entries: &[Entry], path: &[u8], follow: bool) -> Result<Loc, Errno> {
        let loc = self.walk_to_mount(entries, path, follow)?;
        if self.below.is_none() {
            return Ok(loc);
        }
        let top = self.cross(entries, loc);
        if self.root_is_gone(entries, &top) {
            return Err(Errno::ENOENT);
        }
        Ok(top)
    }
    /// The trailing-slash check of a name to remove: it must be a directory.
    fn trailing_directory(&self, entries: &[Entry], path: &[u8]) -> Result<(), Errno> {
        if path.last() == Some(&b'/') {
            let end = path.iter().rposition(|b| *b != b'/').map_or(1, |i| i + 1);
            let loc = self.walk(entries, &path[..end], false, false, false)?;
            if self.lstat(entries, &loc)?.mode & S_IFMT != S_IFDIR {
                return Err(Errno::ENOTDIR);
            }
        }
        Ok(())
    }
    /// Where `path` is for its device: the file, a last symbolic link itself
    /// unless `follow`, or the nearest directory above it that is there.
    fn locate(&self, entries: &[Entry], path: &[u8], mut follow: bool) -> Loc {
        let mut path = path.to_vec();
        loop {
            if let Ok(loc) = self.walk(entries, &path, follow, true, true) {
                return loc;
            }
            follow = true;
            if path.len() <= 1 {
                return Self::start(entries);
            }
            path = parent_path(&path);
        }
    }
    /// Moves the mounts on or below `old` in the mount `id` of `entries`, a
    /// table's, to `new`, as a rename moves the dentries they are on.
    fn moved_in(entries: &[Entry], id: u64, old: &[u8], new: &[u8]) -> MountPaths {
        let below = |p: &[u8]| within(p, old) && old != b"/";
        let mut out = Vec::new();
        for e in entries.iter().filter(|e| e.runtime()) {
            if !below(&e.point) {
                continue;
            }
            // The mount of the topmost of its ancestors still below `old`.
            let mut at = e;
            // The root of a tree in no namespace is its own parent.
            while let Some(i) = Self::runtime_index(entries, at.parent)
                && entries[i].id() != at.id()
                && below(&entries[i].point)
            {
                at = &entries[i];
            }
            if at.parent == id {
                out.push((e.id(), [new, &e.point[old.len()..]].concat()));
            }
        }
        out
    }
    /// What a rename of `a` to `b` (both swapped with `swap`), paths in
    /// the file system of `on`, changes in `entries`, a table's: each mount
    /// on or below the renamed file wherever a mount there shows it moves
    /// along, and each mount whose root is the directory or below it
    /// keeps it, as Linux's mounts are on their dentries.
    fn followed(
        entries: &[Entry],
        on: &Entry,
        a: &[u8],
        b: &[u8],
        swap: bool,
    ) -> (MountPaths, MountPaths) {
        let mut moves = Vec::new();
        let mut roots = Vec::new();
        for m in entries.iter().filter(|m| !m.hidden && m.same_files(on)) {
            let at = |p: &[u8]| within(p, &m.root).then(|| joined(&m.point, &relative(&m.root, p)));
            if let (Some(from), Some(to)) = (at(a), at(b)) {
                moves.extend(Self::moved_in(entries, m.id(), &from, &to));
                if swap {
                    moves.extend(Self::moved_in(entries, m.id(), &to, &from));
                }
            }
            if !m.runtime() {
                continue;
            }
            let renamed = |old: &[u8], new: &[u8]| {
                (old != b"/" && within(&m.root, old)).then(|| joined(new, &relative(old, &m.root)))
            };
            if let Some(root) = renamed(a, b).or_else(|| swap.then(|| renamed(b, a)).flatten()) {
                roots.push((m.id(), root));
            }
        }
        (moves, roots)
    }
    /// Whether a rename of `a` to `b`, paths in the file system of `on`, takes
    /// what a mount of `entries`, a table's, is on or below out of what shows
    /// it, or brings such a one in: one of the two names is below the root of a
    /// mount of that file system, with a mount on or below it there, and the
    /// other is not. The mount is on its directory still, where its point no
    /// longer leads.
    fn strays(entries: &[Entry], on: &Entry, a: &[u8], b: &[u8]) -> bool {
        let at = |m: &Entry, p: &[u8]| {
            within(p, &m.root).then(|| joined(&m.point, &relative(&m.root, p)))
        };
        let on_it = |m: &Entry, at: &[u8]| !Self::moved_in(entries, m.id(), at, at).is_empty();
        let mut same = entries.iter().filter(|m| !m.hidden && m.same_files(on));
        same.any(|m| match (at(m, a), at(m, b)) {
            (Some(p), None) | (None, Some(p)) => on_it(m, &p),
            _ => false,
        })
    }
    /// Whether `old` and `new` name one file through one mount, so that a
    /// rename of one to the other does nothing.
    fn one_file(&self, old: &[u8], new: &[u8]) -> bool {
        let entries = self.table.snapshot();
        let file = |path| {
            let loc = self.walk_keeping(&entries, path, false, false, false)?;
            let inode = self.lstat(&entries, &loc)?.inode;
            Ok::<_, Errno>((self.id_of(&entries, &loc), inode))
        };
        file(old).is_ok_and(|a| a.1 != 0 && file(new).is_ok_and(|b| a == b))
    }
    /// The directory the file `path` is in, with a `/` at its end, and the
    /// names it lists: none where it cannot be read.
    fn beside<'a>(fs: &dyn FileSystem, path: &'a [u8]) -> (&'a [u8], Vec<Vec<u8>>) {
        let at = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        let names = fs.read_dir(&path[..at.max(1)]).unwrap_or_default();
        let names = names.into_iter().map(|e| e.name).collect();
        (&path[..path.len().min(at + 1)], names)
    }
    /// Whether a rename of `old`, whose inode is `inode`, to another name of
    /// the same file gave it another spelling, by the names its directory
    /// listed `before`: a host that takes the two for one name, as in upper
    /// and lower case, does so, where a rename between two hard links
    /// changes nothing.
    fn respelled(fs: &dyn FileSystem, old: &[u8], inode: u64, before: &[Vec<u8>]) -> bool {
        let (directory, after) = Self::beside(fs, old);
        before.iter().any(|name| !after.contains(name))
            && after.iter().any(|name| {
                !before.contains(name)
                    && fs
                        .metadata(&[directory, name].concat(), false)
                        .is_ok_and(|new| new.inode == inode)
            })
    }
    /// Has the mounts of every table follow a rename of `a` to `b`, paths in
    /// the mount `on` (both swapped with `swap`) ([`Self::followed`]).
    /// Locks are taken in one order: the kernel's paths lock, which the
    /// caller of a rename holds; the list of tables, only while `tables`
    /// reads it; then each table's own, one at a time. None is taken inside
    /// another the other way round.
    fn renamed(&self, on: &Entry, a: &[u8], b: &[u8], swap: bool) -> Result<(), Errno> {
        let (a, b) = (on.inside(a), on.inside(b));
        let tables = self.table.numbers.tables();
        if let Some(base) = on.base() {
            let moves = |table: &Arc<dyn Listed>| {
                let entries = table.table().snapshot();
                let (moves, roots) = Self::followed(&entries, on, &a, &b, swap);
                !moves.is_empty() || !roots.is_empty() || Self::strays(&entries, on, &a, &b)
            };
            if !tables.iter().any(moves) {
                return Ok(());
            }
            let (spellings, fs) = (self.spellings(), self.files_of(on));
            spellings.seen(fs, base, &b);
            if swap {
                spellings.seen(fs, base, &a);
            }
            if spellings.any() {
                spellings.forget(base, [&a, &b]);
            }
        }
        for table in tables {
            let table = table.shared();
            let entries = table.snapshot();
            let (moves, roots) = Self::followed(&entries, on, &a, &b, swap);
            // Where no point changes: a mount went along to where none of its
            // parent's paths leads.
            if Self::strays(&entries, on, &a, &b) {
                table.strayed.store(true, Ordering::Release);
            }
            if moves.is_empty() && roots.is_empty() {
                continue;
            }
            table.update(|entries| {
                for e in entries.iter_mut() {
                    if let Some((_, point)) = moves.iter().find(|(id, _)| *id == e.id()) {
                        e.point.clone_from(point);
                    }
                    if let Some((_, root)) = roots.iter().find(|(id, _)| *id == e.id()) {
                        e.root.clone_from(root);
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    /// The name of a rename to `new` as it was given, where `to` is where
    /// `from` is, by another spelling: the host may take it on.
    fn spelled_anew(from: &[u8], to: Vec<u8>, new: &[u8]) -> Vec<u8> {
        match last_name(new) {
            Some(name) if from == to => renamed_last(&to, name),
            _ => to,
        }
    }
    /// Whether taking mount `e` away would leave the lower filesystem's
    /// own mount showing (see [`Target::boot`]): one from start-up not yet
    /// made movable, or one on a mount of the lower filesystem's files at a
    /// place where that filesystem has another mount.
    fn stays(&self, entries: &[Entry], e: &Entry) -> bool {
        if !e.runtime() {
            return true;
        }
        let Some(parent) = entries
            .iter()
            .find(|p| p.id() == e.parent && p.id() != e.id())
        else {
            return false;
        };
        if parent.memory().is_some() {
            return false;
        }
        let at = parent.inside(&e.point);
        at != parent.root && self.table.lower_points.contains(&at)
    }
    /// Makes the mounts from start-up movable (`pivot_root`): each becomes
    /// a mount of the lower filesystem's files where it is, as a bind
    /// mount of them is, and the lower filesystem from its root goes below
    /// the namespace's root, hidden, numbered as the root's parent is shown
    /// (Linux's rootfs).
    fn materialize(entries: &mut Vec<Entry>, numbers: &Arc<Numbers>, below: u64) {
        if entries.iter().any(|e| e.hidden) {
            return;
        }
        let Some(Entry {
            parent,
            backing: Backing::Boot { kind, device },
            ..
        }) = entries.first().cloned()
        else {
            return;
        };
        for e in entries.iter_mut() {
            if let Backing::Boot { kind, device } = e.backing {
                e.backing = Backing::Lower {
                    kind,
                    device,
                    base: e.point.clone(),
                    view: Arc::default(),
                };
                e.root.clone_from(&e.point);
            }
        }
        entries.insert(
            0,
            Entry {
                token: Token::numbered(parent, below, numbers, Holds::Nothing, Arc::default()),
                parent,
                point: b"/".to_vec(),
                backing: Backing::Boot { kind, device },
                root: b"/".to_vec(),
                flags: mount_flags::RELATIME,
                locks: 0,
                locked: false,
                source: Vec::new(),
                group: 0,
                master: 0,
                unbindable: false,
                hidden: true,
                start_up: false,
            },
        );
    }
    /// The files of the memory mount (a tmpfs, a BPF file system) that the
    /// resolved `path` is in, and its path in them, as the kernel's own
    /// operations on a file system's inodes reach them (a BPF file system's
    /// `vfs_mkobj`): its last symbolic link followed if `follow`, and it
    /// need not be there yet. `None` when it is on no memory mount.
    pub fn memory_at(&self, path: &[u8], follow: bool) -> Result<Option<MemoryAt>, Errno> {
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, true, true)?;
        let Some(e) = loc.at.map(|i| &entries[i]) else {
            return Ok(None);
        };
        let Some(sb) = e.memory() else {
            return Ok(None);
        };
        Ok(sb.memory.downcast_ref::<MemFs>().map(|fs| MemoryAt {
            fs: fs.shared(),
            path: e.inside(&loc.path),
            kind: sb.kind,
        }))
    }
    /// What `umount2` and `mount` find at the resolved `path` (whose last
    /// symbolic link is not followed).
    pub fn target(&self, path: &[u8]) -> Result<Target, Errno> {
        self.target_crossing(path, false)
    }
    /// [`Self::target`] as `umount2` looks it up (`LOOKUP_MOUNTPOINT`):
    /// stepping into a mount on where the path starts too, as a mount on
    /// the root or on the working directory.
    pub fn umount_target(&self, path: &[u8]) -> Result<Target, Errno> {
        self.target_crossing(path, true)
    }
    fn target_crossing(&self, path: &[u8], start: bool) -> Result<Target, Errno> {
        let entries = self.table.snapshot();
        let loc = self.walk_keeping(&entries, path, false, false, true)?;
        let loc = if start {
            self.cross(&entries, loc)
        } else {
            loc
        };
        let e = self.entry(&entries, &loc);
        Ok(self.target_entry(&entries, e, e.point == loc.path))
    }
    /// What [`Self::target`] finds of the mount numbered `id`, at its root,
    /// while any namespace's table has it.
    #[must_use]
    pub fn target_of(&self, id: u64) -> Option<Target> {
        let table = self.holder(id)?;
        let entries = table.snapshot();
        let e = Self::by_id(&entries, id).filter(|e| !e.hidden)?;
        Some(self.target_entry(&entries, e, true))
    }
    /// The superblock of the mount numbered `id`, to keep
    /// ([`Self::target_of`]'s mount).
    #[must_use]
    pub fn held(&self, id: u64) -> Option<SuperHeld> {
        let table = self.holder(id)?;
        let entries = table.snapshot();
        let e = Self::by_id(&entries, id).filter(|e| !e.hidden)?;
        Some(SuperHeld {
            state: Arc::clone(&e.token.state),
            memory: e.memory().cloned(),
            kind: match &e.backing {
                Backing::Boot { kind, .. } | Backing::Lower { kind, .. } => kind,
                Backing::Memory(sb) => sb.kind,
                Backing::Generated(fs) => fs.0.kind,
            },
            owner: e.memory().and_then(|sb| sb.owner.clone()),
            kept: match &e.backing {
                Backing::Generated(fs) => fs.0.kept.clone(),
                _ => None,
            },
        })
    }
    /// [`Self::target_of`] in this namespace alone, for a mount attached to
    /// it (`check_mnt`): none for another's, or for a detached one.
    #[must_use]
    pub fn target_attached(&self, id: u64) -> Option<Target> {
        let entries = self.table.snapshot();
        let e = Self::by_id(&entries, id).filter(|e| !e.hidden && !detached(&e.point))?;
        Some(self.target_entry(&entries, e, true))
    }
    /// The number of the mount namespace that has mount `id`, also in a tree
    /// not attached to it: none for a mount that was unmounted, also while a
    /// working directory or a root is on it still, or a copy that no table
    /// has.
    #[must_use]
    pub fn namespace_of(&self, id: u64) -> Option<u64> {
        let table = self.holder(id)?;
        let entries = table.snapshot();
        let e = Self::by_id(&entries, id)?;
        (!e.token.unmounted.load(Ordering::SeqCst)).then(|| table.namespace_id())
    }
    /// The table that has mount `id`, whichever namespace's it is.
    fn holder(&self, id: u64) -> Option<Arc<MountTable>> {
        let has = |t: &MountTable| Self::by_id(&t.snapshot(), id).is_some();
        if has(&self.table) {
            return Some(Arc::clone(&self.table));
        }
        let tables = self.table.numbers.tables();
        let found = tables.into_iter().find(|t| has(t.table()))?;
        Some(found.shared())
    }
    /// Where the file at the resolved `path` is in its file system: its
    /// last name is not followed, nor a mount on it entered, and it may be
    /// missing, as for a name a rename gives or takes (Linux's dentry in
    /// its parent's mount).
    pub fn place_of(&self, path: &[u8]) -> Result<Place, Errno> {
        let entries = self.table.snapshot();
        let loc = self.walk_keeping(&entries, path, false, true, false)?;
        let e = self.entry(&entries, &loc);
        Ok(Place::on(e, e.inside(&loc.path)))
    }
    /// [`Self::above`] of `place`, in the file system of the mount with the unique
    /// ID `on`, up to where that mount's root is now, in whichever mount namespace,
    /// and then [`Self::above_mount`] of that mount: both by the table as it is at
    /// one moment. None for a mount in no tree of mounts any more: nothing tells
    /// its root.
    #[must_use]
    pub fn above_on(&self, on: u64, place: &Place) -> Option<Vec<Level>> {
        let (table, entries) = self.table_with(on)?;
        let mount = entries.iter().find(|e| e.token.unique == on)?;
        let root = Place::on(mount, mount.root.clone());
        let kernels = mount.token.shows.get().map(Vec::as_slice);
        let mut levels = self.above(place, (&root, kernels))?;
        self.above_in(&table, &entries, on, &mut levels)?;
        Some(levels)
    }
    /// What is at `place` and each directory above that up to `root`, the root of
    /// the mount it was reached by. Nothing covers one, as no walk goes there;
    /// none where one is not found, or where `place` is not below `root`. The
    /// kernel names `root` `kernels` if it makes it ([`HeldMount::kernels_root`]).
    #[must_use]
    pub fn above(
        &self,
        place: &Place,
        (root, kernels): (&Place, Option<&[u8]>),
    ) -> Option<Vec<Level>> {
        let mut levels = Vec::new();
        place.depth_below(root)?;
        let root = (&root.path[..], kernels);
        self.climb(&place.backing, root, &place.path, &mut levels)?;
        Some(levels)
    }
    /// What is at `path`, the directory that a process has on the mount with the
    /// unique ID `on`, and each directory above it, as [`Self::above_on`] finds
    /// them: none for one that a rename took out of the mount, which no path of
    /// the mount tells.
    #[must_use]
    pub fn above_path(&self, on: u64, path: &[u8]) -> Option<Vec<Level>> {
        let (table, entries) = self.table_with(on)?;
        let mount = entries.iter().find(|e| e.token.unique == on)?;
        let root = Place::on(mount, mount.root.clone());
        let kernels = mount.token.shows.get().map(Vec::as_slice);
        let place = within(path, &mount.point).then(|| Place::on(mount, mount.inside(path)))?;
        let mut levels = self.above(&place, (&root, kernels))?;
        self.above_in(&table, &entries, on, &mut levels)?;
        Some(levels)
    }
    /// The table of the mount namespace, not one that has ended, that has the mount
    /// with the unique ID `on`, and its mounts as they were when it was looked at.
    fn table_with(&self, on: u64) -> Option<(Arc<MountTable>, Arc<Vec<Entry>>)> {
        // One that has ended has let go of each of its mounts.
        let has = |t: &MountTable| {
            let entries = (!t.ended()).then(|| t.snapshot())?;
            entries
                .iter()
                .any(|e| e.token.unique == on)
                .then_some(entries)
        };
        if let Some(entries) = has(&self.table) {
            return Some((Arc::clone(&self.table), entries));
        }
        let tables = self.table.numbers.tables();
        tables.into_iter().find_map(|t| {
            let entries = has(t.table())?;
            Some((t.shared(), entries))
        })
    }
    /// The directories above the root of the mount with the unique ID `on`, by
    /// where it is mounted now, in whichever mount namespace: none above one that is
    /// in no tree of mounts any more. What a mount is on is hidden by it, and is not
    /// one of them. `None` where one of them is not found, and in a namespace
    /// where a rename took what a mount is on out of what shows it
    /// ([`MountTable::strayed`]): a point there no longer tells where its mount
    /// is.
    #[must_use]
    pub fn above_mount(&self, on: u64) -> Option<Vec<Level>> {
        let mut levels = Vec::new();
        if let Some((table, entries)) = self.table_with(on) {
            self.above_in(&table, &entries, on, &mut levels)?;
        }
        Some(levels)
    }
    /// Adds [`Self::above_mount`] of the mount `on` of `table`, whose mounts were
    /// `entries`, to `levels`.
    fn above_in(
        &self,
        table: &MountTable,
        entries: &[Entry],
        on: u64,
        levels: &mut Vec<Level>,
    ) -> Option<()> {
        // The mark is set before the table changes: read after the mounts were,
        // it tells of these mounts.
        if table.strayed() {
            return None;
        }
        let mut at = entries.iter().find(|e| e.token.unique == on);
        while let Some(e) = at.filter(|e| e.parent != e.id()) {
            let Some(parent) = Self::by_id(entries, e.parent).filter(|p| !p.hidden) else {
                break;
            };
            let kernels = parent.token.shows.get().map(Vec::as_slice);
            let from = parent.inside(&e.point);
            if from != parent.root {
                let end = from.iter().rposition(|&b| b == b'/')?;
                let from = if end == 0 { b"/" } else { &from[..end] };
                self.climb(&parent.backing, (&parent.root, kernels), from, levels)?;
            }
            at = Some(parent);
        }
        Some(())
    }
    /// Adds to `levels` what is at `from` in the file system of `backing` and each
    /// directory above it up to `root`, which the kernel names `kernels` if it makes
    /// it.
    fn climb(
        &self,
        backing: &Backing,
        (root, kernels): (&[u8], Option<&[u8]>),
        from: &[u8],
        levels: &mut Vec<Level>,
    ) -> Option<()> {
        let mut at = from;
        loop {
            // No link is on the way.
            let found = match (backing, &self.settled) {
                (Backing::Boot { .. }, Some(settled)) => settled.metadata_on(at, false).ok(),
                _ => (self.files_in(backing).metadata(at, false).ok())
                    .map(|stat| (stat, self.device_in(backing, at))),
            };
            let device = found.map_or_else(|| self.device_in(backing, at), |(_, device)| device);
            // The names in `/dev` have no inode of their own there.
            let found = found.filter(|(stat, _)| stat.inode != 0);
            let level = Level {
                found: found.map(|(stat, _)| (device, stat.inode)),
                kernels: kernels.map(|named| (joined(named, &relative(root, at)), device)),
            };
            if level.found.is_none() && level.kernels.is_none() {
                return None;
            }
            levels.push(level);
            if at == root {
                return Some(());
            }
            let end = at.iter().rposition(|&b| b == b'/')?;
            at = if end == 0 { b"/" } else { &at[..end] };
        }
    }
    /// Where a rename takes the file at `old` from and to
    /// ([`Self::place_of`] of each): to the name as it was given where that
    /// is another spelling of the old one.
    #[must_use]
    pub fn places_of_rename(&self, old: &Route, new: &Route) -> Option<(Place, Place)> {
        let place = |at: &Route| self.starting_in(at).place_of(at).ok();
        let (from, mut to) = (place(old)?, place(new)?);
        if from.same_files(&to) {
            to.path = Self::spelled_anew(&from.path, to.path, new);
        }
        Some((from, to))
    }
    /// Each path from the machine's root at which a mount of this table
    /// shows `old`, with what the same mount shows of `new` (a place on the
    /// same file system): the path there, or, where `new` is not under the
    /// mount's root, where the file goes out of it. A mount whose root is
    /// `old` goes with it and keeps showing it where it is, as Linux's
    /// `d_move` leaves a mount on its moved root. A path may lead to
    /// another file, as through a mount another covers.
    #[must_use]
    pub fn paths_showing(&self, old: &Place, new: &Place) -> Vec<(Vec<u8>, Shown)> {
        self.showings(old, new)
            .into_iter()
            .map(|showing| (showing.path, showing.shown))
            .collect()
    }
    /// [`Self::paths_showing`], each with the mount that shows it and those
    /// that go along.
    #[must_use]
    pub fn showings(&self, old: &Place, new: &Place) -> Vec<Showing> {
        let entries = self.table.snapshot();
        let entries: Vec<&Entry> = entries.iter().filter(|e| !e.hidden).collect();
        let through = |e: &Entry, at: &Place| {
            (e.backing.same_files(&at.backing)
                && e.base() == at.base.as_deref()
                && within(&at.path, &e.root))
            .then(|| joined(&e.point, &relative(&e.root, &at.path)))
        };
        // The mounts at `at` on `e` or below it, and those on them.
        let along = |e: &Entry, at: &[u8]| {
            let mut on_it: Vec<&Entry> = Vec::new();
            let mut parents = vec![e.id()];
            while let Some(parent) = parents.pop() {
                for child in &entries {
                    if child.parent == parent
                        && child.id() != parent
                        && (parent != e.id() || within(&child.point, at))
                    {
                        parents.push(child.id());
                        on_it.push(child);
                    }
                }
            }
            Along {
                mount: e.token.unique,
                start_up: e.start_up,
                on_it: on_it.iter().map(|e| e.token.unique).collect(),
            }
        };
        entries
            .iter()
            .filter_map(|e| {
                let from = through(e, old)?;
                let mounts = along(e, &from);
                if old.path == e.root {
                    return Some(Showing {
                        path: from.clone(),
                        shown: Shown::At(from),
                        mounts,
                    });
                }
                let shown = through(e, new).map_or_else(
                    || {
                        let root = Place::on(e, e.root.clone());
                        // Another mount that shows the file where it goes,
                        // the mount's root too if one does.
                        let other = entries
                            .iter()
                            .filter_map(|other| Some((through(other, new)?, through(other, &root))))
                            .min_by_key(|(_, root)| root.is_none());
                        Shown::Out(Escape {
                            point: e.point.clone(),
                            root: other.as_ref().and_then(|(_, root)| root.clone()),
                            at: other.map(|(at, _)| at),
                            mount_root: root,
                        })
                    },
                    Shown::At,
                );
                Some(Showing {
                    path: from,
                    shown,
                    mounts,
                })
            })
            .collect()
    }
    fn target_entry(&self, entries: &[Entry], e: &Entry, root: bool) -> Target {
        let id = e.id();
        Target {
            id,
            root,
            boot: self.stays(entries, e),
            kernel_own: matches!(&e.backing, Backing::Generated(fs) if fs.0.shallow),
            namespace_root: entries
                .get(Self::root_index(entries))
                .is_some_and(|root| root.id() == id),
            detached: detached(&e.point),
            unmounted: e.token.unmounted.load(Ordering::SeqCst),
            locked: e.locked,
            shared: e.group != 0,
            covered: entries.iter().any(|c| c.parent == id && c.id() != id),
            owner: e.memory().and_then(|sb| sb.owner.clone()),
            flags: e.flags,
            locks: e.locks,
            kind: match &e.backing {
                Backing::Boot { kind, .. } | Backing::Lower { kind, .. } => kind,
                Backing::Memory(sb) => sb.kind,
                Backing::Generated(fs) => fs.0.kind,
            },
            settings: e.memory().map(|sb| lock(&sb.settings).clone()),
            kept: match &e.backing {
                Backing::Generated(fs) => fs.0.kept.clone(),
                _ => None,
            },
            generated: GeneratedSuper::of(&e.token.state),
            read_only: e.read_only(),
        }
    }
    /// Mounts `new` on the directory at the resolved `path`, on top of what
    /// is there (`do_add_mount`): `ENOTDIR` for another file.
    pub fn mount(&self, path: &[u8], new: NewTmpfs) -> Result<(), Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let loc = self.walk_to_point(&entries, path, true)?;
        if !self.is_directory(&entries, &loc)? {
            return Err(Errno::ENOTDIR);
        }
        let parent = self.entry(&entries, &loc);
        let mut entry = self.new_entry(new, parent.id(), loc.path.clone());
        // `attach_recursive_mnt`: a mount on a shared one is shared too.
        if parent.group != 0 {
            entry.group = self.table.new_group();
        }
        let tree = vec![entry];
        let spreads = self.propagated(&entries, parent, &loc.path, &tree, &BTreeSet::new());
        self.attached(tree, spreads)
    }
    /// Adds `tree` to the table, and what [`Self::propagated`] gives to
    /// each table, this one first.
    ///
    /// Each table is told of the mounts it takes in ([`MountHook`]) once
    /// all are added.
    fn attached(&self, tree: Vec<Entry>, spreads: Vec<Spread>) -> Result<(), Errno> {
        self.attached_unless(tree, spreads, |_| false)
    }
    /// [`Self::attached`], or `EBUSY` where `busy` says so of the mounts
    /// there are as `tree` would go in.
    fn attached_unless(
        &self,
        tree: Vec<Entry>,
        spreads: Vec<Spread>,
        busy: impl FnOnce(&[Entry]) -> bool,
    ) -> Result<(), Errno> {
        let (own, others): (Vec<Spread>, Vec<Spread>) = spreads
            .into_iter()
            .partition(|s| Arc::ptr_eq(&s.table, &self.table));
        let attach = |added: &[Entry]| -> Vec<(u64, MountChange)> {
            added
                .iter()
                .filter(|e| !detached(&e.point))
                .map(|e| (e.token.unique, MountChange::Attach))
                .collect()
        };
        let mut told = attach(&tree);
        for spread in &own {
            told.extend(attach(&spread.added));
        }
        self.table.update(|entries| {
            if busy(entries) {
                return Err(EBUSY);
            }
            entries.extend(tree);
            for spread in own {
                spread.apply(entries);
            }
            Ok(())
        })?;
        let mut tells = vec![(Arc::clone(&self.table), told)];
        for spread in others {
            let table = Arc::clone(&spread.table);
            let told = attach(&spread.added);
            table.update(|entries| {
                spread.apply(entries);
                Ok(())
            })?;
            tells.push((table, told));
        }
        for (table, told) in tells {
            table.tell(&told);
        }
        Ok(())
    }
    /// `fsmount`: a mount of the new tmpfs `new` in a detached tree of its
    /// own, as [`Self::clone_tree`] makes one, named by the path this gives
    /// and kept while the [`MountPin`] this gives, or another on it, lasts;
    /// and its ID.
    pub fn mount_detached(&self, new: NewTmpfs) -> Result<(Vec<u8>, MountPin, u64), Errno> {
        self.swept();
        let mut entry = self.new_entry(new, 0, Vec::new());
        let id = entry.id();
        entry.parent = id;
        entry.point = [&b"/\0"[..], id.to_string().as_bytes()].concat();
        let point = entry.point.clone();
        let pin = MountPin::new(&entry.token);
        self.table.update(|entries| {
            entries.push(entry);
            Ok(())
        })?;
        Ok((point, pin, id))
    }
    /// A mount of a new superblock for `new` at `point` on mount `parent`.
    fn new_entry(&self, new: NewTmpfs, parent: u64, point: Vec<u8>) -> Entry {
        let numbers = &self.table.numbers;
        let minor = Numbers::take(&numbers.minors, 1);
        let state = SuperState::new(new.read_only, new.common);
        let usage = new.fs.usage();
        usage.set_limits(new.settings.blocks, new.settings.inodes);
        usage.set_huge(Huge::shown_in(&new.settings.super_options));
        let sb = Arc::new(Superblock {
            memory: Arc::new(new.fs.shared()),
            kind: new.kind,
            fs: Arc::new(new.fs),
            minor,
            numbers: Arc::clone(numbers),
            usage,
            settings: Mutex::new(new.settings),
            owner: new.owner,
        });
        Entry {
            token: Token::new(
                Numbers::take(&numbers.ids, 21),
                numbers,
                Holds::Memory(Arc::clone(&sb)),
                state,
            ),
            parent,
            point,
            backing: Backing::Memory(sb),
            root: b"/".to_vec(),
            flags: new.flags,
            locks: 0,
            locked: false,
            source: new.source,
            group: 0,
            master: 0,
            unbindable: false,
            hidden: false,
            start_up: false,
        }
    }
    /// The copies `__do_loopback` makes of the mount at `from` to go at `at`
    /// on mount `parent`: of the mount, rooted there (`clone_mnt`), a peer
    /// of it and a slave of its master, not locked; with `recurse`
    /// (`copy_tree`) the mounts below it too, each still locked if it
    /// was, but for unbindable ones and what is on them (`EPERM` for a
    /// locked one). An unbindable mount is `EINVAL`, and without `recurse`
    /// a locked one below it too (`has_locked_children`). With `foreign`
    /// (`CL_SLAVE | CL_COPY_UNBINDABLE`, for a namespace of another user
    /// namespace) each copy is a slave of its peer group instead of a peer,
    /// and the unbindable mounts below come along too.
    fn copies(
        &self,
        entries: &[Entry],
        from: &Loc,
        parent: u64,
        at: &[u8],
        Copied {
            recurse,
            foreign,
            drops,
        }: Copied,
    ) -> Result<Vec<Entry>, Errno> {
        let old = self.entry(entries, from);
        if old.unbindable {
            return Err(Errno::EINVAL);
        }
        let below =
            |e: &Entry| e.parent == old.id() && e.id() != old.id() && within(&e.point, &from.path);
        if !recurse && entries.iter().any(|e| below(e) && e.locked) {
            return Err(Errno::EINVAL);
        }
        let numbers = &self.table.numbers;
        let last = match old.token.last.get() {
            Some(last) if from.path == old.point => {
                if !self.root_is_gone(entries, from) {
                    let stat = self.lstat(entries, from)?;
                    last.see(less_one_name(stat));
                }
                Some(Arc::clone(last))
            }
            _ if matches!(old.backing, Backing::Generated(_)) => None,
            _ => {
                numbers.binds.store(true, Ordering::SeqCst);
                let stat = self.lstat(entries, from)?;
                Some(LastSeen::new(stat))
            }
        };
        let top = old.cloned(
            numbers,
            self.backing(entries, from).1,
            parent,
            at.to_vec(),
            foreign,
            last.as_ref(),
        );
        let mut new = vec![Entry {
            locked: false,
            unbindable: false,
            ..top
        }];
        if recurse {
            // Each mount below, its parent's copy before it (`next_mnt`),
            // but for an unbindable one and the mounts on it.
            let mut copies = BTreeMap::from([(old.id(), new[0].id())]);
            let mut queue: Vec<&Entry> = entries.iter().filter(|e| below(e)).rev().collect();
            while let Some(e) = queue.pop() {
                if e.unbindable && !foreign || drops && e.shows_mount_namespace() {
                    if e.locked {
                        return Err(Errno::EPERM);
                    }
                    continue;
                }
                let point = joined(at, &relative(&from.path, &e.point));
                let copy = e.cloned(
                    numbers,
                    e.root.clone(),
                    copies[&e.parent],
                    point,
                    foreign,
                    e.token.last.get(),
                );
                copies.insert(e.id(), copy.id());
                new.push(copy);
                queue.extend(
                    entries
                        .iter()
                        .filter(|c| c.parent == e.id() && c.id() != e.id())
                        .rev(),
                );
            }
        }
        Ok(new)
    }
    /// Binds what the resolved `source` names onto the resolved `target`
    /// (`do_loopback`), both with their last links followed: a new mount of
    /// the source's mount's file system, rooted there, with that mount's
    /// flags, its source and its type, not locked, a peer of it and a slave
    /// of its master. An unbindable source mount is `EINVAL`. With
    /// `recurse` (`copy_tree`) the mounts below the source come along, each
    /// still locked if it was, but for unbindable ones and what is on them
    /// (`EPERM` for a locked one); without, a locked one below it is
    /// `EINVAL` (`has_locked_children`). A directory goes on a directory, a
    /// file on a file (`graft_tree`, `ENOTDIR`). On a shared mount, the new
    /// mounts are shared too, each in a new peer group if it was in none.
    pub fn bind(&self, source: &[u8], target: &[u8], recurse: bool) -> Result<(), Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let from = (self.of_source()).walk_to_mount(&entries, source, true)?;
        let to = self.walk_to_point(&entries, target, true)?;
        let parent = self.entry(&entries, &to);
        let of = Copied {
            recurse,
            ..Copied::default()
        };
        let new = self.copies(&entries, &from, parent.id(), &to.path, of)?;
        let directory = |loc: &Loc| self.is_directory(&entries, loc);
        if directory(&from)? != directory(&to)? {
            return Err(Errno::ENOTDIR);
        }
        self.grafted(&entries, &to, new)
    }
    /// Attaches `new`, the copies a bind mount makes, at `to`: on a shared
    /// mount each is shared too, in a new peer group if it was in none, and
    /// they spread to its peers.
    fn grafted(
        &self,
        entries: &Arc<Vec<Entry>>,
        to: &Loc,
        mut new: Vec<Entry>,
    ) -> Result<(), Errno> {
        let parent = self.entry(entries, to);
        if parent.group != 0 {
            for e in &mut new {
                if e.group == 0 {
                    e.group = self.table.new_group();
                }
                e.unbindable = false;
            }
        }
        let spreads = self.propagated(entries, parent, &to.path, &new, &BTreeSet::new());
        self.attached(new, spreads)
    }
    /// Takes away each detached tree whose root nothing holds any more, as
    /// the last close of `open_tree`'s descriptor does (`dissolve_on_fput`),
    /// in every table: the numbers they give back are the machine's.
    fn swept(&self) {
        for table in self.table.numbers.tables() {
            let gone: Vec<u64> = table
                .table()
                .snapshot()
                .iter()
                .filter(|e| {
                    detached(&e.point)
                        && e.parent == e.id()
                        && e.token.pins.load(Ordering::SeqCst) == 0
                })
                .map(Entry::id)
                .collect();
            if gone.is_empty() {
                continue;
            }
            let there = Self::new(Arc::clone(&self.lower), table.shared());
            for id in gone {
                let _ = there.umount(id, true);
            }
        }
    }
    /// `open_tree` with `OPEN_TREE_CLONE` (`open_detached_copy`): a copy of
    /// the mount at the resolved `source` (its last link followed with
    /// `follow`), with `recurse` (`AT_RECURSIVE`) the mounts below it too,
    /// as `__do_loopback` makes for a bind mount, in a tree of its own that
    /// no path of the namespace reaches and no list shows (Linux's
    /// anonymous mount namespace). It is named by the path this gives,
    /// which a walk takes into it, and kept while the [`MountPin`] this
    /// gives, or any other on its root, lasts; [`Self::move_mount`]
    /// attaches it. Once the source is found and before it is copied,
    /// `admit` may refuse it, and gives what the tree is to keep while it is
    /// detached ([`MountPin::keep_while_detached`]).
    pub fn clone_tree(
        &self,
        source: &[u8],
        follow: bool,
        (recurse, drops): (bool, bool),
        admit: impl FnOnce() -> Result<Arc<dyn std::any::Any + Send + Sync>, Errno>,
    ) -> Result<(Vec<u8>, MountPin), Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let from = self.walk_to_mount(&entries, source, follow)?;
        let kept = admit()?;
        let of = Copied {
            recurse,
            drops,
            ..Copied::default()
        };
        let new = self.copies(&entries, &from, 0, b"/", of)?;
        let (point, pin) = self.detached_tree(new)?;
        pin.keep_while_detached(kept);
        Ok((point, pin))
    }
    /// Puts `new`, the copies `open_tree` makes with the first at `/`, in
    /// the table as a detached tree of their own: its path and the pin that
    /// keeps it.
    fn detached_tree(&self, mut new: Vec<Entry>) -> Result<(Vec<u8>, MountPin), Errno> {
        let id = new[0].id();
        let point = [&b"/\0"[..], id.to_string().as_bytes()].concat();
        for e in &mut new {
            e.point = joined(&point, &e.point);
        }
        new[0].parent = id;
        let pin = MountPin::new(&new[0].token);
        self.table.update(|entries| {
            entries.extend(new);
            Ok(())
        })?;
        Ok((point, pin))
    }
    /// `open_tree` with `OPEN_TREE_NAMESPACE` (`create_new_namespace`): a
    /// new namespace's table, whose root is a copy of the mount at the
    /// resolved `source` (its last link followed with `follow`), rooted
    /// there, with `recurse` (`AT_RECURSIVE`) the mounts below it too, as
    /// `__do_loopback` makes for a bind mount, on a mount below it that no
    /// list shows (Linux's copy of its nullfs). A source that is not a
    /// directory is `ENOTDIR`. With `foreign` (the caller's user namespace
    /// is not the one that owns this namespace) the copies are slaves, the
    /// unbindable mounts below come along, a copy without `recurse` of a
    /// mount with mounts below the source is `EINVAL`, as it would show
    /// what they cover, and each copy is locked with its flags
    /// (`lock_mnt_tree`). The root is locked too when this namespace's
    /// root is. Once the source is known to be a directory, `admit` may
    /// refuse the namespace, before anything else does.
    pub fn new_namespace(
        &self,
        source: &[u8],
        follow: bool,
        (recurse, foreign): (bool, bool),
        admit: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<Arc<MountTable>, Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let from = self.walk_to_mount(&entries, source, follow)?;
        if self.lstat(&entries, &from)?.mode & S_IFMT != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        admit()?;
        let numbers = &self.table.numbers;
        let namespace = next_namespace_id();
        let below = numbers.unique();
        let root = &entries[Self::root_index(&entries)];
        let old = self.entry(&entries, &from);
        if foreign
            && !recurse
            && entries
                .iter()
                .any(|e| e.parent == old.id() && e.id() != old.id() && within(&e.point, &from.path))
        {
            return Err(Errno::EINVAL);
        }
        let of = Copied {
            recurse,
            foreign,
            drops: true,
        };
        let mut new = self.copies(&entries, &from, root.parent, b"/", of)?;
        new[0].locked |= root.locked;
        if foreign {
            for e in &mut new {
                e.locked = true;
                e.locks = lock_flags(e.flags, e.locks);
            }
        }
        let (kind, device) = entries
            .iter()
            .find_map(|e| match e.backing {
                Backing::Boot { kind, device } => Some((kind, device)),
                _ => None,
            })
            .unwrap_or(("rootfs", 0));
        let hidden = Entry {
            token: Token::numbered(root.parent, below, numbers, Holds::Nothing, Arc::default()),
            parent: root.parent,
            point: b"/".to_vec(),
            backing: Backing::Boot { kind, device },
            root: b"/".to_vec(),
            flags: mount_flags::RELATIME,
            locks: 0,
            locked: false,
            source: Vec::new(),
            group: 0,
            master: 0,
            unbindable: false,
            hidden: true,
            start_up: false,
        };
        new.insert(0, hidden);
        let table = MountTable::registered(MountTable {
            entries: RwLock::new(Arc::new(Vec::new())),
            boot_only: AtomicBool::new(false),
            generated: AtomicBool::new(false),
            generated_nosymfollow: AtomicBool::new(false),
            devices_only: AtomicBool::new(false),
            lower_points: Arc::clone(&self.table.lower_points),
            mount_hook: Mutex::default(),
            end_hook: Mutex::default(),
            changes: Default::default(),
            ended: AtomicBool::new(false),
            strayed: AtomicBool::new(self.table.strayed()),
            copies: BTreeMap::new(),
            below,
            namespace,
            owner: Mutex::default(),
            numbers: Arc::clone(numbers),
        });
        table.update(|entries| {
            *entries = new;
            Ok(())
        })?;
        Ok(table)
    }
    /// `move_mount` with `MOVE_MOUNT_SET_GROUP` (`do_set_group`): the
    /// mount at the resolved `to` joins the peer group, and takes the
    /// master, of the mount at the resolved `from`. Both must be mounts of
    /// the namespace (`EINVAL`, `may_change_propagation`) at their roots
    /// (`EINVAL`), of one superblock, `to`'s root at or below `from`'s,
    /// with no locked mount of `from` in its place; `to` must be private
    /// and `from` shared or a slave (`EINVAL`).
    pub fn set_group(
        &self,
        from: &[u8],
        follow_from: bool,
        to: &[u8],
        follow_to: bool,
    ) -> Result<(), Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let from_loc = (self.of_source()).walk(&entries, from, follow_from, false, true)?;
        let to_loc = self.walk(&entries, to, follow_to, false, true)?;
        let (a, b) = (
            self.entry(&entries, &from_loc),
            self.entry(&entries, &to_loc),
        );
        if detached(&a.point) || detached(&b.point) {
            return Err(Errno::EINVAL);
        }
        if a.point != from_loc.path || b.point != to_loc.path {
            return Err(Errno::EINVAL);
        }
        let same = match (&a.backing, &b.backing) {
            (Backing::Memory(x), Backing::Memory(y)) => Arc::ptr_eq(x, y),
            (Backing::Generated(x), Backing::Generated(y)) => {
                x.0.kind == y.0.kind && x.0.device == y.0.device
            }
            (Backing::Memory(_) | Backing::Generated(_), _)
            | (_, Backing::Memory(_) | Backing::Generated(_)) => false,
            (
                Backing::Boot { device: x, .. } | Backing::Lower { device: x, .. },
                Backing::Boot { device: y, .. } | Backing::Lower { device: y, .. },
            ) => x == y,
        };
        if !same || !within(&b.root, &a.root) {
            return Err(Errno::EINVAL);
        }
        if entries.iter().any(|c| {
            c.parent == a.id()
                && c.id() != a.id()
                && c.locked
                && within(&a.inside(&c.point), &b.root)
        }) {
            return Err(Errno::EINVAL);
        }
        if b.group != 0 || b.master != 0 || b.unbindable {
            return Err(Errno::EINVAL);
        }
        if a.group == 0 && a.master == 0 {
            return Err(Errno::EINVAL);
        }
        let (group, master, id) = (a.group, a.master, b.id());
        self.table.update(|entries| {
            if let Some(e) = entries.iter_mut().find(|e| e.id() == id) {
                e.group = group;
                e.master = master;
            }
            Ok(())
        })?;
        self.table.changed();
        Ok(())
    }
    /// Whether the mount whose unique ID is `unique` can be reached from
    /// `from` (`is_path_reachable` of its root): up through its parents to
    /// the mount there, at or below its place. `None` when no mount of the
    /// namespace has that ID, or `from` names none.
    #[must_use]
    pub fn reaches(&self, unique: u64, from: Reach<'_>) -> Option<bool> {
        let entries = self.table.snapshot();
        let listed = |u: u64| {
            entries
                .iter()
                .find(|e| e.token.unique == u && !e.hidden && !detached(&e.point))
        };
        let m = listed(unique)?;
        let (at, path) = match from {
            Reach::Path(path) => {
                let loc = self.walk_keeping(&entries, path, true, false, true).ok()?;
                (self.entry(&entries, &loc), loc.path)
            }
            Reach::Mount(u) => {
                let e = listed(u)?;
                (e, e.point.clone())
            }
        };
        Some(Self::reachable(&entries, m, m.point.clone(), at, &path))
    }
    /// The ID of the mount `path` resolves to (its nearest directory that
    /// is there, for one that is not), leaving the expiry marks.
    fn mount_of(&self, entries: &[Entry], path: &[u8]) -> u64 {
        let mut path = path.to_vec();
        loop {
            if let Ok(loc) = self.walk_keeping(entries, &path, true, true, true) {
                return self.id_of(entries, &loc);
            }
            if path.len() <= 1 {
                return self.id_of(entries, &Self::start(entries));
            }
            path = parent_path(&path);
        }
    }
    /// The entry numbered `id`, if this table has it (the root's parent,
    /// before a `pivot_root`, it has not).
    fn by_id(entries: &[Entry], id: u64) -> Option<&Entry> {
        entries.iter().find(|e| e.id() == id)
    }
    /// Whether the mount `from`, going up from mount `mount` at `path`
    /// through each mount's parent, is reached at or below `at`
    /// (`is_path_reachable`).
    fn reachable<'a>(
        entries: &'a [Entry],
        mut mount: &'a Entry,
        mut path: Vec<u8>,
        from: &Entry,
        at: &[u8],
    ) -> bool {
        while mount.id() != from.id() {
            match Self::by_id(entries, mount.parent).filter(|p| !p.hidden && p.id() != mount.id()) {
                Some(parent) => {
                    path.clone_from(&mount.point);
                    mount = parent;
                }
                None => return false,
            }
        }
        within(&path, at)
    }
    /// Where each mount of the table is, by its unique ID: those of detached trees
    /// too, whose paths no walk from the root has.
    #[must_use]
    pub fn mount_points(&self) -> BTreeMap<u64, Vec<u8>> {
        self.swept();
        let entries = self.table.snapshot();
        let point = |e: &Entry| (e.token.unique, e.point.clone());
        entries.iter().map(point).collect()
    }
    /// `MS_MOVE` (`do_move_mount`, Linux master's order): the resolved
    /// `source` is a mount's root (`EINVAL`), a directory goes on a
    /// directory and a file on a file (`EINVAL`), and the mount on top at
    /// the resolved `target` takes it. The namespace's root, a locked
    /// mount and one on a shared mount are `EINVAL`; a tree with an
    /// unbindable mount onto a shared one is `EINVAL`, and onto itself or
    /// a mount on it `ELOOP`. A mount the lower filesystem shows where it
    /// is ([`Target::boot`]) is not supported (`EOPNOTSUPP`). The mount and
    /// those on it move with their mount points, made shared on a shared
    /// mount (`attach_recursive_mnt`). Each of `paths`, a root or a working
    /// directory from the machine's root, comes back where it now is.
    pub fn move_mount(
        &self,
        source: &[u8],
        target: &[u8],
        paths: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, Errno> {
        self.move_mount_following(source, true, target, true, paths)
    }
    /// [`Self::move_mount`] with the last links of `source` and `target`
    /// followed or not (`move_mount`'s `MOVE_MOUNT_F_SYMLINKS` and
    /// `MOVE_MOUNT_T_SYMLINKS`). The root of a detached tree
    /// ([`Self::clone_tree`]) is attached there, onto a mount of the
    /// namespace (`EINVAL` onto its own tree); another mount of one is
    /// `EINVAL` (`anon_ns_root`), and a mount of the namespace goes onto
    /// none (`EINVAL`).
    pub fn move_mount_following(
        &self,
        source: &[u8],
        follow_source: bool,
        target: &[u8],
        follow_target: bool,
        paths: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, Errno> {
        self.attach_moved(source, follow_source, target, follow_target, paths, false)
    }
    /// [`Self::move_mount_following`] with `MOVE_MOUNT_BENEATH`
    /// (`do_move_mount` with `MNT_TREE_BENEATH`, Linux master's order):
    /// the source goes where the topmost mount at the resolved `target` is,
    /// on that mount's parent, and the topmost mount goes on the source's
    /// root, as it was. `target` must be the root of a mount on another
    /// (`EINVAL`, `do_lock_mount`); one on the mount below the namespace's
    /// root, as Linux master allows since ccfac16e0be5, is not supported
    /// (`EOPNOTSUPP`). Then the checks of a move are made on the parent, then those of
    /// `can_move_mount_beneath`: a source with a mount on its root, or in
    /// the topmost mount's tree, is `EINVAL`, and so is one a shared parent
    /// would propagate a copy onto (`propagation_would_overmount`). A
    /// locked topmost mount's lock passes to the source.
    pub fn move_mount_beneath(
        &self,
        source: &[u8],
        follow_source: bool,
        target: &[u8],
        follow_target: bool,
        paths: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, Errno> {
        self.attach_moved(source, follow_source, target, follow_target, paths, true)
    }
    fn attach_moved(
        &self,
        source: &[u8],
        follow_source: bool,
        target: &[u8],
        follow_target: bool,
        paths: &[Vec<u8>],
        beneath: bool,
    ) -> Result<Vec<Vec<u8>>, Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let from = (self.of_source()).walk(&entries, source, follow_source, false, true)?;
        let old = self.entry(&entries, &from);
        if old.point != from.path {
            return Err(Errno::EINVAL);
        }
        let to = self.walk_to_point(&entries, target, follow_target)?;
        let directory = |loc: &Loc| self.is_directory(&entries, loc);
        if directory(&from)? != directory(&to)? {
            return Err(Errno::EINVAL);
        }
        // Beneath the topmost mount there, also on a root a walk does not
        // step out of (`do_lock_mount`): on its parent, where it is.
        let to = if beneath {
            self.cross(&entries, to)
        } else {
            to
        };
        let top = self.entry(&entries, &to);
        // Beneath the namespace's root, where Linux master mounts on the
        // mount below it, which takes no mounts here: `EOPNOTSUPP`, once
        // the checks of the move and of `can_move_mount_beneath` pass.
        let mut unsupported = false;
        let dest = if beneath {
            let root = &entries[Self::root_index(&entries)];
            if top.point != to.path {
                return Err(Errno::EINVAL);
            }
            match Self::by_id(&entries, top.parent).filter(|p| p.id() != top.id()) {
                Some(parent) if !parent.hidden => parent,
                Some(_) => {
                    unsupported = true;
                    top
                }
                None if top.id() == root.id() && top.parent != top.id() => {
                    unsupported = true;
                    top
                }
                // A mount on nothing: an empty namespace's nullfs, or a
                // detached tree's root.
                None => return Err(Errno::EINVAL),
            }
        } else {
            top
        };
        if detached(&old.point) {
            let tree = old.point.split(|b| *b == b'/').nth(1).unwrap_or_default();
            // One an unmount left alone is in no namespace to move from.
            if old.token.unmounted.load(Ordering::SeqCst)
                || old.parent != old.id()
                || dest.point.split(|b| *b == b'/').nth(1) == Some(tree)
            {
                return Err(Errno::EINVAL);
            }
        } else {
            let root = &entries[Self::root_index(&entries)];
            if old.id() == root.id() || old.locked {
                return Err(Errno::EINVAL);
            }
            if Self::by_id(&entries, old.parent).is_some_and(|p| p.group != 0 && p.id() != old.id())
            {
                return Err(Errno::EINVAL);
            }
            if detached(&dest.point) {
                return Err(Errno::EINVAL);
            }
        }
        let moving = Self::tree(&entries, old.id(), true);
        let has = |id: &u64| Self::by_id(&entries, *id);
        if beneath {
            // `can_move_mount_beneath`.
            let overmounted = entries
                .iter()
                .any(|e| e.parent == old.id() && e.id() != old.id() && e.point == old.point);
            if overmounted || Self::tree(&entries, top.id(), true).contains(&old.id()) {
                return Err(Errno::EINVAL);
            }
            if unsupported {
                return Err(Errno::EOPNOTSUPP);
            }
            // A copy the parent would propagate onto `to` at its root.
            let overmounts = |to: &Entry| {
                dest.group != 0
                    && to.same_files(dest)
                    && to.root == dest.inside(&top.point)
                    && self.receives(to, dest.group)
            };
            if overmounts(top) || !detached(&old.point) && overmounts(old) {
                return Err(Errno::EINVAL);
            }
        }
        if dest.group != 0 && moving.iter().filter_map(has).any(|e| e.unbindable) {
            return Err(Errno::EINVAL);
        }
        // This namespace must not come to keep itself, nor an older one,
        // which may keep it.
        let own = self.table.namespace_id();
        let keeps = |e: &Entry| e.mount_namespace().is_some_and(|of| of <= own);
        if moving.iter().filter_map(has).any(keeps) {
            return Err(ELOOP);
        }
        let mut up = Some(dest);
        while let Some(at) = up {
            if at.id() == old.id() {
                return Err(ELOOP);
            }
            up = Self::by_id(&entries, at.parent).filter(|p| p.id() != at.id());
        }
        if self.root_is_gone(&entries, &from) {
            return Err(Errno::ENOENT);
        }
        if self.stays(&entries, old) || beneath && !top.runtime() {
            return Err(Errno::EOPNOTSUPP);
        }
        let (id, point, parent) = (old.id(), old.point.clone(), dest.id());
        // A detached tree's mounts come into the namespace (from Linux's
        // anonymous one); a mount of the namespace moves, the tree's root
        // alone (`mnt_notify_add(source_mnt)`).
        let told: Vec<(u64, MountChange)> = if detached(&old.point) {
            moving
                .iter()
                .filter_map(has)
                .map(|e| (e.token.unique, MountChange::Attach))
                .collect()
        } else {
            vec![(old.token.unique, MountChange::Move)]
        };
        let (over, over_locked) = (beneath.then(|| top.id()), top.locked);
        let shared = dest.group != 0;
        let mut fresh = Vec::new();
        if shared {
            for e in moving.iter().filter_map(has).filter(|e| e.group == 0) {
                fresh.push((e.id(), self.table.new_group()));
            }
        }
        let placed = paths
            .iter()
            .map(|p| {
                if moving.contains(&self.mount_of(&entries, p)) {
                    joined(&to.path, &relative(&point, p))
                } else {
                    p.clone()
                }
            })
            .collect();
        self.table.update(|entries| {
            for e in entries.iter_mut().filter(|e| moving.contains(&e.id())) {
                e.point = joined(&to.path, &relative(&point, &e.point));
                if let Some((_, group)) = fresh.iter().find(|(id, _)| *id == e.id()) {
                    e.group = *group;
                }
                if e.id() == id {
                    e.parent = parent;
                    // It takes over the topmost mount's job of hiding
                    // what is below (`attach_recursive_mnt`).
                    if over.is_some() && over_locked {
                        e.locked = true;
                    }
                }
            }
            if let Some(over) = over {
                for e in entries.iter_mut().filter(|e| e.id() == over) {
                    e.parent = id;
                    e.locked = false;
                }
            }
            Ok(())
        })?;
        // No longer detached, if it was.
        let kept = lock(&old.token.kept).take();
        drop(kept);
        self.table.tell(&told);
        // The moved tree propagates from its new parent as a new mount does.
        let moved = self.table.snapshot();
        let tree: Vec<Entry> = moving
            .iter()
            .filter_map(|id| Self::by_id(&moved, *id).cloned())
            .collect();
        if let Some(dest) = Self::by_id(&moved, parent) {
            let skip: BTreeSet<u64> = moving.iter().copied().collect();
            let spreads = self.propagated(&moved, dest, &to.path, &tree, &skip);
            self.attached(Vec::new(), spreads)?;
        }
        Ok(placed)
    }
    /// `pivot_root` (`path_pivot_root`, Linux master's order), with the
    /// resolved `new` root, `put_old` and the caller's `root`, each from the
    /// machine's root: a shared mount at `put_old`, under `new` or under the
    /// root is `EINVAL`, a locked `new` too; `new` or `put_old` on the
    /// root's mount `EBUSY`; then the root and `new` must be mounts' roots
    /// (`EINVAL`), `put_old` at or below `new`, and `new` below the root
    /// (`EINVAL`). The mount of `new` and those on it take the root's
    /// place, and the root's mount with the rest of its tree goes on
    /// `put_old`, `new` taking over its lock (`MNT_LOCKED`). Each of
    /// `paths` comes back where it now is, the root itself staying the
    /// root (`chroot_fs_refs`). No `put_old` is one on a mount of another
    /// namespace that is not shared: `EINVAL` where it would be reached from
    /// `new`.
    pub fn pivot_root(
        &self,
        new: &[u8],
        put_old: Option<&[u8]>,
        root: &[u8],
        paths: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let new_loc = (self.of_source()).walk(&entries, new, true, false, true)?;
        let old_loc = put_old
            .map(|put_old| self.walk_to_point(&entries, put_old, true))
            .transpose()?;
        // Its own may be below what covers it since.
        let root_loc = if self.root_from.is_some() && *root == self.root {
            self.root_loc(&entries)
        } else {
            self.walk(&entries, root, true, false, true)?
        };
        let new_mnt = self.entry(&entries, &new_loc);
        let old = old_loc.map(|loc| (self.entry(&entries, &loc), loc.path));
        let root_mnt = self.entry(&entries, &root_loc);
        let unmounted = |e: &Entry| e.token.unmounted.load(Ordering::SeqCst);
        if unmounted(root_mnt) || unmounted(new_mnt) {
            return Err(Errno::EINVAL);
        }
        let shared = |id: u64| Self::by_id(&entries, id).is_some_and(|e| e.group != 0);
        if old.as_ref().is_some_and(|(e, _)| e.group != 0)
            || shared(new_mnt.parent)
            || shared(root_mnt.parent)
        {
            return Err(Errno::EINVAL);
        }
        if new_mnt.locked {
            return Err(Errno::EINVAL);
        }
        let on_root = |e: &Entry| e.id() == root_mnt.id();
        if on_root(new_mnt) || old.as_ref().is_some_and(|(e, _)| on_root(e)) {
            return Err(EBUSY);
        }
        let Some((old_mnt, old_path)) = old else {
            return Err(Errno::EINVAL);
        };
        if root_loc.path != root_mnt.point || new_loc.path != new_mnt.point {
            return Err(Errno::EINVAL);
        }
        if !Self::reachable(&entries, old_mnt, old_path.clone(), new_mnt, &new_loc.path)
            || !Self::reachable(
                &entries,
                new_mnt,
                new_loc.path.clone(),
                root_mnt,
                &root_loc.path,
            )
        {
            return Err(Errno::EINVAL);
        }
        let new_tree = Self::tree(&entries, new_mnt.id(), true);
        let old_tree: Vec<u64> = Self::tree(&entries, root_mnt.id(), true)
            .into_iter()
            .filter(|id| !new_tree.contains(id))
            .collect();
        let (n, r) = (new_mnt.point.clone(), root_mnt.point.clone());
        let put = joined(&r, &relative(&n, &old_path));
        let place = |p: &[u8], id: u64| {
            if new_tree.contains(&id) {
                joined(&r, &relative(&n, p))
            } else if old_tree.contains(&id) {
                joined(&put, &relative(&r, p))
            } else {
                p.to_vec()
            }
        };
        let placed = paths
            .iter()
            .map(|p| {
                if *p == root_loc.path {
                    p.clone()
                } else {
                    place(p, self.mount_of(&entries, p))
                }
            })
            .collect();
        let (new_id, root_id, old_id) = (new_mnt.id(), root_mnt.id(), old_mnt.id());
        let told = [
            (root_mnt.token.unique, MountChange::Move),
            (new_mnt.token.unique, MountChange::Move),
        ];
        let (root_parent, root_locked) = (root_mnt.parent, root_mnt.locked);
        let numbers = Arc::clone(&self.table.numbers);
        let below = self.table.below;
        self.table.update(|entries| {
            Self::materialize(entries, &numbers, below);
            for e in entries.iter_mut() {
                let id = e.id();
                e.point = place(&e.point, id);
                if id == new_id {
                    e.parent = root_parent;
                    e.locked |= root_locked;
                } else if id == root_id {
                    e.parent = old_id;
                    e.locked = false;
                }
            }
            Ok(())
        })?;
        self.table.tell(&told);
        Ok(placed)
    }
    /// `umount2` of the root `id` of a namespace that sits on a nullfs, as one
    /// [`Self::new_namespace`] made does: the root and every mount on it
    /// leave the namespace, each made private and taken off the mount it
    /// was on (`umount_mnt`), and the nullfs below, uncovered, is the root
    /// that a process entering the namespace finds. The root, and each
    /// other one that a path of `paths` is on, stays as a tree of its own
    /// that no list shows, as [`Self::clone_tree`]'s does, kept while it is
    /// held; the rest go. Without `detach` a root in use or with others on
    /// it is `EBUSY`; a namespace on no nullfs, or with another root by now,
    /// is `EINVAL`. `paths` are
    /// each process's root and working directory, from the machine's root,
    /// and `on` the unique IDs of the mounts they are on ([`Self::held_on`]);
    /// this gives where they are now, and pins that keep the mounts they
    /// are on while they move.
    pub fn detach_root(
        &self,
        id: u64,
        detach: bool,
        paths: &[Vec<u8>],
        on: &[Option<u64>],
    ) -> Result<(Vec<Vec<u8>>, Vec<MountPin>), Errno> {
        let numbers = Arc::clone(&self.table.numbers);
        let (placed, pins, left, told) = self.table.update(|entries| {
            let below = entries.iter().position(|e| e.hidden).ok_or(Errno::EINVAL)?;
            let i = Self::root_index(entries);
            if entries[i].hidden
                || entries[i].id() != id
                || entries[i].parent != entries[below].id()
            {
                return Err(Errno::EINVAL);
            }
            let tree = Self::subtree(entries, id);
            if !detach && (tree.len() > 1 || entries[i].token.pins.load(Ordering::SeqCst) != 0) {
                return Err(EBUSY);
            }
            // The mount of the tree each path is on.
            let on: Vec<Option<(u64, Vec<u8>)>> = paths
                .iter()
                .zip(on.iter().copied().chain(std::iter::repeat(None)))
                .map(|(path, unique)| {
                    Self::held_on(entries, &tree, path, unique).map(|e| (e.id(), e.point.clone()))
                })
                .collect();
            let mut kept: BTreeSet<u64> = on.iter().flatten().map(|(id, _)| *id).collect();
            kept.insert(id);
            let pinned = entries.iter().filter(|e| e.pinned()).map(Entry::id);
            kept.extend(pinned.filter(|id| tree.contains(id)));
            let placed = paths
                .iter()
                .zip(&on)
                .map(|(path, on)| match on {
                    Some((id, point)) => joined(&alone(*id), &relative(point, path)),
                    None => path.clone(),
                })
                .collect();
            let mut left = Vec::new();
            let mut told = Vec::new();
            let mut pins = Vec::new();
            for e in entries.iter_mut().filter(|e| tree.contains(&e.id())) {
                told.push(e.token.unique);
                left.push((e.group, e.master));
                if kept.contains(&e.id()) {
                    (e.group, e.master) = (0, 0);
                    e.point = alone(e.id());
                    e.token.unmounted.store(true, Ordering::SeqCst);
                    e.parent = e.id();
                    pins.push(MountPin::new(&e.token));
                }
            }
            entries.retain(|e| !tree.contains(&e.id()) || kept.contains(&e.id()));
            let below = entries.iter().position(|e| e.hidden).ok_or(Errno::EINVAL)?;
            let mut root = entries.remove(below);
            root.backing = Backing::Memory(nullfs(&numbers));
            root.source = b"nullfs".to_vec();
            root.flags = 0;
            root.hidden = false;
            entries.insert(0, root);
            Ok((placed, pins, left, told))
        })?;
        for (group, master) in left {
            numbers.left(group, master);
        }
        let changes: Vec<(u64, MountChange)> = told
            .into_iter()
            .map(|unique| (unique, MountChange::Detach))
            .collect();
        self.table.tell(&changes);
        Ok((placed, pins))
    }
    /// The mount of `tree` that a root or a working directory at `path` is
    /// on: the one with the unique ID `unique` it was set on, as Linux's
    /// `struct path` keeps its mount, if that one is in `tree` and holds
    /// `path`; with none told, the one deepest at `path`. A mount put on
    /// top of the one it was set on does not hold it.
    fn held_on<'a>(
        entries: &'a [Entry],
        tree: &BTreeSet<u64>,
        path: &[u8],
        unique: Option<u64>,
    ) -> Option<&'a Entry> {
        // A path in a detached tree is on that tree's mounts only.
        let shown = |e: &&Entry| {
            !e.hidden && detached(&e.point) == detached(path) && within(path, &e.point)
        };
        match unique {
            Some(unique) => entries.iter().find(|e| e.token.unique == unique),
            None => entries.iter().filter(shown).max_by_key(|e| e.point.len()),
        }
        .filter(|e| shown(e) && tree.contains(&e.id()))
    }
    /// Whether `path`, in the kernel's own `/proc` or `/dev` from start-up
    /// ([`GeneratedSource::shallow`]), shows its files: no other mount is at it or
    /// above it but the root. Those two stay where they are whatever becomes of the
    /// root, though the table has them go along with it.
    #[must_use]
    pub fn on_kernel_own(&self, path: &[u8]) -> bool {
        let own = |e: &Entry| matches!(&e.backing, Backing::Generated(fs) if fs.0.shallow);
        let entries = self.table.snapshot();
        !(entries.iter()).any(|e| !e.hidden && e.point != b"/" && within(path, &e.point) && !own(e))
    }
    /// Whether `path` is on a mount that was unmounted and is only held,
    /// which takes no mount.
    #[must_use]
    pub fn on_unmounted(&self, path: &[u8]) -> bool {
        detached(path) && {
            let entries = self.table.snapshot();
            let loc = self.locate(&entries, path, true);
            let on = self.entry(&entries, &loc);
            on.token.unmounted.load(Ordering::SeqCst)
        }
    }
    /// Whether `path`, its last link followed with `follow`, is the root of a
    /// bind mount whose source was removed, which takes no mount either, and
    /// whether that was a directory.
    #[must_use]
    pub fn on_removed_root(&self, path: &[u8], follow: bool) -> Option<bool> {
        if !self.table.numbers.binds.load(Ordering::SeqCst) && !self.is_removed(path) {
            return None;
        }
        let entries = self.table.snapshot();
        let loc = (self.walk_keeping(&entries, path, follow, false, true)).ok()?;
        if !self.root_is_gone(&entries, &loc) {
            return None;
        }
        self.is_directory(&entries, &loc).ok()
    }
    /// What `MNT_DETACH` of the mount `id` takes, as the mounts are now: it
    /// and those on it, and with `propagates` what the unmount propagates
    /// to, table by table ([`Self::umount_spread`]). The removal of the file
    /// it is on takes each mount there, but propagates nowhere.
    #[must_use]
    pub fn leaving(&self, id: u64, propagates: bool) -> Departure {
        let entries = self.table.snapshot();
        let tree = Self::subtree(&entries, id);
        let mut out = vec![Leaving {
            table: Arc::clone(&self.table),
            entries: Arc::clone(&entries),
            tree: tree.clone(),
        }];
        let spread = if propagates && Self::runtime_index(&entries, id).is_some() {
            self.umount_spread(&entries, &tree, id)
        } else {
            Vec::new()
        };
        for u in spread.iter().cloned() {
            match out.iter_mut().find(|l| Arc::ptr_eq(&l.table, &u.table)) {
                Some(leaving) => leaving.tree.extend(u.gone),
                None => out.push(Leaving {
                    table: u.table,
                    entries: u.entries,
                    tree: u.gone,
                }),
            }
        }
        Departure {
            id,
            spread,
            tables: out,
        }
    }
    /// Takes away what `departure` says ([`Self::leaving`]), where the
    /// mounts `staying` that go stay as trees of their own that
    /// no list shows, each alone, as Linux's `umount_mnt` leaves it, kept
    /// while it is held. This gives pins that keep them while the processes
    /// on them move there.
    pub fn umount_keeping(
        &self,
        departure: Departure,
        staying: Vec<Staying>,
    ) -> Result<Vec<MountPin>, Errno> {
        let pins = staying
            .iter()
            .flat_map(|stay| &stay.held)
            .map(|e| MountPin::new(&e.token))
            .collect();
        self.take(departure.id, true, departure.spread)?;
        for Staying { table, held, .. } in staying {
            if held.is_empty() {
                continue;
            }
            table.update(|entries| {
                for mut e in held {
                    // As they are now: a remount may have changed them since it
                    // was found to go.
                    e.flags = e.token.flags.load(Ordering::SeqCst);
                    (e.group, e.master) = (0, 0);
                    e.point = alone(e.id());
                    e.token.unmounted.store(true, Ordering::SeqCst);
                    e.parent = e.id();
                    entries.push(e);
                }
                Ok(())
            })?;
        }
        Ok(pins)
    }
    /// Unmounts the tmpfs mount `id` (`umount_tree`): with `detach` it and
    /// every mount on it go at once, its open files staying usable;
    /// without, a mount in use or with others on it is `EBUSY`
    /// (`propagate_mount_busy`). Each is made private as it goes. The root
    /// of an empty namespace, on no other mount, is `EINVAL`
    /// (`mnt_has_parent`).
    pub fn umount(&self, id: u64, detach: bool) -> Result<(), Errno> {
        // What goes from the peers and slaves (`propagate_umount`), each
        // with nothing on it in use unless `detach` (`propagate_mount_busy`).
        let before = self.table.snapshot();
        if Self::by_id(&before, id).is_some_and(Entry::on_nothing) {
            return Err(Errno::EINVAL);
        }
        let spread = match Self::runtime_index(&before, id) {
            Some(i)
                if detach
                    || !before.iter().any(|e| e.parent == id)
                        && before[i].token.pins.load(Ordering::SeqCst) == 0 =>
            {
                self.umount_spread(&before, &Self::subtree(&before, id), id)
            }
            _ => Vec::new(),
        };
        if !detach
            && spread.iter().any(|u| {
                u.entries
                    .iter()
                    .any(|e| u.gone.contains(&e.id()) && e.token.pins.load(Ordering::SeqCst) != 0)
            })
        {
            return Err(EBUSY);
        }
        self.take(id, detach, spread)
    }
    /// [`Self::umount`] of `id`, with `spread` as what goes and moves
    /// elsewhere.
    fn take(&self, id: u64, detach: bool, spread: Vec<Unmounted>) -> Result<(), Errno> {
        let gone = self.table.update(|entries| {
            let i = Self::runtime_index(entries, id).ok_or(Errno::EINVAL)?;
            if entries[i].on_nothing() {
                return Err(Errno::EINVAL);
            }
            if !detach
                && (entries.iter().any(|e| e.parent == id)
                    || entries[i].token.pins.load(Ordering::SeqCst) != 0)
            {
                return Err(EBUSY);
            }
            let mut gone = BTreeSet::from([id]);
            loop {
                let more: Vec<u64> = entries
                    .iter()
                    .filter(|e| gone.contains(&e.parent) && !gone.contains(&e.id()))
                    .map(Entry::id)
                    .collect();
                if more.is_empty() {
                    break;
                }
                gone.extend(more);
            }
            let left: Vec<(u64, u64)> = entries
                .iter()
                .filter(|e| gone.contains(&e.id()))
                .map(|e| (e.group, e.master))
                .collect();
            let told: Vec<u64> = Self::tree(entries, id, true)
                .into_iter()
                .filter_map(|id| Self::by_id(entries, id))
                .filter(|e| !detached(&e.point))
                .map(|e| e.token.unique)
                .collect();
            entries.retain(|e| !gone.contains(&e.id()));
            Ok((left, told))
        })?;
        let (mut left, told) = gone;
        // Each table's moves (`reparent`), then what goes from it.
        let mut tells: Vec<(Arc<MountTable>, Vec<u64>, Vec<u64>)> =
            vec![(Arc::clone(&self.table), Vec::new(), told)];
        for Unmounted {
            table,
            entries: before,
            gone,
            moved,
        } in spread
        {
            let slid: Vec<u64> = moved
                .iter()
                .filter_map(|(child, _)| Self::by_id(&before, *child))
                .map(|e| e.token.unique)
                .collect();
            let removed = table.update(|entries| {
                let removed: Vec<(u64, u64, u64)> = entries
                    .iter()
                    .filter(|e| gone.contains(&e.id()))
                    .map(|e| (e.token.unique, e.group, e.master))
                    .collect();
                for e in entries.iter_mut() {
                    if let Some((_, to)) = moved.iter().find(|(child, _)| *child == e.id()) {
                        e.parent = *to;
                    }
                }
                entries.retain(|e| !gone.contains(&e.id()));
                Ok(removed)
            })?;
            left.extend(removed.iter().map(|(_, group, master)| (*group, *master)));
            let ids: Vec<u64> = removed.iter().map(|(unique, ..)| *unique).collect();
            match tells.iter_mut().find(|(t, ..)| Arc::ptr_eq(t, &table)) {
                Some((_, moves, told)) => {
                    moves.extend(slid);
                    told.extend(ids);
                }
                None => tells.push((table, slid, ids)),
            }
        }
        for (group, master) in left {
            self.table.numbers.left(group, master);
        }
        for (table, moves, told) in tells {
            let changes: Vec<(u64, MountChange)> = moves
                .into_iter()
                .map(|unique| (unique, MountChange::Move))
                .chain(told.into_iter().map(|unique| (unique, MountChange::Detach)))
                .collect();
            table.tell(&changes);
        }
        Ok(())
    }
    /// The mount `id` and every mount on it, and on those.
    fn subtree(entries: &[Entry], id: u64) -> BTreeSet<u64> {
        let mut gone = BTreeSet::from([id]);
        loop {
            let more: Vec<u64> = entries
                .iter()
                .filter(|e| gone.contains(&e.parent) && !gone.contains(&e.id()))
                .map(Entry::id)
                .collect();
            if more.is_empty() {
                return gone;
            }
            gone.extend(more);
        }
    }
    /// What `propagate_umount` takes away with the mounts `gone` of this
    /// table (`entries`), table by table: each with the table's mounts, the
    /// ones that go, and the mounts that move down onto the parent of one
    /// that goes. For each mount in `gone` on a shared parent, the mount at
    /// the same place on each other mount the parent's peer group
    /// propagates to goes too, once nothing is on it but what goes as
    /// well, or a mount on its root, which takes its place (`trim_one`,
    /// `reparent`). Those at the place of `root`, the mount unmounted, are
    /// no longer locked (`propagate_mount_unlock`); any other locked one
    /// goes only with its parent (`handle_locked`).
    fn umount_spread(
        &self,
        entries: &Arc<Vec<Entry>>,
        gone: &BTreeSet<u64>,
        root: u64,
    ) -> Vec<Unmounted> {
        let shared: Vec<(&Entry, &Entry)> = entries
            .iter()
            .filter(|e| gone.contains(&e.id()))
            .filter_map(|e| {
                Self::by_id(entries, e.parent)
                    .filter(|p| p.id() != e.id() && p.group != 0)
                    .map(|p| (e, p))
            })
            .collect();
        if shared.is_empty() {
            return Vec::new();
        }
        let tables: Vec<(Arc<MountTable>, Arc<Vec<Entry>>)> = self
            .table
            .numbers
            .tables()
            .into_iter()
            .map(|t| {
                let table = t.shared();
                let snapshot = if Arc::ptr_eq(&table, &self.table) {
                    Arc::clone(entries)
                } else {
                    table.snapshot()
                };
                (table, snapshot)
            })
            .collect();
        let mut out = Vec::new();
        for (table, es) in tables {
            let mut taken = BTreeSet::new();
            let mut unlocked = BTreeSet::new();
            for (e, parent) in &shared {
                let place = parent.inside(&e.point);
                for m in es.iter().filter(|m| {
                    m.id() != parent.id()
                        && !gone.contains(&m.id())
                        && !detached(&m.point)
                        && within(&place, &m.root)
                        && m.same_files(parent)
                        && self.receives(m, parent.group)
                }) {
                    let at = joined(&m.point, &relative(&m.root, &place));
                    for c in es
                        .iter()
                        .filter(|c| c.parent == m.id() && c.id() != m.id() && c.point == at)
                    {
                        taken.insert(c.id());
                        if e.id() == root {
                            unlocked.insert(c.id());
                        }
                    }
                }
            }
            // Only those with nothing else on them.
            let mut moved: Vec<(u64, u64)>;
            loop {
                moved = Vec::new();
                let kept: Vec<u64> = taken
                    .iter()
                    .copied()
                    .filter(|id| {
                        let Some(c) = Self::by_id(&es, *id) else {
                            return false;
                        };
                        if c.locked && !unlocked.contains(id) && !taken.contains(&c.parent) {
                            return true;
                        }
                        let on: Vec<&Entry> = es
                            .iter()
                            .filter(|o| {
                                o.parent == *id && o.id() != *id && !taken.contains(&o.id())
                            })
                            .collect();
                        match on.as_slice() {
                            [] => false,
                            [o] if o.point == c.point => {
                                moved.push((o.id(), c.parent));
                                false
                            }
                            _ => true,
                        }
                    })
                    .collect();
                if kept.is_empty() {
                    break;
                }
                for id in kept {
                    taken.remove(&id);
                }
            }
            if !taken.is_empty() {
                out.push(Unmounted {
                    table,
                    entries: es,
                    gone: taken,
                    moved,
                });
            }
        }
        out
    }
    /// `MNT_EXPIRE` of mount `id`, not in use and with no mounts on it
    /// (else `EBUSY`): the first call marks it and is `EAGAIN`, the next
    /// unmounts it. Nothing clears the mark, where Linux's every use of the
    /// mount does.
    pub fn expire(&self, id: u64) -> Result<(), Errno> {
        let marked = self.table.update(|entries| {
            let i = Self::runtime_index(entries, id).ok_or(Errno::EINVAL)?;
            if entries[i].on_nothing() {
                return Err(Errno::EINVAL);
            }
            if entries.iter().any(|e| e.parent == id)
                || entries[i].token.pins.load(Ordering::SeqCst) != 0
            {
                return Err(EBUSY);
            }
            Ok(entries[i].token.expiry.swap(true, Ordering::SeqCst))
        })?;
        if !marked {
            return Err(Errno::EAGAIN);
        }
        self.umount(id, false)
    }
    /// The mount `id` and, with `recurse`, every mount on it, in the order
    /// Linux's `next_mnt` takes them: a mount, then each on it in the order
    /// they were made.
    fn tree(entries: &[Entry], id: u64, recurse: bool) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        while let Some(at) = stack.pop() {
            out.push(at);
            if recurse {
                stack.extend(
                    entries
                        .iter()
                        .filter(|e| e.parent == at && e.id() != at)
                        .map(Entry::id)
                        .rev(),
                );
            }
        }
        out
    }
    /// `do_change_type` of mount `id`, and with `recurse` of each mount on
    /// it (`change_mnt_propagation`). A shared one is in a peer group,
    /// a new one if it was in none (`invent_group_ids`), and is no longer
    /// unbindable. Any other type takes it out of its peer group: its
    /// slaves then follow a peer, or with none left its own master, which
    /// a slave then follows too; a private or an unbindable one has no
    /// master.
    pub fn change_type(&self, id: u64, kind: Propagation, recurse: bool) -> Result<(), Errno> {
        self.swept();
        self.take_type(id, kind, recurse)?;
        self.mount_changed(id);
        Ok(())
    }
    /// Counts a change of mount `id`, unless it is in a detached tree.
    fn mount_changed(&self, id: u64) {
        let entries = self.table.snapshot();
        if Self::by_id(&entries, id).is_some_and(|e| !detached(&e.point)) {
            self.table.changed();
        }
    }
    /// [`Self::change_type`] without counting the change.
    fn take_type(&self, id: u64, kind: Propagation, recurse: bool) -> Result<(), Errno> {
        let numbers = &self.table.numbers;
        let ids = Self::tree(&self.table.snapshot(), id, recurse);
        for id in ids {
            let mut left = None;
            let fresh = (kind == Propagation::Shared)
                .then(|| {
                    let entries = self.table.snapshot();
                    let e = entries.iter().find(|e| e.id() == id)?;
                    (e.group == 0).then(|| self.table.new_group())
                })
                .flatten();
            self.table.update(|entries| {
                let Some(at) = entries.iter().position(|e| e.id() == id) else {
                    return Ok(());
                };
                let group = entries[at].group;
                let e = &mut entries[at];
                if kind == Propagation::Shared {
                    if let Some(fresh) = fresh {
                        e.group = fresh;
                    }
                    e.unbindable = false;
                    return Ok(());
                }
                // A slave follows the peers it leaves, in any namespace. With
                // none left, `left` gives it the master it had.
                let mut master = e.master;
                if group != 0 {
                    e.group = 0;
                    left = Some((group, e.master));
                    master = group;
                }
                match kind {
                    Propagation::Slave => e.master = master,
                    _ => {
                        e.master = 0;
                        e.unbindable = kind == Propagation::Unbindable;
                    }
                }
                Ok(())
            })?;
            if let Some((group, master)) = left {
                numbers.left(group, master);
            }
        }
        Ok(())
    }
    /// `mount_setattr`'s change of mount `id` and, with `recurse`, of each
    /// mount on it (`mount_setattr_prepare`, then `mount_setattr_commit`):
    /// each one's flags lose `clear` and gain `set`; one whose locked flags
    /// would change is `EPERM` (`can_change_locked_flags`), and one made
    /// read-only with a file open for writing on it `EBUSY`
    /// (`mnt_hold_writers`), changing none. Then each takes `propagation`,
    /// as [`Self::change_type`] gives it. A mount of a detached tree but
    /// for its root is `EINVAL` (`anon_ns_root`), and so is one that was
    /// unmounted.
    pub fn set_attributes(
        &self,
        id: u64,
        recurse: bool,
        clear: u32,
        set: u32,
        propagation: Option<Propagation>,
    ) -> Result<(), Errno> {
        use mount_flags::*;
        self.swept();
        self.table.update(|entries| {
            let e = Self::by_id(entries, id).ok_or(Errno::EINVAL)?;
            let unmounted = e.token.unmounted.load(Ordering::SeqCst);
            if unmounted || detached(&e.point) && e.parent != e.id() {
                return Err(Errno::EINVAL);
            }
            // The first of the tree that fails is the one that tells.
            let tree = Self::tree(entries, id, recurse);
            let ids: BTreeSet<_> = tree.iter().copied().collect();
            let mut states: Vec<_> = entries
                .iter()
                .filter(|m| ids.contains(&m.id()))
                .map(|m| Arc::clone(&m.token.state))
                .collect();
            let _changing = changing(&mut states);
            let flags = |m: &Entry| (m.flags & !clear | set) & SETTABLE;
            for m in tree.iter().filter_map(|id| Self::by_id(entries, *id)) {
                for (lock, flag) in [
                    (LOCK_READONLY, READONLY),
                    (LOCK_NODEV, NODEV),
                    (LOCK_NOSUID, NOSUID),
                    (LOCK_NOEXEC, NOEXEC),
                ] {
                    if m.locks & lock != 0 && flags(m) & flag == 0 {
                        return Err(Errno::EPERM);
                    }
                }
                if m.locks & LOCK_ATIME != 0 && m.flags & ATIME != flags(m) & ATIME {
                    return Err(Errno::EPERM);
                }
                // One that is read-only may still have a writer, from before
                // its superblock became writable again.
                if set & READONLY != 0 && m.flags & READONLY == 0 && m.has_writers() {
                    return Err(EBUSY);
                }
            }
            for m in entries.iter_mut().filter(|m| ids.contains(&m.id())) {
                m.set_flags(flags(m));
            }
            Ok(())
        })?;
        if let Some(kind) = propagation {
            self.take_type(id, kind, recurse)?;
        }
        self.mount_changed(id);
        Ok(())
    }
    /// `do_reconfigure_mnt` of mount `id` (`MS_REMOUNT | MS_BIND`): its
    /// flags become `flags`; to make it read-only, no file may be open for
    /// writing on it (`mnt_make_readonly`, `EBUSY`).
    pub fn reconfigure_mount(&self, id: u64, flags: u32) -> Result<(), Errno> {
        self.table.update(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e.id() == id)
                .ok_or(Errno::EINVAL)?;
            let state = Arc::clone(&e.token.state);
            let _changing = lock(&state.changing);
            if flags & mount_flags::READONLY != 0
                && e.flags & mount_flags::READONLY == 0
                && e.has_writers()
            {
                return Err(EBUSY);
            }
            e.set_flags(flags & mount_flags::SETTABLE);
            Ok(())
        })?;
        self.mount_changed(id);
        Ok(())
    }
    /// `reconfigure_super` of mount `id`'s superblock, then its `flags`
    /// (`do_remount`), or with none the superblock alone, in whichever
    /// namespace it is: to make the superblock read-only, no file may be
    /// open for writing on any of its mounts, nor any of its files be in use
    /// with no name left, but for the root, a host folder, `/dev` and
    /// `/dev/mqueue`, which do not count those (`sb_prepare_remount_readonly`, `EBUSY`), and `read_only` none
    /// leaves that as it is; then `configure` checks and makes a tmpfs's new
    /// settings from the old ones (none for the lower file system's) and the
    /// blocks and inodes its files use, and `common` its other flags from the
    /// old ones (none leaves them).
    pub fn reconfigure(
        &self,
        id: u64,
        read_only: impl Into<Option<bool>>,
        flags: Option<u32>,
        common: Option<&dyn Fn(u64) -> CommonFlags>,
        configure: &mut dyn FnMut(InUse<'_>) -> Result<Option<Settings>, Errno>,
    ) -> Result<(), Errno> {
        let read_only = read_only.into();
        let table = self.holder(id).ok_or(Errno::EINVAL)?;
        table.update(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e.id() == id)
                .ok_or(Errno::EINVAL)?;
            let state = Arc::clone(&e.token.state);
            let _changing = lock(&state.changing);
            Self::reconfigure_super(&state, e.memory(), read_only, common, configure)?;
            if let Some(flags) = flags {
                e.set_flags(flags & mount_flags::SETTABLE);
            }
            Ok(())
        })?;
        if flags.is_some() {
            self.mount_changed(id);
        }
        Ok(())
    }
    /// [`Self::reconfigure`] of the superblock `held` alone, mounted or not.
    pub fn reconfigure_held(
        &self,
        held: &SuperHeld,
        read_only: Option<bool>,
        common: Option<&dyn Fn(u64) -> CommonFlags>,
        configure: &mut dyn FnMut(InUse<'_>) -> Result<Option<Settings>, Errno>,
    ) -> Result<(), Errno> {
        let _changing = lock(&held.state.changing);
        Self::reconfigure_super(
            &held.state,
            held.memory.as_ref(),
            read_only,
            common,
            configure,
        )
    }
    /// What [`Self::reconfigure`] does to a superblock: `state`, and a
    /// tmpfs's own in `memory`. The caller holds `state.changing`.
    fn reconfigure_super(
        state: &SuperState,
        memory: Option<&Arc<Superblock>>,
        read_only: Option<bool>,
        common: Option<&dyn Fn(u64) -> CommonFlags>,
        configure: &mut dyn FnMut(InUse<'_>) -> Result<Option<Settings>, Errno>,
    ) -> Result<(), Errno> {
        let was = state.read_only.load(Ordering::SeqCst);
        let read_only = read_only.unwrap_or(was);
        if read_only
            && !was
            && (state.writers.load(Ordering::SeqCst) != 0
                || memory.is_some_and(|sb| sb.fs.removed_in_use()))
        {
            return Err(EBUSY);
        }
        match memory {
            Some(sb) => {
                let stats = sb.fs.statfs(b"/")?;
                let used = stats.blocks.saturating_sub(stats.blocks_free);
                let files = stats.files.saturating_sub(stats.files_free);
                let mut settings = lock(&sb.settings);
                if let Some(new) = configure(Some((&settings, used, files)))? {
                    sb.usage.set_limits(new.blocks, new.inodes);
                    sb.usage.set_huge(Huge::shown_in(&new.super_options));
                    *settings = new;
                }
            }
            None => {
                configure(None)?;
            }
        }
        state.read_only.store(read_only, Ordering::SeqCst);
        if let Some(common) = common {
            let new = common(state.common.load(Ordering::SeqCst));
            state.common.store(new.flags, Ordering::SeqCst);
            *lock(&state.shown) = new.shown;
        }
        Ok(())
    }
    /// The copies `propagate_mnt` makes of `tree`, mounts going at `point`
    /// on `dest`, its root first and each mount before those on it: when
    /// `dest` is shared, one for each other mount its peer group
    /// propagates to, in this table (`entries`) and the others, whose root
    /// holds the place (`is_subdir`), but for those in `skip` and detached
    /// trees. A peer's copies are peers of `tree`'s mounts; a slave's are
    /// slaves of the copies its master's peer group got (or of what that
    /// group's own masters got, for none), and when the slave is shared,
    /// peers of the copies its own peers get, in new peer groups
    /// (`propagate_one`, `CL_MAKE_SHARED`, `CL_SLAVE`). A copy into a
    /// namespace of another owner is locked (`CL_UNPRIVILEGED`). A mount
    /// already at the place goes on the copy's root.
    fn propagated(
        &self,
        entries: &Arc<Vec<Entry>>,
        dest: &Entry,
        point: &[u8],
        tree: &[Entry],
        skip: &BTreeSet<u64>,
    ) -> Vec<Spread> {
        let Some(top) = tree.first() else {
            return Vec::new();
        };
        if dest.group == 0 {
            return Vec::new();
        }
        let owner = |table: &MountTable| table.owner().map(|o| Arc::as_ptr(&o).cast::<()>());
        let own_owner = owner(&self.table);
        let numbers = &self.table.numbers;
        let tables: Vec<(Arc<MountTable>, Arc<Vec<Entry>>)> = numbers
            .tables()
            .into_iter()
            .map(|t| {
                let table = t.shared();
                let snapshot = if Arc::ptr_eq(&table, &self.table) {
                    Arc::clone(entries)
                } else {
                    table.snapshot()
                };
                (table, snapshot)
            })
            .collect();
        let place = dest.inside(point);
        let mut spreads: Vec<Spread> = Vec::new();
        // A level: a peer group, the masters its copies take, and their
        // own groups once one is made.
        struct Level {
            group: u64,
            masters: Vec<u64>,
            groups: Option<Vec<u64>>,
        }
        let mut levels = vec![Level {
            group: dest.group,
            masters: tree.iter().map(|e| e.master).collect(),
            groups: Some(tree.iter().map(|e| e.group).collect()),
        }];
        let mut seen = BTreeSet::from([dest.group]);
        let mut next = 0;
        while next < levels.len() {
            let group = levels[next].group;
            let receivers: Vec<(usize, Entry)> = tables
                .iter()
                .enumerate()
                .flat_map(|(i, (_, es))| {
                    es.iter()
                        .filter(|m| {
                            (m.group == group || m.group == 0 && m.master == group)
                                && m.id() != dest.id()
                                && !skip.contains(&m.id())
                                && !detached(&m.point)
                                && within(&place, &m.root)
                                && m.same_files(dest)
                        })
                        .map(move |m| (i, m.clone()))
                })
                .collect();
            for (i, m) in receivers {
                let (table, es) = &tables[i];
                let level = &mut levels[next];
                let (groups, masters): (Vec<u64>, Vec<u64>) = if m.group == group {
                    let groups = level
                        .groups
                        .get_or_insert_with(|| {
                            tree.iter().map(|_| self.table.new_group()).collect()
                        })
                        .clone();
                    (groups, level.masters.clone())
                } else {
                    // A slave of no peer group of its own.
                    let masters = level
                        .groups
                        .clone()
                        .unwrap_or_else(|| level.masters.clone());
                    (vec![0; tree.len()], masters)
                };
                let at = joined(&m.point, &relative(&m.root, &place));
                let locked = owner(table) != own_owner;
                let mut ids = BTreeMap::new();
                let mut added = Vec::with_capacity(tree.len());
                for (k, e) in tree.iter().enumerate() {
                    let parent = if k == 0 { m.id() } else { ids[&e.parent] };
                    let point = joined(&at, &relative(&top.point, &e.point));
                    let mut copy = e.cloned(
                        numbers,
                        e.root.clone(),
                        parent,
                        point,
                        false,
                        e.token.last.get(),
                    );
                    copy.group = groups[k];
                    copy.master = masters[k];
                    copy.unbindable = false;
                    if locked {
                        copy.locked = true;
                        copy.locks = lock_flags(copy.flags, copy.locks);
                    }
                    ids.insert(e.id(), copy.id());
                    added.push(copy);
                }
                let root = added[0].id();
                let tucked = es
                    .iter()
                    .filter(|c| c.parent == m.id() && c.id() != m.id() && c.point == at)
                    .map(|c| (c.id(), root))
                    .collect();
                spreads.push(Spread {
                    table: Arc::clone(table),
                    added,
                    tucked,
                });
            }
            // The shared slaves of the group: each group a level of its own.
            let below: Vec<u64> = tables
                .iter()
                .flat_map(|(_, es)| es.iter())
                .filter(|m| m.master == group && m.group != 0)
                .map(|m| m.group)
                .collect();
            for slave in below {
                if seen.insert(slave) {
                    let level = &levels[next];
                    let masters = level
                        .groups
                        .clone()
                        .unwrap_or_else(|| level.masters.clone());
                    levels.push(Level {
                        group: slave,
                        masters,
                        groups: None,
                    });
                }
            }
            next += 1;
        }
        spreads
    }
    /// Whether the peer group `group` propagates to `to`: `to` is in it,
    /// or a master up `to`'s chain of masters is (`propagation_would_overmount`).
    fn receives(&self, to: &Entry, group: u64) -> bool {
        let mut at = to.group;
        let mut master = to.master;
        loop {
            if at == group {
                return true;
            }
            if master == 0 {
                return false;
            }
            at = master;
            master = self.table.numbers.master_of(master);
        }
    }
    /// The peer group nearest along `e`'s masters with a member in this
    /// namespace (`get_dominating_id`), 0 for none.
    fn dominating(&self, entries: &[Entry], e: &Entry) -> u64 {
        let mut group = e.master;
        for _ in 0..64 {
            if group == 0 || entries.iter().any(|m| m.group == group) {
                return group;
            }
            group = self.table.numbers.master_of(group);
        }
        0
    }
}

impl FileSystem for NamespacedFs {
    fn rooted(&self, root: &[u8]) -> Option<Arc<dyn FileSystem>> {
        let view = if root == b"/" {
            Arc::clone(&self.lower)
        } else {
            self.lower.rooted(root)?
        };
        Some(Arc::new(Self {
            lower: Arc::clone(&self.lower),
            view,
            settled: self.settled.clone(),
            table: Arc::clone(&self.table),
            root: root.to_vec(),
            root_from: (self.below.clone()).filter(|from| from.rest(root).is_some()),
            failfs: false,
            lower_devices: self.lower_devices,
            types: Vec::new(),
            below: None,
            source_below: None,
            allowed: None,
        }))
    }
    fn failfs_rooted(&self) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(Self {
            lower: Arc::clone(&self.lower),
            view: self.lower.failfs_rooted()?,
            settled: self.settled.clone(),
            table: Arc::clone(&self.table),
            root: b"/".to_vec(),
            root_from: None,
            failfs: true,
            lower_devices: self.lower_devices,
            types: Vec::new(),
            below: None,
            source_below: None,
            allowed: None,
        }))
    }
    fn below(&self, mount: &HeldMount, start: &[u8]) -> Option<Arc<dyn FileSystem>> {
        let below = Below {
            on: mount.unique(),
            path: start.to_vec(),
            other: None,
            removed: None,
        };
        below.found(&self.table.snapshot())?;
        Some(Arc::new(self.starting(below)))
    }
    fn below_either(
        &self,
        mount: &HeldMount,
        [start, other]: [&[u8]; 2],
    ) -> Option<Arc<dyn FileSystem>> {
        let below = Below {
            on: mount.unique(),
            path: start.to_vec(),
            other: Some(other.to_vec()),
            removed: None,
        };
        let entries = self.table.snapshot();
        below.found(&entries)?;
        below.of(other).found(&entries)?;
        Some(Arc::new(self.starting(below)))
    }
    fn place(&self, path: &[u8]) -> Result<Option<(HeldMount, Vec<u8>)>, Errno> {
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, true, false, true)?;
        let token = &self.entry(&entries, &loc).token;
        let mount = HeldMount(Arc::clone(token) as Arc<dyn Pinned>);
        Ok(Some((mount, loc.path)))
    }
    fn entry_place(&self, path: &[u8]) -> Option<Place> {
        self.place_of(path).ok()
    }
    fn allowed_by(&self, writer: &MountPin) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(Self {
            lower: Arc::clone(&self.lower),
            view: Arc::clone(&self.view),
            settled: self.settled.clone(),
            table: Arc::clone(&self.table),
            root: self.root.clone(),
            root_from: self.root_from.clone(),
            failfs: self.failfs,
            lower_devices: self.lower_devices,
            types: self.types.clone(),
            below: self.below.clone(),
            source_below: None,
            allowed: Some(writer.clone()),
        }))
    }
    fn removed_on(&self, on: u64, place: &[u8], inode: u64) -> Option<HeldMount> {
        let entries = self.table.snapshot();
        let held = entries.iter().find(|e| e.token.unique == on)?;
        let mount = HeldMount(Arc::clone(&held.token) as Arc<dyn Pinned>);
        self.at_removed(&mount, place, inode)?;
        Some(mount)
    }
    fn at_removed(
        &self,
        mount: &HeldMount,
        start: &[u8],
        inode: u64,
    ) -> Option<Arc<dyn FileSystem>> {
        let removed = Below {
            on: mount.unique(),
            path: start.to_vec(),
            other: None,
            removed: Some(inode),
        };
        let entries = self.table.snapshot();
        let at = removed.found(&entries)?;
        let there = self.starting(removed);
        there.lstat(&entries, &at).ok()?;
        Some(Arc::new(there))
    }
    fn is_removed(&self, path: &[u8]) -> bool {
        let removed = |below: &&Below| below.removed.is_some() && below.path == path;
        self.below.as_ref().filter(removed).is_some()
    }
    fn removed_above(&self, inode: u64) -> Option<u64> {
        let below = self.below.as_ref()?;
        let entries = self.table.snapshot();
        let (fs, _) = self.files_at(&entries, &below.found(&entries)?);
        fs.removed_above(inode)
    }
    fn step_up(&self, mount: &HeldMount, place: &[u8]) -> crate::StepUp {
        let entries = self.table.snapshot();
        let Some(mut on) = entries
            .iter()
            .position(|e| e.token.unique == mount.unique() && within(place, &e.point))
        else {
            return crate::StepUp::NotHere;
        };
        while entries[on].point == place {
            let under = entries.iter().position(|e| e.id() == entries[on].parent);
            match under {
                Some(under) if under != on => on = under,
                _ => return crate::StepUp::Stays,
            }
        }
        let above = parent_path(place);
        let top = self.cross(
            &entries,
            Loc {
                at: Some(on),
                path: above.clone(),
            },
        );
        let top = &entries[top.at.unwrap_or(on)];
        crate::StepUp::To(HeldMount(Arc::clone(&top.token) as Arc<dyn Pinned>), above)
    }
    fn over(&self, mount: &HeldMount, place: &[u8]) -> Option<HeldMount> {
        let entries = self.table.snapshot();
        let on = entries
            .iter()
            .position(|e| e.token.unique == mount.unique() && within(place, &e.point))?;
        let top = self.cross(
            &entries,
            Loc {
                at: Some(on),
                path: place.to_vec(),
            },
        );
        let top = &entries[top.at?];
        Some(HeldMount(Arc::clone(&top.token) as Arc<dyn Pinned>))
    }
    fn root_removed(&self) -> Option<u64> {
        let from = self.root_from.as_ref()?;
        from.removed.filter(|_| from.path == self.root)
    }
    fn root_mount(&self) -> Option<HeldMount> {
        let from = self.root_from.as_ref()?;
        let entries = self.table.snapshot();
        from.found(&entries)?;
        let on = self.entry(&entries, &self.root_loc(&entries));
        Some(HeldMount(Arc::clone(&on.token) as Arc<dyn Pinned>))
    }
    fn above(&self, mount: &HeldMount, place: &[u8]) -> Option<(HeldMount, Vec<u8>)> {
        let entries = self.table.snapshot();
        let mut on = entries
            .iter()
            .find(|e| e.token.unique == mount.unique() && within(place, &e.point))?;
        while on.point == place {
            let under = Self::by_id(&entries, on.parent)?;
            if under.id() == on.id() {
                return None;
            }
            on = under;
        }
        let on = HeldMount(Arc::clone(&on.token) as Arc<dyn Pinned>);
        Some((on, parent_path(place)))
    }
    fn mounts(&self) -> Vec<MountPoint> {
        self.swept();
        let entries = self.table.snapshot();
        entries
            .iter()
            .filter(|e| !e.hidden && !detached(&e.point))
            .map(|e| {
                let (kind, device, root, super_options) = match &e.backing {
                    Backing::Boot { kind, device } => {
                        (*kind, *device, b"/".to_vec(), String::new())
                    }
                    Backing::Lower {
                        kind, device, base, ..
                    } => (*kind, *device, relative(base, &e.root), String::new()),
                    Backing::Generated(fs) => (
                        fs.0.kind,
                        fs.0.device,
                        // A namespace's file is named as its link reads.
                        match fs.0.kind {
                            "nsfs" => e.root[1..].to_vec(),
                            _ => e.root.clone(),
                        },
                        fs.0.kept
                            .as_ref()
                            .and_then(|kept| kept.1.as_ref())
                            .map_or_else(|| fs.0.options.to_owned(), |shown| shown()),
                    ),
                    Backing::Memory(sb) => {
                        let settings = lock(&sb.settings);
                        let shown = settings.show.as_ref().and_then(|show| {
                            sb.fs.metadata(&e.root, true).ok().map(|root| show(&root))
                        });
                        (
                            sb.kind,
                            sb.device(),
                            e.root.clone(),
                            shown.unwrap_or_else(|| settings.super_options.clone()),
                        )
                    }
                };
                // As `d_path` marks a removed file's name, also a mount's root.
                let mut root = root;
                let gone = |last: &Arc<LastSeen>| last.gone.load(Ordering::SeqCst);
                if e.token.last.get().is_some_and(gone) && self.is_gone_still(e) {
                    root.extend_from_slice(b"//deleted");
                }
                // `show_mountinfo`'s optional fields.
                let mut tags = String::new();
                if e.group != 0 {
                    tags.push_str(&format!(" shared:{}", e.group));
                }
                if e.master != 0 {
                    tags.push_str(&format!(" master:{}", e.master));
                    let from = self.dominating(&entries, e);
                    if from != 0 && from != e.master {
                        tags.push_str(&format!(" propagate_from:{from}"));
                    }
                }
                if e.unbindable {
                    tags.push_str(" unbindable");
                }
                // The root's parent, below it, is no entry until a
                // `pivot_root`; a detached tree's root has none but itself.
                let parent_unique = if e.parent == e.id() {
                    e.token.unique
                } else {
                    Self::by_id(&entries, e.parent).map_or(self.table.below, |p| p.token.unique)
                };
                MountPoint {
                    path: e.point.clone(),
                    root,
                    kind,
                    id: e.id(),
                    parent: e.parent,
                    device,
                    source: e.source.clone(),
                    options: shown_flags(e.flags),
                    read_only: e.flags & mount_flags::READONLY != 0,
                    super_read_only: e.read_only().superblock,
                    tags,
                    common_options: lock(&e.token.state.shown).clone(),
                    super_options,
                    unique: e.token.unique,
                    parent_unique,
                    flags: e.flags,
                    group: e.group,
                    master: e.master,
                    propagate_from: if e.master == 0 {
                        0
                    } else {
                        self.dominating(&entries, e)
                    },
                    unbindable: e.unbindable,
                }
            })
            .collect()
    }
    fn device(&self, path: &[u8]) -> u64 {
        self.device_at(path, true)
    }
    fn device_at(&self, path: &[u8], follow: bool) -> u64 {
        if self.fast() {
            return self.mount_on(path, follow).0;
        }
        if self.fast_for(path)
            && let Ok((_, device)) = self.view.metadata_on(path, follow)
        {
            return device;
        }
        let entries = self.table.snapshot();
        self.device_of(&entries, &self.locate(&entries, path, follow))
    }
    fn metadata_on(&self, path: &[u8], follow: bool) -> Result<(FileStat, u64), Errno> {
        if let Some(out) = self.quick(&[path], || self.view.metadata_on(path, follow)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        if let Some(i) = loc.at
            && let Backing::Generated(fs) = &entries[i].backing
            && fs.only_a_name(&entries[i].inside(&loc.path), &loc.path)
        {
            return Err(Errno::ENOENT);
        }
        Ok((self.lstat(&entries, &loc)?, self.device_of(&entries, &loc)))
    }
    fn mount_id(&self, path: &[u8]) -> u64 {
        self.mount_id_at(path, true)
    }
    fn mount_id_at(&self, path: &[u8], follow: bool) -> u64 {
        self.mount_on(path, follow).1
    }
    fn mount_on(&self, path: &[u8], follow: bool) -> (u64, u64) {
        let entries = self.table.snapshot();
        if self.fast_found(path, follow) {
            let entry = &entries[self.boot_reached(&entries, path, follow)];
            let device = match entry.backing {
                Backing::Boot { device, .. } => device,
                _ => self.lower.device(path),
            };
            return (device, entry.id());
        }
        let loc = self.locate(&entries, path, follow);
        (self.device_of(&entries, &loc), self.id_of(&entries, &loc))
    }
    fn mount_root(&self, path: &[u8]) -> Vec<u8> {
        let entries = self.table.snapshot();
        if self.fast_found(path, true) {
            return entries[self.boot_reached(&entries, path, true)]
                .point
                .clone();
        }
        let loc = self.locate(&entries, path, true);
        self.entry(&entries, &loc).point.clone()
    }
    fn mount_pin(&self, path: &[u8]) -> Option<MountPin> {
        if self.fast_found(path, true) {
            return None;
        }
        let entries = self.table.snapshot();
        let loc = self.locate(&entries, path, true);
        loc.at.map(|i| MountPin::new(&entries[i].token))
    }
    fn mount_unique(&self, path: &[u8]) -> Option<u64> {
        let entries = self.table.snapshot();
        if self.fast_found(path, true) {
            return Some(
                entries[self.boot_reached(&entries, path, true)]
                    .token
                    .unique,
            );
        }
        let loc = self.locate(&entries, path, true);
        Some(self.entry(&entries, &loc).token.unique)
    }
    fn open_held(
        &self,
        path: &[u8],
        flags: u32,
        new: New,
    ) -> Result<(Arc<dyn FileHandle>, Option<FoundMount>), Errno> {
        const O_CREAT: u32 = 0o100;
        const O_TRUNC: u32 = 0o1000;
        // Those before the open, as the walk takes them.
        let entries = self.table.snapshot();
        let mut making = None;
        let quick = self.quick(&[path], || {
            if flags & (O_CREAT | O_TRUNC) == 0 {
                return self.view.open_on_device(path, flags, new);
            }
            let mut let_through = flags;
            // On the mount where the walk of the open itself ended.
            let opened = self.view.open_holding(path, flags, new, &mut |end, there| {
                let token = &entries[self.table.boot_index(&entries, end)].token;
                let mount = HeldMount(Arc::clone(token) as Arc<dyn Pinned>);
                // The walk tells then of one that a link leads to in `/dev`.
                (let_through, making) =
                    mount.to_make(flags, there).map_err(|error| match error {
                        Errno(30) if !self.fast() => Errno::ENOENT,
                        _ => error,
                    })?;
                Ok(let_through)
            });
            let (file, on) =
                opened.map_err(|error| match gone_since(flags, let_through, error) {
                    Errno(30) if !self.fast() => error,
                    told => told,
                })?;
            Ok((replaced_since(flags, let_through, file)?, on))
        });
        let Some(opened) = quick else {
            drop(making);
            let (file, on) = self.open_walked(path, flags, new)?;
            return Ok((file, Some(on)));
        };
        let (file, on) = opened?;
        let held = entries.iter().find_map(|e| match e.backing {
            Backing::Boot { device, .. } if !e.runtime() && Some(device) == on => {
                Some(FoundMount {
                    mount: HeldMount(Arc::clone(&e.token) as Arc<dyn Pinned>),
                    pin: None,
                    device,
                    making: making.take(),
                })
            }
            _ => None,
        });
        Ok((file, held))
    }
    fn held_mount(&self, path: &[u8], follow: bool) -> Option<HeldMount> {
        let entries = self.table.snapshot();
        let token = if self.fast_found(path, follow) {
            &entries[self.boot_reached(&entries, path, follow)].token
        } else {
            let itself = (!follow).then(|| self.walk(&entries, path, false, false, true));
            let loc = itself
                .and_then(Result::ok)
                .unwrap_or_else(|| self.locate(&entries, path, true));
            &self.entry(&entries, &loc).token
        };
        Some(HeldMount(Arc::clone(token) as Arc<dyn Pinned>))
    }
    /// By the paths that the mounts are at: another one may cover the place if it
    /// is at it or at a directory above it, and this one is not on it.
    fn covered(&self, on: u64, place: &[u8]) -> Option<HeldMount> {
        if self.fast() {
            return None;
        }
        let entries = self.table.snapshot();
        let held = (entries.iter()).find(|e| e.token.unique == on && within(place, &e.point))?;
        let parent = |e: &Entry| Self::by_id(&entries, e.parent).filter(|up| up.id() != e.id());
        let carries = |id| std::iter::successors(Some(held), |e| parent(e)).any(|e| e.id() == id);
        if !(entries.iter()).any(|e| within(place, &e.point) && !carries(e.id())) {
            return None;
        }
        let loc = crate::keeping_expiry(|| self.locate(&entries, place, true));
        (self.entry(&entries, &loc).token.unique != on)
            .then(|| HeldMount(Arc::clone(&held.token) as Arc<dyn Pinned>))
    }
    /// Without another walk where the path alone says which boot mount it is
    /// on ([`Self::fast_for`]): it has no link that could lead elsewhere.
    fn held_there(&self, path: &[u8]) -> Option<HeldMount> {
        // Before the look at what is mounted: a mount made after it is then
        // seen by one of the two.
        let entries = self.table.snapshot();
        if !self.fast_for(path) {
            return self.held_mount(path, false);
        }
        let token = &entries[self.table.boot_index(&entries, path)].token;
        Some(HeldMount(Arc::clone(token) as Arc<dyn Pinned>))
    }
    /// Only of a tmpfs or a BPF file system that `mount` made and of `/dev/shm`,
    /// whose files with no name left [`Self::reconfigure`] asks for.
    fn kept_file(&self, path: &[u8], follow: bool) -> Option<KeptFile> {
        if self.fast_found(path, follow) {
            return None;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true).ok()?;
        loc.at.and_then(|i| entries[i].memory())?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.kept_file(&at, false)
    }
    fn file_itself(&self, path: &[u8], follow: bool) -> Option<KeptFile> {
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true).ok()?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.file_itself(&at, false)
    }
    /// A boot mount's too, which a remount read-only of it also checks.
    fn mount_writer(&self, path: &[u8], follow: bool) -> Result<Option<MountPin>, Errno> {
        let entries = self.table.snapshot();
        let token = if self.fast_found(path, follow) {
            &entries[self.boot_reached(&entries, path, follow)].token
        } else {
            let Ok(loc) = self.walk(&entries, path, follow, false, true) else {
                return Ok(None);
            };
            &self.entry(&entries, &loc).token
        };
        let mount = HeldMount(Arc::clone(token) as Arc<dyn Pinned>);
        mount.writer().map(Some)
    }
    /// `ST_VALID` and the flags of the mount holding `path`
    /// (`flags_by_mnt`), with those of its superblock (`flags_by_sb`):
    /// `ST_RDONLY`, and `ST_SYNCHRONOUS` and `ST_MANDLOCK`, whose bits are
    /// those of the flags `mount` takes.
    fn statfs_flags(&self, path: &[u8]) -> u64 {
        let entries = self.table.snapshot();
        let e = match self.walk(&entries, path, true, false, true) {
            Ok(loc) => self.entry(&entries, &loc),
            Err(_) => &entries[0],
        };
        let mut flags = e.flags;
        if e.read_only().mount {
            flags |= mount_flags::READONLY;
        }
        statfs_bits(flags, e.token.state.common.load(Ordering::SeqCst))
    }
    fn any_read_only(&self) -> bool {
        self.table.snapshot().iter().any(|e| e.read_only().mount)
    }
    fn read_only(&self, path: &[u8], follow: bool) -> ReadOnly {
        let entries = self.table.snapshot();
        if !entries.iter().any(|e| e.read_only().mount) {
            return ReadOnly::default();
        }
        // A missing last name is on its directory's mount.
        match self.walk(&entries, path, follow, true, true) {
            Ok(loc) => self.entry(&entries, &loc).read_only(),
            Err(_) => ReadOnly::default(),
        }
    }
    fn memory_path(&self, anchor: &[u8], inode: u64) -> Option<Vec<u8>> {
        if self.fast_found(anchor, true) {
            return self.view.memory_path(anchor, inode);
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, anchor, true, false, true).ok()?;
        let (fs, at) = self.backing(&entries, &loc);
        let found = fs.memory_path(&at, inode)?;
        match loc.at.map(|i| &entries[i]) {
            // Reached from the mount's root, which a bind mount may not
            // be its file system's.
            Some(e) => {
                within(&found, &e.root).then(|| joined(&e.point, &relative(&e.root, &found)))
            }
            None => Some(found),
        }
    }
}

/// What a walk of [`NamespacedFs`] met on its way.
#[derive(Default)]
struct Noted {
    /// Its last name is not there.
    missing: bool,
    /// It went up (`..`) in a mount of files the kernel makes.
    climbed: bool,
    /// It would have gone up from a link of the kernel's there.
    up_from_link: bool,
    /// It went out of the directory it started in ([`NamespacedFs::below`]), or
    /// by a link to the root.
    left: bool,
}
impl HostFs for NamespacedFs {
    fn root(&self) -> &[u8] {
        &self.root
    }
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        if let Some(out) = self.quick(&[path], || self.view.open_as(path, flags, new)) {
            return out;
        }
        Ok(self.open_walked(path, flags, new)?.0)
    }
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno> {
        self.metadata_on(path, follow).map(|(stat, _)| stat)
    }
    fn walk_end(&self, path: &[u8], follow: bool) -> Option<(Vec<u8>, bool)> {
        if self.fast_for(path) {
            return self.view.walk_end(path, follow);
        }
        let entries = self.table.snapshot();
        let mut noted = Noted::default();
        let loc = self
            .walk_noting(&entries, path, follow, Last::Missing, true, &mut noted)
            .ok()?;
        // The kernel's own links there (`/proc/self/cwd`) are not followed
        // here, so a `..` after one goes elsewhere.
        // Nor is a path told that would lead below the cover, for a file that
        // the walk found on it, or the other way round.
        let below = self.below.is_some() || self.root_from.is_some();
        let told = !noted.climbed && !(below && noted.left);
        told.then_some((loc.path, !noted.missing))
    }
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno> {
        if let Some(out) = self.quick_change(&[path], || self.view.mkdir_as(path, new)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, false, true, false)?;
        let _writes = self.new_writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.mkdir_as(&at, new)
    }
    fn make_socket(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let quick = self.quick_held(&[path], || self.view.make_socket(path, new), true);
        if let Some(out) = quick {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, false, true, false)?;
        let writes = self.new_writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        let made = fs.make_socket(&at, new);
        // For a `bind` that takes the file away again.
        if let (Some(writes), Ok(_)) = (writes, &made) {
            writes.keep_writer();
        }
        made
    }
    fn tmpfile(&self, dir: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        if let Some(out) = self.quick(&[dir], || self.view.tmpfile(dir, flags, new)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, dir, true, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.tmpfile(&at, flags, new)
    }
    fn link_file(&self, file: &dyn FileHandle, new: &[u8]) -> Result<(), Errno> {
        if let Some(out) = self.quick_change(&[new], || self.view.link_file(file, new)) {
            return out.inspect(|_| self.spellings().named());
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, new, false, true, false)?;
        let _writes = self.new_writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.link_file(file, &at)
            .inspect(|_| self.spellings().named())
    }
    fn make_fifo(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        if let Some(out) = self.quick_change(&[path], || self.view.make_fifo(path, new)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, false, true, false)?;
        let _writes = self.new_writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.make_fifo(&at, new)
    }
    /// A mount point in this namespace is `EBUSY` to `rmdir` and `unlink`,
    /// as Linux's `vfs_rmdir` and `vfs_unlink` find it
    /// `is_local_mountpoint`, once it is of the kind the call removes.
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno> {
        let losing = (self.fast_for(path))
            .then(|| self.losing_elsewhere(path))
            .flatten();
        if let Some(out) = self.quick_change(&[path], || self.view.unlink(path, directory)) {
            return out.inspect(|()| self.lost(losing));
        }
        let entries = self.table.snapshot();
        self.trailing_directory(&entries, path)?;
        let loc = self.walk(&entries, path, false, false, false)?;
        let _writes = self.writer(&entries, &loc)?;
        if self.mounted_on(&entries, &loc)
            && is_directory(&self.lstat(&entries, &loc)?) == directory
        {
            return Err(EBUSY);
        }
        let (fs, at) = self.backing(&entries, &loc);
        let losing = self.losing(&entries, &loc);
        fs.unlink(&at, directory).inspect(|()| self.lost(losing))
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        if let Some(out) = self.quick_change(&[old, new], || self.view.link(old, new)) {
            return out.inspect(|()| self.spellings().named());
        }
        let entries = self.table.snapshot();
        let from = self.walk(&entries, old, false, false, true)?;
        let to = self.walk(&entries, new, false, true, false)?;
        let _writes = self.new_writer(&entries, &to)?;
        if from.at != to.at {
            return Err(EXDEV);
        }
        let (fs, a) = self.backing(&entries, &from);
        let (_, b) = self.backing(&entries, &to);
        fs.link(&a, &b).inspect(|()| self.spellings().named())
    }
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno> {
        if let Some(out) = self.quick_change(&[path], || self.view.symlink_as(target, path, new)) {
            return out;
        }
        validate_text(target)?;
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, false, true, false)?;
        let _writes = self.new_writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.symlink_as(target, &at, new)
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        if let Some(out) = self.quick(&[path], || self.view.readlink(path)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, false, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.readlink(&at)
    }
    fn follow_link(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        if let Some(out) = self.quick(&[path], || self.view.readlink(path)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, false, false, true)?;
        if self.entry(&entries, &loc).flags & mount_flags::NOSYMFOLLOW != 0 {
            return Err(ELOOP);
        }
        let (fs, at) = self.backing(&entries, &loc);
        fs.readlink(&at)
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.rename_with(old, new, 0)
    }
    /// Across mounts `EXDEV`; of a mount point in this namespace `EBUSY`
    /// (`vfs_rename`'s `is_local_mountpoint`). The mounts below a renamed
    /// directory move with it, and a bind mount of a file it renames
    /// keeps showing that file, as a mount holds its root's dentry. Between
    /// two names of one file nothing is refused (`vfs_rename` returns first),
    /// and the mounts move only if the host spells it anew.
    fn rename_with(&self, old: &[u8], new: &[u8], flags: u32) -> Result<(), Errno> {
        const NOREPLACE: u32 = 1;
        const EXCHANGE: u32 = 2;
        let exchange = flags & EXCHANGE != 0;
        if self.fast_for(old) && self.fast_for(new) {
            let places = self.seen_elsewhere(old).zip(self.seen_elsewhere(new));
            let same = places.is_some() && self.one_file(old, new);
            let before = same.then(|| {
                let inode = self.view.metadata(old, false).map_or(0, |s| s.inode);
                (inode, Self::beside(&*self.view, old).1)
            });
            let losing = (!exchange && !same)
                .then(|| self.losing_elsewhere(new))
                .flatten();
            if let Some(out) =
                self.quick_change(&[old, new], || self.view.rename_with(old, new, flags))
            {
                out?;
                self.lost_by_rename(losing, &*self.view, old);
                self.spellings().named();
                let stayed = before.is_some_and(|(inode, before)| {
                    !Self::respelled(&*self.view, old, inode, &before)
                });
                return match places {
                    Some(((on, a), (_, b))) if !stayed => {
                        let b = Self::spelled_anew(&a, b, new);
                        self.renamed(&on, &a, &b, exchange)
                    }
                    _ => Ok(()),
                };
            }
        }
        let entries = self.table.snapshot();
        self.trailing_directory(&entries, old)?;
        if exchange {
            self.trailing_directory(&entries, new)?;
        }
        let from = self.walk(&entries, old, false, false, false)?;
        let mut to = self.walk(&entries, new, false, !exchange, false)?;
        to.path = Self::spelled_anew(&from.path, to.path, new);
        if from.at != to.at {
            return Err(EXDEV);
        }
        let _writes = self.writer(&entries, &from)?;
        let source = self.lstat(&entries, &from)?;
        let target = self.lstat(&entries, &to).ok();
        let (fs, a) = self.backing(&entries, &from);
        let (_, b) = self.backing(&entries, &to);
        // Two names of one file.
        let same = target
            .as_ref()
            .is_some_and(|t| t.inode != 0 && t.inode == source.inode)
            && self.id_of(&entries, &from) == self.id_of(&entries, &to);
        // What Linux finds before the mounts, which the file system refuses.
        let refused = same
            || within(&to.path, &from.path)
            || within(&from.path, &to.path)
            || target.is_some_and(|t| {
                flags & NOREPLACE != 0 || !exchange && is_directory(&t) != is_directory(&source)
            });
        if !refused && (self.mounted_on(&entries, &from) || self.mounted_on(&entries, &to)) {
            return Err(EBUSY);
        }
        let before = same.then(|| Self::beside(fs, &a).1);
        let losing = (target.is_some() && !exchange && !same)
            .then(|| self.losing(&entries, &to))
            .flatten();
        fs.rename_with(&a, &b, flags)?;
        self.lost_by_rename(losing, fs, &a);
        self.spellings().named();
        if before.is_some_and(|before| !Self::respelled(fs, &a, source.inode, &before)) {
            return Ok(());
        }
        self.renamed(self.entry(&entries, &from), &from.path, &to.path, exchange)
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        if let Some(out) = self.quick(&[path], || self.view.read_dir(path)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, true, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.read_dir(&at)
    }
    /// A tmpfs mount's: what it holds, against the size and inodes it
    /// was mounted with (`shmem_statfs`), 0 for those without a limit.
    fn statfs(&self, path: &[u8]) -> Result<FsStats, Errno> {
        if let Some(out) = self.quick(&[path], || self.view.statfs(path)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, true, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        let stats = if self.root_is_gone(&entries, &loc) {
            // Of the file system, which is there without the mount's root.
            fs.statfs(self.entry(&entries, &loc).base().unwrap_or(b"/"))
        } else {
            fs.statfs(&at)
        };
        match loc.at.and_then(|i| entries[i].memory()) {
            Some(sb) => sb.stats(stats),
            None => stats,
        }
    }
    fn with_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        // `f` may have run once the file was found, so no second try: only
        // a file the lower filesystem finds goes straight through.
        if self.fast_found(path, follow) {
            return self.view.with_xattrs(path, follow, f);
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.with_xattrs(&at, false, f)
    }
    fn change_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        if let Some(out) =
            self.quick_change(&[path], || self.view.with_xattrs(path, follow, &mut *f))
        {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        let _writes = self.writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.with_xattrs(&at, false, f)
    }
    fn with_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        if self.fast_found(path, follow) {
            return self.view.with_attributes(path, follow, f);
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.with_attributes(&at, false, f)
    }
    fn change_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        if let Some(out) =
            self.quick_change(&[path], || self.view.with_attributes(path, follow, &mut *f))
        {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        let _writes = self.writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.with_attributes(&at, false, f)
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        if let Some(out) = self.quick(&[path], || self.view.set_mode(path, mode)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, true, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.set_mode(&at, mode)
    }
    fn set_owner(
        &self,
        path: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        if let Some(out) = self.quick(&[path], || self.view.set_owner(path, follow, uid, gid)) {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.set_owner(&at, false, uid, gid)
    }
    fn set_times(
        &self,
        path: &[u8],
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        if let Some(out) =
            self.quick_change(&[path], || self.view.set_times(path, follow, atime, mtime))
        {
            return out;
        }
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true)?;
        let _writes = self.writer(&entries, &loc)?;
        let (fs, at) = self.backing(&entries, &loc);
        fs.set_times(&at, false, atime, mtime)
    }
}

#[path = "namespace_generated.rs"]
mod generated;
use generated::SuperDevice;
pub use generated::{
    CommonFlags, GeneratedAt, GeneratedBacking, GeneratedSource, GeneratedSuper, Kept,
    WeakGeneratedSuper,
};

#[cfg(test)]
#[path = "folding_host.rs"]
mod folding_host;
#[cfg(test)]
#[path = "spellings_tests.rs"]
mod spellings_tests;
#[cfg(test)]
#[path = "namespace_tests.rs"]
mod tests;
