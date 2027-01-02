//! The page caches of mapped files. Linux keeps one page cache per file,
//! which its mappings show (a `MAP_PRIVATE` one until it writes a page) and
//! its `read` and `write` go through, so the two always agree. Here a mapped
//! file gets a [`FileCache`] that every mapping of it shows (in every process),
//! and the file's handles ([`CoherentFile`], given out by [`CoherentFs`])
//! keep the file and the cache in step: a read, a `stat` or a sync first
//! writes the pages a guest store changed back to the file, and a write, a
//! truncation or a punched hole changes the cache too. The pages are also
//! written back by `msync` and when the last mapping of the file goes away
//! (unmapped, or with the address space of a process that exits or execs).
use crate::inotify::Notifier;
use paludarium_host::{DirectoryEntry, FileHandle, FileStat, FsStats, HostFs, New};
use paludarium_mmu::{FileSize, MemoryMeter, SharedPages};
use paludarium_types::{Errno, PAGE_SIZE};
use paludarium_vfs::{FileSystem, HeldMount, MountPoint};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

/// A file, as `stat` names it: its device (the mount's number, or a
/// memfd's) and its inode.
pub(crate) type Key = (u64, u64);

const REGULAR: u32 = 0o100000;
const O_TRUNC: u32 = 0o1000;
const O_NONBLOCK: u32 = 0o4000;
const O_NOFOLLOW: u32 = 0o400000;
const O_APPEND: u32 = 0o2000;
const O_PATH: u32 = 0o10000000;
const EROFS: Errno = Errno(30);
const ETXTBSY: Errno = Errno(26);

/// The page caches of one machine, by file.
#[derive(Default)]
pub(crate) struct PageCaches {
    /// How many caches exist: none, the common case, costs the file
    /// handles one load.
    live: AtomicUsize,
    files: Mutex<HashMap<Key, Weak<FileCache>>>,
    /// Linux's `i_writecount` of each file that has one: above zero, how
    /// many descriptions have it open for writing; below, how many programs
    /// run from it (or are being loaded from it).
    writes: Mutex<HashMap<Key, i64>>,
    /// The lock of each file open for writing that keeps one write of it
    /// whole (Linux's `i_rwsem`), which its descriptions open for writing
    /// hold through their [`WriteAccess`].
    write_locks: Mutex<HashMap<Key, Weak<Mutex<()>>>>,
    /// Linux's `i_readcount` of each file that has one: how many
    /// descriptions have it open for reading only.
    reads: Mutex<HashMap<Key, u64>>,
    /// The leases on the machine's files (`F_SETLEASE`).
    pub(crate) leases: Mutex<Vec<crate::leases::Lease>>,
    /// The write lifetime hints of the machine's files (`F_SET_RW_HINT`).
    pub(crate) write_hints: crate::write_hints::WriteHints,
    /// The machine's inotify watches, which its files' changes are told to.
    pub(crate) notify: Arc<crate::inotify::Notifier>,
    /// Whether any of the machine's files was ever made immutable or
    /// append-only ([`crate::files::attributes::any_flagged`]).
    pub(crate) flagged: std::sync::atomic::AtomicBool,
    /// The open descriptions of the machine's files (each a
    /// [`CoherentFile`], by its handle), which keep a removed file there
    /// for inotify until the last is closed, as Linux's dentry keeps it.
    opens: Mutex<HashMap<usize, Open>>,
    /// Whether a place was listed since [`Self::settle_places`] last looked.
    unsettled: std::sync::atomic::AtomicBool,
    /// Held while [`Self::settle_places`] looks.
    settling: Mutex<()>,
    /// The files the machine's processes hold other than by a description,
    /// each with how many [`Hold`]s hold it: working directories, as Linux's
    /// `fs->pwd` holds its dentry, and the ELF interpreters programs run
    /// with, as their mappings hold theirs. They keep a removed file there
    /// for inotify too.
    holds: Mutex<HashMap<Key, usize>>,
    /// The places of the open files the kernel keeps itself
    /// ([`crate::inotify::Closing`]: a FIFO opened by its path, the files
    /// exec opens), by their file, which renames move as they move a
    /// description's, and which keep a removed file there too.
    /// Each with the mount namespace's view it was opened in, if one.
    kept: Mutex<Vec<Kept>>,
    /// Every working directory and root of the machine, each once (the
    /// tasks that share one with `CLONE_FS` share its entry), listed as it
    /// is made, so that a rename or a mount's move finds a copy that its
    /// process does not show yet.
    fs_structs: Mutex<Vec<crate::files::FilesView>>,
    /// Each mount namespace's table's view of the machine's files, which
    /// its processes open files in (the `whole` of their descriptions),
    /// listed as it is made, so that a rename in one finds where the files
    /// it moves are in each other, as Linux's `d_move` moves the one dentry
    /// every mount of it shows.
    spaces: Mutex<Vec<Weak<paludarium_vfs::NamespacedFs>>>,
    /// The order of their changes. A rename or a mount's move holds it to
    /// write while it finds them and moves them; `chdir`, `chroot` and a
    /// copy hold it to read while they look a path up and set it. On Linux
    /// each `fs_struct` holds a dentry, which a rename moves, not a path.
    /// A rename moves the mounts of each table too, so what adds a mount or
    /// copies mounts holds it to read from its look-up until the mount, or
    /// the copy, is in its table.
    paths: std::sync::RwLock<()>,
}

/// What keeps a file and its mount in use where no [`CoherentFile`] does: for
/// a FIFO's description, a running program, an interpreter's mappings and a
/// working directory, each of which holds the file's `struct path` on Linux.
#[derive(Clone, Default)]
pub(crate) struct InUse {
    /// `umount2` of the mount is `EBUSY`.
    _mount: Option<paludarium_vfs::MountPin>,
    /// Once the file has no name left, a remount of its whole file system
    /// read-only is `EBUSY`, but for one from start-up other than `/dev/shm`,
    /// whose file only a FIFO keeps here ([`Self::of_fifo`]).
    file: Option<paludarium_vfs::KeptFile>,
}
impl InUse {
    /// How many names the file has now, where it is known by itself.
    pub(crate) fn links(&self) -> Option<u64> {
        self.file.as_ref().map(paludarium_vfs::KeptFile::links)
    }
    /// [`Self::at`] of the FIFO at `path`, also on a file system from start-up,
    /// as its pipe tells of the file ([`Self::links`]).
    pub(crate) fn of_fifo(fs: &dyn FileSystem, path: &[u8]) -> Self {
        let file = fs.file_itself(path, true);
        Self {
            file,
            ..Self::at(fs, path)
        }
    }
    /// The one at `path` in `fs`, a last symbolic link followed.
    pub(crate) fn at(fs: &dyn FileSystem, path: &[u8]) -> Self {
        let mount = fs.held_mount(path, true);
        Self {
            _mount: mount.as_ref().map(paludarium_vfs::HeldMount::pin),
            file: fs.kept_file(path, true),
        }
    }
}

/// A hold on a file a process keeps without a description (a working
/// directory's `fs->pwd`, or the mappings of a program's interpreter):
/// while it lasts, a removed file's end (`IN_DELETE_SELF`) waits, as for
/// an open description.
pub(crate) struct Hold {
    caches: Arc<PageCaches>,
    key: Key,
    /// What keeps the file and its mount in use, as Linux's `fs->pwd` holds
    /// them.
    in_use: InUse,
}

impl Hold {
    /// Another hold on the same file, as `copy_fs_struct` takes one.
    pub(crate) fn copy(&self) -> Hold {
        let mut hold = self.caches.hold_of(self.key);
        hold.in_use.clone_from(&self.in_use);
        hold
    }
    /// The file it holds.
    pub(crate) fn key(&self) -> Key {
        self.key
    }
    /// The hold with its file on the mount of `pin`.
    pub(crate) fn on_mount(mut self, pin: paludarium_vfs::MountPin) -> Hold {
        self.in_use._mount = Some(pin);
        self
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        {
            let mut holds = self
                .caches
                .holds
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(count) = holds.get_mut(&self.key) {
                *count -= 1;
                if *count == 0 {
                    holds.remove(&self.key);
                }
            }
        }
        // As a description's last close: the removal looks again after it
        // puts its end off, so one of the two sees the other.
        if self.caches.closes_watched() && !self.caches.held(self.key) {
            self.caches.last_closed(self.key);
        }
    }
}

/// An open description in [`PageCaches`]' list: its file's handle, where
/// its device comes from, and its file's key once a look found it, which
/// its close uses even if the file cannot be looked at then.
type Open = (Weak<dyn FileHandle>, Device, OnceLock<Key>);

/// Where an open description's file is, as Linux's dentry keeps it, which
/// inotify reports its events at: the path it was opened at, its symbolic
/// links resolved, from the root it was opened from, once a rename, a
/// removal or a change of the mounts first looks at it, moved by
/// each rename of the file or of a directory above it, and unlinked once an
/// `unlink`, an `rmdir` or a rename onto it took that name away.
#[derive(Default)]
pub(crate) struct Place {
    path: Vec<u8>,
    /// The file system that resolves the path, until it has.
    unresolved: Option<Arc<dyn FileSystem>>,
    unlinked: bool,
    /// Where it was named from once a rename through another mount moved
    /// it out of the root of the mount it was opened through, which Linux's
    /// `d_path` names `/` until a rename brings it back. `path` goes on
    /// where another mount shows it, if one does.
    out: Option<Out>,
    /// Where the mount it is named from is, once `MNT_DETACH` took that
    /// mount, or was, once the mount namespace it was opened in ended and
    /// detached its mounts (`put_mnt_ns`): Linux's `d_path` then names it
    /// from that mount's root.
    detached: Option<Vec<u8>>,
    /// Where it is in its file system, once a change of names or mounts, or
    /// Landlock for an open by its link ([`Dentry::above`]), has looked at it
    /// ([`Place::settle`]).
    spot: Option<Spot>,
    /// Whether a change has looked for that, or none is to, as this is a symbolic
    /// link's own place, whose path would lead on to another file.
    settled: bool,
    /// The unique ID of the mount it was opened on, for that.
    on: Option<u64>,
    /// For a place the kernel keeps itself, the table of the mount
    /// namespace it was opened in, which [`PageCaches::namespace_ended`]
    /// knows it by once the view it was opened in is gone.
    table: Option<Weak<paludarium_vfs::MountTable>>,
}
/// The mount a place left: where it is, and where another mount shows its
/// root, which a place that comes back under is at the mount again.
struct Out {
    point: Vec<u8>,
    root: Option<Vec<u8>>,
    /// Where the mount's root and the file are in their file system, if a
    /// rename that this kernel saw moved it out: renames move both as
    /// Linux's `d_move` moves their dentries, and the file is at the mount
    /// again once under the root, whether or not a mount shows either.
    inner: Option<Inner>,
}
/// [`Out::inner`]: where the root of the mount a place left is, and the
/// place, in their file system.
struct Inner {
    root: paludarium_vfs::Place,
    file: paludarium_vfs::Place,
}
/// Where an open file is in its file system, by the name it was opened by,
/// whatever became of the mounts since: Linux's dentry and those above it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spot {
    /// Its path there, moved by each rename, with the names that are gone.
    at: paludarium_vfs::Place,
    /// Whether its own name was taken away.
    unnamed: bool,
    /// The directories above it that were removed since, the nearest first: no
    /// path leads to one any more.
    gone: Vec<Key>,
}
impl Spot {
    /// How many of the last names of its path are gone.
    fn missing(&self) -> usize {
        usize::from(self.unnamed) + self.gone.len()
    }
    /// The entry `entry` of its file system, by which `file` was, is taken away.
    fn removed(&mut self, entry: &paludarium_vfs::Place, file: Key) {
        if self.at.is_below(self.missing(), entry) {
            if self.unnamed {
                self.gone.push(file);
            }
            self.unnamed = true;
        }
    }
    /// The entry `from` is renamed to `to`: whether this is there or below it.
    fn renamed(&mut self, from: &paludarium_vfs::Place, to: &paludarium_vfs::Place) -> bool {
        let moved = self.at.renamed_above(self.missing(), from, to);
        let moves = moved.is_some();
        if let Some(moved) = moved {
            self.at = moved;
        }
        moves
    }
}
/// An open file's mount and the place the kernel keeps of it
/// ([`FileHandle::mount_place`]): the two that Linux's `struct path` of an open
/// file holds.
///
/// What a reader may take from it: `mount` is the mount the description is on,
/// wherever that is by now, also detached or in a mount namespace that ended.
/// [`Self::at`] is a path as the renames and removals of this machine left it,
/// and no more: see there.
///
/// It shares the place with the description, which for a FIFO is what the last
/// close is told by: take one for a look and let go of it, and keep none.
pub(crate) struct Dentry {
    pub(crate) mount: paludarium_vfs::HeldMount,
    place: Arc<Mutex<Place>>,
    /// What the place was opened in, by which it is looked up the first time.
    opened: Opened,
}
impl Dentry {
    /// That of a description on `mount` whose place is `place`.
    pub(crate) fn kept(mount: paludarium_vfs::HeldMount, place: &Arc<Mutex<Place>>) -> Self {
        Self {
            mount,
            place: Arc::clone(place),
            opened: Opened::Kept(None),
        }
    }
    /// The file's path in the file system of `mount`, from that file system's
    /// root, with how many of its last names are gone.
    ///
    /// None where the place does not tell it for this mount:
    ///
    /// - until a change of names or mounts, or [`Dentry::above`], has looked at
    ///   the place ([`Place::settle`]), as nothing looks it up for this;
    /// - for good where no change is to look: a symbolic link's own place, and
    ///   a file on a mount below a detached copy of a tree (`open_tree`) whose
    ///   descriptor was closed before any change looked at the place, as no
    ///   path leads there after;
    /// - where the place was noted on another mount than `mount`: a copy of
    ///   the mount, or a FIFO whose mount went elsewhere or was mounted over
    ///   while its open waited for the other end.
    ///
    /// And once there, it is what this machine's renames and removals made of
    /// the path the place was noted with, which is not always where the file
    /// is:
    ///
    /// - a rename or a removal by another program of the host, or by another
    ///   machine on a shared folder, is not seen;
    /// - a FIFO's place is noted once its open has the other end, with the path
    ///   the open began with: a rename or a removal during the wait is not in
    ///   it;
    /// - of the names of a file with several, it follows the one it was opened
    ///   by;
    /// - it is read at one moment, and a rename may come right after: who needs
    ///   it to hold takes [`PageCaches::setting_path`] around the use;
    /// - it tells nothing of the mount: whether the path is below the mount's
    ///   root still, and what is mounted above, is for the reader to find.
    ///
    /// So a reader looks up what is at the path and compares it with the file
    /// before it relies on the answer.
    pub(crate) fn at(&self) -> Option<(paludarium_vfs::Place, usize)> {
        let place = self.place.lock().unwrap_or_else(PoisonError::into_inner);
        if place.on != Some(self.mount.unique()) {
            return None;
        }
        let spot = place.spot.as_ref()?;
        Some((spot.at.clone(), spot.missing()))
    }
    /// Whether its name was taken away.
    pub(crate) fn unlinked(&self) -> bool {
        Place::at(&self.place).1
    }
    /// Where the file is, from the machine's root ([`Place`]).
    pub(crate) fn path(&self) -> Vec<u8> {
        Place::at(&self.place).0
    }
    /// The file with the key `file` and each directory above it up to the root of
    /// its mount, then those above that mount where it is now, by `fs`, as Linux's
    /// dentry of it and its mount lead up. None where nothing
    /// tells it: where [`Self::at`] tells no path, a name of the path is gone, the
    /// mount is in no tree of mounts any more, a directory is not found, or
    /// another file is at the path (a change that this machine did not see). The
    /// caller holds [`PageCaches::setting_path`].
    pub(crate) fn above(
        &self,
        caches: &PageCaches,
        fs: &paludarium_vfs::NamespacedFs,
        file: Key,
    ) -> Option<Vec<paludarium_vfs::Level>> {
        // Nothing has looked at the place before the first change of names or
        // mounts. No walk of the call's own goes here, so the mounts' expiry
        // marks stay.
        paludarium_vfs::keeping_expiry(|| caches.settle(&self.place, &self.opened));
        let (at, missing) = self.at()?;
        if missing != 0 {
            return None;
        }
        let levels = fs.above_on(self.mount.unique(), &at)?;
        let found = levels.first().and_then(|level| level.found);
        found.is_none_or(|found| found == file).then_some(levels)
    }
}
impl Place {
    /// Its mount was at `was` and is at `now`.
    fn go_along(&mut self, was: &[u8], now: &[u8]) {
        let moved = |path: &[u8]| {
            let rest = below(path, was.strip_suffix(b"/").unwrap_or(was))?;
            let now = now.strip_suffix(b"/").unwrap_or(now);
            let path = [now, rest].concat();
            Some(if path.is_empty() { b"/".to_vec() } else { path })
        };
        if let Some(path) = moved(&self.path) {
            self.path = path;
        }
        if let Some(out) = &mut self.out
            && let Some(point) = moved(&out.point)
        {
            out.point = point;
        }
    }
    /// The place of an open of `path` in `fs`.
    fn new(fs: &Arc<dyn FileSystem>, path: &[u8]) -> Self {
        Place {
            path: path.to_vec(),
            unresolved: Some(Arc::clone(fs)),
            unlinked: false,
            out: None,
            detached: None,
            spot: None,
            settled: false,
            on: None,
            table: None,
        }
    }
    /// [`Self::new`] for an open by a system call: out of the mount that
    /// the directory its walk started from left, when `path` is below that
    /// directory ([`walking_from_out`]).
    fn opened_at(fs: &Arc<dyn FileSystem>, path: &[u8]) -> Self {
        let mut place = Self::new(fs, path);
        // By the name it lost.
        if fs.is_removed(path) {
            place.unlinked = true;
            place.unresolved = None;
        }
        place.out = OUT_START.with(|start| {
            let start = start.borrow();
            let start = start.as_ref()?;
            below(path, &start.from)?;
            Some(Out {
                point: start.point.clone(),
                root: start.root.clone(),
                inner: None,
            })
        });
        place
    }
    /// Where the file is now, and whether that name was taken away.
    pub(crate) fn at(place: &Mutex<Self>) -> (Vec<u8>, bool) {
        let place = place.lock().unwrap_or_else(PoisonError::into_inner);
        (place.path.clone(), place.unlinked)
    }
    /// [`Self::at`], with the symbolic links of the name resolved.
    fn resolved(place: &Mutex<Self>) -> (Vec<u8>, bool) {
        let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
        place.resolve();
        (place.path.clone(), place.unlinked)
    }
    /// Its name as Linux's `d_path` gives it, and whether that name was
    /// taken away: where the file is now, or `/` while it is out of its
    /// mount's root.
    pub(crate) fn name(place: &Mutex<Self>) -> (Vec<u8>, bool) {
        let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
        place.resolve();
        let name = if place.out.is_some() {
            b"/".to_vec()
        } else {
            place.detached_name().unwrap_or_else(|| place.path.clone())
        };
        (name, place.unlinked)
    }
    /// The path that leads to the file now, with the name of the tree it is
    /// in for one no path of a namespace leads to, and whether that name was
    /// taken away: what a call walks to, where [`Self::name`] is what a link
    /// reads.
    pub(crate) fn reached(place: &Mutex<Self>) -> (Vec<u8>, bool) {
        let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
        place.resolve();
        (place.path.clone(), place.unlinked)
    }
    /// Its name from the root of the mount it is in, once its namespace
    /// ended ([`Place::detached`]), and whether that name was taken away.
    pub(crate) fn detached(place: &Mutex<Self>) -> Option<(Vec<u8>, bool)> {
        let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
        // No symbolic link leads into a detached mount, so the path needs no
        // lookup to tell that this is in none.
        if place.out.is_some() || place.detached.is_none() && !place.path.starts_with(b"/\0") {
            return None;
        }
        place.resolve();
        Some((place.detached_name()?, place.unlinked))
    }
    /// The path from the root of the detached mount it is in, if one: also
    /// for a file opened there since, whose path starts with that tree's
    /// name (`/`, a 0 and a number).
    fn detached_name(&self) -> Option<Vec<u8>> {
        let tree = || {
            let name = self.path.strip_prefix(b"/\0")?;
            let end = name.iter().position(|&b| b == b'/').unwrap_or(name.len());
            Some(&self.path[..2 + end])
        };
        let rest = below(&self.path, self.detached.as_deref().or_else(tree)?)?;
        Some(if rest.is_empty() {
            b"/".to_vec()
        } else {
            rest.to_vec()
        })
    }
    /// Whether a rename moved it out of the root of its mount.
    pub(crate) fn is_out(place: &Mutex<Self>) -> bool {
        place
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .out
            .is_some()
    }
    /// The mount it left ([`Self::is_out`]): where that mount is, and where
    /// another mount shows its root, if one does.
    pub(crate) fn left(place: &Mutex<Self>) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        let place = place.lock().unwrap_or_else(PoisonError::into_inner);
        place
            .out
            .as_ref()
            .map(|out| (out.point.clone(), out.root.clone()))
    }
    /// Moves it, with `rest` below where it was, to what a mount shows of
    /// where the rename takes that, `file` in its file system.
    fn moved(
        &mut self,
        to: &paludarium_vfs::Shown,
        rest: &[u8],
        file: Option<paludarium_vfs::Place>,
    ) {
        match to {
            paludarium_vfs::Shown::At(new) => self.path = [&new[..], rest].concat(),
            paludarium_vfs::Shown::Out(out) => {
                if let Some(at) = &out.at {
                    self.path = [&at[..], rest].concat();
                }
                // One already out stays out of the mount it was opened
                // through.
                if self.out.is_none() {
                    self.out = Some(Out {
                        point: out.point.clone(),
                        root: out.root.clone(),
                        inner: file.map(|file| Inner {
                            root: out.mount_root.clone(),
                            file,
                        }),
                    });
                }
            }
        }
    }
    /// Resolves the symbolic links of the path, the first time.
    fn resolve(&mut self) {
        if let Some(fs) = self.unresolved.take()
            && let Some(path) = crate::files::resolved_in(&*fs, &self.path)
        {
            self.path = path;
        }
    }
    /// Notes where it is in its file system, the first time a change of names or
    /// mounts comes, before that is made, or [`Dentry::above`] asks: its path
    /// still leads there then. `table`
    /// has the mount it was opened on.
    fn settle(&mut self, table: Option<&paludarium_vfs::MountTable>) {
        if std::mem::replace(&mut self.settled, true) || self.spot.is_some() {
            return;
        }
        let at = self.on.and_then(|on| table?.place_on(on, &self.path));
        self.spot = at.map(|at| Spot {
            at,
            unnamed: self.unlinked,
            gone: Vec::new(),
        });
    }
}

/// A directory out of the root of the mount it was entered through, from
/// which the running system call's walk starts: where it is, and the mount
/// it left ([`Out`]).
pub(crate) struct OutStart {
    pub(crate) from: Vec<u8>,
    pub(crate) point: Vec<u8>,
    pub(crate) root: Option<Vec<u8>>,
}

thread_local! {
    /// The directory out of its mount that the running system call's walk
    /// starts from, if one.
    static OUT_START: std::cell::RefCell<Option<OutStart>> =
        const { std::cell::RefCell::new(None) };
}

/// Takes `from`, a directory out of the root of the mount at `point`
/// (whose root another mount shows at `root`, if one does) ([`OutStart`]),
/// as where the running system call's walk starts, or none: a file it
/// opens there or below is out of that mount too, as Linux's `d_path`
/// reaches the file system's root short of the mount's from it and names
/// it `/`.
pub(crate) fn walking_from_out(start: Option<OutStart>) {
    OUT_START.with(|out| *out.borrow_mut() = start);
}

/// Where a walk starts is the running system call's or task work's own
/// ([`walking_from_out`]): none when it begins, and none again when it
/// ends, however it ends.
pub(crate) struct WalkScope(());

impl WalkScope {
    pub(crate) fn new() -> Self {
        walking_from_out(None);
        WalkScope(())
    }
}

impl Drop for WalkScope {
    fn drop(&mut self) {
        walking_from_out(None);
    }
}

/// A rename's two entries, as one file system shows them: where each place
/// at the first or below it goes (`forward`), and where each at the second
/// or below it goes for an exchange, or is unlinked by any other rename
/// (`backward`).
#[derive(Default)]
struct Entries {
    forward: Vec<(Vec<u8>, paludarium_vfs::Shown)>,
    backward: Vec<(Vec<u8>, paludarium_vfs::Shown)>,
}

/// A place the kernel keeps itself: its file, the place, and the mount
/// namespace's view it was opened in, if one, with the unique ID of the
/// mount it was opened on.
type Kept = (
    Key,
    Weak<Mutex<Place>>,
    Option<Weak<paludarium_vfs::NamespacedFs>>,
    Option<u64>,
);

/// What a place was opened in: a description's file system whole, or, for
/// one the kernel keeps itself, the mount namespace view it was opened in
/// while that lasts.
enum Opened {
    Description(Arc<dyn FileSystem>),
    Kept(Option<Arc<paludarium_vfs::NamespacedFs>>),
}

/// A place, what it was opened in, and the unique ID of the mount it was opened
/// on ([`PageCaches::places_on`]).
type Listed = (Arc<Mutex<Place>>, Opened, Option<u64>);

/// A place, the index of what the mount namespace it is in shows, and the
/// mount it was opened on ([`PageCaches::by_view`]).
type Viewed = (Arc<Mutex<Place>>, usize, Option<Option<u64>>);

/// Where a mount shows a file whose name changes.
struct Lead {
    at: Vec<u8>,
    to: paludarium_vfs::Shown,
    /// The mounts it is shown on: none where no mount namespace is known.
    mounts: Option<paludarium_vfs::Along>,
    /// Whether the path leads to that file, and not to one of a mount on
    /// top.
    visible: bool,
}
impl Lead {
    /// Whether it is of a place opened on the mount `on`, which tells it
    /// from one of the same path on another mount, covered or on top: by
    /// what the path leads to for one whose mount is not known (`None`).
    /// With `along`, also of one on a mount that goes along.
    fn of(&self, on: Option<Option<u64>>, along: bool) -> bool {
        match (&self.mounts, on) {
            (Some(mounts), Some(on)) if along => mounts.takes(on),
            (Some(mounts), Some(on)) => mounts.shown_on(on),
            _ => self.visible,
        }
    }
}

/// The places a rename looked at, each with the rename's entries as the
/// mount it was opened on shows them.
struct Moving {
    places: Vec<(Arc<Mutex<Place>>, Entries)>,
    /// The renamed entries in their file system, where this kernel knows
    /// them.
    rename: Option<(paludarium_vfs::Place, paludarium_vfs::Place)>,
    /// Those whose [`Place::spot`] is at either entry or below it, whether or not
    /// a path leads there, and the file that the new entry had.
    spots: Vec<Arc<Mutex<Place>>>,
    replaced: Option<Key>,
}
/// What an unlink takes the name of ([`PageCaches::before_unlink`]).
#[derive(Default)]
struct Unlinking {
    places: Vec<Arc<Mutex<Place>>>,
    /// The entry in its file system, where this kernel knows it, with its file,
    /// and those whose [`Place::spot`] is there.
    entry: Option<(paludarium_vfs::Place, Key)>,
    spots: Vec<Arc<Mutex<Place>>>,
}
impl Unlinking {
    /// The name is gone (`d_delete`): an open description's dentry stays,
    /// unhashed.
    fn done(self) {
        for place in &self.places {
            let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
            place.unlinked = true;
        }
        if let Some((entry, file)) = self.entry {
            for place in &self.spots {
                let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(spot) = &mut place.spot {
                    spot.removed(&entry, file);
                }
            }
        }
    }
}
/// Leaves each place in `list` there once.
fn once_each<T>(list: &mut Vec<T>, place: impl Fn(&T) -> &Arc<Mutex<Place>>) {
    list.sort_by_key(|of| Arc::as_ptr(place(of)).addr());
    list.dedup_by(|a, b| Arc::ptr_eq(place(a), place(b)));
}

/// `path` with `prefix` taken off its front, where `prefix` is `path` or one
/// of the directories above it.
fn below<'a>(path: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let rest = path.strip_prefix(prefix)?;
    (rest.is_empty() || rest.first() == Some(&b'/')).then_some(rest)
}

/// `path` with the directories above its last name resolved, as the entry a
/// rename or a removal changes: none for the root or a missing directory.
fn entry_path(fs: &dyn FileSystem, path: &[u8]) -> Option<Vec<u8>> {
    let trimmed = path.trim_suffix(b"/");
    let at = trimmed.iter().rposition(|&b| b == b'/')?;
    let name = &trimmed[at + 1..];
    if name.is_empty() || name == b"." || name == b".." {
        return None;
    }
    let mut entry = crate::files::resolved_in(fs, if at == 0 { b"/" } else { &trimmed[..at] })?;
    if entry != b"/" {
        entry.push(b'/');
    }
    entry.extend_from_slice(name);
    Some(entry)
}

/// One count of [`PageCaches`]' `writes`, given back when dropped: write
/// access a description holds (Linux's `get_write_access`), or the denial
/// of it a running program holds (`deny_write_access`).
pub(crate) struct WriteAccess {
    caches: Arc<PageCaches>,
    key: Key,
    change: i64,
    /// For a running program's denial, exec's open of its file, which
    /// closes with it (`exe_file`'s last `fput`).
    closing: Option<crate::inotify::Closing>,
    /// For a running program's denial, the keyrings of the credentials
    /// exec opened it with, those from before the exec (`exe_file`'s
    /// `f_cred`).
    opener: Option<crate::keys::Keyrings>,
    /// For write access, the file's write lock.
    lock: Option<Arc<Mutex<()>>>,
}

impl WriteAccess {
    /// This denial, closing exec's open `closing` of the program when it
    /// ends.
    pub(crate) fn closing(mut self, closing: Option<crate::inotify::Closing>) -> Self {
        self.closing = closing;
        self
    }
    /// This denial, keeping the keyrings of the credentials that opened the
    /// program.
    pub(crate) fn opened_with(mut self, keyrings: crate::keys::Keyrings) -> Self {
        self.opener = Some(keyrings);
        self
    }
    /// Exec's open of the program this denial closes, if any.
    pub(crate) fn opened(&self) -> Option<&crate::inotify::Closing> {
        self.closing.as_ref()
    }
}

impl Drop for WriteAccess {
    fn drop(&mut self) {
        let mut writes = self
            .caches
            .writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = writes.get_mut(&self.key) {
            *count -= self.change;
            if *count == 0 {
                writes.remove(&self.key);
            }
        }
        drop(writes);
        // `__fput` reports the close before it lets go of the dentry.
        drop(self.closing.take());
        // A program a process ran holds its file (Linux's `exe_file`): a
        // removed one ends once no process runs it, as with a last close.
        if self.change < 0 && self.caches.closes_watched() && !self.caches.held(self.key) {
            self.caches.last_closed(self.key);
        }
    }
}

/// One count of [`PageCaches`]' `reads`, given back when dropped: a
/// description open for reading only (Linux's `i_readcount_inc`).
pub(crate) struct ReadAccess {
    caches: Arc<PageCaches>,
    key: Key,
}

impl Drop for ReadAccess {
    fn drop(&mut self) {
        let mut reads = self
            .caches
            .reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = reads.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                reads.remove(&self.key);
            }
        }
    }
}

impl PageCaches {
    /// Lists the working directory and root `view` shows
    /// ([`Self::fs_structs`]).
    pub(crate) fn add_fs_struct(&self, view: crate::files::FilesView) {
        let mut all = self
            .fs_structs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        all.retain(crate::files::FilesView::alive);
        all.push(view);
    }
    /// Lists a mount namespace's table's view ([`Self::spaces`]).
    pub(crate) fn add_space(&self, namespaced: &Arc<paludarium_vfs::NamespacedFs>) {
        let mut spaces = self.spaces.lock().unwrap_or_else(PoisonError::into_inner);
        spaces.retain(|namespaced| namespaced.strong_count() != 0);
        spaces.push(Arc::downgrade(namespaced));
    }
    /// The table's view that file system `whole` is, if it is one.
    fn namespaced_of(
        &self,
        whole: &Arc<dyn FileSystem>,
    ) -> Option<Arc<paludarium_vfs::NamespacedFs>> {
        let spaces = self.spaces.lock().unwrap_or_else(PoisonError::into_inner);
        spaces
            .iter()
            .find(|namespaced| std::ptr::addr_eq(namespaced.as_ptr(), Arc::as_ptr(whole)))
            .and_then(Weak::upgrade)
    }
    /// Runs `detach`, which takes the mounts of `departure` away at once
    /// (`MNT_DETACH`). Each open description and kept place on one stays on
    /// it, now alone, and is named from its root, as Linux's `d_path` names
    /// a file on a detached mount.
    pub(crate) fn detaching<T>(
        &self,
        departure: paludarium_vfs::Departure,
        detach: impl FnOnce(paludarium_vfs::Departure) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let mut moved = Vec::new();
        for (place, opened, on) in self.places_on() {
            let here = match opened {
                Opened::Description(of) => self.namespaced_of(&of),
                Opened::Kept(of) => of,
            };
            let Some(leaving) = here.and_then(|here| {
                let mut tables = departure.tables.iter();
                tables.find(|leaving| Arc::ptr_eq(here.table(), leaving.table()))
            }) else {
                continue;
            };
            let path = Place::at(&place).0;
            if let Some(alone) = leaving.alone(&path, on) {
                moved.push((place, alone));
            }
        }
        let done = detach(departure)?;
        for (place, (root, file)) in moved {
            let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
            (place.path, place.detached) = (file, Some(root));
        }
        Ok(done)
    }
    /// Mount namespace `table` has ended ([`paludarium_vfs::MountTable::end`]):
    /// each open description and kept place opened in it is named from
    /// the root of the mount it is in from now on, as Linux's `d_path`
    /// names a file on a detached mount.
    pub(crate) fn namespace_ended(&self, table: &paludarium_vfs::MountTable) {
        for (place, opened) in self.all_places() {
            let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
            let mine = match (&place.table, opened) {
                (Some(kept), _) => std::ptr::eq(kept.as_ptr(), table),
                (None, Opened::Description(of)) => self
                    .namespaced_of(&of)
                    .is_some_and(|of| std::ptr::eq(&**of.table(), table)),
                (None, Opened::Kept(_)) => false,
            };
            if !mine {
                continue;
            }
            if place.detached.is_none() {
                place.detached = table.detached_point(&place.path);
            }
        }
    }
    /// The working directories and roots there are now.
    pub(crate) fn fs_structs(&self) -> Vec<crate::files::FilesView> {
        let mut all = self
            .fs_structs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        all.retain(crate::files::FilesView::alive);
        all.clone()
    }
    /// Held by a rename or a mount's move that changes the paths of
    /// working directories and roots.
    pub(crate) fn moving_paths(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.paths.write().unwrap_or_else(PoisonError::into_inner)
    }
    /// Held while a working directory or a root is looked up and set, or
    /// copied, and while a mount is looked up and added, or mounts are
    /// copied.
    pub(crate) fn setting_path(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.paths.read().unwrap_or_else(PoisonError::into_inner)
    }
    /// The place of an open of file `key` the kernel keeps itself, at
    /// `path` in `fs`, a root of mount namespace view `whole`, which renames
    /// and removals move from now on, and which holds the file while it
    /// lasts.
    pub(crate) fn keep_place(
        &self,
        fs: &Arc<dyn FileSystem>,
        whole: &Arc<paludarium_vfs::NamespacedFs>,
        key: Key,
        path: &[u8],
    ) -> Arc<Mutex<Place>> {
        let on = fs.mount_unique(path);
        let place = Arc::new(Mutex::new(Place {
            table: Some(Arc::downgrade(whole.table())),
            on,
            ..Place::new(fs, path)
        }));
        let _use = self.notify.fan.using();
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        // Those let go are dropped here too, not only at a rename, once
        // there are many.
        if kept.len() >= 64 && kept.len().is_power_of_two() {
            kept.retain(|(_, place, ..)| place.strong_count() != 0);
        }
        kept.push((key, Arc::downgrade(&place), Some(Arc::downgrade(whole)), on));
        drop(kept);
        self.unsettled.store(true, Ordering::Release);
        place
    }
    /// Whether any fanotify mark exists.
    pub(crate) fn fanotify_marks(&self) -> bool {
        self.notify.fan.active()
    }
    /// Whether a last close has something to end: a removed file inotify
    /// waits on, or a write hint of a file with no name.
    pub(crate) fn closes_watched(&self) -> bool {
        self.notify.waiting() || self.write_hints.ending()
    }
    /// The last description or hold of file `key` is gone: a removed
    /// file ends now, for inotify and its write hint.
    pub(crate) fn last_closed(&self, key: Key) {
        self.notify.last_closed(key);
        self.write_hints.closed(key);
    }
    /// Whether a description of file `key` is open, a [`Hold`] holds it,
    /// a program runs from it, or the kernel keeps an open of it.
    pub(crate) fn held(&self, key: Key) -> bool {
        let kept = self
            .kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(known, place, ..)| *known == key && place.strong_count() != 0);
        kept || self.held_otherwise(key)
    }
    fn held_otherwise(&self, key: Key) -> bool {
        let opened = {
            let opens = self.opens.lock().unwrap_or_else(PoisonError::into_inner);
            opens.values().any(|(file, device, found)| {
                if let Some(&known) = found.get() {
                    return known == key;
                }
                let Some(stat) = file.upgrade().and_then(|file| file.stat().ok()) else {
                    return false;
                };
                *found.get_or_init(|| (device.number(), stat.inode)) == key
            })
        };
        opened
            || self
                .holds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&key)
            || self
                .writes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&key)
                .is_some_and(|&count| count < 0)
    }
    /// The places of the open descriptions of the machine's files and of
    /// those the kernel keeps itself, each with what it was opened in,
    /// through whichever root of it, each once (a reopen shares its
    /// description's), and each resolved the first time a change of names
    /// looks at it, before the change, from the root it was opened from.
    fn all_places(&self) -> Vec<(Arc<Mutex<Place>>, Opened)> {
        let mut places = self.places_on();
        once_each(&mut places, |(place, ..)| place);
        places
            .into_iter()
            .map(|(place, of, _)| (place, of))
            .collect()
    }
    /// [`Self::all_places`], each with the unique ID of the mount it was
    /// opened on, if it is known. A place that
    /// several descriptions share is there for each: a rename, which would move
    /// it twice, takes it once ([`once_each`]), of the few that it touches.
    fn places_on(&self) -> Vec<Listed> {
        let mut places: Vec<_> = {
            let opens = self.opens.lock().unwrap_or_else(PoisonError::into_inner);
            opens
                .values()
                .filter_map(|(_, device, _)| match device {
                    Device::Mount(_, _, place, on, of) => Some((
                        Arc::clone(place),
                        Opened::Description(Arc::clone(of)),
                        on.place_on(),
                    )),
                    Device::Fixed(_) => None,
                })
                .collect()
        };
        {
            let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            kept.retain(|(_, place, ..)| place.strong_count() != 0);
            // No `Arc` may be dropped under this lock. The last reference to
            // a view ends its mount namespace, whose end hook
            // (`namespace_ended`) lists the places again and takes this
            // lock on the same thread, which deadlocks. So the view is
            // taken only for a place still kept, and is moved out. Whether
            // a view dropped here would be the last depends on another
            // thread letting go of it in between, so no test reaches it in
            // a fixed order: keep the place first.
            places.extend(kept.iter().filter_map(|(_, place, whole, on)| {
                let place = place.upgrade()?;
                let whole = whole.as_ref().and_then(Weak::upgrade);
                Some((place, Opened::Kept(whole), *on))
            }));
        }
        for (place, of, _) in &places {
            self.settle(place, of);
        }
        places
    }
    /// [`Place::settle`] of `place`, opened in `of`, with its links resolved.
    fn settle(&self, place: &Mutex<Place>, of: &Opened) {
        let new = {
            let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
            place.resolve();
            (!place.settled).then(|| place.table.clone())
        };
        if let Some(kept) = new {
            // Let go of with the place unlocked, as a mount namespace that
            // ends with it looks at the places.
            let table = match of {
                Opened::Description(of) => self.namespaced_of(of).map(|of| Arc::clone(of.table())),
                Opened::Kept(Some(of)) => Some(Arc::clone(of.table())),
                Opened::Kept(None) => kept.and_then(|kept| kept.upgrade()),
            };
            let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
            place.settle(table.as_deref());
        }
    }
    /// Takes the path of each open file along with its mount, as `moved` tells where
    /// each mount that moved was and now is, by its unique ID. Called once the
    /// mounts have moved, after [`Self::settle_places`] before that.
    pub(crate) fn mounts_moved(&self, moved: &BTreeMap<u64, (Vec<u8>, Vec<u8>)>) {
        let mut places: Vec<(Arc<Mutex<Place>>, u64)> = {
            let opens = self.opens.lock().unwrap_or_else(PoisonError::into_inner);
            (opens.values())
                .filter_map(|(_, device, _)| match device {
                    Device::Mount(_, _, place, mount, _) => {
                        Some((Arc::clone(place), mount.place_on()?))
                    }
                    Device::Fixed(_) => None,
                })
                .collect()
        };
        {
            let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            let on = kept
                .iter()
                .filter_map(|(_, place, _, on)| place.upgrade().zip(*on));
            places.extend(on);
        }
        once_each(&mut places, |(place, _)| place);
        for (place, on) in &places {
            if let Some((was, now)) = moved.get(on) {
                let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
                place.go_along(was, now);
            }
        }
    }
    /// Has every open file's place resolved by now, as a mount has become
    /// `nosymfollow`: a link on it that an open went through leads there
    /// still, where no later walk follows it. Or as a mount is about to come, move
    /// or go, and each open file stays where it is in its file system.
    pub(crate) fn settle_places(&self) {
        // One at a time, so that a change does not go on while another thread is
        // still looking the places up for it.
        let _one = self.settling.lock().unwrap_or_else(PoisonError::into_inner);
        // One listed after this has it look again.
        if self.unsettled.swap(false, Ordering::AcqRel) {
            // No walk of a call's own goes here, so the mounts' expiry marks stay.
            paludarium_vfs::keeping_expiry(|| drop(self.places_on()));
        }
    }
    /// Where each open file is in its file system ([`Spot`]): its path there,
    /// whether its name is gone, and how many directories above it are.
    #[cfg(test)]
    pub(crate) fn spots(&self) -> Vec<Option<(Vec<u8>, bool, usize)>> {
        let spot = |(place, _): (Arc<Mutex<Place>>, Opened)| {
            let place = place.lock().unwrap_or_else(PoisonError::into_inner);
            let spot = place.spot.as_ref()?;
            Some((spot.at.path().to_vec(), spot.unnamed, spot.gone.len()))
        };
        self.all_places().into_iter().map(spot).collect()
    }
    /// Each of the places `all` with the index in `entries` of what a change
    /// of names in `whole` is as the mount namespace it was opened in shows
    /// it: 0, this one's, for a place opened in `whole`, a kept place of
    /// none or of one that has ended, and one of no listed view; for a place
    /// of another namespace's view, `shown` of that view, pushed the first
    /// time the view is seen. With it is the mount the place was opened on
    /// ([`Self::places_on`]), which is none of that view's (`None`) for one
    /// of no view.
    fn by_view<E>(
        &self,
        all: Vec<Listed>,
        whole: &Arc<dyn FileSystem>,
        here: Option<&Arc<paludarium_vfs::NamespacedFs>>,
        entries: &mut Vec<E>,
        shown: impl Fn(&paludarium_vfs::NamespacedFs) -> E,
    ) -> Vec<Viewed> {
        // Each other namespace's view looked at, by address, and the index
        // of its entries.
        let mut seen: Vec<(usize, usize)> = Vec::new();
        let here = here.map_or(0, |here| Arc::as_ptr(here).cast::<()>().addr());
        all.into_iter()
            .map(|(place, of, on)| {
                let (theirs, ours) = match of {
                    Opened::Description(of) if !Arc::ptr_eq(&of, whole) => {
                        (self.namespaced_of(&of), false)
                    }
                    Opened::Kept(Some(of)) if Arc::as_ptr(&of).cast::<()>().addr() != here => {
                        (Some(of), false)
                    }
                    Opened::Kept(None) => (None, false),
                    _ => (None, true),
                };
                let on = (ours || theirs.is_some()).then_some(on);
                let index = match theirs {
                    Some(theirs) => {
                        let at = Arc::as_ptr(&theirs).cast::<()>().addr();
                        if let Some(&(_, index)) = seen.iter().find(|(seen, _)| *seen == at) {
                            index
                        } else {
                            entries.push(shown(&theirs));
                            seen.push((at, entries.len() - 1));
                            entries.len() - 1
                        }
                    }
                    None => 0,
                };
                (place, index, on)
            })
            .collect()
    }
    /// What a rename from `old` to `new` in `fs`, a root of `whole`, will
    /// move, unless it names one file twice and so does nothing. A place
    /// opened in another mount namespace's file system moves where a mount
    /// there shows the renamed file (the same file, by its key, before the
    /// rename), as Linux's `d_move` moves the dentry each mount shows.
    /// Locks are taken one at a time: the list of opens, the kernel's own
    /// places, the list of spaces, a table's (to read), then each place's.
    fn before_rename(
        &self,
        fs: &Arc<dyn FileSystem>,
        whole: &Arc<dyn FileSystem>,
        (old, new): (&[u8], &[u8]),
        exchange: bool,
    ) -> Option<Moving> {
        let all = self.places_on();
        if all.is_empty() {
            return None;
        }
        let (old_entry, new_entry) = (entry_path(&**fs, old)?, entry_path(&**fs, new)?);
        let key = |fs: &dyn FileSystem, path: &[u8]| {
            let (stat, device) = fs.metadata_on(path, false).ok()?;
            Some((device, stat.inode))
        };
        let here = self.namespaced_of(whole);
        // Where the renamed entries are in this mount namespace, and the
        // file at each (none at a new name the rename makes).
        let ours = here.as_ref().and_then(|_| {
            let places = fs.entry_place(&old_entry).zip(fs.entry_place(&new_entry))?;
            Some((places, key(&**fs, &old_entry)?, key(&**fs, &new_entry)))
        });
        // The entries as a namespace's mounts show the renamed files (the
        // same file, by its key, before the rename).
        type Leads = (Vec<Lead>, Vec<Lead>);
        let shown = |theirs: &paludarium_vfs::NamespacedFs| -> Leads {
            let Some(((from, to), old_file, new_file)) = &ours else {
                return Leads::default();
            };
            // There, or under a mount on it, which goes along; not at the
            // name that a rename replaces, whose mount goes.
            let showing = |from: &paludarium_vfs::Place, to, file: &Option<Key>, on| -> Vec<_> {
                if file.is_none() {
                    return Vec::new();
                }
                theirs
                    .showings(from, to)
                    .into_iter()
                    .map(|showing| Lead {
                        visible: key(theirs, &showing.path) == *file
                            || on && theirs.place_of(&showing.path).is_ok_and(|at| at.is(from)),
                        at: showing.path,
                        to: showing.shown,
                        mounts: Some(showing.mounts),
                    })
                    .collect()
            };
            (
                showing(from, to, &Some(*old_file), true),
                showing(to, from, new_file, exchange),
            )
        };
        // This namespace's: the entries, then where another mount here (a
        // bind mount) shows them.
        let mut entries = vec![{
            let (forward, backward) = here.as_deref().map(shown).unwrap_or_default();
            let with = |leads: Vec<Lead>, at: &Vec<u8>, to: &Vec<u8>| -> Vec<Lead> {
                let known = leads.iter().any(|lead| lead.at == *at);
                let own = (!known).then(|| Lead {
                    at: at.clone(),
                    to: paludarium_vfs::Shown::At(to.clone()),
                    mounts: None,
                    visible: true,
                });
                own.into_iter().chain(leads).collect()
            };
            (
                with(forward, &old_entry, &new_entry),
                with(backward, &new_entry, &old_entry),
            )
        }];
        let rename = ours.as_ref().map(|(places, ..)| places.clone());
        let replaced = ours.as_ref().and_then(|(_, _, new)| *new);
        let mut spots = Vec::new();
        let places = self.by_view(all, whole, here.as_ref(), &mut entries, shown);
        // Only the descriptions at either name or below them can move (or
        // come back under the root of the mount they left, when that
        // moves), and most renames have none: those look at no more files.
        let mut places: Vec<_> = places
            .into_iter()
            .filter_map(|(kept, index, on)| {
                let entries = {
                    let place = kept.lock().unwrap_or_else(PoisonError::into_inner);
                    let touched = |at: &paludarium_vfs::Place| {
                        rename.as_ref().is_some_and(|(from, to)| {
                            at.rest_from(from).is_some() || at.rest_from(to).is_some()
                        })
                    };
                    if place.spot.as_ref().is_some_and(|spot| touched(&spot.at)) {
                        spots.push(Arc::clone(&kept));
                    }
                    let root = place.out.as_ref().and_then(|out| out.root.as_deref());
                    let inner = place.out.as_ref().and_then(|out| out.inner.as_ref());
                    // One out of its mount is where another shows it.
                    let on = on.filter(|_| place.out.is_none());
                    let of = |leads: &[Lead], along| -> Vec<_> {
                        leads
                            .iter()
                            .filter(|lead| {
                                below(&place.path, &lead.at).is_some()
                                    || root.is_some_and(|root| below(root, &lead.at).is_some())
                            })
                            .filter(|lead| lead.of(on, along))
                            .map(|lead| (lead.at.clone(), lead.to.clone()))
                            .collect()
                    };
                    let (forward, backward) = &entries[index];
                    let entries = Entries {
                        forward: of(forward, true),
                        backward: of(backward, exchange),
                    };
                    let moves = !(entries.forward.is_empty() && entries.backward.is_empty())
                        || inner.is_some_and(|inner| touched(&inner.root) || touched(&inner.file));
                    moves.then_some(entries)?
                };
                Some((kept, entries))
            })
            .collect();
        if places.is_empty() && spots.is_empty() {
            return None;
        }
        // `renamed` moves a place it sees twice twice.
        once_each(&mut places, |(place, _)| place);
        once_each(&mut spots, |place| place);
        if let (Ok((from, on)), Ok((to, to_on))) =
            (fs.metadata_on(old, false), fs.metadata_on(new, false))
            && (from.inode, on) == (to.inode, to_on)
        {
            return None;
        }
        Some(Moving {
            places,
            rename,
            spots,
            replaced,
        })
    }
    /// The places an unlink or `rmdir` of `path` in `fs`, a root of
    /// `whole`, removes the name of: those at the removed entry as the
    /// mount namespace each was opened in shows it, at each path where a
    /// mount there shows that entry (the same file system and path in it,
    /// and still the same file), as Linux's `d_delete` unhashes the one
    /// dentry every mount shows. A place opened by another hard link of
    /// the file is another dentry, and keeps its name. Locks are taken as
    /// [`Self::before_rename`] takes them.
    fn before_unlink(
        &self,
        fs: &Arc<dyn FileSystem>,
        whole: &Arc<dyn FileSystem>,
        path: &[u8],
    ) -> Unlinking {
        let all = self.places_on();
        if all.is_empty() {
            return Unlinking::default();
        }
        let Some(entry) = entry_path(&**fs, path) else {
            return Unlinking::default();
        };
        let key = |fs: &dyn FileSystem, path: &[u8]| {
            let (stat, device) = fs.metadata_on(path, false).ok()?;
            Some((device, stat.inode))
        };
        let here = self.namespaced_of(whole);
        // Where the removed entry is in this mount namespace, and its file.
        let ours = here
            .as_ref()
            .and_then(|_| Some((fs.entry_place(&entry)?, key(&**fs, &entry)?)));
        // The paths at which a namespace's mounts show the removed entry.
        let shown = |theirs: &paludarium_vfs::NamespacedFs| -> Vec<Lead> {
            let Some((at, file)) = &ours else {
                return Vec::new();
            };
            theirs
                .showings(at, at)
                .into_iter()
                .map(|showing| Lead {
                    visible: key(theirs, &showing.path).as_ref() == Some(file),
                    at: showing.path,
                    to: showing.shown,
                    mounts: Some(showing.mounts),
                })
                .collect()
        };
        // This namespace's: the entry, then where another mount here (a
        // bind mount) shows it.
        let mut entries = vec![{
            let leads = here.as_deref().map(shown).unwrap_or_default();
            let known = leads.iter().any(|lead| lead.at == entry);
            let own = (!known).then(|| Lead {
                at: entry.clone(),
                to: paludarium_vfs::Shown::At(entry),
                mounts: None,
                visible: true,
            });
            own.into_iter().chain(leads).collect::<Vec<_>>()
        }];
        let mut spots = Vec::new();
        let mut places = self.by_view(all, whole, here.as_ref(), &mut entries, shown);
        places.retain(|(kept, index, on)| {
            let place = kept.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((entry, _)) = &ours
                && let Some(spot) = &place.spot
                && spot.at.is_below(spot.missing(), entry)
            {
                spots.push(Arc::clone(kept));
            }
            // One out of its mount is where another shows it.
            let on = on.filter(|_| place.out.is_none());
            entries[*index]
                .iter()
                .any(|lead| lead.at == place.path && lead.of(on, false))
        });
        Unlinking {
            places: places.into_iter().map(|(place, ..)| place).collect(),
            entry: ours,
            spots,
        }
    }
    /// `d_move` (`d_exchange` with `RENAME_EXCHANGE`) of the descriptions
    /// at the old entry and below it to the new one, as the file system
    /// each was opened in shows them, out of the root of the mount it was
    /// opened through where that does not show the new one; one at the new
    /// entry that the rename replaced is unlinked, keeping its name. One
    /// out of its mount that comes back under its root is at it again.
    fn renamed(moving: &Moving, exchange: bool) {
        use paludarium_vfs::Shown;
        let Moving { places, rename, .. } = moving;
        if let Some((from, to)) = rename {
            for place in &moving.spots {
                let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(spot) = &mut place.spot else {
                    continue;
                };
                if let Some(file) = moving.replaced.filter(|_| !exchange) {
                    spot.removed(to, file);
                }
                if !spot.renamed(from, to) && exchange {
                    spot.renamed(to, from);
                }
            }
        }
        // Where the rename takes a place in the file system: under the old
        // entry to the new, and for an exchange the other way too.
        let moves = |at: &paludarium_vfs::Place| {
            let (from, to) = rename.as_ref()?;
            at.renamed(from, to)
                .or_else(|| exchange.then(|| at.renamed(to, from)).flatten())
        };
        // The file system place of what is `rest` below the entry that
        // goes to `forward`'s side or, for `backward`, the other's.
        let goes = |forward: bool, rest: &[u8]| {
            let (from, to) = rename.as_ref()?;
            let rest = if rest.is_empty() { b"/" } else { rest };
            Some(if forward { to } else { from }.below(rest))
        };
        for (place, Entries { forward, backward }) in places {
            let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
            // An unlinked dentry is no entry of its own any more, though one
            // of a directory above it may move.
            let moves_entry = |rest: &[u8], unlinked: bool| !(unlinked && rest.is_empty());
            let first = |list: &[(Vec<u8>, Shown)], path: &[u8]| {
                list.iter()
                    .find_map(|(at, to)| Some((below(path, at)?.to_vec(), to.clone())))
            };
            // Its place in the file system, while out, follows the rename
            // first; one that goes out with it starts from where it goes.
            if let Some(inner) = place.out.as_mut().and_then(|out| out.inner.as_mut()) {
                for at in [&mut inner.root, &mut inner.file] {
                    if let Some(new) = moves(at) {
                        *at = new;
                    }
                }
            }
            if let Some((rest, to)) = first(forward, &place.path)
                && moves_entry(&rest, place.unlinked)
            {
                place.moved(&to, &rest, goes(true, &rest));
            } else if let Some((rest, to)) = first(backward, &place.path) {
                if exchange {
                    if moves_entry(&rest, place.unlinked) {
                        place.moved(&to, &rest, goes(false, &rest));
                    }
                } else if rest.is_empty() {
                    place.unlinked = true;
                }
            }
            // The root of the mount it left moves as a directory, and the
            // place is at the mount again once under it.
            let path = place.path.clone();
            if let Some(out) = &mut place.out
                && let Some(root) = &out.root
            {
                let list = if exchange { &backward[..] } else { &[] };
                // A root moved where the mount that showed it does not is
                // followed through another that shows it there; with none,
                // no path reaches it, and the place stays out.
                out.root = match first(forward, root).or_else(|| first(list, root)) {
                    Some((rest, Shown::At(new))) => Some([&new[..], &rest[..]].concat()),
                    Some((rest, Shown::Out(paludarium_vfs::Escape { at, .. }))) => {
                        at.map(|at| [&at[..], &rest[..]].concat())
                    }
                    None => out.root.take(),
                };
            }
            let back = place.out.as_ref().and_then(|out| {
                let inner = out
                    .inner
                    .as_ref()
                    .map(|inner| inner.file.rest_from(&inner.root));
                let rest = match &inner {
                    Some(rest) => rest.as_deref()?,
                    None => below(&path, out.root.as_deref()?)?,
                };
                let rest = if rest.is_empty() { b"/" } else { rest };
                Some(if out.point == b"/" {
                    rest.to_vec()
                } else if rest == b"/" {
                    out.point.clone()
                } else {
                    [&out.point[..], rest].concat()
                })
            });
            if let Some(at) = back {
                place.path = at;
                place.out = None;
            }
        }
    }
    /// A hold on the file at `path` in `fs`, by the key inotify knows it
    /// by; none if it cannot be looked at.
    pub(crate) fn hold(self: &Arc<Self>, fs: &dyn FileSystem, path: &[u8]) -> Option<Hold> {
        // A removed one has no names to walk by.
        let path = match fs.is_removed(path) {
            true => path.to_vec(),
            false => crate::files::resolved_in(fs, path)?,
        };
        let (stat, device) = fs.metadata_on(&path, false).ok()?;
        let mut hold = self.hold_of((device, stat.inode));
        hold.in_use = InUse::at(fs, &path);
        Some(hold)
    }
    /// What keeps file `key`, of status `stat`, that an open's lookup found,
    /// until the open is listed or fails, as the lookup's dentry reference
    /// keeps Linux's inode from `evict`: none while fanotify has no mark,
    /// or for a directory, whose marks are never evicted here.
    pub(crate) fn looked_up(self: &Arc<Self>, key: Key, stat: &FileStat) -> Option<Hold> {
        (self.notify.fan.active() && stat.mode & 0o170000 != 0o040000).then(|| self.hold_of(key))
    }
    fn hold_of(self: &Arc<Self>, key: Key) -> Hold {
        let use_ = self.notify.fan.using();
        *self
            .holds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key)
            .or_default() += 1;
        drop(use_);
        Hold {
            caches: Arc::clone(self),
            key,
            in_use: InUse::default(),
        }
    }
    /// The cache of `key`, made now, with the file's `size`, if the file has
    /// none.
    pub(crate) fn cache(
        self: &Arc<Self>,
        key: Key,
        meter: Option<Arc<MemoryMeter>>,
        size: u64,
    ) -> Arc<FileCache> {
        self.cache_in(key, meter, size, None)
    }
    /// [`Self::cache`], in `own` if the file has its bytes there, in memory
    /// it shows other mappings too, with the device and inode its mappings
    /// show.
    pub(crate) fn cache_in(
        self: &Arc<Self>,
        key: Key,
        meter: Option<Arc<MemoryMeter>>,
        size: u64,
        own: Option<(SharedPages, Key)>,
    ) -> Arc<FileCache> {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cache) = files.get(&key).and_then(Weak::upgrade) {
            return cache;
        }
        files.retain(|_, cache| cache.strong_count() > 0);
        self.live.fetch_add(1, Ordering::SeqCst);
        let in_place = own.is_some();
        let (pages, shown) = own.unwrap_or_else(|| (SharedPages::new(), key));
        let cache = Arc::new(FileCache {
            shown,
            in_place,
            pages,
            writer: Mutex::new(None),
            size: Arc::new(FileSize::new(size)),
            shrinks: Mutex::default(),
            writable: AtomicUsize::new(0),
            clean: AtomicU64::new(0),
            meter,
            caches: Arc::clone(self),
        });
        files.insert(key, Arc::downgrade(&cache));
        cache
    }
    /// Write access to `key`, which a program running from it refuses
    /// (ETXTBSY), as Linux's `get_write_access`.
    /// Whether a description of `key` is open for writing
    /// (`inode_is_open_for_write`).
    pub(crate) fn open_for_write(&self, key: Key) -> bool {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .is_some_and(|&count| count > 0)
    }
    pub(crate) fn write_access(self: &Arc<Self>, key: Key) -> Result<WriteAccess, Errno> {
        self.count(key, 1)
    }
    /// Linux's `i_writecount` of `key`: above zero, the descriptions open
    /// for writing; below, the programs running from it.
    pub(crate) fn write_count(&self, key: Key) -> i64 {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
            .unwrap_or(0)
    }
    /// Linux's `i_readcount` of `key`: the descriptions open for reading
    /// only.
    pub(crate) fn read_count(&self, key: Key) -> u64 {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
            .unwrap_or(0)
    }
    /// A description of `key` open for reading only, counted while the
    /// guard lives.
    pub(crate) fn read_access(self: &Arc<Self>, key: Key) -> ReadAccess {
        *self
            .reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key)
            .or_insert(0) += 1;
        ReadAccess {
            caches: Arc::clone(self),
            key,
        }
    }
    /// Write access to `key` denied while the guard lives, which a
    /// description open for writing refuses (ETXTBSY), as Linux's
    /// `deny_write_access` of a program it executes.
    pub(crate) fn deny_write_access(self: &Arc<Self>, key: Key) -> Result<WriteAccess, Errno> {
        self.count(key, -1)
    }
    fn count(self: &Arc<Self>, key: Key, change: i64) -> Result<WriteAccess, Errno> {
        let _use = self.notify.fan.using();
        let mut writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let count = writes.entry(key).or_insert(0);
        if *count * change < 0 {
            return Err(ETXTBSY);
        }
        *count += change;
        drop(writes);
        let lock = (change > 0).then(|| self.write_lock(key));
        Ok(WriteAccess {
            caches: Arc::clone(self),
            key,
            change,
            closing: None,
            opener: None,
            lock,
        })
    }
    /// The write lock of `key` (Linux's `i_rwsem`), the one its
    /// descriptions open for writing share.
    fn write_lock(&self, key: Key) -> Arc<Mutex<()>> {
        let mut locks = self
            .write_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(key, Arc::downgrade(&lock));
        lock
    }
    /// The cache of `key`, if the file has one.
    pub(crate) fn find(&self, key: Key) -> Option<Arc<FileCache>> {
        if self.live.load(Ordering::SeqCst) == 0 {
            return None;
        }
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .and_then(Weak::upgrade)
    }
    fn any(&self) -> bool {
        self.live.load(Ordering::SeqCst) != 0
    }
    /// Writes every cache back (`msync`): all of them, even after one fails,
    /// and gives the first error.
    pub(crate) fn write_back_all(&self) -> Result<(), Errno> {
        if !self.any() {
            return Ok(());
        }
        let caches: Vec<_> = self
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        let mut first = Ok(());
        for cache in &caches {
            if let Err(error) = cache.write_back() {
                first = first.and(Err(error));
            }
        }
        first
    }
}

/// The page cache of one file: its pages, keyed by file offset, and the
/// handle they are written back through.
pub(crate) struct FileCache {
    /// The device and inode its mappings show.
    shown: Key,
    /// The pages are where the file has its bytes, which its handles write
    /// themselves.
    in_place: bool,
    pages: SharedPages,
    /// A handle open for writing, from the first mapping that may write.
    writer: Mutex<Option<Arc<dyn FileHandle>>>,
    /// The file's size, kept by its handles: a mapping cannot reach a page
    /// wholly past it (SIGBUS). With how many times it has shrunk, which the
    /// threads' TLBs hold ([`paludarium_mmu::PageSource::file_size`]).
    size: Arc<FileSize>,
    /// The sizes the file shrank to, each after how many shrinks, kept
    /// only while no later one is as small: the first one after a count is
    /// the smallest since ([`paludarium_mmu::PageSource::shrunk_since`]).
    shrinks: Mutex<Vec<(u64, u64)>>,
    /// The mappings that may write, those whose pages something still pins
    /// among them, which `F_SEAL_WRITE` refuses to seal.
    writable: AtomicUsize,
    /// The pages' generation when they were last written back: a store
    /// bumps it again after it marks its page dirty, so a store that a
    /// write-back missed always leaves it behind.
    clean: AtomicU64,
    meter: Option<Arc<MemoryMeter>>,
    caches: Arc<PageCaches>,
}

impl Drop for FileCache {
    fn drop(&mut self) {
        // The last mapping went away: its stores reach the file now. The
        // table stays locked meanwhile, so that a new mapping or a read of
        // the file, which finds no cache, waits for them. Nothing drops a
        // cache with the table locked.
        let files = self
            .caches
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = self.write_back();
        self.caches.live.fetch_sub(1, Ordering::SeqCst);
        drop(files);
    }
}

/// One mapping's hold on a cache, counting it among the writable ones.
struct Mapped {
    cache: Arc<FileCache>,
    writable: bool,
}

impl Drop for Mapped {
    fn drop(&mut self) {
        if self.writable {
            self.cache.writable.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl FileCache {
    /// The pages for a new mapping of `[offset, offset+len)` of `file`, with
    /// the pages of the file's first `size` bytes filled from it where the
    /// cache has none. A mapping that `may_write` keeps `file` to write the
    /// pages back through, unless the cache has a handle already. `opened`
    /// is what the mapping keeps of the file's description ([`VmFile`]).
    pub(crate) fn map(
        self: &Arc<Self>,
        file: &Arc<dyn FileHandle>,
        opened: VmFile,
        offset: u64,
        len: u64,
        may_write: bool,
        charge: Option<Arc<crate::memfd::SecretCharge>>,
    ) -> Result<SharedPages, Errno> {
        let size = file.stat()?.size;
        let end = offset.saturating_add(len);
        let mut page = vec![0; PAGE_SIZE as usize];
        let mut key = offset;
        // A tmpfs file's hole stays out of the cache until a mapping
        // touches it, as shmem's page cache has no folio there: a
        // `userfaultfd` waits for it.
        let shmem = charge.is_none() && file.shmem_pages();
        while key < end.min(size) {
            if !self.pages.contains(key)
                && (!shmem || file.cached_pages(key / PAGE_SIZE, key / PAGE_SIZE) > 0)
            {
                let n = file.read_at(key, &mut page)?;
                self.pages.fill(key, &page[..n], self.meter.as_ref())?;
            }
            key += PAGE_SIZE;
        }
        if may_write {
            let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            writer.get_or_insert_with(|| Arc::clone(file));
            self.writable.fetch_add(1, Ordering::SeqCst);
        }
        let mapped = Arc::new(Mapped {
            cache: Arc::clone(self),
            writable: may_write,
        });
        // Only a `memfd_secret` file's pages charge anything.
        let secret = charge.is_some();
        let source = FilePages::new(file, opened, mapped, secret, charge);
        Ok(self.pages.with_source(source))
    }
    /// The pages for a new private mapping of `file`, which keeps `opened`
    /// and reads them from the file on first touch.
    pub(crate) fn map_private(
        self: &Arc<Self>,
        file: &Arc<dyn FileHandle>,
        opened: VmFile,
    ) -> SharedPages {
        let mapped = Arc::new(Mapped {
            cache: Arc::clone(self),
            writable: false,
        });
        self.pages
            .with_source(FilePages::new(file, opened, mapped, false, None))
    }
    /// Whether a mapping that may write shows the cache.
    pub(crate) fn mapped_writable(&self) -> bool {
        self.writable.load(Ordering::SeqCst) != 0
    }
    /// Writes the pages changed since the last time back to the file, and
    /// says whether there were any.
    pub(crate) fn write_back(&self) -> Result<bool, Errno> {
        let generation = self.pages.generation();
        if self.clean.load(Ordering::SeqCst) == generation {
            return Ok(false);
        }
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut wrote = false;
        if let Some(writer) = writer.as_ref() {
            self.pages.write_back(|key, page| {
                wrote = true;
                writer.write_back(key, page)
            })?;
        }
        self.clean.store(generation, Ordering::SeqCst);
        Ok(wrote)
    }
    /// The file got `data` at `offset`.
    fn wrote(&self, offset: u64, data: &[u8]) {
        self.size.grow_to(offset.saturating_add(data.len() as u64));
        if !self.in_place {
            self.pages.store(offset, data);
        }
    }
    /// The file went from `old` bytes to `size`: what lay past the end reads
    /// as zeros if it grows again.
    fn resized(&self, old: u64, size: u64) {
        // Under the lock of the list, so that a count and its size go in
        // together, in order.
        let mut shrinks = self.shrinks.lock().unwrap_or_else(PoisonError::into_inner);
        if self.size.set(size) {
            // The size and the zeros before the count: whoever reads the new
            // count then reads the new size, and copies no bytes from before
            // the shrink (`paludarium_mmu::PageSource::shrinks`).
            self.pages.zero(size, u64::MAX);
            let count = self.size.count_shrink();
            while shrinks
                .last()
                .is_some_and(|&(_, smallest)| smallest >= size)
            {
                shrinks.pop();
            }
            shrinks.push((count, size));
        } else {
            self.pages.zero(old, u64::MAX);
        }
    }
    /// The bytes from `start` to `end` read as zeros now.
    fn zeroed(&self, start: u64, end: u64) {
        self.pages.zero(start, end);
    }
}

/// The name a mapping of a file shows ([`FilePages`]'s `name`), as Linux's
/// `d_path` of the mapping's dentry gives it: one that does not change (a
/// memfd's), or where the file is now, which its description, held as the
/// mapping's file, tells ([`FileHandle::dentry_path`]).
pub(crate) enum FileName {
    Fixed(Vec<u8>),
    Moving,
}

/// What a mapping keeps of the open file description it was made of, beside
/// its file.
#[derive(Default)]
pub(crate) struct VmFile {
    /// The name the mapping shows.
    pub(crate) name: Option<FileName>,
    /// The keyrings of the credentials that opened the file
    /// ([`crate::files::Descriptor::opener`]), which the mapping keeps
    /// after the last descriptor is closed, as `vm_file` keeps `f_cred`.
    pub(crate) _keyrings: Option<crate::keys::Keyrings>,
}

/// A mapped file as the MMU reads it ([`paludarium_mmu::PageSource`]), with
/// the size its page cache keeps and the name it shows.
pub(crate) struct FilePages {
    opened: VmFile,
    file: Arc<dyn FileHandle>,
    /// The mapping's hold on the cache, which a pin of its pages keeps
    /// too: `F_SEAL_WRITE` waits for that as well (`memfd_wait_for_pins`).
    mapped: Arc<Mapped>,
    /// The file is a `memfd_secret` file, whose own handle `file` is not.
    secret: bool,
    /// What the pages of a `memfd_secret` file charge as faults bring
    /// them in.
    charge: Option<Arc<crate::memfd::SecretCharge>>,
}

impl FilePages {
    fn new(
        file: &Arc<dyn FileHandle>,
        opened: VmFile,
        mapped: Arc<Mapped>,
        secret: bool,
        charge: Option<Arc<crate::memfd::SecretCharge>>,
    ) -> Arc<Self> {
        Arc::new(FilePages {
            opened,
            file: Arc::clone(file),
            mapped,
            secret,
            charge,
        })
    }
    /// The open file the mapping was made of.
    pub(crate) fn file(&self) -> &Arc<dyn FileHandle> {
        &self.file
    }
}

impl paludarium_mmu::PageSource for FilePages {
    fn pinned(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(Arc::clone(&self.mapped) as _)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.file.read_at(offset, buf)
    }
    fn size(&self) -> Option<u64> {
        Some(self.mapped.cache.size.get())
    }
    fn shrinks(&self) -> u64 {
        self.mapped.cache.size.shrinks()
    }
    fn file_size(&self) -> Option<Arc<FileSize>> {
        Some(Arc::clone(&self.mapped.cache.size))
    }
    fn shrunk_since(&self, count: u64) -> Option<u64> {
        let shrinks = self
            .mapped
            .cache
            .shrinks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let first = shrinks.partition_point(|&(after, _)| after <= count);
        shrinks.get(first).map(|&(_, size)| size)
    }
    fn linked(&self) -> bool {
        self.file.stat().map_or(true, |stat| stat.links > 0)
    }
    fn executable(&self) -> bool {
        self.file.stat().is_ok_and(|stat| stat.mode & 0o111 != 0)
    }
    /// Where its file is now, marked ` (deleted)` once the name it had is
    /// removed or nothing links it, as Linux's `d_path` marks an unlinked
    /// dentry.
    fn name(&self) -> Option<Vec<u8>> {
        let (mut name, unlinked) = match self.opened.name.as_ref()? {
            FileName::Fixed(name) => (name.clone(), false),
            FileName::Moving => self.file.dentry_path()?,
        };
        if unlinked || !self.linked() {
            name.extend_from_slice(b" (deleted)");
        }
        Some(name)
    }
    fn identity(&self) -> (u64, u64) {
        self.mapped.cache.shown
    }
    /// Shared memory's is told apart by the memory, as every mapping of it
    /// is.
    fn futex_file(&self) -> bool {
        !self.mapped.cache.in_place
    }
    fn open_file(&self) -> usize {
        Arc::as_ptr(&self.file).cast::<()>() as usize
    }
    /// A `memfd_secret` page charges its creator; a page of a shmem file (a
    /// memfd, a tmpfs mount's file) that neither the file nor its page
    /// cache holds yet becomes the file's own, as `shmem_fault` allocates
    /// and charges its folio for a read fault too (a large one where the
    /// mount's `huge=` and `fit` allow), and a failure to (`ENOSPC`) makes
    /// the fault a `SIGBUS`. A page the cache has is one Linux's page cache
    /// has, so charged already, as a `userfaultfd` fill charges its page.
    fn admit(&self, offset: u64, fit: paludarium_mmu::HugeFit) -> bool {
        if let Some(charge) = &self.charge {
            return charge.admit(offset);
        }
        !self.shmem()
            || self.mapped.cache.pages.contains(offset)
            || self.file.fault(offset, fit.order, fit.advised).is_ok()
    }
    fn secret(&self) -> bool {
        self.secret
    }
    /// A file of a tmpfs mount with `huge=`.
    fn huge_placement(&self) -> bool {
        self.file.huge_placement()
    }
    /// A memfd that is not secret (Linux's `vma_is_shmem`).
    fn shmem(&self) -> bool {
        !self.secret && self.file.shmem_pages()
    }
    /// A shmem file's holes that `MADV_COLLAPSE` or a `userfaultfd` fills
    /// are its own pages then.
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if self.shmem() {
            self.file.charge(offset, len)
        } else {
            Ok(())
        }
    }
    fn release(&self, offset: u64, len: u64) {
        if self.shmem() {
            self.file.uncharge(offset, len);
        }
    }
    /// Whether the memfd holds the page, as shmem's page cache has a folio
    /// there; any other file holds every page.
    fn holds(&self, offset: u64) -> bool {
        let index = offset / PAGE_SIZE;
        !self.file.shmem_pages() || self.file.cached_pages(index, index) > 0
    }
    fn stays_dirty(&self, offset: u64) -> bool {
        self.file.shmem_pages() && self.file.dirty_page(offset / PAGE_SIZE)
    }
    /// `secretmem_mmap_prepare` adds `VM_DONTDUMP`; secretmem's pseudo file
    /// system runs nothing.
    fn vma_flags(&self, flags: u64) -> u64 {
        use paludarium_mmu::vm;
        if self.secret {
            (flags | vm::DONTDUMP) & !vm::MAYEXEC
        } else {
            flags
        }
    }
    fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        Some(self)
    }
}

/// [`FileHandle::mount_writer`] of a file on `mount`.
pub(crate) fn writer(
    mount: &paludarium_vfs::HeldMount,
) -> Result<Box<dyn std::any::Any + Send + Sync>, Errno> {
    Ok(Box::new(mount.writer()?))
}
/// The mount a description is on.
#[derive(Clone)]
struct OnMount {
    /// What keeps it in use while the description lasts, as Linux's `f_path`
    /// holds it.
    _pin: Option<paludarium_vfs::MountPin>,
    held: Option<paludarium_vfs::HeldMount>,
    /// The unique ID of the mount its [`Place`] is on, which for one on a copy
    /// of that mount is not its own: the descriptions of one place name one
    /// mount. None for one from start-up while no other mount is.
    unique: Option<u64>,
}
impl OnMount {
    /// The unique ID of the mount its [`Place`] is on.
    fn place_on(&self) -> Option<u64> {
        (self.unique).or_else(|| Some(self.held.as_ref()?.unique()))
    }
    /// `mount`, a copy of this one that is in no namespace.
    fn apart(&self, mount: &paludarium_vfs::HeldMount) -> Self {
        Self::on(Some(mount.clone()), self.unique)
    }
    /// On `held`, with its place on the mount `unique`.
    fn on(held: Option<paludarium_vfs::HeldMount>, unique: Option<u64>) -> Self {
        Self {
            _pin: held.as_ref().map(paludarium_vfs::HeldMount::pin),
            held,
            unique,
        }
    }
    /// The unique ID of the mount its [`Place`] is on, where that is known.
    fn mount(&self) -> Option<u64> {
        self.unique
            .or_else(|| self.held.as_ref().map(paludarium_vfs::HeldMount::unique))
    }
    /// The one holding `path` in `fs`, a last symbolic link itself unless
    /// `follow`.
    fn at(fs: &dyn FileSystem, path: &[u8], follow: bool) -> Self {
        if !follow
            && fs
                .metadata(path, false)
                .is_ok_and(|stat| stat.mode & 0o170000 == 0o120000)
        {
            let held = fs.held_mount(path, false);
            let unique = held.as_ref().map(|own| own.pin().unique());
            return Self::on(held, unique);
        }
        let pin = fs.mount_pin(path);
        let held = match &pin {
            Some(pin) => Some(pin.mount()),
            None => fs.held_mount(path, true),
        };
        Self::on(held, pin.map(|pin| pin.unique()))
    }
}

/// [`CoherentFile::cut`]: what an open that waits is to empty its file by.
struct Cut {
    file: Arc<dyn FileHandle>,
    /// Write access to the mount until then, where the open has none itself.
    _writer: Option<paludarium_vfs::MountPin>,
}
#[cfg(test)]
thread_local! {
    /// Run once by this thread's next open before it takes write access to the
    /// mount, all it asks before that being done; or, of a FIFO, before it
    /// waits for the other end, and of a queue, before it is made or emptied,
    /// with that access taken.
    pub(crate) static BEFORE_WRITER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn before_writer() {
    if let Some(run) = BEFORE_WRITER.with(|before| before.borrow_mut().take()) {
        run();
    }
}
#[cfg(test)]
thread_local! {
    /// Run once by this thread's next call that changes a file in several
    /// steps, between two of them, the first of which may be to ask the mount.
    pub(crate) static BETWEEN_STEPS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn between_steps() {
    if let Some(run) = BETWEEN_STEPS.with(|between| between.borrow_mut().take()) {
        run();
    }
}
/// Where a file handle's device comes from.
enum Device {
    /// The mount holding the path it was opened at: the file system, the
    /// mount's device then, where the file is, the mount, and the file
    /// system whole, whose names a root of it (`chroot`) shares.
    Mount(
        Arc<dyn FileSystem>,
        u64,
        Arc<Mutex<Place>>,
        OnMount,
        Arc<dyn FileSystem>,
    ),
    /// A device of its own (a memfd's).
    Fixed(u64),
}
impl Device {
    fn number(&self) -> u64 {
        match self {
            Device::Mount(_, device, ..) | Device::Fixed(device) => *device,
        }
    }
    /// The same device, for another description of the same dentry (a
    /// reopen), which shares its place.
    fn copy(&self) -> Device {
        match self {
            Device::Mount(fs, device, place, on, whole) => Device::Mount(
                Arc::clone(fs),
                *device,
                Arc::clone(place),
                on.clone(),
                Arc::clone(whole),
            ),
            Device::Fixed(device) => Device::Fixed(*device),
        }
    }
    /// Write access to the mount, which keeps it from becoming read-only
    /// (`EROFS` where it is).
    fn writer(&self) -> Result<Option<paludarium_vfs::MountPin>, Errno> {
        #[cfg(test)]
        before_writer();
        match self {
            Device::Mount(_, _, _, on, _) if let Some(own) = &on.held => own.writer().map(Some),
            Device::Mount(fs, _, place, ..) => fs.mount_writer(&Place::at(place).0, true),
            Device::Fixed(_) => Ok(None),
        }
    }
    /// Whether the mount is read-only, wherever it is now.
    fn read_only(&self) -> bool {
        let Device::Mount(fs, _, place, on, _) = self else {
            return false;
        };
        on.held.as_ref().map_or_else(
            || fs.read_only(&Place::at(place).0, true).mount,
            |own| own.flags() & paludarium_vfs::mount_flags::READONLY != 0,
        )
    }
}

/// A file handle that keeps its file and the file's page cache in step
/// (see the module). Every other method is passed on unchanged.
pub(crate) struct CoherentFile {
    inner: Arc<dyn FileHandle>,
    caches: Arc<PageCaches>,
    device: Device,
    /// The file's key, found on first use, or none for a file that is not
    /// regular and so cannot be mapped shared.
    key: OnceLock<Option<Key>>,
    /// The write access a description open for writing holds, which a
    /// program run from the file refuses while it lasts.
    write: Option<WriteAccess>,
    /// The count a description open for reading only holds of its file's
    /// readers (`i_readcount`), which a write lease looks at.
    read: Option<ReadAccess>,
    /// What its mount's count of writers holds for it while it lasts
    /// (`mnt_get_write_access`).
    writer: Option<paludarium_vfs::MountPin>,
    /// For a description the guest opened, whether for writing: its last
    /// close is `IN_CLOSE_WRITE` or `IN_CLOSE_NOWRITE` (`fsnotify_close`).
    opened: Option<bool>,
    /// For a description that tells no watch of anything
    /// (`FMODE_NONOTIFY`), as the descriptor a fanotify event gives: its
    /// status flags, all those it was opened with, as `dentry_open` keeps
    /// them.
    quiet: Option<AtomicU32>,
    /// Its open waits for fanotify's answers to its `FAN_OPEN_PERM`
    /// (`fsnotify_open_perm_and_set_mode`): its `IN_OPEN` is held back until
    /// they let it through, and a denied one is never opened, so it tells
    /// no close either.
    held: AtomicBool,
    /// The file to write, which [`FileHandle::empty`] empties: its open has
    /// `O_TRUNC`, and empties the file once fanotify's groups let it through.
    cut: Mutex<Option<Cut>>,
    /// Its reads ask fanotify's `FAN_ACCESS_PERM`, as a group's mark
    /// wanted it of the file when it was opened
    /// (`FMODE_FSNOTIFY_ACCESS_PERM`).
    access_perm: bool,
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]), and whether it has
    /// one: a regular file or a directory, found on first use.
    position: (Mutex<()>, OnceLock<bool>),
}

thread_local! {
    /// The flags of the description that tells no watch of anything that
    /// the kernel opens now ([`nonotify`]).
    static NONOTIFY: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}
/// Runs `f`, whose open with `flags` makes a description that tells no
/// watch of anything (`FMODE_NONOTIFY`): the descriptors fanotify events
/// give, which `dentry_open` opens with no check of a directory's access.
pub(crate) fn nonotify<T>(flags: u32, f: impl FnOnce() -> T) -> T {
    let was = NONOTIFY.with(|quiet| quiet.replace(Some(flags)));
    let value = f();
    NONOTIFY.with(|quiet| quiet.set(was));
    value
}
fn quiet_now() -> Option<AtomicU32> {
    NONOTIFY.with(std::cell::Cell::get).map(AtomicU32::new)
}
/// The flags `F_SETFL` changes.
const SETTABLE: u32 = 0o2000 | 0o4000 | 0o20000 | 0o40000 | 0o1000000;
/// [`reopen_unchecked`], or for a file of a host that cannot open one again
/// by its handle (`ENXIO`), an open of its name while that still leads to it.
fn reopened(
    inner: &Arc<dyn FileHandle>,
    device: &Device,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let result = reopen_unchecked(inner, flags);
    let Device::Mount(fs, number, place, ..) = device else {
        return result;
    };
    let Err(error @ Errno(6)) = result else {
        return result;
    };
    let stat = inner.stat()?;
    // The file's own name, where it was opened by a symbolic link.
    let (path, unlinked) = Place::resolved(place);
    let named = !unlinked
        && matches!(stat.mode & 0o170000, REGULAR | 0o040000)
        && fs
            .metadata_on(&path, false)
            .is_ok_and(|(now, device)| (device, now.inode) == (*number, stat.inode));
    if !named {
        return Err(error);
    }
    // Another file may have the name by now: a FIFO's open would wait.
    // A link is not the file, whatever it leads to.
    let (file, on) = fs.open_held(&path, flags | O_NONBLOCK | O_NOFOLLOW, 0.into())?;
    let device = on.map_or_else(|| fs.device_at(&path, false), |on| on.device);
    let same = device == *number && file.stat()?.inode == stat.inode;
    same.then_some(file).ok_or(error)
}
/// `inner.reopen(flags)`, or for a directory opened for writing by fanotify
/// (`dentry_open`, which does not refuse it) the same opened for reading.
fn reopen_unchecked(inner: &Arc<dyn FileHandle>, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
    match inner.reopen(flags) {
        Err(Errno::EISDIR) => inner.reopen(flags & !3),
        result => result,
    }
}

impl Drop for CoherentFile {
    fn drop(&mut self) {
        if let Some(writing) = self.opened.filter(|_| !*self.held.get_mut()) {
            self.event(if writing {
                crate::inotify::CLOSE_WRITE
            } else {
                crate::inotify::CLOSE_NOWRITE
            });
        }
        // `locks_remove_file`: its leases go with it.
        crate::leases::closed(&self.caches, std::ptr::from_ref(self).cast::<()>().addr());
        // `__fput` lets go of the dentry after `fsnotify_close`: a file
        // removed meanwhile ends with its last description.
        let caches = &self.caches;
        let id = Arc::as_ptr(&self.inner).cast::<()>().addr();
        let listed = caches
            .opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        if let Some((_, _, found)) = listed
            && caches.closes_watched()
        {
            let key = found.get().copied().or_else(|| {
                let stat = self.inner.stat().ok()?;
                Some((self.device.number(), stat.inode))
            });
            if let Some(key) = key
                && !caches.held(key)
            {
                caches.last_closed(key);
            }
        }
    }
}

impl CoherentFile {
    /// `inner`, with the device of its own (a memfd's), listed among the
    /// open descriptions, which keep the file there for inotify.
    pub(crate) fn with_device(
        inner: Arc<dyn FileHandle>,
        caches: Arc<PageCaches>,
        device: u64,
    ) -> Self {
        Self::with_key(inner, caches, device, None)
    }
    /// [`Self::with_device`], with the `key` of the file if its `stat` does
    /// not tell it.
    pub(crate) fn with_key(
        inner: Arc<dyn FileHandle>,
        caches: Arc<PageCaches>,
        device: u64,
        key: Option<Key>,
    ) -> Self {
        let file = CoherentFile {
            inner,
            caches,
            device: Device::Fixed(device),
            key: key.map_or_else(OnceLock::new, |key| OnceLock::from(Some(key))),
            write: None,
            writer: None,
            read: None,
            opened: None,
            held: AtomicBool::new(false),
            cut: Mutex::new(None),
            access_perm: false,
            position: Default::default(),
            quiet: quiet_now(),
        };
        file.list();
        file
    }
    /// Lists this description among the open ones.
    fn list(&self) {
        let id = Arc::as_ptr(&self.inner).cast::<()>().addr();
        let _use = self.caches.notify.fan.using();
        self.caches
            .opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                (
                    Arc::downgrade(&self.inner),
                    self.device.copy(),
                    self.key
                        .get()
                        .copied()
                        .flatten()
                        .map_or_else(OnceLock::new, OnceLock::from),
                ),
            );
        self.caches.unsettled.store(true, Ordering::Release);
    }
    /// The mount it was opened on.
    fn held_mount(&self) -> Option<&paludarium_vfs::HeldMount> {
        match &self.device {
            Device::Mount(_, _, _, on, _) => on.held.as_ref(),
            Device::Fixed(_) => None,
        }
    }
    /// The file's key, as `stat` names it, or none for a file that is not
    /// regular.
    pub(crate) fn key(&self) -> Option<Key> {
        *self.key.get_or_init(|| {
            let stat = self.inner.stat().ok()?;
            let device = self.device.number();
            (stat.mode & 0o170000 == REGULAR).then_some((device, stat.inode))
        })
    }
    /// This handle, holding write access to its file when `flags` open it
    /// for writing, as Linux's `do_dentry_open` takes it: refused (ETXTBSY)
    /// while a program runs from the file. A memfd's own descriptor has none,
    /// as `memfd_create` makes its file without `do_dentry_open`.
    pub(crate) fn writing(mut self, flags: u32) -> Result<Self, Errno> {
        // `i_readcount_inc`: a description open for reading only.
        if flags & O_PATH == 0
            && flags & 3 == 0
            && let Some(key) = self.key()
        {
            self.read = Some(self.caches.read_access(key));
        }
        if flags & O_PATH == 0
            && paludarium_host::fs::lets_write(flags)
            && let Some(key) = self.key()
        {
            self.write = Some(self.caches.write_access(key)?);
            // `file_get_write_access`: then the mount's.
            self.writer = self.device.writer()?;
        }
        Ok(self)
    }
    /// [`FileHandle::reopen`] on `device`'s mount.
    fn reopen_through(&self, flags: u32, device: Device) -> Result<Arc<dyn FileHandle>, Errno> {
        // A read-only mount refuses an open that empties the file before
        // anything is changed, and one for writing before the file's lease
        // is broken; a running program's file is not emptied either.
        let writes =
            flags & O_PATH == 0 && (paludarium_host::fs::lets_write(flags) || flags & O_TRUNC != 0);
        let key = self.key().filter(|_| writes);
        let read_only = key.is_some() && device.read_only();
        // Whether the file is emptied only once fanotify's groups, if any is
        // asked, let the open through.
        let later = key.is_some() && Self::empties_later(&self.caches, flags);
        let mut _access = None;
        if let Some(key) = key.filter(|_| flags & O_TRUNC != 0) {
            if read_only {
                return Err(EROFS);
            }
            if !later || paludarium_host::fs::lets_write(flags) {
                _access = Some(self.caches.write_access(key)?);
            }
        }
        // Nobody is asked, and no lease broken, for an open the host cannot
        // make: the caller goes by the path instead, which does both.
        if !self.inner.reopens() {
            return Err(Errno(6)); // ENXIO
        }
        // `do_dentry_open`'s `break_lease`.
        if !read_only
            && crate::leases::any(&self.caches)
            && let Some(key) = self.key()
        {
            crate::leases::check(&self.caches, key, flags).inspect_err(|_| {
                if quiet_now().is_none()
                    && crate::inotify::reported_open()
                    && crate::fanotify::asks_open()
                {
                    self.event(crate::fanotify::OPEN_PERM);
                }
            })?;
        }
        // Emptied under its write lock, as an open by path does it: never
        // between two pieces of a write.
        let emptied = key.filter(|_| flags & O_TRUNC != 0 && !later);
        // `mnt_want_write`, before the file is changed.
        let writes = emptied.map(|_| device.writer()).transpose()?;
        let truncation = emptied.map(|key| self.caches.write_lock(key));
        let truncating = truncation
            .as_deref()
            .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));
        let inner = self
            .inner
            .reopen(if later { flags & !O_TRUNC } else { flags })?;
        drop(truncating);
        let file = CoherentFile {
            inner,
            caches: Arc::clone(&self.caches),
            device,
            key: self
                .key
                .get()
                .copied()
                .map_or_else(OnceLock::new, OnceLock::from),
            write: None,
            writer: None,
            read: None,
            opened: None,
            held: AtomicBool::new(false),
            cut: Mutex::new(None),
            access_perm: false,
            position: Default::default(),
            quiet: quiet_now(),
        }
        .writing(flags)?;
        drop(writes);
        let file = if later {
            file.emptying(flags)?.opened(flags)
        } else {
            file.opened(flags).truncated(flags)
        };
        // `handle_truncate`, after the open: at once where nobody was asked.
        if emptied.is_some() {
            file.changed(crate::inotify::MODIFY);
        } else if !file.held.load(Ordering::SeqCst) {
            file.empty()?;
        }
        Ok(Arc::new(file))
    }
    /// Whether an open with `flags`, one of the guest's own, may have to wait
    /// for fanotify's answers before it empties a file ([`Self::emptying`]).
    fn empties_later(caches: &PageCaches, flags: u32) -> bool {
        flags & (O_TRUNC | O_PATH) == O_TRUNC
            && caches.notify.fan.active()
            && quiet_now().is_none()
            && crate::inotify::reported_open()
            && crate::fanotify::asks_open()
    }
    /// This handle of a file open with `flags`, whose `O_TRUNC` was kept from
    /// the open itself, to empty it by [`FileHandle::empty`]. What the host
    /// refuses it does here, before anybody is asked.
    fn emptying(mut self, flags: u32) -> Result<Self, Errno> {
        // An open that empties a file writes to its mount, whatever its
        // access mode (`mnt_want_write`).
        let writer = if self.writer.is_none() {
            self.device.writer()?
        } else {
            None
        };
        // A handle that appends may not cut its file on a Windows host.
        let file = if paludarium_host::fs::lets_write(flags) && flags & O_APPEND == 0 {
            Arc::clone(&self.inner)
        } else {
            reopened(&self.inner, &self.device, 1)?
        };
        self.cut = Mutex::new(Some(Cut {
            file,
            _writer: writer,
        }));
        Ok(self)
    }
    /// This handle, whose open with `flags` emptied the file if they have
    /// `O_TRUNC`, as its mappings see too.
    pub(crate) fn truncated(self, flags: u32) -> Self {
        if flags & O_TRUNC != 0
            && let Some(cache) = self.cache()
        {
            cache.resized(0, 0);
        }
        self
    }
    fn cache(&self) -> Option<Arc<FileCache>> {
        if !self.caches.any() {
            return None;
        }
        self.caches.find(self.key()?)
    }
    /// This handle, as the guest's own open with `flags` makes it: its
    /// watches hear `IN_OPEN` (`fsnotify_open`), and will hear its close.
    fn opened(mut self, flags: u32) -> Self {
        self.list();
        if flags & O_PATH == 0 && self.quiet.is_none() && crate::inotify::reported_open() {
            self.opened = Some(paludarium_host::fs::lets_write(flags));
            let asked = crate::fanotify::asked();
            if crate::fanotify::asks_open() {
                self.event(crate::fanotify::OPEN_PERM);
            }
            self.access_perm =
                crate::fanotify::probing(|| self.event(crate::fanotify::ACCESS_PERM));
            if crate::fanotify::asked() > asked {
                self.held = AtomicBool::new(true);
            } else {
                self.event(crate::inotify::OPEN);
            }
        }
        self
    }
    /// Tells the machine's inotify watches of a change to the file
    /// (`notify_change`).
    fn changed(&self, mask: u32) {
        if !crate::inotify::kept_change(mask) {
            self.tell(mask, false);
        }
    }
    /// Tells them of an event of the open file itself (`fsnotify_file`).
    fn event(&self, mask: u32) {
        self.tell(mask, true);
    }
    fn tell(&self, mask: u32, content: bool) {
        let notify = &self.caches.notify;
        if mask == 0 || self.quiet.is_some() || !notify.watching() {
            return;
        }
        let Ok(stat) = self.inner.stat() else {
            return;
        };
        let (place, device) = match &self.device {
            Device::Mount(fs, device, place, ..) => {
                let place = place.lock().unwrap_or_else(PoisonError::into_inner);
                (
                    Some((Arc::clone(fs), place.path.clone(), place.unlinked)),
                    *device,
                )
            }
            Device::Fixed(device) => (None, *device),
        };
        let place = place
            .as_ref()
            .map(|(fs, path, unlinked)| (&**fs, &path[..], *unlinked));
        if content {
            let held = self.mount_held();
            notify.file_event(place, device, &stat, mask, held, &|| self.opener());
        } else {
            notify.changed_file(place, device, &stat, mask);
        }
    }
    /// What opens this file again as a description that tells no watch of
    /// anything, as fanotify's `dentry_open_nonotify` of its path does: the
    /// same dentry, wherever it is now, removed or not.
    fn opener(&self) -> crate::fanotify::Opener {
        let inner = Arc::clone(&self.inner);
        let caches = Arc::clone(&self.caches);
        let device = self.device.copy();
        let key = self.key.get().copied();
        Arc::new(move |flags| {
            // `do_dentry_open`'s `break_lease`.
            if crate::leases::any(&caches) {
                let known = key.unwrap_or_else(|| {
                    let stat = inner.stat().ok()?;
                    (stat.mode & 0o170000 == REGULAR).then_some((device.number(), stat.inode))
                });
                if let Some(key) = known {
                    crate::leases::check(&caches, key, flags)?;
                }
            }
            let file = CoherentFile {
                inner: reopened(&inner, &device, flags)?,
                caches: Arc::clone(&caches),
                device: device.copy(),
                key: key.map_or_else(OnceLock::new, OnceLock::from),
                write: None,
                writer: None,
                read: None,
                opened: None,
                held: AtomicBool::new(false),
                cut: Mutex::new(None),
                access_perm: false,
                position: Default::default(),
                quiet: Some(AtomicU32::new(flags)),
            }
            .writing(flags)?
            .opened(flags);
            Ok(Arc::new(file) as Arc<dyn FileHandle>)
        })
    }
    /// Writes the cache back before the file is read. A page that cannot be
    /// written stays dirty and the read goes on, as a Linux read does not
    /// write back; a sync reports the error.
    fn write_back(&self) {
        if let Some(cache) = self.cache() {
            let _ = cache.write_back();
        }
    }
}

impl FileHandle for CoherentFile {
    fn operations(&self) -> paludarium_host::Operations {
        self.inner.operations()
    }
    fn refuses_past_end(&self) -> bool {
        self.inner.refuses_past_end()
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        self.inner.readiness()
    }
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        self.inner.watch_wakes(waiter)
    }
    fn reopens(&self) -> bool {
        self.inner.reopens()
    }
    /// The file opened again, in step with the same page cache, which
    /// `O_TRUNC` empties as an open by path does.
    fn mount_copy(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(Arc::new(self.held_mount()?.copy()))
    }
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        self.reopen_through(flags, self.device.copy())
    }
    fn reopen_on(
        &self,
        flags: u32,
        mount: &(dyn std::any::Any + Send + Sync),
    ) -> Result<Arc<dyn FileHandle>, Errno> {
        let mut device = self.device.copy();
        if let Device::Mount(_, _, _, on, _) = &mut device
            && let Some(mount) = mount.downcast_ref()
        {
            *on = on.apart(mount);
        }
        self.reopen_through(flags, device)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        self.inner.as_any()
    }
    fn leasable(&self) -> bool {
        // Sysfs has no leases.
        !self
            .inner
            .as_any()
            .is_some_and(|any| any.is::<crate::sysfs::Opened>())
    }
    fn notify_change(&self, mask: u32) {
        self.changed(mask);
    }
    fn empties(&self) -> bool {
        let cut = self.cut.lock().unwrap_or_else(PoisonError::into_inner);
        cut.is_some()
    }
    fn empty(&self) -> Result<(), Errno> {
        let cut = self
            .cut
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(cut) = cut else {
            return Ok(());
        };
        // `handle_truncate` takes write access first (ETXTBSY), whatever the
        // access mode, and empties the file under its write lock, never
        // between two pieces of a write.
        if let Some(key) = self.key() {
            let _access = self.caches.write_access(key)?;
            let lock = self.caches.write_lock(key);
            let _truncating = lock.lock().unwrap_or_else(PoisonError::into_inner);
            cut.file.truncate(0)?;
        } else {
            cut.file.truncate(0)?;
        }
        if let Some(cache) = self.cache() {
            cache.resized(0, 0);
        }
        self.changed(crate::inotify::MODIFY);
        Ok(())
    }
    fn notify_event(&self, mask: u32) -> bool {
        // The open its permission events let through has its `IN_OPEN`
        // now, and its close in time, whatever device it is on.
        if mask & crate::inotify::OPEN != 0 && self.held.swap(false, Ordering::SeqCst) {
            self.event(mask);
            return true;
        }
        // A read of exec's, whose own open of the file asks it.
        if mask == crate::inotify::EXEC_ACCESS_PERM {
            self.event(crate::fanotify::ACCESS_PERM);
            return true;
        }
        // A read's `FAN_ACCESS_PERM`, of a description opened to ask it.
        if mask == crate::fanotify::ACCESS_PERM {
            if self.access_perm {
                self.event(mask);
            }
            return true;
        }
        if matches!(self.device, Device::Fixed(_)) {
            return false;
        }
        self.event(mask);
        true
    }
    fn stdio_channel(&self) -> Option<u32> {
        self.inner.stdio_channel()
    }
    /// Where the file is now, as its [`Place`] keeps it: the path it was
    /// opened at, moved by each rename since. Not the handle's own path in
    /// its file system, which is another place on a mount.
    fn guest_path_hint(&self) -> Option<Vec<u8>> {
        match &self.device {
            Device::Mount(_, _, place, ..) => Some(Place::at(place).0),
            Device::Fixed(_) => self.inner.guest_path_hint(),
        }
    }
    fn mount_held(&self) -> Option<u64> {
        self.held_mount().map(paludarium_vfs::HeldMount::id)
    }
    fn mount_superblock(&self) -> Option<usize> {
        self.held_mount().map(paludarium_vfs::HeldMount::superblock)
    }
    fn mount_flags(&self) -> Option<u32> {
        self.held_mount().map(paludarium_vfs::HeldMount::flags)
    }
    fn mount_superblock_read_only(&self) -> Option<bool> {
        Some(self.held_mount()?.read_only().superblock)
    }
    fn mount_writer(&self) -> Option<Result<Box<dyn std::any::Any + Send + Sync>, Errno>> {
        self.held_mount().map(writer)
    }
    fn mount_place(&self) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        let Device::Mount(_, _, place, on, of) = &self.device else {
            return None;
        };
        // Also where the place is on another mount, as for a copy of that:
        // [`Dentry::at`] tells none then.
        Some(Box::new(Dentry {
            mount: on.held.clone()?,
            place: Arc::clone(place),
            opened: Opened::Description(Arc::clone(of)),
        }))
    }
    fn mount_statfs(&self) -> Option<(Option<paludarium_host::FsStats>, u64)> {
        self.held_mount().map(paludarium_vfs::HeldMount::statfs)
    }
    fn mount_device(&self) -> Option<u64> {
        match &self.device {
            Device::Mount(_, device, ..) => Some(*device),
            Device::Fixed(_) => None,
        }
    }
    fn dentry_path(&self) -> Option<(Vec<u8>, bool)> {
        let Device::Mount(_, _, place, ..) = &self.device else {
            return None;
        };
        Some(Place::name(place))
    }
    fn out_of_mount(&self) -> bool {
        match &self.device {
            Device::Mount(_, _, place, ..) => Place::is_out(place),
            Device::Fixed(_) => false,
        }
    }
    fn left_mount(&self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        match &self.device {
            Device::Mount(_, _, place, ..) => Place::left(place),
            Device::Fixed(_) => None,
        }
    }
    fn detached_name(&self) -> Option<(Vec<u8>, bool)> {
        match &self.device {
            Device::Mount(_, _, place, ..) => Place::detached(place),
            Device::Fixed(_) => None,
        }
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.write_back();
        self.inner.read(buf)
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        let n = self.inner.write(buf)?;
        if let Some(cache) = self.cache() {
            // The write ended at the position, wherever it started.
            let end = self.inner.seek(0, 1)?;
            cache.wrote(end - n as u64, &buf[..n]);
        }
        Ok(n)
    }
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        self.inner.seek(offset, whence)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        self.write_back();
        self.inner.stat()
    }
    /// A truncation is `IN_MODIFY` (`ATTR_SIZE`).
    fn truncate(&self, size: u64) -> Result<(), Errno> {
        if let Some(cache) = self.cache() {
            let old = self.inner.stat()?.size;
            self.inner.truncate(size)?;
            cache.resized(old, size);
        } else {
            self.inner.truncate(size)?;
        }
        self.changed(crate::inotify::MODIFY);
        Ok(())
    }
    fn flock(&self, op: u32) -> Result<(), Errno> {
        self.inner.flock(op)
    }
    fn flags(&self) -> u32 {
        match &self.quiet {
            Some(status) => status.load(Ordering::SeqCst),
            None => self.inner.flags(),
        }
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.inner.set_flags(flags)?;
        if let Some(status) = &self.quiet {
            let old = status.load(Ordering::SeqCst);
            status.store(old & !SETTABLE | flags & SETTABLE, Ordering::SeqCst);
        }
        Ok(())
    }
    fn kept_open_flags(&self) -> u32 {
        self.quiet
            .as_ref()
            .map_or(0, |status| status.load(Ordering::SeqCst) & 0o2_000_000)
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        let (result, changed) = crate::inotify::changing_xattrs(|| self.inner.with_xattrs(f));
        if result.is_ok() && changed {
            self.changed(crate::inotify::ATTRIB);
        }
        result
    }
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        self.inner.cached_pages(first, last)
    }
    fn dirty_page(&self, index: u64) -> bool {
        self.inner.dirty_page(index)
    }
    fn shmem_pages(&self) -> bool {
        self.inner.shmem_pages()
    }
    /// A regular file's or a directory's; a `stat` that fails is asked
    /// again next time, not remembered.
    fn position_lock(&self) -> Option<&Mutex<()>> {
        let (lock, has) = &self.position;
        let has = match has.get() {
            Some(&has) => has,
            None => {
                let mode = self.inner.stat().ok()?.mode;
                *has.get_or_init(|| matches!(mode & 0o170000, REGULAR | 0o040000))
            }
        };
        has.then_some(lock)
    }
    /// A memfd's own lock, which its descriptions share however they were
    /// opened, or the file's.
    fn write_lock(&self) -> Option<Arc<Mutex<()>>> {
        self.inner
            .write_lock()
            .or_else(|| self.write.as_ref().and_then(|write| write.lock.clone()))
    }
    fn with_attributes(&self, f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        let (result, changed) = crate::inotify::changing_xattrs(|| self.inner.with_attributes(f));
        if result.is_ok() && changed {
            self.changed(crate::inotify::ATTRIB);
        }
        result
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.inner.set_mode(mode)?;
        self.changed(crate::inotify::ATTRIB);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.inner.set_owner(uid, gid)?;
        if uid.is_some() || gid.is_some() {
            self.changed(crate::inotify::ATTRIB);
        }
        Ok(())
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.inner.set_times(atime, mtime)?;
        self.changed(Notifier::times_mask(atime.is_some(), mtime.is_some()));
        Ok(())
    }
    fn file_system(&self) -> Option<u64> {
        self.inner.file_system()
    }
    fn sync(&self) -> Result<(), Errno> {
        if let Some(cache) = self.cache() {
            cache.write_back()?;
        }
        self.inner.sync()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.write_back();
        self.inner.read_at(offset, buf)
    }
    fn write_at_unappended(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        let n = self.inner.write_at_unappended(offset, buf)?;
        if let Some(cache) = self.cache() {
            cache.wrote(offset, &buf[..n]);
        }
        Ok(n)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        let n = self.inner.write_at(offset, buf)?;
        if let Some(cache) = self.cache() {
            // An O_APPEND file appended instead.
            let at = if self.inner.flags() & O_APPEND != 0 {
                self.inner.stat()?.size - n as u64
            } else {
                offset
            };
            cache.wrote(at, &buf[..n]);
        }
        Ok(n)
    }
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.inner.zero_range(offset, len)?;
        if let Some(cache) = self.cache() {
            cache.zeroed(offset, offset.saturating_add(len));
        }
        Ok(())
    }
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.inner.allocate(offset, len)
    }
    fn charge(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.inner.charge(offset, len)
    }
    fn uncharge(&self, offset: u64, len: u64) {
        self.inner.uncharge(offset, len);
    }
    fn huge_placement(&self) -> bool {
        self.inner.huge_placement()
    }
    fn fault(&self, offset: u64, order: u8, advised: Option<bool>) -> Result<(), Errno> {
        self.inner.fault(offset, order, advised)
    }
    fn write_back(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        self.inner.write_back(offset, buf)
    }
}

/// A file system whose files are [`CoherentFile`]s, and whose `stat` of a
/// path sees the stores of the file's shared mappings. Every other method is
/// passed on unchanged.
pub(crate) struct CoherentFs {
    inner: Arc<dyn FileSystem>,
    /// The file system `inner` is a root of (`chroot`), or `inner`: what a
    /// change of names through either moves.
    whole: Arc<dyn FileSystem>,
    caches: Arc<PageCaches>,
}

impl CoherentFs {
    /// Runs `call`, which may change the attributes of the file at `path`, and
    /// tells of the change it made.
    fn telling(
        &self,
        path: &[u8],
        follow: bool,
        call: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let (result, changed) = crate::inotify::changing_xattrs(call);
        if result.is_ok() && changed {
            self.caches
                .notify
                .changed(&*self.inner, path, follow, crate::inotify::ATTRIB);
        }
        result
    }
    /// A file was made at `path`: a hint an earlier inode of its number
    /// left goes ([`crate::write_hints`]).
    fn made(&self, path: &[u8]) {
        if !self.caches.write_hints.is_empty()
            && let Ok((stat, device)) = self.inner.metadata_on(path, false)
        {
            self.caches.write_hints.forget((device, stat.inode));
        }
    }
    /// A file was made at `path` with `stat`, as [`Self::made`].
    fn made_as(&self, path: &[u8], stat: &FileStat) {
        if !self.caches.write_hints.is_empty() {
            self.caches
                .write_hints
                .forget((self.inner.device_at(path, false), stat.inode));
        }
    }
    /// The file `path` names, if that is its last name (a directory has
    /// one only): an `unlink` or a rename onto it ends its inode once nothing
    /// holds it. Only looked at while some file has a write hint.
    fn last_name(&self, path: &[u8]) -> Option<Key> {
        if self.caches.write_hints.is_empty() {
            return None;
        }
        let (stat, device) = self.inner.metadata_on(path, false).ok()?;
        (stat.mode & 0o170000 == 0o040000 || stat.links <= 1).then_some((device, stat.inode))
    }
    /// The file a rename of `old` onto `new` replaces, if `new` is its last
    /// name: not `old`'s own file, which a rename onto another of its names
    /// leaves.
    fn replaced(&self, old: &[u8], new: &[u8]) -> Option<Key> {
        let ending = self.last_name(new)?;
        let (moving, device) = self.inner.metadata_on(old, false).ok()?;
        (ending != (device, moving.inode)).then_some(ending)
    }
    /// The inode `ending` named ends with its last name, or at the last
    /// close of what still holds it: its write hint goes then. Marked
    /// first, so that a close meanwhile or the look here sees it.
    fn name_gone(&self, ending: Option<Key>) {
        if let Some(key) = ending {
            self.caches.write_hints.nameless(key);
            if !self.caches.held(key) {
                self.caches.write_hints.forget(key);
            }
        }
    }
    pub(crate) fn new(inner: Arc<dyn FileSystem>, caches: Arc<PageCaches>) -> Self {
        let whole = Arc::clone(&inner);
        CoherentFs {
            inner,
            whole,
            caches,
        }
    }
}

impl FileSystem for CoherentFs {
    fn rooted(&self, root: &[u8]) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CoherentFs {
            inner: self.inner.rooted(root)?,
            whole: Arc::clone(&self.whole),
            caches: Arc::clone(&self.caches),
        }))
    }
    fn below(&self, mount: &HeldMount, start: &[u8]) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CoherentFs {
            inner: self.inner.below(mount, start)?,
            whole: Arc::clone(&self.whole),
            caches: Arc::clone(&self.caches),
        }))
    }
    fn below_either(&self, mount: &HeldMount, starts: [&[u8]; 2]) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CoherentFs {
            inner: self.inner.below_either(mount, starts)?,
            whole: Arc::clone(&self.whole),
            caches: Arc::clone(&self.caches),
        }))
    }
    fn removed_on(&self, on: u64, place: &[u8], inode: u64) -> Option<HeldMount> {
        self.inner.removed_on(on, place, inode)
    }
    fn at_removed(
        &self,
        mount: &HeldMount,
        start: &[u8],
        inode: u64,
    ) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CoherentFs {
            inner: self.inner.at_removed(mount, start, inode)?,
            whole: Arc::clone(&self.whole),
            caches: Arc::clone(&self.caches),
        }))
    }
    fn is_removed(&self, path: &[u8]) -> bool {
        self.inner.is_removed(path)
    }
    fn removed_above(&self, inode: u64) -> Option<u64> {
        self.inner.removed_above(inode)
    }
    fn place(&self, path: &[u8]) -> Result<Option<(HeldMount, Vec<u8>)>, Errno> {
        self.inner.place(path)
    }
    fn entry_place(&self, path: &[u8]) -> Option<paludarium_vfs::Place> {
        self.inner.entry_place(path)
    }
    fn allowed_by(&self, writer: &paludarium_vfs::MountPin) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CoherentFs {
            inner: self.inner.allowed_by(writer)?,
            whole: Arc::clone(&self.whole),
            caches: Arc::clone(&self.caches),
        }))
    }
    fn step_up(&self, mount: &HeldMount, place: &[u8]) -> paludarium_vfs::StepUp {
        self.inner.step_up(mount, place)
    }
    fn over(&self, mount: &HeldMount, place: &[u8]) -> Option<HeldMount> {
        self.inner.over(mount, place)
    }
    fn root_mount(&self) -> Option<HeldMount> {
        self.inner.root_mount()
    }
    fn root_removed(&self) -> Option<u64> {
        self.inner.root_removed()
    }
    fn above(&self, mount: &HeldMount, place: &[u8]) -> Option<(HeldMount, Vec<u8>)> {
        self.inner.above(mount, place)
    }
    fn failfs_rooted(&self) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CoherentFs {
            inner: self.inner.failfs_rooted()?,
            whole: Arc::clone(&self.whole),
            caches: Arc::clone(&self.caches),
        }))
    }
    fn mounts(&self) -> Vec<MountPoint> {
        self.inner.mounts()
    }
    fn device(&self, path: &[u8]) -> u64 {
        self.inner.device(path)
    }
    fn device_at(&self, path: &[u8], follow: bool) -> u64 {
        self.inner.device_at(path, follow)
    }
    fn metadata_on(&self, path: &[u8], follow: bool) -> Result<(FileStat, u64), Errno> {
        let (stat, device) = self.inner.metadata_on(path, follow)?;
        if !self.caches.any() || stat.mode & 0o170000 != REGULAR {
            return Ok((stat, device));
        }
        let key = (device, stat.inode);
        match self.caches.find(key).map(|cache| cache.write_back()) {
            Some(Ok(true)) => self.inner.metadata_on(path, follow),
            _ => Ok((stat, device)),
        }
    }
    fn mount_on(&self, path: &[u8], follow: bool) -> (u64, u64) {
        self.inner.mount_on(path, follow)
    }
    fn mount_id_at(&self, path: &[u8], follow: bool) -> u64 {
        self.inner.mount_id_at(path, follow)
    }
    fn mount_id(&self, path: &[u8]) -> u64 {
        self.inner.mount_id(path)
    }
    fn mount_root(&self, path: &[u8]) -> Vec<u8> {
        self.inner.mount_root(path)
    }
    fn mount_pin(&self, path: &[u8]) -> Option<paludarium_vfs::MountPin> {
        self.inner.mount_pin(path)
    }
    fn mount_unique(&self, path: &[u8]) -> Option<u64> {
        self.inner.mount_unique(path)
    }
    fn held_mount(&self, path: &[u8], follow: bool) -> Option<paludarium_vfs::HeldMount> {
        self.inner.held_mount(path, follow)
    }
    fn held_there(&self, path: &[u8]) -> Option<paludarium_vfs::HeldMount> {
        self.inner.held_there(path)
    }
    fn covered(&self, on: u64, place: &[u8]) -> Option<paludarium_vfs::HeldMount> {
        self.inner.covered(on, place)
    }
    fn mount_writer(
        &self,
        path: &[u8],
        follow: bool,
    ) -> Result<Option<paludarium_vfs::MountPin>, Errno> {
        self.inner.mount_writer(path, follow)
    }
    fn kept_file(&self, path: &[u8], follow: bool) -> Option<paludarium_vfs::KeptFile> {
        self.inner.kept_file(path, follow)
    }
    fn file_itself(&self, path: &[u8], follow: bool) -> Option<paludarium_vfs::KeptFile> {
        self.inner.file_itself(path, follow)
    }
    fn any_read_only(&self) -> bool {
        self.inner.any_read_only()
    }
    fn read_only(&self, path: &[u8], follow: bool) -> paludarium_vfs::ReadOnly {
        self.inner.read_only(path, follow)
    }
    fn statfs_flags(&self, path: &[u8]) -> u64 {
        self.inner.statfs_flags(path)
    }
    fn memory_path(&self, anchor: &[u8], inode: u64) -> Option<Vec<u8>> {
        self.inner.memory_path(anchor, inode)
    }
}

impl HostFs for CoherentFs {
    fn root(&self) -> &[u8] {
        self.inner.root()
    }
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        const O_CREAT: u32 = 0o100;
        const O_DIRECTORY: u32 = 0o200000;
        let intent = crate::permissions::OpenIntent::of(flags);
        // A new name (`O_CREAT | O_EXCL`) is no link followed either.
        let follow = intent.follows_last();
        // The file the path names before the open, with its device: looked
        // up once, at the first check that needs it, and shared by those
        // after it, as nothing between them changes the file system.
        let found = std::cell::OnceCell::new();
        let lookup = || {
            *found.get_or_init(|| {
                self.inner
                    .metadata_on(path, follow)
                    .map(|(stat, device)| (device, stat))
            })
        };
        // The file the open's lookup found is in use until the open is
        // listed or fails, as the lookup's dentry reference keeps Linux's
        // inode from `evict`: an eviction meanwhile keeps its marks
        // ([`crate::fanotify::Registry::evict_of`]). Only marks are evicted.
        // It goes as a hold does: a file removed meanwhile that nothing else
        // holds ends as it goes (`IN_DELETE_SELF`), even if the open fails,
        // as the lookup's `dput` ends it on Linux.
        let _lookup = if self.caches.notify.fan.active() {
            lookup()
                .ok()
                .and_then(|(device, stat)| self.caches.looked_up((device, stat.inode), &stat))
        } else {
            None
        };
        // Whether the open empties a file only once fanotify's groups, if any
        // is asked, let it through.
        let later = CoherentFile::empties_later(&self.caches, flags)
            && lookup().is_ok_and(|(_, stat)| stat.mode & 0o170000 == REGULAR);
        // A running program's file is not truncated: `handle_truncate`
        // takes write access first (ETXTBSY), whatever the access mode.
        if flags & O_TRUNC != 0
            && flags & O_PATH == 0
            && (!later || paludarium_host::fs::lets_write(flags))
            && let Ok((device, stat)) = lookup()
            && stat.mode & 0o170000 == REGULAR
        {
            drop(self.caches.write_access((device, stat.inode))?);
        }
        let notify = &self.caches.notify;
        // Whether the file was there, for inotify: a new one is
        // `IN_CREATE`, an old one emptied `IN_MODIFY`.
        let existed = (notify.watching() && flags & (O_CREAT | O_TRUNC) != 0)
            .then(|| lookup().ok().map(|(_, stat)| stat));
        // Whether the open makes the file, for the write hints: only looked
        // at while some file has one.
        let making = intent.create && !self.caches.write_hints.is_empty() && lookup().is_err();
        // Nothing is emptied on a read-only mount, whatever the calls before
        // found. That none is made there is for the open's own walk to tell.
        if flags & O_TRUNC != 0
            && flags & O_PATH == 0
            && !intent.makes_only()
            && self.inner.read_only(path, follow).mount
            && lookup().is_ok_and(|(_, stat)| stat.mode & 0o170000 == REGULAR)
        {
            return Err(EROFS);
        }
        // `do_dentry_open`'s `break_lease`, unless the open fails before it:
        // on a name taken, a file that is no directory, or a read-only
        // mount.
        if flags & O_PATH == 0
            && crate::leases::any(&self.caches)
            && !intent.makes_only()
            && flags & O_DIRECTORY == 0
            && let Ok((device, stat)) = lookup()
            && stat.mode & 0o170000 == REGULAR
            && (!paludarium_host::fs::lets_write(flags)
                || !self.inner.read_only(path, follow).mount)
        {
            crate::leases::check(&self.caches, (device, stat.inode), flags).inspect_err(|_| {
                if quiet_now().is_none() {
                    let place = Place::opened_at(&self.inner, path);
                    crate::inotify::Closing::ask_open(
                        &self.caches,
                        &self.inner,
                        place,
                        device,
                        &stat,
                    );
                }
            })?;
        }
        let quiet = quiet_now();
        // `O_TRUNC` empties the file under its write lock, as
        // `handle_truncate`'s `do_truncate` holds the inode lock: never
        // between two pieces of a write.
        let truncation = (flags & O_TRUNC != 0 && flags & O_PATH == 0 && !later)
            .then(lookup)
            .and_then(Result::ok)
            .filter(|(_, stat)| stat.mode & 0o170000 == REGULAR)
            .map(|(device, stat)| self.caches.write_lock((device, stat.inode)));
        // The open itself takes write access to the one mount its walk ends on
        // before it makes or empties a file there (`mnt_want_write`).
        #[cfg(test)]
        if truncation.is_some() || intent.create {
            before_writer();
        }
        let truncating = truncation
            .as_deref()
            .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));
        let asked = if later { flags & !O_TRUNC } else { flags };
        let opened = self.inner.open_held(path, asked, new);
        drop(truncating);
        let (inner, mut on) = match opened {
            Err(Errno::EISDIR) if quiet.is_some() => self.inner.open_held(path, flags & !3, new)?,
            result => result?,
        };
        let created = matches!(existed, Some(None)) && intent.create;
        if created {
            notify.created(&*self.inner, path);
        }
        let device = match &on {
            Some(found) => found.device,
            None => self.inner.device_at(path, follow),
        };
        // Until the description holds write access of its own.
        let made = on.as_mut().and_then(|found| found.making.take());
        let on = match on {
            Some(found) => OnMount::on(Some(found.mount), found.pin.map(|pin| pin.unique())),
            None => OnMount::at(&*self.inner, path, follow),
        };
        if making && let Ok(stat) = inner.stat() {
            self.caches.write_hints.forget((device, stat.inode));
        }
        let mut place = Place::opened_at(&self.inner, path);
        place.on = on.mount();
        place.settled = flags & O_PATH != 0
            && !follow
            && inner
                .stat()
                .is_ok_and(|stat| stat.mode & 0o170000 == 0o120000);
        let file = CoherentFile {
            inner,
            caches: Arc::clone(&self.caches),
            device: Device::Mount(
                Arc::clone(&self.inner),
                device,
                Arc::new(Mutex::new(place)),
                on,
                Arc::clone(&self.whole),
            ),
            key: OnceLock::new(),
            write: None,
            writer: None,
            read: None,
            opened: None,
            held: AtomicBool::new(false),
            cut: Mutex::new(None),
            access_perm: false,
            position: Default::default(),
            quiet: quiet_now(),
        }
        .writing(flags)?;
        if later {
            let file = file.emptying(flags)?.opened(flags);
            drop(made);
            // `handle_truncate`, after the open: at once where nobody was
            // asked.
            if !file.held.load(Ordering::SeqCst) {
                file.empty()?;
            }
            return Ok(Arc::new(file));
        }
        drop(made);
        let file = file.opened(flags);
        if flags & O_TRUNC != 0
            && let Some(cache) = file.cache()
        {
            cache.resized(0, 0);
        }
        // `handle_truncate`, after the open.
        if let Some(Some(stat)) = existed
            && flags & (O_TRUNC | O_PATH) == O_TRUNC
            && stat.mode & 0o170000 == REGULAR
        {
            notify.changed(&*self.inner, path, true, crate::inotify::MODIFY);
        }
        Ok(Arc::new(file))
    }
    fn walk_end(&self, path: &[u8], follow: bool) -> Option<(Vec<u8>, bool)> {
        self.inner.walk_end(path, follow)
    }
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno> {
        self.metadata_on(path, follow).map(|(stat, _)| stat)
    }
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno> {
        self.inner.mkdir_as(path, new)?;
        self.made(path);
        self.caches.notify.created(&*self.inner, path);
        Ok(())
    }
    fn make_socket(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let stat = self.inner.make_socket(path, new)?;
        self.made_as(path, &stat);
        self.caches.notify.created(&*self.inner, path);
        Ok(stat)
    }
    fn make_fifo(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let stat = self.inner.make_fifo(path, new)?;
        self.made_as(path, &stat);
        self.caches.notify.created(&*self.inner, path);
        Ok(stat)
    }
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno> {
        let notify = &self.caches.notify;
        let removed = notify.before_removal(&*self.inner, path);
        let places = self.caches.before_unlink(&self.inner, &self.whole, path);
        let ending = self.last_name(path);
        self.inner.unlink(path, directory)?;
        self.name_gone(ending);
        places.done();
        if let Some(removed) = removed {
            notify.unlinked(&removed, directory, &|key| self.caches.held(key));
        }
        Ok(())
    }
    /// The file's place is the directory's, under the name `#<inode>`
    /// taken away, as Linux's `d_path` names a file `O_TMPFILE` made.
    fn tmpfile(&self, dir: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        let inner = self.inner.tmpfile(dir, flags, new)?;
        if let Ok(stat) = inner.stat() {
            self.caches
                .write_hints
                .forget((self.inner.device(dir), stat.inode));
        }
        let mut path = crate::files::resolved_in(&*self.inner, dir).unwrap_or_else(|| dir.to_vec());
        if path.last() != Some(&b'/') {
            path.push(b'/');
        }
        path.extend_from_slice(format!("#{}", inner.stat()?.inode).as_bytes());
        let mut place = Place::opened_at(&self.inner, &path);
        place.unresolved = None;
        place.unlinked = true;
        let on = OnMount::at(&*self.inner, dir, true);
        place.on = on.mount();
        let file = CoherentFile {
            inner,
            caches: Arc::clone(&self.caches),
            device: Device::Mount(
                Arc::clone(&self.inner),
                self.inner.device(dir),
                Arc::new(Mutex::new(place)),
                on,
                Arc::clone(&self.whole),
            ),
            key: OnceLock::new(),
            write: None,
            writer: None,
            read: None,
            opened: None,
            held: AtomicBool::new(false),
            cut: Mutex::new(None),
            access_perm: false,
            position: Default::default(),
            quiet: quiet_now(),
        }
        .writing(flags)?
        .opened(flags);
        Ok(Arc::new(file))
    }
    fn link_file(&self, file: &dyn FileHandle, new: &[u8]) -> Result<(), Errno> {
        self.inner.link_file(file, new)?;
        if self.caches.write_hints.ending()
            && let Ok((stat, device)) = self.inner.metadata_on(new, false)
        {
            self.caches.write_hints.named((device, stat.inode));
        }
        self.caches.notify.linked(&*self.inner, new);
        Ok(())
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.inner.link(old, new)?;
        self.caches.notify.linked(&*self.inner, new);
        Ok(())
    }
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno> {
        self.inner.symlink_as(target, path, new)?;
        self.made(path);
        self.caches.notify.created(&*self.inner, path);
        Ok(())
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.inner.readlink(path)
    }
    fn follow_link(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.inner.follow_link(path)
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        let notify = &self.caches.notify;
        let moved = notify.before_rename(&*self.inner, old, new);
        let places = self
            .caches
            .before_rename(&self.inner, &self.whole, (old, new), false);
        let ending = self.replaced(old, new);
        self.inner.rename(old, new)?;
        self.name_gone(ending);
        if let Some(places) = places {
            PageCaches::renamed(&places, false);
        }
        if let Some(moved) = moved {
            notify.renamed(&moved, 0, &|key| self.caches.held(key));
        }
        Ok(())
    }
    fn rename_with(&self, old: &[u8], new: &[u8], flags: u32) -> Result<(), Errno> {
        let exchange = flags & crate::inotify::EXCHANGE != 0;
        let notify = &self.caches.notify;
        let moved = notify.before_rename(&*self.inner, old, new);
        let places = self
            .caches
            .before_rename(&self.inner, &self.whole, (old, new), exchange);
        // An exchange keeps both files.
        let ending = (!exchange).then(|| self.replaced(old, new)).flatten();
        self.inner.rename_with(old, new, flags)?;
        self.name_gone(ending);
        if let Some(places) = places {
            PageCaches::renamed(&places, exchange);
        }
        if let Some(moved) = moved {
            notify.renamed(&moved, flags, &|key| self.caches.held(key));
        }
        Ok(())
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        self.inner.read_dir(path)
    }
    fn statfs(&self, path: &[u8]) -> Result<FsStats, Errno> {
        self.inner.statfs(path)
    }
    fn with_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        self.telling(path, follow, || self.inner.with_xattrs(path, follow, f))
    }
    fn change_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        self.telling(path, follow, || self.inner.change_xattrs(path, follow, f))
    }
    fn with_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.telling(path, follow, || self.inner.with_attributes(path, follow, f))
    }
    fn change_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.telling(path, follow, || {
            self.inner.change_attributes(path, follow, f)
        })
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        self.inner.set_mode(path, mode)?;
        self.caches
            .notify
            .changed(&*self.inner, path, true, crate::inotify::ATTRIB);
        Ok(())
    }
    fn set_owner(
        &self,
        path: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        self.inner.set_owner(path, follow, uid, gid)?;
        if uid.is_some() || gid.is_some() {
            self.caches
                .notify
                .changed(&*self.inner, path, follow, crate::inotify::ATTRIB);
        }
        Ok(())
    }
    fn set_times(
        &self,
        path: &[u8],
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        self.inner.set_times(path, follow, atime, mtime)?;
        let mask = Notifier::times_mask(atime.is_some(), mtime.is_some());
        self.caches.notify.changed(&*self.inner, path, follow, mask);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use paludarium_mmu::PageSource;

    /// A tmpfs file of two pages that holds none: a memfd (`shmem`), or
    /// another, as a host's or one of the in-memory file system.
    struct Tmpfs {
        shmem: bool,
    }
    impl FileHandle for Tmpfs {
        fn file_system(&self) -> Option<u64> {
            Some(paludarium_vfs::TMPFS_MAGIC)
        }
        fn shmem_pages(&self) -> bool {
            self.shmem
        }
        fn cached_pages(&self, _: u64, _: u64) -> u64 {
            0
        }
        fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn write(&self, b: &[u8]) -> Result<usize, Errno> {
            Ok(b.len())
        }
        fn read_at(&self, _: u64, b: &mut [u8]) -> Result<usize, Errno> {
            b.fill(0);
            Ok(b.len())
        }
        fn write_at(&self, _: u64, b: &[u8]) -> Result<usize, Errno> {
            Ok(b.len())
        }
        fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
            Ok(0)
        }
        fn stat(&self) -> Result<FileStat, Errno> {
            Ok(FileStat {
                mode: 0o100_600,
                size: 2 * PAGE_SIZE,
                ..Default::default()
            })
        }
        fn truncate(&self, _: u64) -> Result<(), Errno> {
            Ok(())
        }
        fn flock(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn flags(&self) -> u32 {
            2
        }
        fn set_flags(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// A regular file whose first `stat` fails, as a host's can.
    struct StatFailsOnce(std::sync::atomic::AtomicBool);
    impl FileHandle for StatFailsOnce {
        fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn write(&self, b: &[u8]) -> Result<usize, Errno> {
            Ok(b.len())
        }
        fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
            Ok(0)
        }
        fn stat(&self) -> Result<FileStat, Errno> {
            if self.0.swap(true, Ordering::SeqCst) {
                Ok(FileStat {
                    mode: 0o100_600,
                    ..Default::default()
                })
            } else {
                Err(Errno::EIO)
            }
        }
        fn truncate(&self, _: u64) -> Result<(), Errno> {
            Ok(())
        }
        fn flock(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn flags(&self) -> u32 {
            2
        }
        fn set_flags(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// The file at `/f` of the file system, opened on a host whose files open
    /// no second time by their handle.
    struct OpensOnce(Arc<dyn FileSystem>);
    impl FileHandle for OpensOnce {
        fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn write(&self, b: &[u8]) -> Result<usize, Errno> {
            Ok(b.len())
        }
        fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
            Ok(0)
        }
        fn stat(&self) -> Result<FileStat, Errno> {
            self.0.metadata(b"/f", false)
        }
        fn truncate(&self, _: u64) -> Result<(), Errno> {
            Ok(())
        }
        fn flock(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn flags(&self) -> u32 {
            0
        }
        fn set_flags(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
    }
    #[test]
    fn an_event_opens_a_file_by_its_name_where_the_host_has_no_other_way() {
        let fs: Arc<dyn FileSystem> = Arc::new(paludarium_vfs::MemFs::new());
        for name in [&b"/f"[..], b"/g"] {
            drop(fs.open(name, 0o102, 0o600).unwrap());
        }
        let once: Arc<dyn FileHandle> = Arc::new(OpensOnce(Arc::clone(&fs)));
        let inode = once.stat().unwrap().inode;
        for (at, found) in [(&b"/f"[..], Ok(inode)), (b"/g", Err(Errno(6)))] {
            let device = Device::Mount(
                Arc::clone(&fs),
                fs.device(at),
                Arc::new(Mutex::new(Place::opened_at(&fs, at))),
                OnMount::at(&*fs, at, true),
                Arc::clone(&fs),
            );
            let opened = reopened(&once, &device, 0);
            let opened = opened.map(|file| file.stat().unwrap().inode);
            assert_eq!(opened, found);
        }
    }

    #[test]
    fn a_failed_stat_leaves_the_position_lock_to_be_found_later() {
        let inner: Arc<dyn FileHandle> = Arc::new(StatFailsOnce(Default::default()));
        let file = CoherentFile::with_device(inner, Arc::new(PageCaches::default()), 1);
        assert!(file.position_lock().is_none());
        assert!(file.position_lock().is_some());
    }

    #[test]
    fn only_a_memfd_is_shmem_and_has_holes() {
        let caches = Arc::new(PageCaches::default());
        for (key, shmem) in [((1, 1), true), ((1, 2), false)] {
            let file: Arc<dyn FileHandle> = Arc::new(Tmpfs { shmem });
            let cache = caches.cache(key, None, 2 * PAGE_SIZE);
            let pages = cache
                .map(&file, VmFile::default(), 0, 2 * PAGE_SIZE, false, None)
                .unwrap();
            let mapped = Arc::new(Mapped {
                cache: Arc::clone(&cache),
                writable: false,
            });
            let source = FilePages::new(&file, VmFile::default(), mapped, false, None);
            // A memfd's hole is not read ahead and is not held; another
            // file on a tmpfs is not shmem, read ahead whole, holding every
            // page.
            assert_eq!(source.shmem(), shmem);
            assert_eq!(pages.contains(0), !shmem, "shmem={shmem}");
            assert_eq!(source.holds(0), !shmem, "shmem={shmem}");
        }
    }

    #[test]
    fn a_write_hint_goes_with_the_last_name_of_a_file_nothing_holds() {
        let caches = Arc::new(PageCaches::default());
        let fs = CoherentFs::new(Arc::new(paludarium_vfs::MemFs::new()), Arc::clone(&caches));
        let hints = &caches.write_hints;
        let key = |path: &[u8]| (fs.device(path), fs.metadata(path, false).unwrap().inode);
        let mut keys = Vec::new();
        for (path, hint) in [
            (&b"/a"[..], 1),
            (b"/b", 2),
            (b"/c", 3),
            (b"/d", 4),
            (b"/e", 5),
        ] {
            drop(fs.open(path, 0o102, 0o600).unwrap());
            keys.push(key(path));
            hints.set(key(path), hint);
        }
        let [a, b, c, d, e] = keys[..] else {
            unreachable!()
        };
        // A rename onto b ends b's inode, not the file it moves.
        fs.rename(b"/a", b"/b").unwrap();
        assert_eq!((hints.get(a), hints.get(b)), (1, 0));
        // An exchange keeps both files.
        fs.rename_with(b"/b", b"/c", crate::inotify::EXCHANGE)
            .unwrap();
        assert_eq!((hints.get(a), hints.get(c)), (1, 3));
        // A file with another name stays; its last name's removal ends it.
        fs.link(b"/d", b"/f").unwrap();
        fs.unlink(b"/d", false).unwrap();
        assert_eq!(hints.get(d), 4);
        fs.unlink(b"/f", false).unwrap();
        assert_eq!(hints.get(d), 0);
        // A file open as its last name goes keeps its inode and its hint.
        let held = fs.open(b"/e", 2, 0).unwrap();
        fs.unlink(b"/e", false).unwrap();
        assert_eq!(hints.get(e), 5);
        drop(held);
    }

    #[test]
    fn a_write_hint_held_past_its_last_name_goes_at_the_last_close() {
        let caches = Arc::new(PageCaches::default());
        let fs = CoherentFs::new(Arc::new(paludarium_vfs::MemFs::new()), Arc::clone(&caches));
        let hints = &caches.write_hints;
        let key = |path: &[u8]| (fs.device(path), fs.metadata(path, false).unwrap().inode);
        let mut keys = Vec::new();
        for (path, hint) in [(&b"/a"[..], 1), (b"/b", 2), (b"/c", 3), (b"/d", 4)] {
            drop(fs.open(path, 0o102, 0o600).unwrap());
            keys.push(key(path));
            hints.set(key(path), hint);
        }
        let [a, b, c, d] = keys[..] else {
            unreachable!()
        };
        // Two descriptions: the hint stays until the second is closed.
        let first = fs.open(b"/a", 2, 0).unwrap();
        let second = fs.open(b"/a", 0, 0).unwrap();
        fs.unlink(b"/a", false).unwrap();
        drop(first);
        assert_eq!(hints.get(a), 1);
        drop(second);
        assert_eq!(hints.get(a), 0);
        // A file a rename replaces while it is open.
        let open = fs.open(b"/b", 0, 0).unwrap();
        fs.rename(b"/c", b"/b").unwrap();
        assert_eq!(hints.get(b), 2);
        drop(open);
        assert_eq!((hints.get(b), hints.get(c)), (0, 3));
        // A hold without a description (a working directory's).
        let hold = caches.hold_of(d);
        fs.unlink(b"/d", false).unwrap();
        assert_eq!(hints.get(d), 4);
        drop(hold);
        assert_eq!(hints.get(d), 0);
        // A file still named keeps its hint after its last close.
        drop(fs.open(b"/b", 2, 0).unwrap());
        assert_eq!(hints.get(c), 3);
    }
}
