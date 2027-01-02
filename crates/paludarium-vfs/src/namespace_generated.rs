//! Bind mounts of the files the kernel generates (`/dev`'s and `/proc`'s),
//! which no file system here holds: the mount keeps what the kernel told of
//! the file, and a walk that reaches it is handed back to the kernel by the
//! file's own path ([`NamespacedFs::generated`]).
use super::*;

/// A file the kernel generates, as a bind mount of it shows it elsewhere.
#[derive(Clone, Debug)]
pub struct GeneratedSource {
    /// Its file system's type, as mountinfo shows it (`devtmpfs`, `proc`).
    pub kind: &'static str,
    /// The options its superblock shows in mountinfo after `rw` or `ro`
    /// (`,gid=5,mode=620,ptmxmode=000` for a devpts), none for most.
    pub options: &'static str,
    /// Its file system's device, as `stat` gives it.
    pub device: u64,
    /// Where its file system is, from the machine's root (`/dev`, `/proc`).
    pub base: Vec<u8>,
    /// Its path in its file system (`/null` for `/dev/null`), the mount's
    /// root.
    pub path: Vec<u8>,
    /// Its `stat`.
    pub stat: FileStat,
    /// Its mount's flags ([`mount_flags`]), which the new mount takes.
    pub flags: u32,
    /// Whether a walk finds only its root, not a directory at each name
    /// below: the kernel's own `/proc` and `/dev` where they are, whose
    /// names the kernel finds by their paths, and below which a walk goes
    /// only into the mounts on them (`/dev/shm`).
    pub shallow: bool,
    /// The ID of the mount namespace whose file it is, if it is one's
    /// ([`MountTable::namespace_id`]): mounts of those must not make two
    /// namespaces keep each other.
    pub mount_namespace: Option<u64>,
    /// The file system it is of, when that is not the kernel's own (0): a
    /// proc file system `mount` made, as the device minor
    /// [`NamespacedFs::mount_generated`] gave it, by which the kernel knows
    /// what it shows; a devpts `mount` made, as its superblock's device.
    pub instance: u64,
    /// What the kernel keeps of that file system (the PID namespace a proc
    /// file system shows), which a walk into it hands back.
    pub kept: Option<Kept>,
    /// The file system that holds the names the kernel does not make, as
    /// devtmpfs keeps the ones root adds (`/dev` only): every call on the
    /// mount goes to it but the root's `stat`, which stays the kernel's
    /// (a sysfs's backing has all of its names, the root too).
    /// None for a file system that holds no other names.
    pub backing: Option<GeneratedBacking>,
}
/// The file system behind a [`GeneratedSource`] ([`GeneratedSource::backing`]),
/// one for the whole machine.
#[derive(Clone)]
pub struct GeneratedBacking(pub Arc<dyn FileSystem>);
impl std::fmt::Debug for GeneratedBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GeneratedBacking")
    }
}
/// What the kernel keeps with a file system it makes the files of, and
/// what shows the file system's own options in mountinfo as they are now
/// (`,hidepid=invisible`), none for no options of its own.
#[derive(Clone)]
pub struct Kept(
    pub Arc<dyn std::any::Any + Send + Sync>,
    pub Option<Arc<dyn Fn() -> String + Send + Sync>>,
);
impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Kept")
    }
}
/// The flags of a superblock but whether it is read-only: as the kernel
/// keeps them, and as mountinfo shows them (`,sync`).
#[derive(Clone, Debug, Default)]
pub struct CommonFlags {
    pub flags: u64,
    pub shown: String,
}
/// The superblock of a file system the kernel generates the files of, which
/// any number of mounts show ([`NamespacedFs::mount_generated_super`]): a
/// sysfs's, one for each network namespace it is mounted in, the one
/// devtmpfs's, and the one of each devpts `mount` made. A remount of
/// one mount changes it for all of them. Its mounts, the files open on them
/// and whoever has one of these keep it.
#[derive(Clone)]
pub struct GeneratedSuper(Arc<SuperState>);
impl GeneratedSuper {
    fn new(numbers: &Arc<Numbers>, read_only: bool, common: CommonFlags) -> Self {
        Self(Arc::new(SuperState {
            read_only: AtomicBool::new(read_only),
            common: AtomicU64::new(common.flags),
            shown: Mutex::new(common.shown),
            device: Some(SuperDevice {
                minor: Numbers::take(&numbers.minors, 1),
                numbers: Arc::clone(numbers),
            }),
            ..SuperState::default()
        }))
    }
    /// The superblock `state` is of, if it is one of these.
    pub(super) fn of(state: &Arc<SuperState>) -> Option<Self> {
        state.device.as_ref().map(|_| Self(Arc::clone(state)))
    }
    /// Its device, as `stat` gives it.
    #[must_use]
    pub fn device(&self) -> u64 {
        let minor = self.0.device.as_ref().map_or(0, |device| device.minor);
        minor & 0xff | (minor & !0xff) << 12
    }
    /// One that does not keep it.
    #[must_use]
    pub fn downgrade(&self) -> WeakGeneratedSuper {
        WeakGeneratedSuper(Arc::downgrade(&self.0))
    }
}
impl std::fmt::Debug for GeneratedSuper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeneratedSuper({})", self.device())
    }
}
/// A [`GeneratedSuper`] that may be gone.
#[derive(Clone, Default)]
pub struct WeakGeneratedSuper(std::sync::Weak<SuperState>);
impl WeakGeneratedSuper {
    #[must_use]
    pub fn upgrade(&self) -> Option<GeneratedSuper> {
        self.0.upgrade().map(GeneratedSuper)
    }
    #[must_use]
    pub fn gone(&self) -> bool {
        self.0.strong_count() == 0
    }
}
impl std::fmt::Debug for WeakGeneratedSuper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WeakGeneratedSuper({})", !self.gone())
    }
}
/// The device of a [`GeneratedSuper`], taken until it goes.
pub(super) struct SuperDevice {
    minor: u64,
    numbers: Arc<Numbers>,
}
impl Drop for SuperDevice {
    fn drop(&mut self) {
        self.numbers.superblock_gone(self.minor);
    }
}
/// Where the kernel finds a file a walk reached in a mount of one it
/// generates ([`NamespacedFs::generated_in`]).
pub struct GeneratedAt {
    /// The file's own path, from the machine's root (`/proc/1/status`).
    pub file: Vec<u8>,
    /// The place the walk reached, which names it there.
    pub place: Vec<u8>,
    /// Its file system ([`GeneratedSource::instance`]), 0 for the kernel's
    /// own, and what the kernel keeps of it.
    pub instance: u64,
    pub kept: Option<Kept>,
    /// The mount it is on: its ID, its unique ID, its flags
    /// ([`mount_flags`]), whether it or its superblock is read-only, and
    /// whether it is one the kernel itself has its files on from start-up
    /// ([`GeneratedSource::shallow`]).
    pub mount: u64,
    pub unique: u64,
    pub flags: u32,
    pub read_only: ReadOnly,
    pub kernel_own: bool,
    /// Its superblock's other flags ([`CommonFlags::flags`]).
    pub common: u64,
    /// Its file system's device.
    pub device: u64,
    /// Its file system's type ([`GeneratedSource::kind`]).
    pub kind: &'static str,
    /// Whether the mount's file system holds names the kernel does not
    /// make ([`GeneratedSource::backing`]) away from where the kernel has
    /// its own: a walk finds those in it as in any other file system.
    pub backed: bool,
}
impl GeneratedSource {
    /// Its path from the machine's root, where the kernel finds it.
    pub(super) fn machine_path(&self, rest: &[u8]) -> Vec<u8> {
        joined(&self.base, &joined(&self.path, rest))
    }
    /// Whether its root is at `path` ([`Self::machine_path`] of `/`), which
    /// for a whole file system needs no path put together.
    fn is_machine_path(&self, path: &[u8]) -> bool {
        if self.path == b"/" {
            return self.base == path;
        }
        self.machine_path(b"/") == path
    }
}

/// The stand-in a walk sees for a bind mount of a generated file: its root
/// with the file's `stat` and, below a directory's, a directory at each
/// name, so a walk goes through by the names alone and the kernel finds
/// what is there; every other call on it is the kernel's. The kernel's own
/// `/dev` ([`GeneratedSource::shallow`]) has nothing there at all
/// (`ENOENT`), so a call reached through a link is the kernel's as before.
#[derive(Debug)]
pub(super) struct GeneratedFs(pub(super) GeneratedSource);
impl GeneratedFs {
    /// `error`, or `ENOENT` for the kernel's own `/dev`.
    fn refused<T>(&self, error: Errno) -> Result<T, Errno> {
        Err(if self.0.shallow { Errno::ENOENT } else { error })
    }
    /// Whether `path`, at `place`, is a name a walk goes through alone, and
    /// the one the kernel itself finds the file by (`/proc/x` in a proc
    /// file system mounted on `/proc`): whoever asks here, once the kernel
    /// found none, finds none, as in the kernel's own `/proc`.
    pub(super) fn only_a_name(&self, path: &[u8], place: &[u8]) -> bool {
        self.0.backing.is_none()
            && path != self.0.path.as_slice()
            && place == joined(&self.0.base, path)
    }
    /// Whether `path`, a name a walk goes through alone, is where a proc file
    /// system has a link that the text does not tell the end of: one more `..`
    /// goes up from the directory it leads to, if any. So does one after a name
    /// past such a link, and `mounts` is a file, which none goes up from. Where
    /// it is tells: `/proc/net` is a link, `/proc/1/net` and `/proc/sys/net` none.
    pub(super) fn may_lead_elsewhere(&self, path: &[u8]) -> bool {
        if self.0.backing.is_some() || self.0.shallow {
            return false;
        }
        let file = joined(&self.0.base, path);
        let names: Vec<&[u8]> = file.split(|&b| b == b'/').skip(1).collect();
        let number = |name: &[u8]| name.iter().all(u8::is_ascii_digit);
        let own = match names[..] {
            [b"proc", b"thread-self" | b"net" | b"mounts"] => return true,
            [b"proc", task, b"task", thread, ref own @ ..]
                if (number(task) || task == b"self") && number(thread) =>
            {
                own
            }
            [b"proc", task, ref own @ ..]
                if number(task) || matches!(task, b"self" | b"thread-self") =>
            {
                own
            }
            _ => return false,
        };
        matches!(
            own,
            [b"exe" | b"mounts"] | [b"cwd" | b"root", ..] | [b"fd" | b"map_files" | b"ns", _, ..]
        )
    }
    /// The file system that holds the names the kernel does not make
    /// ([`GeneratedSource::backing`]), if any.
    fn backing(&self) -> Option<&dyn FileSystem> {
        self.0.backing.as_ref().map(|backing| &*backing.0)
    }
}
impl HostFs for GeneratedFs {
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        match self.backing() {
            Some(fs) => fs.open_as(path, flags, new),
            // The kernel opens each file it has, so it has none by this name.
            None if path != self.0.path.as_slice() => Err(Errno::ENOENT),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno> {
        if self.0.kind == "sysfs"
            && let Some(fs) = self.backing()
        {
            // Its root is one of its names, whose mode and owner may change.
            fs.metadata(path, follow)
        } else if path == self.0.path.as_slice() {
            Ok(self.0.stat)
        } else if let Some(fs) = self.backing() {
            fs.metadata(path, follow)
        } else if !self.0.shallow
            && self.0.stat.mode & S_IFMT == S_IFDIR
            && within(path, &self.0.path)
        {
            Ok(FileStat {
                mode: S_IFDIR | 0o555,
                links: 2,
                ..FileStat::default()
            })
        } else {
            Err(Errno::ENOENT)
        }
    }
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.mkdir_as(path, new),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.unlink(path, directory),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.link(old, new),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.symlink_as(target, path, new),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        match self.backing() {
            Some(fs) => fs.readlink(path),
            None => self.refused(Errno::EINVAL),
        }
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.rename(old, new),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn rename_with(&self, old: &[u8], new: &[u8], flags: u32) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.rename_with(old, new, flags),
            None => self.refused(if flags == 0 {
                Errno::EOPNOTSUPP
            } else {
                Errno::EINVAL
            }),
        }
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        match self.backing() {
            Some(fs) => fs.read_dir(path),
            None => self.refused(Errno::ENOTDIR),
        }
    }
    fn statfs(&self, path: &[u8]) -> Result<FsStats, Errno> {
        match self.backing() {
            Some(fs) => fs.statfs(path),
            None => self.refused(Errno::ENOSYS),
        }
    }
    fn make_socket(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        match self.backing() {
            Some(fs) => fs.make_socket(path, new),
            None => self.refused(Errno::EPERM),
        }
    }
    fn make_fifo(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        match self.backing() {
            Some(fs) => fs.make_fifo(path, new),
            None => self.refused(Errno::EPERM),
        }
    }
    fn with_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.with_xattrs(path, follow, f),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn with_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.with_attributes(path, follow, f),
            None => self.refused(Errno::EOPNOTSUPP),
        }
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.set_mode(path, mode),
            None => self.refused(Errno::EPERM),
        }
    }
    fn set_owner(
        &self,
        path: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.set_owner(path, follow, uid, gid),
            None => self.refused(Errno::EPERM),
        }
    }
    fn set_times(
        &self,
        path: &[u8],
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        match self.backing() {
            Some(fs) => fs.set_times(path, follow, atime, mtime),
            None => self.refused(Errno::EPERM),
        }
    }
}
impl FileSystem for GeneratedFs {
    fn file_itself(&self, path: &[u8], follow: bool) -> Option<crate::KeptFile> {
        self.backing()?.file_itself(path, follow)
    }
}

/// What a mount its user cannot change holds another mount of the same files
/// to, so that the new one is no way around it.
struct Terms {
    /// It is read-only for good, or its file system is read-only.
    read_only: bool,
    /// The access-time flags it cannot change, if so.
    atime: Option<u32>,
}
impl Terms {
    fn of(e: &Entry) -> Self {
        let locked = |lock| e.locks & lock != 0;
        Self {
            read_only: locked(mount_flags::LOCK_READONLY) || e.read_only().superblock,
            atime: locked(mount_flags::LOCK_ATIME).then_some(e.flags & mount_flags::ATIME),
        }
    }
    /// Whether a mount with `flags` is within them.
    fn kept_by(&self, flags: u32) -> bool {
        (!self.read_only || flags & mount_flags::READONLY != 0)
            && self
                .atime
                .is_none_or(|atime| atime == flags & mount_flags::ATIME)
    }
    /// The locks that hold a new mount to them.
    fn locks(&self) -> u32 {
        let lock = |held, lock| if held { lock } else { 0 };
        lock(self.read_only, mount_flags::LOCK_READONLY)
            | lock(self.atime.is_some(), mount_flags::LOCK_ATIME)
    }
}

impl NamespacedFs {
    /// `do_loopback` of a file the kernel generates onto the resolved
    /// `target`: the new mount shows `source`, a file on a file and a
    /// directory on a directory (`graft_tree`, `ENOTDIR`), and on a shared
    /// mount it is shared too and spreads to its peers. It is a copy of the
    /// kernel's own mount with the file, as [`Self::bind`] makes one of any
    /// other: with `recurse` (`MS_REC`) the mounts below the directory come
    /// along (`/dev/pts`, `/dev/shm` and `/dev/mqueue` of `/dev`); without
    /// it, a locked one is refused (`has_locked_children`).
    pub fn bind_generated(
        &self,
        source: GeneratedSource,
        target: &[u8],
        recurse: bool,
    ) -> Result<(), Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let to = self.walk_to_point(&entries, target, true)?;
        let parent = self.entry(&entries, &to).id();
        let directory = source.stat.mode & S_IFMT == S_IFDIR;
        let of = Copied {
            recurse,
            ..Copied::default()
        };
        let new = self.generated_copies(&entries, source, parent, &to.path, of)?;
        // Only a copy that can be made is held against its place.
        if directory != self.is_directory(&entries, &to)? {
            return Err(Errno::ENOTDIR);
        }
        self.grafted(&entries, &to, new)
    }
    /// [`Self::copies`] of `source`, a file the kernel generates, to go at
    /// `at` on mount `parent`. The kernel finds the files of the copies by
    /// the paths of its own mounts, so each shows them away from there
    /// ([`GeneratedSource::shallow`]). Where the table has no such mount of
    /// the kernel's, the one copy is a mount of `source` alone.
    fn generated_copies(
        &self,
        entries: &[Entry],
        source: GeneratedSource,
        parent: u64,
        at: &[u8],
        of: Copied,
    ) -> Result<Vec<Entry>, Errno> {
        let own = entries.iter().position(|e| match &e.backing {
            Backing::Generated(fs) => {
                fs.0.shallow
                    && fs.0.base == source.base
                    && fs.0.instance == source.instance
                    && e.point == source.base
            }
            _ => false,
        });
        let Some(own) = own else {
            let locks = Self::copied_locks(entries, &source, of.recurse)?;
            // It shares the superblock of the file system it is a file of,
            // which has no mount here any more for a file open on one that
            // is gone (`may_copy_tree`).
            let state = entries
                .iter()
                .find(|e| {
                    matches!(&e.backing, Backing::Generated(fs)
                        if source.instance != 0 && fs.0.instance == source.instance)
                })
                .map(|e| Arc::clone(&e.token.state));
            let state = match state {
                Some(state) => state,
                None if source.instance != 0 => return Err(Errno::EINVAL),
                None => Arc::default(),
            };
            let at = at.to_vec();
            return Ok(vec![self.generated_entry(
                source,
                parent,
                at,
                (locks, 0),
                state,
            )]);
        };
        let from = Loc {
            at: Some(own),
            path: source.machine_path(b"/"),
        };
        let mut new = self.copies(entries, &from, parent, at, of)?;
        for e in &mut new[1..] {
            let away = match &e.backing {
                Backing::Generated(fs) if fs.0.shallow && fs.0.backing.is_none() => {
                    GeneratedSource {
                        shallow: false,
                        ..fs.0.clone()
                    }
                }
                _ => continue,
            };
            e.backing = Backing::Generated(Arc::new(GeneratedFs(away)));
        }
        // The options are the superblock's, which the kernel's own mount has.
        let options = match &entries[own].backing {
            Backing::Generated(fs) => fs.0.options,
            _ => source.options,
        };
        let source = GeneratedSource { options, ..source };
        new[0].backing = Backing::Generated(Arc::new(GeneratedFs(source)));
        Ok(new)
    }
    /// The devpts that the `ptmx` at the resolved `path`, one of a devtmpfs,
    /// opens a terminal of: the one mounted on `pts` beside it, by the path
    /// of its root. `ENOENT` with no `pts` there, which a mount of `ptmx`
    /// alone has not (`path_pts`), and `ENODEV` with no devpts's root on it.
    /// With `up`, as the peer of an open master is found
    /// (`devpts_mntget`), a mount of `ptmx` alone is left for the directory
    /// it is on, and a devpts that `path` itself is on is the one. With the
    /// path comes what the kernel keeps of that devpts
    /// ([`GeneratedSource::kept`]).
    pub fn devpts_of(&self, path: &[u8], up: bool) -> Result<(Vec<u8>, Option<Kept>), Errno> {
        const ENODEV: Errno = Errno(19);
        let entries = self.table.snapshot();
        let devpts = |loc: &Loc| {
            let e = &entries[loc.at?];
            match &e.backing {
                Backing::Generated(fs) if fs.0.kind == "devpts" => Some((e, fs.0.kept.clone())),
                _ => None,
            }
        };
        let mut loc = self.walk(&entries, path, false, false, true)?;
        while let Some(i) = loc.at
            && entries[i].point == loc.path
        {
            if !up || entries[i].parent == entries[i].id() {
                return Err(Errno::ENOENT);
            }
            loc.at = Self::runtime_index(&entries, entries[i].parent);
        }
        if up && let Some((e, kept)) = devpts(&loc) {
            return Ok((e.point.clone(), kept));
        }
        loc.path = child_path(&parent_path(&loc.path), b"pts");
        self.lstat(&entries, &loc)?;
        let loc = self.cross(&entries, loc);
        match devpts(&loc) {
            Some((e, kept)) if e.root == b"/" && e.point == loc.path => Ok((e.point.clone(), kept)),
            _ => Err(ENODEV),
        }
    }
    /// The flags' locks a copy of the kernel's own mount with `source` on it
    /// has: those of a namespace whose owner has fewer privileges, where
    /// each mount copied from another is locked. There, a mount below a
    /// directory must come along (`recurse`), or the copy would show what
    /// it covers (`EINVAL`).
    fn copied_locks(
        entries: &[Entry],
        source: &GeneratedSource,
        recurse: bool,
    ) -> Result<u32, Errno> {
        if source.stat.mode & S_IFMT == S_IFDIR && !recurse {
            let base = source.machine_path(b"/");
            if entries
                .iter()
                .any(|e| e.locked && e.point != base && within(&e.point, &base))
            {
                return Err(Errno::EINVAL);
            }
        }
        Ok(if entries.iter().any(|e| e.locked) {
            lock_flags(source.flags, 0)
        } else {
            0
        })
    }
    /// `open_tree`'s copy (`OPEN_TREE_CLONE`) of the file or directory
    /// `source` the kernel generates, where its own mounts hold it: a mount
    /// in a detached tree of its own, as [`Self::clone_tree`] makes one of
    /// any other, with `recurse` as for [`Self::bind_generated`] and
    /// `drops` as for [`Self::clone_tree`]. Its path and the pin that keeps
    /// it.
    pub fn clone_generated(
        &self,
        source: GeneratedSource,
        (recurse, drops): (bool, bool),
    ) -> Result<(Vec<u8>, MountPin), Errno> {
        self.swept();
        let of = Copied {
            recurse,
            drops,
            ..Copied::default()
        };
        let new = self.generated_copies(&self.table.snapshot(), source, 0, b"/", of)?;
        self.detached_tree(new)
    }
    /// Puts `entry` in the table as a detached tree of its own: its path,
    /// the pin that keeps it and its ID.
    fn detached_alone(&self, mut entry: Entry) -> Result<(Vec<u8>, MountPin, u64), Errno> {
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
    /// `do_add_mount` of a new file system the kernel generates the files
    /// of (`mount -t proc`), `source` its root, on the directory at the
    /// resolved `path`, on top of what is there, the kernel's own `/proc`
    /// too: `ENOTDIR` for another file. It shows `from` as its source and
    /// keeps the flags' locks `locks`; on a shared mount it is shared too,
    /// and it spreads to the peers, as a new tmpfs does. Each is a new
    /// superblock with a device of its own, as `proc_get_tree` makes one
    /// every time, which it gives as its
    /// [`GeneratedSource::instance`] and returns. The device is free again
    /// once its last mount is gone, nothing on one is open and no file
    /// system context keeps the superblock. With
    /// `read_only` the superblock is, and `common` are its other flags.
    pub fn mount_generated(
        &self,
        path: &[u8],
        mut source: GeneratedSource,
        from: Vec<u8>,
        locks: u32,
        read_only: bool,
        common: CommonFlags,
    ) -> Result<u64, Errno> {
        // A detached mount nothing holds any more gives its number back
        // first.
        self.swept();
        let superblock = self.generated_super(read_only, common);
        let device = superblock.device();
        (source.device, source.instance) = (device, device);
        self.graft_generated(path, source, from, locks, superblock.0)?;
        Ok(device)
    }
    /// A superblock for [`Self::mount_generated_super`], read-only with
    /// `read_only` and with the other flags `common`, with a device of its
    /// own.
    #[must_use]
    pub fn generated_super(&self, read_only: bool, common: CommonFlags) -> GeneratedSuper {
        // A detached mount nothing holds any more gives its number back
        // first.
        self.swept();
        GeneratedSuper::new(&self.table.numbers, read_only, common)
    }
    /// [`Self::mount_generated`] of a file system the kernel generates whose
    /// superblock `superblock` other mounts may show already (`mount -t
    /// sysfs`, or `devtmpfs`; a new `devpts`'s, which no other shows yet), with its device: `EBUSY` on the root of a mount of the same
    /// superblock, also one that came there since the call began, before
    /// `ENOTDIR`.
    pub fn mount_generated_super(
        &self,
        path: &[u8],
        mut source: GeneratedSource,
        superblock: &GeneratedSuper,
        from: Vec<u8>,
        locks: u32,
    ) -> Result<(), Errno> {
        source.device = superblock.device();
        self.graft_generated(path, source, from, locks, Arc::clone(&superblock.0))
    }
    /// `do_add_mount` of a mount of the superblock `state`, as
    /// [`Self::mount_generated`] tells, and [`Self::mount_generated_super`]
    /// for one that mounts share.
    fn graft_generated(
        &self,
        path: &[u8],
        source: GeneratedSource,
        from: Vec<u8>,
        locks: u32,
        state: Arc<SuperState>,
    ) -> Result<(), Errno> {
        self.swept();
        let entries = self.table.snapshot();
        let loc = self.walk_to_point(&entries, path, true)?;
        let shared = state.device.is_some();
        let parent = self.entry(&entries, &loc);
        if shared && parent.point == loc.path && Arc::ptr_eq(&parent.token.state, &state) {
            return Err(EBUSY);
        }
        if !self.is_directory(&entries, &loc)? {
            return Err(Errno::ENOTDIR);
        }
        let group = if parent.group == 0 {
            0
        } else {
            self.table.new_group()
        };
        let place = loc.path.clone();
        let held = Arc::clone(&state);
        let mut entry = self.generated_entry(source, parent.id(), place, (locks, group), held);
        entry.source = from;
        let tree = vec![entry];
        let spreads = self.propagated(&entries, parent, &loc.path, &tree, &BTreeSet::new());
        if !shared {
            return self.attached(tree, spreads);
        }
        // Another thread may have put a mount of it there meanwhile.
        let (on, at) = (parent.id(), &loc.path);
        self.attached_unless(tree, spreads, |entries| {
            entries
                .iter()
                .any(|e| e.parent == on && e.point == *at && Arc::ptr_eq(&e.token.state, &state))
        })
    }
    /// `fsmount` of a new file system the kernel generates the files of
    /// (`fsopen("proc")`), `source` its root: a mount in a detached tree of
    /// its own, as [`Self::mount_detached`] makes one, showing `from` as its
    /// source and keeping the flags' locks `locks`; a new superblock with a
    /// device of its own, as [`Self::mount_generated`] gives one, read-only
    /// with `read_only` and with the other flags `common`. Its path, the pin
    /// that keeps it, its ID and its device.
    pub fn mount_detached_generated(
        &self,
        mut source: GeneratedSource,
        from: Vec<u8>,
        locks: u32,
        read_only: bool,
        common: CommonFlags,
    ) -> Result<(Vec<u8>, MountPin, u64, u64), Errno> {
        // A detached mount nothing holds any more gives its number back
        // first.
        self.swept();
        let superblock = self.generated_super(read_only, common);
        let device = superblock.device();
        (source.device, source.instance) = (device, device);
        let (point, pin, id) = self.detached_generated(source, from, locks, superblock.0)?;
        Ok((point, pin, id, device))
    }
    /// [`Self::mount_detached_generated`] of a file system the kernel
    /// generates with the superblock `superblock` ([`Self::generated_super`]):
    /// its path, the pin that keeps it and its ID.
    pub fn mount_detached_generated_super(
        &self,
        mut source: GeneratedSource,
        superblock: &GeneratedSuper,
        from: Vec<u8>,
        locks: u32,
    ) -> Result<(Vec<u8>, MountPin, u64), Errno> {
        source.device = superblock.device();
        self.detached_generated(source, from, locks, Arc::clone(&superblock.0))
    }
    /// A mount of `source`, of the superblock `state`, in a detached tree of
    /// its own.
    fn detached_generated(
        &self,
        source: GeneratedSource,
        from: Vec<u8>,
        locks: u32,
        state: Arc<SuperState>,
    ) -> Result<(Vec<u8>, MountPin, u64), Errno> {
        self.swept();
        let mut entry = self.generated_entry(source, 0, Vec::new(), (locks, 0), state);
        entry.source = from;
        self.detached_alone(entry)
    }
    /// The flags' locks a new generated file system of type `kind` with the
    /// mount flags `flags` takes in a namespace whose owner is not the first
    /// user namespace, where it may show nothing its user does not see
    /// already: those of a mount of the whole of such a file system that
    /// nothing locked covers a part of, and whose terms
    /// ([`Terms`]) `flags` keeps. `None` without one.
    #[must_use]
    pub fn fully_visible(&self, kind: &str, flags: u32) -> Option<u32> {
        let entries = self.table.snapshot();
        let covered: BTreeSet<u64> = entries
            .iter()
            .filter(|e| e.locked && e.parent != e.id())
            .map(|e| e.parent)
            .collect();
        let whole = |e: &&Entry| {
            matches!(&e.backing, Backing::Generated(fs) if fs.0.kind == kind)
                && e.root == b"/"
                && !detached(&e.point)
                && !covered.contains(&e.id())
        };
        entries
            .iter()
            .filter(whole)
            .map(Terms::of)
            .find(|terms| terms.kept_by(flags))
            .map(|terms| terms.locks())
    }
    /// The mount of the generated file `source`, of the superblock `state`,
    /// on mount `parent` at `point`, with the flags' locks `locks`, in peer
    /// group `group`.
    fn generated_entry(
        &self,
        source: GeneratedSource,
        parent: u64,
        point: Vec<u8>,
        (locks, group): (u32, u64),
        state: Arc<SuperState>,
    ) -> Entry {
        let numbers = &self.table.numbers;
        let names = source.backing.clone();
        // A devpts lives while a file on a mount of it is open; what the
        // other kinds keep goes with their mounts.
        let kept = source.kept.clone().filter(|_| source.kind == "devpts");
        let kept = kept.map_or(Holds::Nothing, |_held| Holds::Kept { _held });
        let holds = names.map_or(kept, Holds::Generated);
        let entry = Entry {
            token: Token::new(Numbers::take(&numbers.ids, 21), numbers, holds, state),
            parent,
            point,
            root: source.path.clone(),
            flags: source.flags,
            locks,
            locked: false,
            source: source.kind.as_bytes().to_vec(),
            group,
            master: 0,
            unbindable: false,
            hidden: false,
            start_up: false,
            backing: Backing::Generated(Arc::new(GeneratedFs(source))),
        };
        entry.tell_shown();
        entry
    }
    /// The mounts Linux has from start-up of the kernel's own files:
    /// `proc` on `/proc`, `devices` on `/dev`, `pts` on `/dev/pts` and
    /// `queues` on `/dev/mqueue` and `sys` on `/sys` (stand-ins,
    /// [`GeneratedSource::shallow`], so the lower filesystem need have none
    /// of them, and what it has there is not reached), and the tmpfs `shm`
    /// on `/dev/shm`, as systemd mounts them. Before any other mount.
    ///
    /// Each is a superblock with a device of its own, the lowest minors
    /// free after the boot mounts', in the order a machine makes them: the
    /// devtmpfs the kernel mounts while it starts (`dev_super`, which takes
    /// its device first), then sysfs (whose
    /// superblock `sys` is given), proc, devpts, the tmpfs on `/dev/shm` and mqueue, as
    /// systemd mounts them.
    pub fn mount_devices(
        &self,
        mut proc: GeneratedSource,
        (mut devices, dev_super): (GeneratedSource, &GeneratedSuper),
        [mut pts, mut queues]: [GeneratedSource; 2],
        shm: NewTmpfs,
        sys: impl FnOnce(GeneratedSuper) -> GeneratedSource,
    ) -> Result<(), Errno> {
        let entries = self.table.snapshot();
        if entries.iter().any(Entry::runtime) {
            return Err(Errno(16)); // EBUSY
        }
        let minors = &self.table.numbers.minors;
        let device = |minor: u64| minor & 0xff | (minor & !0xff) << 12;
        devices.device = dev_super.device();
        let sys_super = self.generated_super(false, CommonFlags::default());
        let mut sys = sys(sys_super.clone());
        sys.device = sys_super.device();
        proc.device = device(Numbers::take(minors, 1));
        pts.device = device(Numbers::take(minors, 1));
        let on_boot = |source: &GeneratedSource| {
            let point = source.machine_path(b"/");
            (entries[self.table.boot_index(&entries, &point)].id(), point)
        };
        let (parent, point) = on_boot(&proc);
        let proc = self.generated_entry(proc, parent, point, (0, 0), Arc::default());
        let (parent, point) = on_boot(&devices);
        let state = Arc::clone(&dev_super.0);
        let devices = self.generated_entry(devices, parent, point.clone(), (0, 0), state);
        let point = pts.machine_path(b"/");
        let pts = self.generated_entry(pts, devices.id(), point, (0, 0), Arc::default());
        let shm = self.new_entry(shm, devices.id(), joined(&devices.point, b"/shm"));
        queues.device = device(Numbers::take(minors, 1));
        let point = queues.machine_path(b"/");
        let queues = self.generated_entry(queues, devices.id(), point, (0, 0), Arc::default());
        let (parent, point) = on_boot(&sys);
        let sys = self.generated_entry(sys, parent, point, (0, 0), sys_super.0);
        self.table.update(|entries| {
            entries.extend([proc, devices, pts, shm, queues, sys]);
            Ok(())
        })
    }
    /// Where the kernel finds the file at the resolved `path` (its last
    /// link followed with `follow`), when it is in a bind mount of a file
    /// the kernel generates: that file's own path, as `/dev/null` for a
    /// file `/dev/null` was bound onto, and the path the walk reached,
    /// which names it there. `None` for any other path, and for a path the
    /// walk does not reach, which the call then finds as it would.
    #[must_use]
    pub fn generated(&self, path: &[u8], follow: bool) -> Option<(Vec<u8>, Vec<u8>)> {
        self.generated_of(path, follow)
            .map(|at| (at.file, at.place))
    }
    /// [`Self::generated`], with the file system the file is of.
    fn generated_of(&self, path: &[u8], follow: bool) -> Option<GeneratedAt> {
        if !self.shows_generated() {
            return None;
        }
        self.generated_mount_of(path, follow)
    }
    /// Whether a mount has shown files the kernel makes, so that
    /// [`Self::generated`] may find any.
    #[must_use]
    pub fn shows_generated(&self) -> bool {
        self.table.generated.load(Ordering::SeqCst)
    }
    /// [`Self::generated_of`], the kernel's own `/proc` and `/dev` where
    /// they are too, whose files it finds without asking.
    fn generated_mount_of(&self, path: &[u8], follow: bool) -> Option<GeneratedAt> {
        let entries = self.table.snapshot();
        let loc = self.walk(&entries, path, follow, false, true).ok()?;
        Self::generated_at(&entries[loc.at?], loc.path)
    }
    /// The file of the kernel's at the resolved `path` on the mount whose
    /// unique ID is `unique`, whatever is mounted on top of that one now.
    /// `None` where the namespace has no such mount above `path`, or one of
    /// other files.
    #[must_use]
    pub fn generated_on(&self, unique: u64, path: &[u8]) -> Option<GeneratedAt> {
        let entries = self.table.snapshot();
        let e = entries
            .iter()
            .find(|e| e.token.unique == unique && within(path, &e.point))?;
        Self::generated_at(e, path.to_vec())
    }
    /// The root of the mount whose unique ID is `unique`, whatever is mounted on
    /// top of it: the place it is mounted at, and the kernel's file there.
    /// `None` where the namespace has no such mount, or it is one of other files.
    #[must_use]
    pub fn generated_root_on(&self, unique: u64) -> Option<GeneratedAt> {
        let entries = self.table.snapshot();
        let e = entries.iter().find(|e| e.token.unique == unique)?;
        Self::generated_at(e, e.point.clone())
    }
    /// Whether a mount covers `place`, a path on the mount whose unique ID is
    /// `unique`.
    #[must_use]
    pub fn covered_on(&self, unique: u64, place: &[u8]) -> bool {
        let entries = self.table.snapshot();
        entries
            .iter()
            .find(|e| e.token.unique == unique)
            .is_some_and(|below| {
                entries.iter().any(|e| {
                    let on_it =
                        e.parent == below.id() || Self::from_start_up_in(&entries, e, below);
                    on_it && e.id() != below.id() && e.point == place
                })
            })
    }
    /// Whether `e` is on `around`, both where they were from start-up: the
    /// table gives each of those the first one for its parent.
    fn from_start_up_in(entries: &[Entry], e: &Entry, around: &Entry) -> bool {
        let stays = |m: &Entry| m.start_up && entries.first().is_some_and(|f| f.id() == m.parent);
        let inside = |m: &Entry| within(&e.point, &m.point) && e.point != m.point;
        (stays(e) && stays(around) && inside(around))
            && !(entries.iter())
                .any(|m| stays(m) && inside(m) && m.point.len() > around.point.len())
    }
    /// What keeps the mount whose unique ID is `unique` in use, whatever is
    /// mounted on top of it now: `None` where the namespace has no such mount.
    #[must_use]
    pub fn pin_on(&self, unique: u64) -> Option<MountPin> {
        let entries = self.table.snapshot();
        let e = entries.iter().find(|e| e.token.unique == unique)?;
        Some(MountPin::new(&e.token))
    }
    /// The mount whose unique ID is `unique`, whatever is mounted on top of it
    /// now, where `path` is on it or below it: `None` where the namespace has no
    /// such mount, or has it elsewhere.
    #[must_use]
    pub fn mount_above(&self, unique: u64, path: &[u8]) -> Option<HeldMount> {
        let entries = self.table.snapshot();
        let e = (entries.iter()).find(|e| e.token.unique == unique && within(path, &e.point))?;
        Some(HeldMount(Arc::clone(&e.token) as Arc<dyn Pinned>))
    }
    /// The file of the kernel's at `place` on the mount `e`, if `e` shows
    /// those.
    fn generated_at(e: &Entry, place: Vec<u8>) -> Option<GeneratedAt> {
        match &e.backing {
            // From the mount's own root, which a bind of a directory in it
            // (`clone_mnt`) moves below the file system's.
            Backing::Generated(fs) => Some(GeneratedAt {
                file: joined(&fs.0.base, &e.inside(&place)),
                place,
                device: fs.0.device,
                instance: fs.0.instance,
                kept: fs.0.kept.clone(),
                mount: e.id(),
                unique: e.token.unique,
                flags: e.flags,
                read_only: e.read_only(),
                kernel_own: fs.0.shallow,
                common: e.token.state.common.load(Ordering::SeqCst),
                kind: fs.0.kind,
                backed: fs.0.backing.is_some() && !fs.0.shallow,
            }),
            _ => None,
        }
    }
    fn kernels_own_in<'a>(entries: &'a [Entry], base: &[u8]) -> Option<&'a Entry> {
        entries.iter().find(|e| {
            matches!(&e.backing, Backing::Generated(fs)
                if fs.0.shallow && fs.0.instance == 0 && fs.0.is_machine_path(base))
        })
    }
    /// The kernel's own mount in this namespace of the file system it has at
    /// `base` (`/proc`), whatever is mounted over it now, with no walk.
    #[must_use]
    pub fn kernels_own(&self, base: &[u8]) -> Option<HeldMount> {
        let entries = self.table.snapshot();
        let e = Self::kernels_own_in(&entries, base)?;
        Some(HeldMount(Arc::clone(&e.token) as Arc<dyn Pinned>))
    }
    /// The kernel's own mount of the file system it has at `base` (`/proc`),
    /// whatever is mounted over it now: its flags, whether it is read-only
    /// and its superblock's other flags; none once it is unmounted.
    #[must_use]
    pub fn kernels_own_flags(&self, base: &[u8]) -> Option<(u32, ReadOnly, u64)> {
        let entries = self.table.snapshot();
        let e = Self::kernels_own_in(&entries, base)?;
        let common = e.token.state.common.load(Ordering::SeqCst);
        Some((e.flags, e.read_only(), common))
    }
    /// Whether a mount of files the kernel generates is `nosymfollow`: the
    /// kernel's walk then follows none of the links it makes there.
    #[must_use]
    pub fn generated_nosymfollow(&self) -> bool {
        self.table.generated_nosymfollow.load(Ordering::SeqCst)
    }
    /// [`Self::generated`] for a process whose root is the directory `root`:
    /// an absolute symbolic link on the way starts there, and `..` stops
    /// there, as the walk of a process under `chroot` goes. It is looked for
    /// from where `path` starts, below what covers that directory since.
    #[must_use]
    pub fn generated_in(&self, root: &Route, path: &Route, follow: bool) -> Option<GeneratedAt> {
        if !self.shows_generated() {
            return None;
        }
        self.generated_mount_in(root, path, follow)
    }
    /// Whether a walk of `path` by a process whose root is `root` comes to a
    /// `..` after what may be a link of the kernel's in a mount of its files
    /// (`/tmp/proc/self/cwd/..`), which the text of the path does not tell the
    /// end of. No call of this file system goes on there (`ENOENT`).
    #[must_use]
    pub fn goes_up_from_a_link(&self, root: &Route, path: &Route) -> bool {
        if !self.shows_generated() {
            return false;
        }
        let entries = self.table.snapshot();
        let mut noted = Noted::default();
        // Only what the walk met counts.
        let _ = self.started_at(root, path).walk_noting(
            &entries,
            path,
            false,
            Last::Missing,
            true,
            &mut noted,
        );
        noted.up_from_link
    }
    /// [`Self::generated_in`], the kernel's own `/proc` and `/dev` where
    /// they are too: the mount a walk finds a file the kernel makes on.
    #[must_use]
    pub fn generated_mount_in(
        &self,
        root: &Route,
        path: &Route,
        follow: bool,
    ) -> Option<GeneratedAt> {
        if *root == self.root && !root.keeps_start() && !path.keeps_start() {
            return self.generated_mount_of(path, follow);
        }
        self.started_at(root, path).generated_mount_of(path, follow)
    }
    /// The same file system for paths into where `place` starts.
    #[must_use]
    pub fn starting_in(&self, place: &Route) -> Self {
        Self {
            below: self.below_in(place),
            source_below: None,
            allowed: None,
            ..self.clone()
        }
    }
    /// The same file system for a process whose root is the directory `root`,
    /// and for paths into where `path` starts.
    fn started_at(&self, root: &Route, path: &Route) -> Self {
        // The walk reads only the machine's file system and the table.
        Self {
            root: root.to_vec(),
            root_from: self.below_in(root),
            failfs: false,
            types: Vec::new(),
            below: self.below_in(path),
            source_below: None,
            allowed: None,
            ..self.clone()
        }
    }
    /// Where `place` starts below what covers it: none for one whose mount is not
    /// here, which is walked by its text.
    fn below_in(&self, place: &Route) -> Option<Below> {
        let (on, path) = place.start()?;
        let below = Below {
            on: on.unique(),
            path: path.to_vec(),
            other: None,
            removed: place.removed_start(),
        };
        below.found(&self.table.snapshot()).map(|_| below)
    }
    /// The same file system for a call on the paths of `source` and `target`, each
    /// from where it starts: [`Self::bind`], [`Self::move_mount`] and the like, and
    /// [`Self::pivot_root`], whose new root is its source.
    #[must_use]
    pub fn between(&self, source: &Route, target: &Route) -> Self {
        Self {
            below: self.below_in(target),
            source_below: self.below_in(source),
            ..self.clone()
        }
    }
    /// The same file system, told the types of files the kernel generates, whose
    /// names alone a mount of them shows here.
    #[must_use]
    pub fn telling(&self, types: Vec<ToldType>) -> Self {
        Self {
            types,
            allowed: None,
            ..self.clone()
        }
    }
    /// Whether the resolved `path` is a directory, its last link and the
    /// mounts on it gone into, as the kernel told of it ([`Self::telling`]).
    pub fn directory(&self, path: &Route) -> Result<bool, Errno> {
        let entries = self.table.snapshot();
        let there = self.starting_in(path);
        let loc = there.walk(&entries, path, true, false, true)?;
        there.is_directory(&entries, &loc)
    }
    /// Whether what is at `loc` is a directory, as the kernel told of it
    /// ([`Self::telling`]) or as its file system says.
    pub(super) fn is_directory(&self, entries: &[Entry], loc: &Loc) -> Result<bool, Errno> {
        let on = self.entry(entries, loc).token.unique;
        let told = (self.types.iter()).find(|(mount, path, _)| *mount == on && *path == loc.path);
        match told {
            Some((.., directory)) => Ok(*directory),
            None => Ok(self.lstat(entries, loc)?.mode & S_IFMT == S_IFDIR),
        }
    }
}
