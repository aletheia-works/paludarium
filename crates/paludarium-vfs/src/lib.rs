//! Safe in-memory filesystem and the host capability mount boundary.
#![forbid(unsafe_code)]
pub use paludarium_host::{DirectoryEntry, FileHandle, FileStat, FsStats, HostFs, New};
use paludarium_types::Errno;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
mod contents;
pub use contents::Account;
use contents::{Contents, Huge, Usage, Vma};
pub const PATH_MAX: usize = 4096;
pub const NAME_MAX: usize = 255;
pub const DEFAULT_MODE: u32 = 0o755;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestFile {
    pub path: Vec<u8>,
    pub content: Vec<u8>,
    pub mode: u32,
}
impl GuestFile {
    pub fn new(path: impl Into<Vec<u8>>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            content: content.into(),
            mode: DEFAULT_MODE,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub size: u64,
    pub mode: u32,
}
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
/// A path that can be: also each name in it, which a lookup of an earlier one
/// may never come to.
fn validate(path: &[u8]) -> Result<(), Errno> {
    validate_text(path)?;
    path.split(|b| *b == b'/').try_for_each(validate_name)
}
/// A name that can be looked up (`ENAMETOOLONG`).
fn validate_name(name: &[u8]) -> Result<(), Errno> {
    if name.len() > NAME_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(())
}
/// A text that a symbolic link can have. A name in it may be too long for a
/// file's: only a walk that comes to it finds that ([`validate_name`]).
fn validate_text(path: &[u8]) -> Result<(), Errno> {
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    if path.len() >= PATH_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    for p in path.split(|b| *b == b'/') {
        // A 0 starts only the name of a detached mount tree, which no path
        // a program gives can hold ([`NamespacedFs::clone_tree`]).
        if p.iter().skip(1).any(|&b| b == 0) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}
pub fn normalize_path(path: &[u8]) -> Result<Vec<u8>, Errno> {
    validate(path)?;
    if path[0] != b'/' {
        return Err(Errno::ENOENT);
    }
    let mut parts = Vec::new();
    for p in path.split(|b| *b == b'/') {
        match p {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            _ => parts.push(p),
        }
    }
    let mut out = Vec::new();
    for p in parts {
        out.push(b'/');
        out.extend_from_slice(p)
    }
    if out.is_empty() {
        out.push(b'/')
    }
    Ok(out)
}
/// Whether `path`, less the slashes it ends in, ends in a name, not in `.`,
/// `..` or a root.
fn ends_in_name(path: &[u8]) -> bool {
    let name = path.rsplit(|&b| b == b'/').find(|name| !name.is_empty());
    name.is_some_and(|name| name != b"." && name != b"..")
}
/// Whether `path` ends in a slash after a name.
pub fn slash_after_name(path: &[u8]) -> bool {
    path.last() == Some(&b'/') && ends_in_name(path)
}
/// [`normalize_path`] for a process whose root is `root`: a `..` there
/// stays, as Linux's `follow_dotdot` keeps a walk at `fs->root`, so no
/// path that passes through the root leaves it.
pub fn normalize_in(root: &[u8], path: &[u8]) -> Result<Vec<u8>, Errno> {
    if root == b"/" {
        return normalize_path(path);
    }
    validate(path)?;
    if path[0] != b'/' {
        return Err(Errno::ENOENT);
    }
    let mut out = b"/".to_vec();
    for p in path.split(|b| *b == b'/') {
        match p {
            b"" | b"." => {}
            b".." if out == root || out == b"/" => {}
            b".." => {
                let at = out.iter().rposition(|b| *b == b'/').unwrap_or(0);
                out.truncate(at.max(1));
            }
            _ => {
                if out != b"/" {
                    out.push(b'/');
                }
                out.extend_from_slice(p);
            }
        }
    }
    Ok(out)
}
/// `TMPFS_MAGIC`: what the in-memory filesystem calls itself.
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
/// `NULL_FS_MAGIC`: what nullfs, the empty file system at the root of a
/// mount namespace, calls itself.
pub const NULL_FS_MAGIC: u64 = 0x4e55_4c4c;
/// `BPF_FS_MAGIC`: what a BPF file system calls itself.
pub const BPF_FS_MAGIC: u64 = 0xcafe_4a11;
/// The size the in-memory filesystem reports, the memory `sysinfo` reports.
pub const MEMORY_BYTES: u64 = 4 << 30;
const BLOCK: u64 = 4096;
/// One line of the mount table: where, which filesystem type, and what
/// `/proc/self/mountinfo` shows of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountPoint {
    pub path: Vec<u8>,
    /// Where its root is in its file system (`mnt_root`), as mountinfo's
    /// fourth field shows it: `/` but for a bind mount, and with `//deleted`
    /// after it once what the mount was made of is removed.
    pub root: Vec<u8>,
    pub kind: &'static str,
    /// The mount's ID, and its parent's (`mnt_id`, `mnt_parent->mnt_id`).
    pub id: u64,
    pub parent: u64,
    /// Its superblock's device, in `stat`'s encoding (`new_encode_dev`).
    pub device: u64,
    /// What it was mounted from (`mnt_devname`).
    pub source: Vec<u8>,
    /// The per-mount options after `rw` or `ro` (`show_vfsmnt_opts`):
    /// `,relatime`.
    pub options: String,
    /// The mount is read-only (`MNT_READONLY`), as mountinfo's sixth field
    /// shows it, and its superblock is (`SB_RDONLY`), as the field after the
    /// source shows it.
    pub read_only: bool,
    pub super_read_only: bool,
    /// mountinfo's optional fields, each with a space before it:
    /// ` shared:1 master:2 unbindable`.
    pub tags: String,
    /// The superblock's common options after `rw` (`show_sb_opts`):
    /// `,sync`, `,dirsync`, `,lazytime`.
    pub common_options: String,
    /// The file system's own options (`show_options`): `,size=1024k`.
    pub super_options: String,
    /// What `statmount` shows besides: the mount's ID unique until the
    /// machine ends (`mnt_id_unique`, from `1 << 31` on) and its parent's,
    /// its own if it has none; its flags ([`mount_flags`]); its peer group,
    /// the peer group of its master, the nearest one with a member in the
    /// namespace (`get_dominating_id`, 0 for none), and whether it is
    /// unbindable. All 0 for a filesystem that keeps no table.
    pub unique: u64,
    pub parent_unique: u64,
    pub flags: u32,
    pub group: u64,
    pub master: u64,
    pub propagate_from: u64,
    pub unbindable: bool,
}
impl MountPoint {
    /// The `index`th mount that exists from start-up, at `path`: its ID is
    /// 21 on, its parent the first one's (the first one's parent 1), its
    /// device minor `index + 1`, and its type its source.
    #[must_use]
    pub fn boot(index: usize, path: Vec<u8>, kind: &'static str) -> Self {
        Self {
            path,
            root: b"/".to_vec(),
            kind,
            id: 21 + index as u64,
            parent: if index == 0 { 1 } else { 21 },
            device: index as u64 + 1,
            source: kind.as_bytes().to_vec(),
            options: ",relatime".to_string(),
            read_only: false,
            super_read_only: false,
            tags: String::new(),
            common_options: String::new(),
            super_options: String::new(),
            unique: 0,
            parent_unique: 0,
            flags: 0,
            group: 0,
            master: 0,
            propagate_from: 0,
            unbindable: false,
        }
    }
}
/// Whether writing through a path's mount is refused (`EROFS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadOnly {
    /// The mount or its superblock is read-only (`__mnt_is_readonly`),
    /// which `mnt_want_write` refuses.
    pub mount: bool,
    /// The superblock is (`sb_rdonly`), which `inode_permission` refuses
    /// before it checks the file's mode (`sb_permission`).
    pub superblock: bool,
}
/// The number of the mount holding `path` (the longest matching mount
/// point, counting from 1), which `stat` gives as the device minor.
#[must_use]
pub fn mount_device(mounts: &[MountPoint], path: &[u8]) -> u64 {
    let inside = |root: &[u8]| {
        root == b"/"
            || path == root
            || path.starts_with(root) && path.get(root.len()) == Some(&b'/')
    };
    mounts
        .iter()
        .enumerate()
        .filter(|(_, m)| inside(&m.path))
        .max_by_key(|(_, m)| m.path.len())
        .map_or(1, |(i, _)| i as u64 + 1)
}
/// What an open does between its walk and the open itself
/// ([`FileSystem::open_holding`]).
pub type Hold<'a> =
    &'a mut dyn FnMut(&[u8], &dyn Fn() -> Result<Option<FileStat>, Errno>) -> Result<u32, Errno>;
/// Where a step up from a directory a walk started in leads
/// ([`FileSystem::step_up`]).
pub enum StepUp {
    /// To this directory, on the topmost of the mounts on it.
    To(HeldMount, Vec<u8>),
    /// The mount is here and no directory holds this one, as the root of all
    /// and the root of a tree that was taken off.
    Stays,
    /// The mount is not here.
    NotHere,
}
pub trait FileSystem: HostFs {
    /// This filesystem seen by a process whose root is the directory at
    /// `root`, a resolved path from the machine's root ([`HostFs::root`]):
    /// `None` when it cannot be. Of a file system whose paths start below a
    /// cover ([`Self::below`]), the root is the directory found from there.
    fn rooted(&self, _root: &[u8]) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// The mount of unique ID `on`, where the directory numbered `inode` that
    /// was at `place` on it is removed and something still holds it: none for
    /// one whose file system keeps no such directory.
    fn removed_on(&self, _on: u64, _place: &[u8], _inode: u64) -> Option<HeldMount> {
        None
    }
    /// This filesystem for the removed directory `inode` on `mount`, which was at
    /// `start` ([`Self::removed_on`]): that path alone leads to it, whatever is
    /// there by now.
    fn at_removed(
        &self,
        _mount: &HeldMount,
        _start: &[u8],
        _inode: u64,
    ) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// Whether `path` leads to a removed directory here ([`Self::at_removed`]).
    fn is_removed(&self, _path: &[u8]) -> bool {
        false
    }
    /// The directory that the removed directory `inode` was in, where that is
    /// removed too.
    fn removed_above(&self, _inode: u64) -> Option<u64> {
        None
    }
    /// This filesystem seen by a process whose root is failfs's, which
    /// refuses every lookup (Linux master's `FD_FAILFS_ROOT`): paths from
    /// the machine's root walk as before and `..` stops at it, but a
    /// link's absolute target, which would start again at the root, is
    /// `EOPNOTSUPP`. `None` when it cannot be.
    fn failfs_rooted(&self) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// Whether all its files are on one mount, so that no path in it leads to
    /// another of its own.
    fn alone(&self) -> bool {
        true
    }
    /// This filesystem for paths where a walk of it ended, which it takes as
    /// they are, with no second walk. `None` when it cannot be.
    fn settled(&self) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// This filesystem without its mounts below the mount point `point`,
    /// so each shows the directory it covers, as a bind mount of that
    /// mount without `MS_REC` shows it: `None` when it has no mounts.
    fn uncovered(&self, _point: &[u8]) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// This file system where a path that starts with `start`, a directory on
    /// `mount`, is walked from there, below whatever covers it: none without
    /// such a mount here. All its calls walk alike.
    fn below(&self, _mount: &HeldMount, _start: &[u8]) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// [`Self::below`] for a call on two paths, one from each of `_starts`, both
    /// directories on the mount.
    fn below_either(&self, _mount: &HeldMount, _starts: [&[u8]; 2]) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// The mount that a walk of `_path` ends on, its last link followed, and where
    /// that is: none where there are no mounts.
    ///
    /// # Errors
    ///
    /// Those of the walk.
    fn place(&self, _path: &[u8]) -> Result<Option<(HeldMount, Vec<u8>)>, Errno> {
        Ok(None)
    }
    /// [`NamespacedFs::place_of`] the entry `_path`: none where there are no
    /// mounts, and where its directory is not found.
    fn entry_place(&self, _path: &[u8]) -> Option<Place> {
        None
    }
    /// This file system where a change to a file of the same file system as
    /// `writer`'s mount is allowed by that one, on whichever mount its path
    /// finds the file: none where mounts allow all.
    fn allowed_by(&self, _writer: &MountPin) -> Option<Arc<dyn FileSystem>> {
        None
    }
    /// Where a step up from `place` leads, a directory a walk started in on
    /// `mount`: the directory that holds it, as [`Self::above`], with the
    /// topmost mount on that one, as [`Self::over`], both from one look at the
    /// mounts.
    fn step_up(&self, _mount: &HeldMount, _place: &[u8]) -> StepUp {
        StepUp::NotHere
    }
    /// The topmost of the mounts on `place`, a directory on `mount`, or that
    /// mount where none is on it: where a walk that comes to the directory
    /// goes on. None without such a mount here.
    fn over(&self, _mount: &HeldMount, _place: &[u8]) -> Option<HeldMount> {
        None
    }
    /// The mount that the root is on, where it was found from a directory below
    /// a cover ([`Self::rooted`]): none for a root that is told by its path, and
    /// where that directory's mount is not here.
    fn root_mount(&self) -> Option<HeldMount> {
        None
    }
    /// The number of the root on [`Self::root_mount`], where it was there and is
    /// removed ([`Self::removed_on`]).
    fn root_removed(&self) -> Option<u64> {
        None
    }
    /// The directory that holds `place`, one on `mount`, and the mount that is
    /// on, whatever covers it: none for the root and without such a mount.
    fn above(&self, _mount: &HeldMount, _place: &[u8]) -> Option<(HeldMount, Vec<u8>)> {
        None
    }
    /// The mounts, root first, for `/proc/self/mountinfo`.
    fn mounts(&self) -> Vec<MountPoint> {
        vec![MountPoint::boot(0, b"/".to_vec(), "tmpfs")]
    }
    /// The device of the mount holding `path`, as `stat` gives it
    /// (`st_dev`): of the longest mount point here.
    fn device(&self, path: &[u8]) -> u64 {
        mount_device(&self.mounts(), path)
    }
    /// [`Self::device`] of what `path` names, a last symbolic link itself
    /// unless `_follow`.
    fn device_at(&self, path: &[u8], _follow: bool) -> u64 {
        self.device(path)
    }
    /// [`HostFs::metadata`], and [`Self::device_at`] of the same file, found
    /// by one lookup where the file system can.
    fn metadata_on(&self, path: &[u8], follow: bool) -> Result<(FileStat, u64), Errno> {
        Ok((self.metadata(path, follow)?, self.device_at(path, follow)))
    }
    /// [`Self::mount_id`] of what `path` names, a last symbolic link itself
    /// unless `_follow`.
    fn mount_id_at(&self, path: &[u8], _follow: bool) -> u64 {
        self.mount_id(path)
    }
    /// [`Self::device_at`] and [`Self::mount_id_at`], found by one lookup
    /// where the file system can.
    fn mount_on(&self, path: &[u8], follow: bool) -> (u64, u64) {
        (self.device_at(path, follow), self.mount_id_at(path, follow))
    }
    /// The ID of the mount holding `path`, as `/proc/self/mountinfo` and
    /// `statx` give it.
    fn mount_id(&self, path: &[u8]) -> u64 {
        let mounts = self.mounts();
        let device = mount_device(&mounts, path);
        mounts
            .iter()
            .find(|m| m.device == device)
            .map_or(20 + device, |m| m.id)
    }
    /// The mount point of the mount holding `path`.
    fn mount_root(&self, path: &[u8]) -> Vec<u8> {
        let mounts = self.mounts();
        let device = mount_device(&mounts, path);
        mounts
            .into_iter()
            .find(|m| m.device == device)
            .map_or_else(|| b"/".to_vec(), |m| m.path)
    }
    /// What keeps the mount holding `path` in use while it lasts, as an
    /// open file, a working directory or a root holds Linux's mount: none
    /// for a mount that cannot be unmounted.
    fn mount_pin(&self, _path: &[u8]) -> Option<MountPin> {
        None
    }
    /// The unique ID (`mnt_id_unique`) of the mount holding `path` now, the
    /// mount a working directory or a root set there is on, as Linux's
    /// `struct path` keeps its mount: none where there are no mounts.
    fn mount_unique(&self, _path: &[u8]) -> Option<u64> {
        None
    }
    /// The mount holding `path`, for a file opened there, a last symbolic
    /// link itself unless `_follow`: none where there are no mounts.
    fn held_mount(&self, _path: &[u8], _follow: bool) -> Option<HeldMount> {
        None
    }
    /// The mount of unique ID `_on` where another one covers the directory
    /// `_place` on it, a path with no symbolic link: none where a walk from the
    /// root comes to that directory, and where the mount is not in this
    /// namespace.
    fn covered(&self, _on: u64, _place: &[u8]) -> Option<HeldMount> {
        None
    }
    /// [`Self::held_mount`] of a path that has no symbolic link on its way,
    /// itself one or not.
    fn held_there(&self, path: &[u8]) -> Option<HeldMount> {
        self.held_mount(path, false)
    }
    /// [`HostFs::open`], and the mount the file is on where the open finds it
    /// on its way; else [`Self::held_mount`] looks for it.
    fn open_held(
        &self,
        path: &[u8],
        flags: u32,
        new: New,
    ) -> Result<(Arc<dyn FileHandle>, Option<FoundMount>), Errno> {
        Ok((self.open_as(path, flags, new)?, None))
    }
    /// [`HostFs::open`], and the device of the mount among [`Self::mounts`]
    /// that the file is on where the open knows it.
    fn open_on_device(
        &self,
        path: &[u8],
        flags: u32,
        new: New,
    ) -> Result<(Arc<dyn FileHandle>, Option<u64>), Errno> {
        Ok((self.open_as(path, flags, new)?, None))
    }
    /// [`Self::open_on_device`], which asks `hold` between its walk and the open
    /// of what that came to: with the path it ended on, and what tells the file
    /// there now, or none. The open goes on with the flags that gives.
    fn open_holding(
        &self,
        path: &[u8],
        _flags: u32,
        new: New,
        hold: Hold<'_>,
    ) -> Result<(Arc<dyn FileHandle>, Option<u64>), Errno> {
        let flags = hold(path, &|| Err(Errno::EIO))?;
        self.open_on_device(path, flags, new)
    }
    /// `statfs`'s `f_flags` for `path`: `ST_VALID`, and `ST_RELATIME` as
    /// mountinfo shows.
    fn statfs_flags(&self, _path: &[u8]) -> u64 {
        0x1020
    }
    /// Whether any mount or superblock here is read-only, before a
    /// lookup of one is worth making.
    fn any_read_only(&self) -> bool {
        false
    }
    /// Whether the mount holding `path` (its last link followed with
    /// `follow`) is read-only: nothing is, but for mounts made so.
    fn read_only(&self, _path: &[u8], _follow: bool) -> ReadOnly {
        ReadOnly::default()
    }
    /// What keeps the mount holding `path` written to while it lasts, as a
    /// file open for writing holds Linux's (`mnt_get_write_access`), which
    /// a remount read-only refuses (`EBUSY`): `EROFS` where it is read-only.
    fn mount_writer(&self, _path: &[u8], _follow: bool) -> Result<Option<MountPin>, Errno> {
        Ok(None)
    }
    /// Whether a file or directory with no name left is still in use, as
    /// Linux's `s_remove_count` tells of a superblock.
    fn removed_in_use(&self) -> bool {
        false
    }
    /// Keeps the file at `path` (its last link followed with `follow`) in use
    /// while this lasts, once it has no name left too: `None` for one that
    /// the kernel does not keep itself.
    fn kept_file(&self, _path: &[u8], _follow: bool) -> Option<KeptFile> {
        None
    }
    /// [`Self::kept_file`] on a file system from start-up too, whose files
    /// nothing else asks to be kept.
    fn file_itself(&self, _path: &[u8], _follow: bool) -> Option<KeptFile> {
        None
    }
    /// The path of the file numbered `inode` on the in-memory file system
    /// that holds `anchor`, as a tmpfs file handle decoded on that mount
    /// reaches the file: `None` when `anchor` is on another file system, or
    /// when no name the guest reaches links the file.
    fn memory_path(&self, _anchor: &[u8], _inode: u64) -> Option<Vec<u8>> {
        None
    }
    fn read_file(&self, path: &[u8]) -> Result<Arc<[u8]>, Errno> {
        let f = self.open(path, 0, 0)?;
        if f.stat()?.mode & 0o170000 == 0o040000 {
            return Err(Errno::EISDIR);
        }
        let mut out = Vec::new();
        let mut b = [0; 4096];
        loop {
            let n = f.read(&mut b)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&b[..n])
        }
        Ok(out.into())
    }
    fn stat(&self, path: &[u8]) -> Result<Stat, Errno> {
        let s = self.metadata(path, true)?;
        if s.mode & 0o170000 == 0o040000 {
            return Err(Errno::EISDIR);
        }
        Ok(Stat {
            size: s.size,
            mode: s.mode & 0o7777,
        })
    }
}
/// What each name adds to the size of its directory on tmpfs, however long
/// it is (`BOGO_DIRENT_SIZE`).
const DIRECTORY_NAME_SIZE: u64 = 20;
enum Kind {
    File(Contents),
    Dir(BTreeMap<Vec<u8>, u64>),
    Symlink(Vec<u8>),
    /// A node without contents, of the type its mode gives: a socket file,
    /// as `bind` of an AF_UNIX socket to a path makes one, or a FIFO, as
    /// `mknod` makes one.
    Special,
    /// A regular file that holds a kernel object instead of contents, as a
    /// BPF file system's file holds the map pinned there (its `i_private`):
    /// the object goes with the node's last link (`bpf_destroy_inode`).
    Object(Arc<dyn std::any::Any + Send + Sync>),
}
struct Node {
    kind: Kind,
    mode: u32,
    /// The owner and group, root's until `chown`.
    owner: (u32, u32),
    xattrs: paludarium_host::Xattrs,
    /// tmpfs's inode flags (`FS_IOC_GETFLAGS`): `FS_IMMUTABLE_FL`,
    /// `FS_APPEND_FL`, `FS_NODUMP_FL` and `FS_NOATIME_FL`.
    attributes: u32,
    links: u64,
    /// The directory that a removed one was in, by its number, which it keeps
    /// as its dentry keeps its parent's on Linux.
    above: Option<(u64, Arc<Mutex<Node>>)>,
    /// Linux's `I_LINKABLE`: a file `O_TMPFILE` made without `O_EXCL`,
    /// until it is given a name.
    linkable: bool,
    locks: BTreeMap<u64, u32>,
    mtime_ns: i128,
    clock: Arc<dyn Fn() -> Result<u64, Errno> + Send + Sync>,
    /// The inode and the page of a long symbolic link it takes of its
    /// file system's [`Usage`], until it goes (`shmem_free_inode`).
    charge: Charge,
}
/// `SHORT_SYMLINK_LEN`: a symbolic link whose target and NUL are no longer
/// is kept in its inode, a longer one in a page.
const SHORT_SYMLINK_LEN: usize = 128;
/// What keeps a file or directory of a [`MemFs`] in use where no handle does
/// ([`FileSystem::kept_file`]).
#[derive(Clone)]
pub struct KeptFile {
    node: Arc<Mutex<Node>>,
}
impl KeptFile {
    /// How many names it has now, none once it is removed.
    #[must_use]
    pub fn links(&self) -> u64 {
        lock(&self.node).links
    }
}
/// An inode's part of its file system's [`Usage`], given back when it goes.
struct Charge {
    usage: Arc<Usage>,
    pages: u64,
}
impl Charge {
    /// An inode, with `pages` more for a long symbolic link (one whose
    /// target and NUL go past `SHORT_SYMLINK_LEN`, 128): `ENOSPC` past the
    /// inodes or the size, with nothing taken.
    fn take(usage: &Arc<Usage>, pages: u64) -> Result<Self, Errno> {
        usage.take_inode()?;
        if let Err(e) = usage.take_pages(pages) {
            usage.free_inode();
            return Err(e);
        }
        usage.files.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            usage: Arc::clone(usage),
            pages,
        })
    }
    /// The root's inode, which a new file system, without limits yet, has.
    fn root(usage: &Arc<Usage>) -> Self {
        usage.add_inode();
        usage.files.fetch_add(1, Ordering::SeqCst);
        Self {
            usage: Arc::clone(usage),
            pages: 0,
        }
    }
    /// The pages `kind` takes of its own, besides a file's contents.
    fn pages_of(kind: &Kind) -> u64 {
        match kind {
            Kind::Symlink(target) if target.len() + 1 > SHORT_SYMLINK_LEN => 1,
            _ => 0,
        }
    }
}
impl Drop for Charge {
    fn drop(&mut self) {
        self.usage.files.fetch_sub(1, Ordering::SeqCst);
        self.usage.free_inode();
        self.usage.free_pages(self.pages);
    }
}
impl Node {
    /// What an open with `flags` does once it has found the node, by its path
    /// or by a descriptor of it: refuses one of its type, and empties a file
    /// (`O_TRUNC`).
    fn opened(&mut self, flags: u32) -> Result<(), Errno> {
        const O_PATH: u32 = 0o10000000;
        // `do_open` asks for a directory before anything of the file's type.
        if flags & 65536 != 0 && !matches!(self.kind, Kind::Dir(_)) {
            return Err(Errno::ENOTDIR);
        }
        if matches!(self.kind, Kind::Symlink(_)) && flags & O_PATH == 0 {
            return Err(Errno(40));
        }
        // A socket file opens no file, as Linux's `no_open` (ENXIO); the
        // kernel opens a FIFO as a pipe before it comes here. With O_PATH
        // either opens, as only a path.
        if matches!(self.kind, Kind::Special) && flags & O_PATH == 0 {
            return Err(Errno(6));
        }
        // An object's file opens as its file system's operations say: a
        // BPF file system's map without BTF to show, and every other object
        // there, has `bpffs_obj_fops`, whose `open` is EIO.
        if matches!(self.kind, Kind::Object(_)) && flags & O_PATH == 0 {
            return Err(Errno::EIO);
        }
        // To write it, to cut it (`O_TRUNC`) or to create it (`O_CREAT`).
        if matches!(self.kind, Kind::Dir(_)) && flags & (3 | 512 | 64) != 0 {
            return Err(Errno::EISDIR);
        }
        if flags & 512 != 0 && matches!(self.kind, Kind::File(_)) {
            let modified = (self.clock)()?;
            if let Kind::File(contents) = &mut self.kind {
                contents.set_len(0);
            }
            self.mtime_ns = i128::from(modified);
        }
        Ok(())
    }
    /// A file's large folio past its end split, what that frees
    /// ([`Contents::split_end`]).
    fn split_end(&mut self) -> u64 {
        match &mut self.kind {
            Kind::File(contents) => contents.split_end(),
            _ => 0,
        }
    }
    fn stat(&self, id: u64) -> FileStat {
        let bpf = self.charge.usage.bpf.load(Ordering::Relaxed);
        FileStat {
            inode: id,
            size: match &self.kind {
                Kind::File(contents) => contents.len(),
                Kind::Symlink(_) | Kind::Dir(_) if bpf => 0,
                Kind::Symlink(b) => b.len() as u64,
                // As if it had `.` and `..`, each name taking the same.
                Kind::Dir(names) => (names.len() as u64 + 2) * DIRECTORY_NAME_SIZE,
                Kind::Special | Kind::Object(_) => 0,
            },
            blocks: match &self.kind {
                Kind::File(contents) => Some(contents.blocks()),
                // On tmpfs, a page where the target is too long for the inode.
                Kind::Symlink(target) if !bpf && target.len() + 1 > SHORT_SYMLINK_LEN => Some(8),
                // A directory's names take none, whatever its size says.
                Kind::Symlink(_) | Kind::Dir(_) | Kind::Special | Kind::Object(_) => Some(0),
            },
            mode: self.mode,
            uid: self.owner.0,
            gid: self.owner.1,
            links: self.links,
            mtime_ns: self.mtime_ns,
            rdev: 0,
            attributes: self.attributes,
        }
    }
    /// Runs `f` on the flags of a regular file or a directory, the inodes
    /// whose operations have tmpfs's `fileattr_get` and `fileattr_set`.
    fn with_attributes(&mut self, f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        // Nor does a file of a BPF file system.
        if self.charge.usage.bpf.load(Ordering::Relaxed) {
            return Err(Errno::EOPNOTSUPP);
        }
        match self.kind {
            Kind::File(_) | Kind::Dir(_) => {
                f(&mut self.attributes);
                Ok(())
            }
            Kind::Symlink(_) | Kind::Special | Kind::Object(_) => Err(Errno::EOPNOTSUPP),
        }
    }
}
/// `chmod`: the file type stays, the permission bits are replaced.
fn set_node_mode(node: &mut Node, mode: u32) {
    node.mode = (node.mode & 0o170000) | (mode & 0o7777);
}
/// `chown`: `None` keeps the owner or the group as it is.
fn set_node_owner(node: &mut Node, uid: Option<u32>, gid: Option<u32>) {
    node.owner = (uid.unwrap_or(node.owner.0), gid.unwrap_or(node.owner.1));
}
/// `utimensat`: only the modification time is kept; the access time is not.
fn set_node_mtime(node: &mut Node, mtime: Option<i128>) {
    if let Some(mtime) = mtime {
        node.mtime_ns = mtime;
    }
}
struct Tree {
    nodes: BTreeMap<u64, Arc<Mutex<Node>>>,
    /// The directories removed while something held them, which a path finds
    /// by their number ([`removed_path`]) until nothing does.
    removed: BTreeMap<u64, Weak<Mutex<Node>>>,
    /// The pages and inodes the files take, also those of one unlinked but
    /// still open.
    usage: Arc<Usage>,
    /// A BPF file system's: a name with a dot is kept for itself, so one
    /// not there is `EPERM`, and no file is made by its name
    /// ([`MemFs::mark_bpf`]).
    bpf: bool,
    next: u64,
    owner: u64,
    clock: Arc<dyn Fn() -> Result<u64, Errno> + Send + Sync>,
    /// Its files are shmem's (a tmpfs a guest mounted, `/dev/shm`), not
    /// the files a guest has on disk, which the start-up tree stands for.
    shmem: bool,
}
/// The path by which the file system that had the removed directory `inode` finds
/// it. No path a program gives holds its first name.
pub(crate) fn removed_path(inode: u64) -> Vec<u8> {
    [b"/\0", inode.to_string().as_bytes()].concat()
}
/// The number that [`removed_path`] has, and what is left of `path` after it.
fn removed_in(path: &[u8]) -> Option<(u64, &[u8])> {
    let name = path.strip_prefix(b"/\0")?;
    let end = (name.iter().position(|&b| b == b'/')).unwrap_or(name.len());
    let id = std::str::from_utf8(&name[..end]).ok()?.parse().ok()?;
    Some((id, &name[end..]))
}
/// What a walk's last name may be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    /// A file that is there.
    There,
    /// One that need not be there.
    Missing,
    /// The same, to an open that makes it: a name with slashes after it, in
    /// the path or in a last link's text, is `EISDIR` to it, whatever is
    /// there, once the directory it is in is found.
    Made,
}
impl Last {
    fn of(missing: bool) -> Self {
        if missing { Self::Missing } else { Self::There }
    }
    /// The last name of an open with these flags.
    fn opened(flags: u32) -> Self {
        const O_CREAT: u32 = 0o100;
        if flags & O_CREAT != 0 {
            Self::Made
        } else {
            Self::There
        }
    }
}
/// `new` for a file of type `kind`, of which it gives only the other bits.
fn of_type(kind: u32, new: New) -> New {
    New {
        mode: kind | new.mode & 0o7777,
        ..new
    }
}
impl Tree {
    /// The 4 KiB blocks the files and symbolic links hold, as `statfs`
    /// reports them used: every file's pages, also those of a file unlinked
    /// but still open, as tmpfs frees them only with the file, and a page
    /// for each long symbolic link (a short one is kept in its inode).
    fn used_blocks(&self) -> u64 {
        self.usage.pages()
    }
    fn require_trailing_directory(&self, path: &[u8]) -> Result<(), Errno> {
        if path.last() == Some(&b'/') {
            let end = path.iter().rposition(|b| *b != b'/').map_or(1, |i| i + 1);
            let id = self.resolve(&path[..end], false)?;
            if !matches!(lock(&*self.node(id)?).kind, Kind::Dir(_)) {
                return Err(Errno::ENOTDIR);
            }
        }
        Ok(())
    }
    /// The first path, breadth first and in name order, that links node
    /// `id` and that `reached` takes; the root's is `/`.
    fn path_of(&self, id: u64, reached: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let mut queue = VecDeque::from([(1, b"/".to_vec())]);
        while let Some((at, path)) = queue.pop_front() {
            if at == id && reached(&path) {
                return Some(path);
            }
            let node = self.node(at).ok()?;
            if let Kind::Dir(children) = &lock(&node).kind {
                for (name, &child) in children {
                    let mut next = path.clone();
                    if next.last() != Some(&b'/') {
                        next.push(b'/');
                    }
                    next.extend_from_slice(name);
                    queue.push_back((child, next));
                }
            }
        }
        None
    }
    fn node(&self, id: u64) -> Result<Arc<Mutex<Node>>, Errno> {
        let removed = || self.removed.get(&id).and_then(Weak::upgrade);
        let node = self.nodes.get(&id).cloned().or_else(removed);
        node.ok_or(Errno::ENOENT)
    }
    /// The directory `id`, which was in `above`, has no name any more: what still
    /// holds it finds it, and what it was in.
    fn directory_removed(&mut self, id: u64, above: u64) {
        let Some(node) = self.nodes.remove(&id) else {
            return;
        };
        if let Ok(parent) = self.node(above) {
            lock(&node).above = Some((above, parent));
        }
        let kept = Arc::downgrade(&node);
        drop(node);
        self.removed.retain(|_, held| held.strong_count() > 0);
        if kept.strong_count() > 0 {
            self.removed.insert(id, kept);
        }
    }
    /// A new inode of `kind`, `ENOSPC` when the file system has no inode
    /// or (for a long symbolic link) page left (`shmem_get_inode`).
    /// A node of `kind`, whose type is in the mode of `new`, in no directory yet.
    fn allocate(&mut self, kind: Kind, new: New) -> Result<u64, Errno> {
        let mtime_ns = i128::from((self.clock)()?);
        let charge = Charge::take(&self.usage, Charge::pages_of(&kind))?;
        let links = if matches!(kind, Kind::Dir(_)) { 2 } else { 1 };
        let id = self.next;
        self.next += 1;
        let node = Arc::new_cyclic(|me| {
            let mut kind = kind;
            if let Kind::File(contents) = &mut kind {
                contents.set_node(me.clone() as Weak<dyn contents::Shrink>);
            }
            Mutex::new(Node {
                kind,
                mode: new.mode,
                owner: (new.uid, new.gid),
                xattrs: Default::default(),
                attributes: 0,
                links,
                above: None,
                linkable: false,
                locks: BTreeMap::new(),
                mtime_ns,
                clock: self.clock.clone(),
                charge,
            })
        });
        self.nodes.insert(id, node);
        Ok(id)
    }
    fn resolve(&self, path: &[u8], follow: bool) -> Result<u64, Errno> {
        self.resolve_to_make(path, follow, false)
    }
    /// [`Self::resolve`], for an open that may `make` the file
    /// ([`Last::Made`]).
    fn resolve_to_make(&self, path: &[u8], follow: bool, make: bool) -> Result<u64, Errno> {
        validate(path)?;
        if path[0] != b'/' {
            return Err(Errno::ENOENT);
        }
        let (start, path) = match removed_in(path) {
            Some((id, rest)) if self.removed.contains_key(&id) => (id, rest),
            Some(_) => return Err(Errno::ENOENT),
            None => (1, path),
        };
        let mut queue = Pending::new(path);
        let mut stack = Vec::with_capacity(16);
        stack.push(start);
        let mut links = 0;
        // Whether the path, or a last link's text, ends in slashes, however
        // many: they ask for a directory.
        let mut slashed = path.last() == Some(&b'/');
        while let Some(p) = queue.pop_front() {
            let current = *stack.last().ok_or(Errno::EIO)?;
            let parent = self.node(current)?;
            let n = lock(&parent);
            let Kind::Dir(children) = &n.kind else {
                return Err(Errno::ENOTDIR);
            };
            if *p == *b"." {
                continue;
            }
            if *p == *b".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            if make && slashed && queue.is_empty() {
                return Err(Errno::EISDIR);
            }
            validate_name(&p)?;
            let Some(&id) = children.get(&*p) else {
                // `bpf_lookup`: in a directory with any mode bits.
                if self.bpf && n.mode & 0o7777 != 0 && p.contains(&b'.') {
                    return Err(Errno::EPERM);
                }
                return Err(Errno::ENOENT);
            };
            drop(n);
            let arc = self.node(id)?;
            let child = lock(&arc);
            if let Kind::Symlink(target) = &child.kind
                && (follow || !queue.is_empty() || path.last() == Some(&b'/'))
            {
                links += 1;
                if links > 40 {
                    return Err(Errno(40));
                }
                if target.is_empty() {
                    return Err(Errno::ENOENT);
                }
                if target[0] == b'/' {
                    stack.truncate(1)
                }
                slashed |= queue.is_empty() && target.last() == Some(&b'/');
                for part in target.split(|b| *b == b'/').filter(|p| !p.is_empty()).rev() {
                    queue.push_front(part.to_vec())
                }
                continue;
            }
            stack.push(id);
        }
        let id = *stack.last().ok_or(Errno::EIO)?;
        if slashed && !matches!(lock(&*self.node(id)?).kind, Kind::Dir(_)) {
            return Err(Errno::ENOTDIR);
        }
        Ok(id)
    }
    fn parent(&self, path: &[u8]) -> Result<(u64, Vec<u8>), Errno> {
        validate(path)?;
        // However many slashes there are after the name.
        let end = path.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1);
        let trimmed = &path[..end];
        let pos = trimmed
            .iter()
            .rposition(|b| *b == b'/')
            .ok_or(Errno::ENOENT)?;
        let name = trimmed[pos + 1..].to_vec();
        if name.is_empty() || name == b"." || name == b".." {
            return Err(Errno::EINVAL);
        }
        let parent = self.resolve(if pos == 0 { b"/" } else { &trimmed[..pos] }, true)?;
        let node = self.node(parent)?;
        let node = lock(&node);
        if !matches!(node.kind, Kind::Dir(_)) {
            return Err(Errno::ENOTDIR);
        }
        // `IS_DEADDIR`: nothing is made in a removed one.
        if node.links == 0 {
            return Err(Errno::ENOENT);
        }
        drop(node);
        Ok((parent, name))
    }
    /// Makes a file of `kind` at `path`, with the type and the rest of `new`:
    /// its directory is modified then (`shmem_mknod`).
    fn insert(&mut self, path: &[u8], kind: Kind, new: New) -> Result<u64, Errno> {
        self.insert_modifying(path, kind, new, true)
    }
    /// [`Self::insert`] for what is there from the start: no directory is
    /// modified.
    fn insert_first(&mut self, path: &[u8], kind: Kind, new: New) -> Result<u64, Errno> {
        self.insert_modifying(path, kind, new, false)
    }
    fn insert_modifying(
        &mut self,
        path: &[u8],
        kind: Kind,
        new: New,
        modifies: bool,
    ) -> Result<u64, Errno> {
        let (p, name) = self.parent(path)?;
        let arc = self.node(p)?;
        let mut n = lock(&arc);
        // inode_init_owner: in a set-group-ID directory a new file takes the
        // directory's group, and a new directory the bit as well.
        let group = (n.mode & 0o2000 != 0).then_some(n.owner.1);
        // tmpfs's `SHMEM_FL_INHERITED`: FS_NODUMP_FL and FS_NOATIME_FL.
        let inherited = n.attributes & (0x40 | 0x80);
        let Kind::Dir(children) = &mut n.kind else {
            return Err(Errno::ENOTDIR);
        };
        if children.contains_key(&name) {
            return Err(Errno::EEXIST);
        }
        // `bpf_dir_iops` have no `create` (EOPNOTSUPP on master, 48bcdb86d9ff)
        // and no `mknod`, as is found once the name is known not to be there.
        if self.bpf {
            match kind {
                Kind::File(_) => return Err(Errno::EOPNOTSUPP),
                Kind::Special => return Err(Errno::EPERM),
                _ => {}
            }
        }
        let directory = matches!(kind, Kind::Dir(_));
        // Only a directory is made by a name with a slash after it.
        if !directory && path.last() == Some(&b'/') {
            return Err(Errno::ENOENT);
        }
        let new = match directory {
            true => new,
            false => New {
                mode: new.settled(group),
                ..new
            },
        };
        let id = self.allocate(kind, new)?;
        if inherited != 0 {
            lock(&*self.node(id)?).attributes = inherited;
        }
        if let Some(group) = group {
            let node = self.node(id)?;
            let mut child = lock(&node);
            child.owner.1 = group;
            if directory {
                child.mode |= 0o2000;
            }
        }
        children.insert(name, id);
        if directory {
            n.links += 1;
        }
        if modifies {
            n.mtime_ns = lock(&*self.node(id)?).mtime_ns;
        }
        Ok(id)
    }
}
pub struct MemFs {
    tree: Arc<Mutex<Tree>>,
}
impl Default for MemFs {
    fn default() -> Self {
        Self::with_clock(Arc::new(|| Ok(0)))
    }
}
impl MemFs {
    /// Another handle on the same files, as a superblock keeps of its tree.
    #[must_use]
    pub fn shared(&self) -> Self {
        Self {
            tree: Arc::clone(&self.tree),
        }
    }
    /// Makes a regular file at `path`, as `new` says, that holds `object`,
    /// as `vfs_mkobj` makes a BPF file system's file of what is pinned
    /// there: `EEXIST` when something is there, `ENOENT` or `ENOTDIR` when
    /// its directory is not.
    pub fn make_object(
        &self,
        path: &[u8],
        new: New,
        object: Arc<dyn std::any::Any + Send + Sync>,
    ) -> Result<FileStat, Errno> {
        let mut t = lock(&self.tree);
        let id = t.insert(path, Kind::Object(object), of_type(0o100000, new))?;
        Ok(lock(&*t.node(id)?).stat(id))
    }
    /// Makes this a BPF file system. A missing name with a dot is `EPERM`
    /// wherever a walk looks it up, as `bpf_lookup` keeps such names in its
    /// directories for itself; one there is found as any other. No regular
    /// file, FIFO or socket is made there. The size of
    /// its directories and links is 0, and the links take no blocks, as only
    /// tmpfs counts names, targets and the pages of long ones.
    pub fn mark_bpf(&self) {
        let mut tree = lock(&self.tree);
        tree.bpf = true;
        tree.usage.bpf.store(true, Ordering::Relaxed);
    }
    /// The object the file at `path` holds ([`Self::make_object`]), its
    /// last component followed if `follow`; `None` for another file.
    pub fn object(
        &self,
        path: &[u8],
        follow: bool,
    ) -> Result<Option<Arc<dyn std::any::Any + Send + Sync>>, Errno> {
        let t = lock(&self.tree);
        let id = t.resolve(path, follow)?;
        let node = t.node(id)?;
        let n = lock(&node);
        Ok(match &n.kind {
            Kind::Object(object) => Some(Arc::clone(object)),
            _ => None,
        })
    }
    /// Typed realtime clock used for created and modified files. The default
    /// preserves deterministic epoch metadata for existing standalone callers.
    pub fn with_clock(clock: Arc<dyn Fn() -> Result<u64, Errno> + Send + Sync>) -> Self {
        let usage = Arc::<Usage>::default();
        let charge = Charge::root(&usage);
        let root = Node {
            charge,
            kind: Kind::Dir(BTreeMap::new()),
            mode: 0o040755,
            owner: (0, 0),
            xattrs: Default::default(),
            attributes: 0,
            links: 2,
            above: None,
            linkable: false,
            locks: BTreeMap::new(),
            mtime_ns: 0,
            clock: clock.clone(),
        };
        Self {
            tree: Arc::new(Mutex::new(Tree {
                nodes: BTreeMap::from([(1, Arc::new(Mutex::new(root)))]),
                removed: BTreeMap::new(),
                usage,
                bpf: false,
                next: 2,
                owner: 1,
                clock,
                shmem: false,
            })),
        }
    }
}
impl MemFs {
    /// Makes its files shmem's, as those of a tmpfs mount are
    /// ([`paludarium_host::FileHandle::shmem_pages`]).
    pub fn mark_shmem(&self) {
        lock(&self.tree).shmem = true;
    }
    /// Charges the pages its files take from now on against overcommit
    /// as well as its size ([`Account`]), as shmem's files are
    /// (`shmem_acct_blocks`); the first account set stays.
    pub fn set_account(&self, account: Arc<dyn Account>) {
        lock(&self.tree).usage.set_account(account);
    }
    /// Numbers the files made from now on from `first` on (their inodes),
    /// past the ones a file system it stands beside has, as `/dev`'s names
    /// that root adds are numbered past the kernel's own.
    pub fn number_from(&self, first: u64) {
        let mut tree = lock(&self.tree);
        tree.next = tree.next.max(first);
    }
    /// Numbers what is below the directory `at`, and the files made from now
    /// on, `by` higher: those another file system shows among its own, which
    /// may have files of the same numbers.
    pub(crate) fn renumber_below(&self, at: &[u8], by: u64) {
        let mut tree = lock(&self.tree);
        let mut moved = BTreeMap::new();
        let mut queue: Vec<u64> = tree.resolve(at, false).into_iter().collect();
        while let Some(id) = queue.pop() {
            let Some(node) = tree.nodes.get(&id) else {
                continue;
            };
            if let Kind::Dir(children) = &lock(node).kind {
                for &child in children.values().filter(|&&child| child < by) {
                    if moved.insert(child, child + by).is_none() {
                        queue.push(child);
                    }
                }
            }
        }
        if moved.is_empty() {
            return;
        }
        for (&from, &to) in &moved {
            if let Some(node) = tree.nodes.remove(&from) {
                tree.nodes.insert(to, node);
            }
        }
        for node in tree.nodes.values() {
            if let Kind::Dir(children) = &mut lock(node).kind {
                for child in children.values_mut() {
                    *child = *moved.get(child).unwrap_or(child);
                }
            }
        }
        if tree.next < by {
            tree.next += by;
        }
    }
    /// Counts `n` inodes more as taken for good: those of files of its file
    /// system that something else makes, as the kernel's nodes in `/dev`.
    pub fn hold_inodes(&self, n: u64) {
        lock(&self.tree).usage.add_inodes(n);
    }
    /// Holds its files to `pages` and `inodes`, 0 for no limit, which
    /// `statfs` then gives as 0, with the huge pages the mount options
    /// `shown` ask for.
    pub fn limit(&self, pages: u64, inodes: u64, shown: &str) {
        let usage = self.usage();
        usage.set_limits(pages, inodes);
        usage.set_huge(contents::Huge::shown_in(shown));
        usage
            .limited
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    /// The pages and inodes its files take.
    #[must_use]
    pub fn used(&self) -> (u64, u64) {
        let usage = self.usage();
        (usage.pages(), usage.inodes())
    }
    /// What its files take, against the limits a mount sets.
    pub(crate) fn usage(&self) -> Arc<Usage> {
        Arc::clone(&lock(&self.tree).usage)
    }
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add_file(&mut self, file: GuestFile) -> Result<(), Errno> {
        let path = normalize_path(&file.path)?;
        if path == b"/" {
            return Err(Errno::EISDIR);
        }
        let mut t = lock(&self.tree);
        let mut prefix = Vec::new();
        let parts: Vec<_> = path
            .split(|b| *b == b'/')
            .filter(|p| !p.is_empty())
            .collect();
        for p in &parts[..parts.len() - 1] {
            prefix.push(b'/');
            prefix.extend_from_slice(p);
            if t.resolve(&prefix, true) == Err(Errno::ENOENT) {
                t.insert_first(&prefix, Kind::Dir(BTreeMap::new()), 0o040755.into())?;
            }
        }
        let contents = Contents::with_bytes(&t.usage, &file.content);
        let id = t.insert_first(
            &path,
            Kind::File(contents),
            of_type(0o100000, file.mode.into()),
        )?;
        lock(&*t.node(id)?).mtime_ns = 0;
        Ok(())
    }
}
#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod entries_tests;
#[cfg(test)]
mod files_tests;
#[cfg(test)]
mod wasm_tests;

mod entries;
pub use entries::{EntryKind, GuestEntry, MAX_ENTRIES, MAX_ENTRY_BYTES};

mod mount;
pub use mount::MountedFs;

mod namespace;
pub use namespace::{
    Along, CommonFlags, Departure, EndHook, Escape, FIRST_NAMESPACE_ID, FoundMount, GeneratedAt,
    GeneratedBacking, GeneratedSource, GeneratedSuper, HeldMount, InUse, Kept, Leaving, Level,
    MemoryAt, MountChange, MountHook, MountPin, MountTable, NamespacedFs, NewTmpfs, Place,
    Propagation, Reach, ReleaseHook, ST_OF_SUPERBLOCK, Settings, Show, Showing, Shown, Staying,
    SuperHeld, SuperblockHook, Target, UNIQUE_OFFSET, WeakGeneratedSuper, keeping_expiry,
    keeping_writer, mount_flags, next_namespace_id,
};

mod open_file;
use open_file::MemFile;
mod operations;
mod pending;
mod route;
use pending::Pending;
pub use route::{OfFiles, Route, Walks};
mod spellings;
