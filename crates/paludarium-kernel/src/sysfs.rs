//! The machine's sysfs, mounted on `/sys` from start-up as systemd mounts
//! it: of Linux's files, it has the switches of the auxiliary clocks,
//! `/sys/kernel/time/aux_clocks/<n>/aux_clock_enable` for `n` from 0 to 7
//! ([`crate::aux_clocks`]), and which CPUs there are
//! (`/sys/devices/system/cpu`, [`cpu`]), and the directories on the way to
//! them. Any other name is not there (`ENOENT`); the other files are being
//! implemented.
//!
//! Its directories are root's, of mode 0755 but for the root's 0555, and
//! its files root's of size 4096: 0644 for one that takes writes and 0444
//! for the rest, which even root cannot open to write (`EACCES`). A clock's
//! switch reads `0\n` or `1\n`; a write needs `CAP_SYS_TIME` (`EPERM`), then
//! takes a boolean as `kstrtobool` reads it (`EINVAL`), and turns the clock
//! on or off, all of it taken whatever it held. No name can be made, removed
//! or renamed there (`EPERM`, and `EOPNOTSUPP` for a new regular file or
//! directory, as on master, 48bcdb86d9ff), but `chmod`, `chown` and
//! `utimensat` change any of them until the machine ends.
//!
//! It is mounted on `/sys` from start-up, and `mount -t sysfs` mounts it
//! again: one superblock for each network namespace ([`Super`]), which all
//! show the same files here, having none of a network namespace's own.

mod cpu;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use paludarium_host::{DirectoryEntry, FileHandle, FileStat, FsStats, HostFs, New};
use paludarium_types::Errno;
use paludarium_vfs::{GeneratedSuper, WeakGeneratedSuper};

use crate::aux_clocks::AuxClocks;
use crate::namespaces::Namespace;

/// Its type's name, as `mount` takes it and mountinfo shows it.
pub(crate) const KIND: &str = "sysfs";
/// sysfs's magic number (`SYSFS_MAGIC`), as `statfs` gives it.
pub(crate) const SYSFS_MAGIC: u64 = 0x6265_6572;
/// The size a sysfs attribute's `stat` gives: a page.
const ATTRIBUTE_SIZE: u64 = 4096;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const EBUSY: Errno = Errno(16);
const O_ACCMODE: u32 = 3;

/// The directory of the auxiliary clocks.
const AUX_CLOCKS: &[u8] = b"/kernel/time/aux_clocks";

/// A name in sysfs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    Root,
    Kernel,
    Time,
    AuxClocks,
    /// Clock `n`'s directory.
    Clock(usize),
    /// Clock `n`'s switch.
    Enable(usize),
    Devices,
    System,
    /// The CPUs' directory.
    Cpus,
    CpusFile(cpu::File),
    /// CPU `n`'s directory.
    Cpu(usize),
    /// CPU `n`'s switch, which the first has none of.
    CpuOnline(usize),
    CpuCapacity(usize),
}

impl Node {
    /// The name at `path`, from sysfs's root, on a machine of `cpus` CPUs.
    fn at(path: &[u8], cpus: usize) -> Option<Self> {
        let path = path
            .strip_suffix(b"/")
            .filter(|p| !p.is_empty())
            .unwrap_or(path);
        Some(match path {
            b"/" | b"" => Self::Root,
            b"/kernel" => Self::Kernel,
            b"/kernel/time" => Self::Time,
            b"/devices" => Self::Devices,
            b"/devices/system" => Self::System,
            _ if path == AUX_CLOCKS => Self::AuxClocks,
            _ if path == cpu::PATH => Self::Cpus,
            _ => {
                if let Some(rest) = path.strip_prefix(cpu::PATH) {
                    return Self::of_cpus(rest.strip_prefix(b"/")?, cpus);
                }
                let rest = path.strip_prefix(AUX_CLOCKS)?.strip_prefix(b"/")?;
                let (&n, file) = rest.split_first()?;
                if !(b'0'..=b'7').contains(&n) {
                    return None;
                }
                let n = usize::from(n - b'0');
                match file {
                    b"" => Self::Clock(n),
                    b"/aux_clock_enable" => Self::Enable(n),
                    _ => return None,
                }
            }
        })
    }
    /// The name at `path` from the CPUs' directory.
    fn of_cpus(path: &[u8], cpus: usize) -> Option<Self> {
        if let Some(file) = cpu::File::named(path) {
            return Some(Self::CpusFile(file));
        }
        let (directory, file) = match path.iter().position(|&b| b == b'/') {
            Some(at) => (&path[..at], Some(&path[at + 1..])),
            None => (path, None),
        };
        let n = cpu::numbered(directory, cpus)?;
        match file {
            None => Some(Self::Cpu(n)),
            Some(b"online") if n != 0 => Some(Self::CpuOnline(n)),
            Some(b"cpu_capacity") => Some(Self::CpuCapacity(n)),
            Some(_) => None,
        }
    }
    /// Its inode number: the root's is 1, as kernfs's, and the others
    /// follow in the order Linux makes them.
    fn inode(self) -> u64 {
        match self {
            Self::Root => 1,
            Self::Kernel => 2,
            Self::Time => 3,
            Self::AuxClocks => 4,
            Self::Clock(n) => 5 + 2 * n as u64,
            Self::Enable(n) => 6 + 2 * n as u64,
            Self::Devices => 21,
            Self::System => 22,
            Self::Cpus => 23,
            Self::CpusFile(file) => 24 + file as u64,
            Self::Cpu(n) => 40 + 3 * n as u64,
            Self::CpuCapacity(n) => 41 + 3 * n as u64,
            Self::CpuOnline(n) => 42 + 3 * n as u64,
        }
    }
    /// The directories in it, and its files, on a machine of `cpus` CPUs.
    fn children(self, cpus: usize) -> Vec<(Vec<u8>, Self)> {
        match self {
            Self::Root => vec![
                (b"kernel".to_vec(), Self::Kernel),
                (b"devices".to_vec(), Self::Devices),
            ],
            Self::Devices => vec![(b"system".to_vec(), Self::System)],
            Self::System => vec![(b"cpu".to_vec(), Self::Cpus)],
            Self::Cpus => (0..cpus)
                .map(|n| (format!("cpu{n}").into_bytes(), Self::Cpu(n)))
                .chain(
                    cpu::FILES
                        .iter()
                        .map(|&(name, file)| (name.to_vec(), Self::CpusFile(file))),
                )
                .collect(),
            Self::Cpu(n) => {
                let mut files = vec![(b"cpu_capacity".to_vec(), Self::CpuCapacity(n))];
                if n != 0 {
                    files.push((b"online".to_vec(), Self::CpuOnline(n)));
                }
                files
            }
            Self::Kernel => vec![(b"time".to_vec(), Self::Time)],
            Self::Time => vec![(b"aux_clocks".to_vec(), Self::AuxClocks)],
            Self::AuxClocks => (0..crate::aux_clocks::COUNT)
                .map(|n| (vec![b'0' + n as u8], Self::Clock(n)))
                .collect(),
            Self::Clock(n) => vec![(b"aux_clock_enable".to_vec(), Self::Enable(n))],
            Self::Enable(_) | Self::CpusFile(_) | Self::CpuOnline(_) | Self::CpuCapacity(_) => {
                Vec::new()
            }
        }
    }
    /// The directory it is in; the root is its own.
    fn parent(self) -> Self {
        match self {
            Self::Root | Self::Kernel | Self::Devices => Self::Root,
            Self::System => Self::Devices,
            Self::Cpus => Self::System,
            Self::CpusFile(_) | Self::Cpu(_) => Self::Cpus,
            Self::CpuOnline(n) | Self::CpuCapacity(n) => Self::Cpu(n),
            Self::Time => Self::Kernel,
            Self::AuxClocks => Self::Time,
            Self::Clock(_) => Self::AuxClocks,
            Self::Enable(n) => Self::Clock(n),
        }
    }
    fn directory(self) -> bool {
        !matches!(
            self,
            Self::Enable(_) | Self::CpusFile(_) | Self::CpuOnline(_) | Self::CpuCapacity(_)
        )
    }
    /// Whether it is a file that takes writes.
    fn writable(self) -> bool {
        matches!(self, Self::Enable(_) | Self::CpuOnline(_))
    }
}

/// The raw clock the auxiliary clocks run on, in nanoseconds.
pub(crate) type Raw = Arc<dyn Fn() -> u64 + Send + Sync>;
/// How many CPUs the machine has.
pub(crate) type Count = Arc<dyn Fn() -> usize + Send + Sync>;

/// What `chmod`, `chown` and `utimensat` changed of a name.
#[derive(Clone, Copy, Debug, Default)]
struct Changed {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<i128>,
}
impl Changed {
    /// `chown`, which leaves what is `None` as it is.
    fn own(&mut self, uid: Option<u32>, gid: Option<u32>) {
        self.uid = uid.or(self.uid);
        self.gid = gid.or(self.gid);
    }
}
/// What was changed of each name, by its inode number, which every mount and
/// open file shows; and its extended attributes.
#[derive(Debug)]
struct Changes(
    Mutex<BTreeMap<u64, Changed>>,
    crate::kept_xattrs::KeptBy<u64>,
);
impl Default for Changes {
    /// kernfs's handler of `user.*` reads the names it has, but keeps none
    /// for sysfs (`kernfs_vfs_user_xattr_set`).
    fn default() -> Self {
        Self(
            Mutex::default(),
            crate::kept_xattrs::KeptBy::without(b"user."),
        )
    }
}
impl Changes {
    fn change(&self, node: Node, f: impl FnOnce(&mut Changed)) {
        let mut changes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        f(changes.entry(node.inode()).or_default());
    }
    /// `stat` with what was changed of the name.
    fn shown(&self, mut stat: FileStat) -> FileStat {
        let changes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(changed) = changes.get(&stat.inode) {
            if let Some(mode) = changed.mode {
                stat.mode = stat.mode & !0o7777 | mode & 0o7777;
            }
            stat.uid = changed.uid.unwrap_or(stat.uid);
            stat.gid = changed.gid.unwrap_or(stat.gid);
            stat.mtime_ns = changed.mtime.unwrap_or(stat.mtime_ns);
        }
        stat
    }
}

/// The superblocks there are, one for each network namespace sysfs is
/// mounted in: the first namespace's, and each other one's with that
/// namespace.
#[derive(Debug, Default)]
struct Supers {
    first: WeakGeneratedSuper,
    others: Vec<(Weak<Namespace>, WeakGeneratedSuper)>,
}

/// The machine's sysfs, its times those of when the machine started.
pub(crate) struct SysFs {
    clocks: Arc<AuxClocks>,
    started: i128,
    raw: Raw,
    cpus: Count,
    changes: Arc<Changes>,
    supers: Mutex<Supers>,
}
impl SysFs {
    /// sysfs, its files' times `started` (nanoseconds of the real-time
    /// clock), turning `clocks` on at the time `raw` gives, for a machine of
    /// `cpus` CPUs.
    pub(crate) fn new(clocks: Arc<AuxClocks>, started: i128, raw: Raw, cpus: Count) -> Arc<Self> {
        Arc::new(Self {
            clocks,
            started,
            raw,
            cpus,
            changes: Arc::default(),
            supers: Mutex::default(),
        })
    }
    /// The name at `path`, and how many CPUs there are now.
    fn at(&self, path: &[u8]) -> Option<(Node, usize)> {
        let cpus = (self.cpus)();
        Some((Node::at(path, cpus)?, cpus))
    }
    fn change(&self, path: &[u8], f: impl FnOnce(&mut Changed)) -> Result<(), Errno> {
        let (node, _) = self.at(path).ok_or(Errno::ENOENT)?;
        self.changes.change(node, f);
        Ok(())
    }
    /// The memory limit its files' extended attributes count against.
    pub(crate) fn xattrs_limit(&self) -> &crate::kept_xattrs::Limit {
        &self.changes.1.limit
    }
    /// Takes the superblock on `/sys` from start-up, the first network
    /// namespace's.
    pub(crate) fn first_super(&self, superblock: &GeneratedSuper) {
        self.supers().first = superblock.downgrade();
    }
    /// The superblock of network namespace `net`, or a new one from `make`
    /// when no mount, open file or context has it; and whether it is new.
    pub(crate) fn super_of(
        &self,
        net: &Arc<Namespace>,
        make: impl FnOnce() -> GeneratedSuper,
    ) -> (GeneratedSuper, bool) {
        let mut supers = self.supers();
        supers
            .others
            .retain(|(net, kept)| net.strong_count() != 0 && !kept.gone());
        let first = net.id() == crate::namespaces::NET_NS_INIT_ID;
        let there = if first {
            supers.first.upgrade()
        } else {
            let same = |of: &Weak<Namespace>| std::ptr::eq(of.as_ptr(), Arc::as_ptr(net));
            let found = supers.others.iter().find(|(of, _)| same(of));
            found.and_then(|(_, kept)| kept.upgrade())
        };
        if let Some(there) = there {
            return (there, false);
        }
        let new = make();
        if first {
            supers.first = new.downgrade();
        } else {
            supers.others.push((Arc::downgrade(net), new.downgrade()));
        }
        (new, true)
    }
    fn supers(&self) -> std::sync::MutexGuard<'_, Supers> {
        self.supers.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Its root, as a mount of `superblock` with the flags `flags`
    /// ([`paludarium_vfs::mount_flags`]) shows it: the one on `/sys` from
    /// start-up with `shallow` ([`paludarium_vfs::GeneratedSource::shallow`]).
    pub(crate) fn root(
        self: &Arc<Self>,
        superblock: &GeneratedSuper,
        flags: u32,
        shallow: bool,
    ) -> paludarium_vfs::GeneratedSource {
        paludarium_vfs::GeneratedSource {
            kind: KIND,
            options: "",
            device: superblock.device(),
            base: b"/sys".to_vec(),
            path: b"/".to_vec(),
            stat: node_stat(Node::Root, 1, self.started),
            flags,
            shallow,
            mount_namespace: None,
            instance: 0,
            kept: None,
            backing: Some(paludarium_vfs::GeneratedBacking(
                Arc::clone(self) as Arc<dyn paludarium_vfs::FileSystem>
            )),
        }
    }
}

/// The `stat` of `node` on a machine of `cpus` CPUs, its times `started`.
fn node_stat(node: Node, cpus: usize, started: i128) -> FileStat {
    let (mode, size, links) = if node.directory() {
        let subdirectories = node
            .children(cpus)
            .iter()
            .filter(|(_, n)| n.directory())
            .count();
        let mode = if node == Node::Root {
            0o040_555
        } else {
            0o040_755
        };
        (mode, 0, 2 + subdirectories as u64)
    } else {
        let mode = if node.writable() {
            0o100_644
        } else {
            0o100_444
        };
        (mode, ATTRIBUTE_SIZE, 1)
    };
    FileStat {
        inode: node.inode(),
        size,
        mode,
        links,
        mtime_ns: started,
        blocks: Some(0),
        ..FileStat::default()
    }
}

impl SysFs {
    /// A call that makes a name: `EEXIST` for one that is there, before
    /// `refused`, what a directory without the operation gives.
    fn made(&self, path: &[u8], refused: Errno) -> Errno {
        self.at(path).map_or(refused, |_| Errno::EEXIST)
    }
}

impl HostFs for SysFs {
    fn open_as(&self, path: &[u8], flags: u32, _: New) -> Result<Arc<dyn FileHandle>, Errno> {
        let intent = crate::permissions::OpenIntent::of(flags);
        let Some((node, cpus)) = self.at(path) else {
            // kernfs makes no file an open asks for.
            return Err(if intent.create {
                Errno::EOPNOTSUPP
            } else {
                Errno::ENOENT
            });
        };
        // What an open to create finds is there already.
        if intent.makes_only() {
            return Err(Errno::EEXIST);
        }
        if node.directory() && (intent.create || crate::files::opens_to_write(flags)) {
            return Err(Errno::EISDIR);
        }
        // Nor does it open for writing a file with nothing to write.
        if !node.directory() && !node.writable() && paludarium_host::fs::lets_write(flags) {
            return Err(Errno::EACCES);
        }
        Ok(Arc::new(Opened {
            node,
            stat: node_stat(node, cpus, self.started),
            changes: Arc::clone(&self.changes),
            cpus: Arc::clone(&self.cpus),
            clocks: Arc::clone(&self.clocks),
            raw: Arc::clone(&self.raw),
            flags,
            status: crate::files::StatusFlags::opened(flags),
            position: Mutex::new(0),
            position_lock: Mutex::new(()),
        }))
    }
    fn metadata(&self, path: &[u8], _follow: bool) -> Result<FileStat, Errno> {
        self.at(path)
            .map(|(node, cpus)| self.changes.shown(node_stat(node, cpus, self.started)))
            .ok_or(Errno::ENOENT)
    }
    fn mkdir_as(&self, path: &[u8], _: New) -> Result<(), Errno> {
        Err(self.made(path, Errno::EOPNOTSUPP))
    }
    fn unlink(&self, path: &[u8], _: bool) -> Result<(), Errno> {
        self.at(path)
            .map_or(Err(Errno::ENOENT), |_| Err(Errno::EPERM))
    }
    fn link(&self, _: &[u8], path: &[u8]) -> Result<(), Errno> {
        Err(self.made(path, Errno::EPERM))
    }
    fn symlink_as(&self, _: &[u8], path: &[u8], _: New) -> Result<(), Errno> {
        Err(self.made(path, Errno::EPERM))
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.at(path)
            .map_or(Err(Errno::ENOENT), |_| Err(Errno::EINVAL))
    }
    fn rename(&self, _: &[u8], _: &[u8]) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        let (node, cpus) = self.at(path).ok_or(Errno::ENOENT)?;
        if !node.directory() {
            return Err(Errno::ENOTDIR);
        }
        let mut entries = vec![
            DirectoryEntry {
                name: b".".to_vec(),
                inode: node.inode(),
                kind: DT_DIR,
            },
            DirectoryEntry {
                name: b"..".to_vec(),
                inode: node.parent().inode(),
                kind: DT_DIR,
            },
        ];
        entries.extend(
            node.children(cpus)
                .into_iter()
                .map(|(name, child)| DirectoryEntry {
                    name,
                    inode: child.inode(),
                    kind: if child.directory() { DT_DIR } else { DT_REG },
                }),
        );
        Ok(entries)
    }
    fn with_xattrs(
        &self,
        path: &[u8],
        _follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        let (node, _) = self.at(path).ok_or(Errno::ENOENT)?;
        self.changes.1.with(node.inode(), f);
        Ok(())
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        self.change(path, |changed| changed.mode = Some(mode))
    }
    fn set_owner(
        &self,
        path: &[u8],
        _follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        self.change(path, |changed| changed.own(uid, gid))
    }
    fn set_times(
        &self,
        path: &[u8],
        _follow: bool,
        _atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        self.change(path, |changed| changed.mtime = mtime.or(changed.mtime))
    }
    fn statfs(&self, _path: &[u8]) -> Result<FsStats, Errno> {
        Ok(FsStats {
            kind: SYSFS_MAGIC,
            block_size: 4096,
            name_max: 255,
            ..FsStats::default()
        })
    }
}
impl paludarium_vfs::FileSystem for SysFs {}

/// A name of sysfs opened.
pub(crate) struct Opened {
    node: Node,
    stat: FileStat,
    changes: Arc<Changes>,
    clocks: Arc<AuxClocks>,
    raw: Raw,
    cpus: Count,
    flags: u32,
    status: crate::files::StatusFlags,
    position: Mutex<u64>,
    position_lock: Mutex<()>,
}

impl Opened {
    fn position(&self) -> std::sync::MutexGuard<'_, u64> {
        self.position.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether it is an attribute, which is a regular file, not a directory.
    pub(crate) fn is_attribute(&self) -> bool {
        self.stat.mode & 0o170000 == 0o100000
    }
    /// What a read gives from the file's start.
    fn content(&self) -> Vec<u8> {
        match self.node {
            Node::Enable(n) => vec![b'0' + u8::from(self.clocks.on(n)), b'\n'],
            Node::CpusFile(file) => file.content((self.cpus)()),
            // Every CPU is online, and as fast as the others.
            Node::CpuOnline(_) => b"1\n".to_vec(),
            Node::CpuCapacity(_) => b"1024\n".to_vec(),
            _ => Vec::new(),
        }
    }
}

/// The boolean `kstrtobool` reads at the start of `buf`: `y`, `t` or `1`,
/// or `on`, for true, and `n`, `f` or `0`, or `off`, for false, in either
/// case; anything else is `EINVAL`.
fn boolean(buf: &[u8]) -> Result<bool, Errno> {
    match buf {
        [b'y' | b'Y' | b't' | b'T' | b'1', ..] => Ok(true),
        [b'n' | b'N' | b'f' | b'F' | b'0', ..] => Ok(false),
        [b'o' | b'O', b'n' | b'N', ..] => Ok(true),
        [b'o' | b'O', b'f' | b'F', ..] => Ok(false),
        _ => Err(Errno::EINVAL),
    }
}

/// A write of `buf` to `file`, if it is a name of sysfs, by a writer that
/// has `CAP_SYS_TIME` if `may`: for a switch of an auxiliary clock,
/// `EPERM` without it, then `EINVAL` for no boolean, else the clock turned
/// on or off and the whole write taken, a page at most. A CPU's switch asks
/// its writer nothing more than the open did, and takes "on", which it is;
/// "off" is `EBUSY`, as of a CPU Linux cannot do without, as taking one
/// offline is being implemented. An empty write takes nothing and asks
/// nothing. `None` for another file.
pub(crate) fn write(file: &dyn FileHandle, buf: &[u8], may: bool) -> Option<Result<usize, Errno>> {
    let opened = file.as_any()?.downcast_ref::<Opened>()?;
    if !paludarium_host::fs::lets_write(opened.flags) {
        return Some(Err(Errno::EBADF));
    }
    if buf.is_empty() {
        return Some(Ok(0));
    }
    let taken = buf.len().min(ATTRIBUTE_SIZE as usize);
    Some((|| {
        match opened.node {
            Node::Enable(n) => {
                if !may {
                    return Err(Errno::EPERM);
                }
                let on = boolean(&buf[..taken])?;
                opened.clocks.turn(n, on, (opened.raw)());
            }
            _ if !boolean(&buf[..taken])? => return Err(EBUSY),
            _ => {}
        }
        *opened.position() += taken as u64;
        Ok(taken)
    })())
}

/// Whether `file` is one of `/sys`.
pub(crate) fn opened(file: &dyn FileHandle) -> bool {
    file.as_any().is_some_and(|any| any.is::<Opened>())
}

impl FileHandle for Opened {
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// What the file holds now, from where the file is
    /// (`sysfs_kf_seq_show`).
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.node.directory() {
            return Err(Errno::EISDIR);
        }
        if !paludarium_host::fs::lets_read(self.flags) {
            return Err(Errno::EBADF);
        }
        let mut position = self.position();
        let read = self.read_at(*position, buf)?;
        *position += read as u64;
        Ok(read)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let content = self.content();
        let from = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(content.len());
        let count = buf.len().min(content.len() - from);
        buf[..count].copy_from_slice(&content[from..from + count]);
        Ok(count)
    }
    /// A write whose writer is not known: no capability is assumed.
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        write(self, buf, false).unwrap_or(Err(Errno::EINVAL))
    }
    /// A positioned write goes as a write, where its writer is known
    /// ([`crate::files::write_at`]); the position is not looked at.
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, Errno> {
        Err(Errno::ENODEV)
    }
    /// `generic_file_llseek`, its end the size `stat` gives.
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position();
        let base = match whence {
            0 => 0,
            1 => i128::from(*position),
            2 => i128::from(self.stat.size),
            _ => return Err(Errno::EINVAL),
        };
        let to = base + i128::from(offset);
        if to < 0 || to > i128::from(i64::MAX) {
            return Err(Errno::EINVAL);
        }
        *position = to as u64;
        Ok(*position)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.changes.shown(self.stat))
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.changes.1.with(self.node.inode(), f);
        Ok(())
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.changes
            .change(self.node, |changed| changed.mode = Some(mode));
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.changes
            .change(self.node, |changed| changed.own(uid, gid));
        Ok(())
    }
    fn set_times(&self, _atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.changes
            .change(self.node, |changed| changed.mtime = mtime.or(changed.mtime));
        Ok(())
    }
    /// Nothing is kept from it, so all of it is written; a folder has no such
    /// call.
    fn sync(&self) -> Result<(), Errno> {
        if self.node.directory() {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Ok(())
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.flags & O_ACCMODE)
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const O_CREAT: u32 = 0o100;
    use paludarium_vfs::FileSystem;

    use std::sync::atomic::{AtomicU64, Ordering};

    fn sysfs() -> (Arc<AuxClocks>, Arc<dyn FileSystem>, Arc<AtomicU64>) {
        let clocks = Arc::new(AuxClocks::default());
        let raw = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&raw);
        let fs: Arc<dyn FileSystem> = SysFs::new(
            Arc::clone(&clocks),
            0,
            Arc::new(move || read.load(Ordering::SeqCst)),
            Arc::new(|| 12),
        );
        (clocks, fs, raw)
    }

    /// The switches and the directories on the way are there, with Linux's
    /// modes and sizes.
    #[test]
    fn sysfs_has_the_switches_of_the_auxiliary_clocks() {
        let (_, fs, _) = sysfs();
        let names = |path: &[u8]| -> Vec<Vec<u8>> {
            fs.read_dir(path)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        assert_eq!(names(b"/"), [&b"."[..], b"..", b"kernel", b"devices"]);
        assert_eq!(names(b"/kernel/time"), [&b"."[..], b"..", b"aux_clocks"]);
        assert_eq!(names(b"/kernel/time/aux_clocks").len(), 10);
        assert_eq!(
            names(b"/kernel/time/aux_clocks/7"),
            [&b"."[..], b"..", b"aux_clock_enable"]
        );
        let file = fs
            .metadata(b"/kernel/time/aux_clocks/7/aux_clock_enable", true)
            .unwrap();
        assert_eq!((file.mode, file.size, file.uid), (0o100_644, 4096, 0));
        assert_eq!(
            fs.metadata(b"/kernel/time/aux_clocks/3", true)
                .unwrap()
                .mode,
            0o040_755
        );
        for missing in [&b"/class"[..], b"/kernel/time/aux_clocks/8", b"/kernel/mm"] {
            assert_eq!(fs.metadata(missing, true), Err(Errno::ENOENT));
        }
        assert_eq!(fs.mkdir(b"/x", 0o755), Err(Errno::EOPNOTSUPP));
        assert_eq!(
            fs.open(b"/x", O_CREAT | 1, 0o644).err(),
            Some(Errno::EOPNOTSUPP)
        );
        assert_eq!(fs.statfs(b"/").unwrap().kind, SYSFS_MAGIC);
    }

    /// The CPUs' directory tells which there are, and has one for each.
    #[test]
    fn sysfs_tells_which_cpus_there_are() {
        let (_, fs, _) = sysfs();
        let read = |name: &str| {
            let path = format!("/devices/system/cpu/{name}");
            let file = fs.open(path.as_bytes(), 0, 0).unwrap();
            let mut buf = [0; 64];
            let n = file.read_at(0, &mut buf).unwrap();
            String::from_utf8(buf[..n].to_vec()).unwrap()
        };
        for name in ["enabled", "online", "possible", "preferred", "present"] {
            assert_eq!(read(name), "0-11\n", "{name}");
        }
        for name in ["housekeeping", "isolated", "nohz_full", "offline"] {
            assert_eq!(read(name), "\n", "{name}");
        }
        assert_eq!(read("kernel_max"), "8191\n");
        assert_eq!(read("cpu11/online"), "1\n");
        assert_eq!(read("cpu0/cpu_capacity"), "1024\n");
        let stat = |path: &[u8]| fs.metadata(path, true).map(|s| (s.mode, s.links));
        assert_eq!(stat(b"/"), Ok((0o040_555, 4)));
        assert_eq!(stat(b"/devices/system/cpu"), Ok((0o040_755, 14)));
        assert_eq!(stat(b"/devices/system/cpu/cpu3"), Ok((0o040_755, 2)));
        assert_eq!(stat(b"/devices/system/cpu/online"), Ok((0o100_444, 1)));
        assert_eq!(stat(b"/devices/system/cpu/cpu1/online"), Ok((0o100_644, 1)));
        for missing in ["cpu12", "cpu01", "cpu+1", "cpu", "cpu0/online", "online/x"] {
            let path = format!("/devices/system/cpu/{missing}");
            assert_eq!(stat(path.as_bytes()), Err(Errno::ENOENT), "{missing}");
        }
        // Every name has an inode of its own.
        let mut inodes = std::collections::BTreeSet::new();
        let mut names = 0;
        for directory in [&b"/devices/system/cpu"[..], b"/devices/system/cpu/cpu11"] {
            for entry in fs.read_dir(directory).unwrap().into_iter().skip(2) {
                names += 1;
                inodes.insert(entry.inode);
            }
        }
        assert_eq!((names, inodes.len()), (24, 24));
    }

    /// A list opens to read alone; a CPU's switch takes "on", and no "off"
    /// yet.
    #[test]
    fn a_cpus_switch_takes_what_it_holds() {
        let (_, fs, _) = sysfs();
        let list = b"/devices/system/cpu/online";
        assert_eq!(fs.open(list, 1, 0).err(), Some(Errno::EACCES));
        assert_eq!(fs.open(list, 2, 0).err(), Some(Errno::EACCES));
        let file = fs.open(b"/devices/system/cpu/cpu1/online", 1, 0).unwrap();
        for (written, result) in [
            (&b"1"[..], Ok(1)),
            (b"y\n", Ok(2)),
            (b"", Ok(0)),
            (b"2", Err(Errno::EINVAL)),
            (b"x", Err(Errno::EINVAL)),
            (b"0", Err(EBUSY)),
        ] {
            assert_eq!(write(&*file, written, false), Some(result), "{written:?}");
        }
    }

    /// A switch reads the clock's state; a write needs `CAP_SYS_TIME`, then
    /// a boolean, and turns the clock on or off.
    #[test]
    fn a_switch_turns_its_clock_on_and_off() {
        let (clocks, fs, raw) = sysfs();
        let path = b"/kernel/time/aux_clocks/2/aux_clock_enable";
        let file = fs.open(path, 2, 0).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(file.read_at(0, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"0\n");
        assert_eq!(write(&*file, b"1\n", false), Some(Err(Errno::EPERM)));
        assert_eq!(write(&*file, b"x", true), Some(Err(Errno::EINVAL)));
        assert_eq!(write(&*file, b"", false), Some(Ok(0)));
        assert!(!clocks.on(2));
        raw.store(5, Ordering::SeqCst);
        assert_eq!(write(&*file, b"on\n", true), Some(Ok(3)));
        assert!(clocks.on(2));
        assert_eq!(file.read_at(0, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"1\n");
        assert_eq!(clocks.now(2, 7), Ok(2));
        // Its state again changes nothing.
        assert_eq!(write(&*file, b"Y", true), Some(Ok(1)));
        assert_eq!(clocks.now(2, 10), Ok(5));
        assert_eq!(write(&*file, b"off", true), Some(Ok(3)));
        assert!(!clocks.on(2));
        let read_only = fs.open(path, 0, 0).unwrap();
        assert_eq!(write(&*read_only, b"1", true), Some(Err(Errno::EBADF)));
    }
}
