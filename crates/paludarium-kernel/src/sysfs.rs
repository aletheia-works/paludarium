//! The machine's sysfs, mounted on `/sys` from start-up as systemd mounts
//! it: of Linux's files, it has only the switches of the auxiliary clocks,
//! `/sys/kernel/time/aux_clocks/<n>/aux_clock_enable` for `n` from 0 to 7
//! ([`crate::aux_clocks`]), and the directories on the way to them. Any
//! other name is not there (`ENOENT`); the other files are being
//! implemented.
//!
//! Its directories are root's, of mode 0755, and the switches root's
//! files of mode 0644 and size 4096, as `__ATTR_RW` makes them. A switch
//! reads `0\n` or `1\n`; a write needs `CAP_SYS_TIME` (`EPERM`), then takes
//! a boolean as `kstrtobool` reads it (`EINVAL`), and turns the clock on or
//! off, all of it taken whatever it held. No name can be made, removed or
//! renamed there (`EPERM`, `EACCES` for a file an open would make).

use std::sync::{Arc, Mutex, PoisonError};

use paludarium_host::{DirectoryEntry, FileHandle, FileStat, FsStats, HostFs};
use paludarium_types::Errno;

use crate::aux_clocks::AuxClocks;

/// sysfs's magic number (`SYSFS_MAGIC`), as `statfs` gives it.
const SYSFS_MAGIC: u64 = 0x6265_6572;
/// The size a sysfs attribute's `stat` gives: a page.
const ATTRIBUTE_SIZE: u64 = 4096;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const O_ACCMODE: u32 = 3;
const O_CREAT: u32 = 0o100;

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
}

impl Node {
    /// The name at `path`, from sysfs's root.
    fn at(path: &[u8]) -> Option<Self> {
        let path = path
            .strip_suffix(b"/")
            .filter(|p| !p.is_empty())
            .unwrap_or(path);
        Some(match path {
            b"/" | b"" => Self::Root,
            b"/kernel" => Self::Kernel,
            b"/kernel/time" => Self::Time,
            _ if path == AUX_CLOCKS => Self::AuxClocks,
            _ => {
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
        }
    }
    /// The directories in it, and its files.
    fn children(self) -> Vec<(Vec<u8>, Self)> {
        match self {
            Self::Root => vec![(b"kernel".to_vec(), Self::Kernel)],
            Self::Kernel => vec![(b"time".to_vec(), Self::Time)],
            Self::Time => vec![(b"aux_clocks".to_vec(), Self::AuxClocks)],
            Self::AuxClocks => (0..crate::aux_clocks::COUNT)
                .map(|n| (vec![b'0' + n as u8], Self::Clock(n)))
                .collect(),
            Self::Clock(n) => vec![(b"aux_clock_enable".to_vec(), Self::Enable(n))],
            Self::Enable(_) => Vec::new(),
        }
    }
    /// The directory it is in; the root is its own.
    fn parent(self) -> Self {
        match self {
            Self::Root | Self::Kernel => Self::Root,
            Self::Time => Self::Kernel,
            Self::AuxClocks => Self::Time,
            Self::Clock(_) => Self::AuxClocks,
            Self::Enable(n) => Self::Clock(n),
        }
    }
    fn directory(self) -> bool {
        !matches!(self, Self::Enable(_))
    }
}

/// The raw clock the auxiliary clocks run on, in nanoseconds.
pub(crate) type Raw = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The machine's sysfs, its times those of when the machine started.
pub(crate) struct SysFs {
    clocks: Arc<AuxClocks>,
    started: i128,
    raw: Raw,
}

/// sysfs, its files' times `started` (nanoseconds of the real-time clock),
/// turning `clocks` on at the time `raw` gives.
pub(crate) fn backing(
    clocks: Arc<AuxClocks>,
    started: i128,
    raw: Raw,
) -> paludarium_vfs::GeneratedBacking {
    paludarium_vfs::GeneratedBacking(Arc::new(SysFs {
        clocks,
        started,
        raw,
    }))
}

/// The `stat` of `node`, its times `started`.
fn node_stat(node: Node, started: i128) -> FileStat {
    let (mode, size, links) = if node.directory() {
        let subdirectories = node
            .children()
            .iter()
            .filter(|(_, n)| n.directory())
            .count();
        (0o040_755, 0, 2 + subdirectories as u64)
    } else {
        (0o100_644, ATTRIBUTE_SIZE, 1)
    };
    FileStat {
        inode: node.inode(),
        size,
        mode,
        links,
        mtime_ns: started,
        ..FileStat::default()
    }
}

/// sysfs's root, as the mount on `/sys` shows it.
pub(crate) fn root_stat(started: i128) -> FileStat {
    node_stat(Node::Root, started)
}

impl HostFs for SysFs {
    fn open(&self, path: &[u8], flags: u32, _mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let Some(node) = Node::at(path) else {
            // kernfs makes no file an open asks for.
            return Err(if flags & O_CREAT != 0 {
                Errno::EACCES
            } else {
                Errno::ENOENT
            });
        };
        if node.directory() && flags & O_ACCMODE != 0 {
            return Err(Errno::EISDIR);
        }
        Ok(Arc::new(Opened {
            node,
            stat: node_stat(node, self.started),
            clocks: Arc::clone(&self.clocks),
            raw: Arc::clone(&self.raw),
            flags,
            status: crate::files::StatusFlags::opened(flags),
            position: Mutex::new(0),
            position_lock: Mutex::new(()),
        }))
    }
    fn metadata(&self, path: &[u8], _follow: bool) -> Result<FileStat, Errno> {
        Node::at(path)
            .map(|node| node_stat(node, self.started))
            .ok_or(Errno::ENOENT)
    }
    fn mkdir(&self, _: &[u8], _: u32) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    fn unlink(&self, path: &[u8], _: bool) -> Result<(), Errno> {
        Node::at(path).map_or(Err(Errno::ENOENT), |_| Err(Errno::EPERM))
    }
    fn link(&self, _: &[u8], _: &[u8]) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    fn symlink(&self, _: &[u8], _: &[u8]) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        Node::at(path).map_or(Err(Errno::ENOENT), |_| Err(Errno::EINVAL))
    }
    fn rename(&self, _: &[u8], _: &[u8]) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        let node = Node::at(path).ok_or(Errno::ENOENT)?;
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
            node.children()
                .into_iter()
                .map(|(name, child)| DirectoryEntry {
                    name,
                    inode: child.inode(),
                    kind: if child.directory() { DT_DIR } else { DT_REG },
                }),
        );
        Ok(entries)
    }
    fn statfs(&self, _path: &[u8]) -> Result<FsStats, Errno> {
        Ok(FsStats {
            kind: SYSFS_MAGIC,
            block_size: 4096,
            ..FsStats::default()
        })
    }
}
impl paludarium_vfs::FileSystem for SysFs {}

/// A name of sysfs opened.
struct Opened {
    node: Node,
    stat: FileStat,
    clocks: Arc<AuxClocks>,
    raw: Raw,
    flags: u32,
    status: crate::files::StatusFlags,
    position: Mutex<u64>,
    position_lock: Mutex<()>,
}

impl Opened {
    fn position(&self) -> std::sync::MutexGuard<'_, u64> {
        self.position.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// What a read of a switch gives from its start.
    fn content(&self) -> Vec<u8> {
        match self.node {
            Node::Enable(n) => vec![b'0' + u8::from(self.clocks.on(n)), b'\n'],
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
/// on or off and the whole write taken, a page at most. An empty write
/// takes nothing and asks nothing. `None` for another file.
pub(crate) fn write(file: &dyn FileHandle, buf: &[u8], may: bool) -> Option<Result<usize, Errno>> {
    let opened = file.as_any()?.downcast_ref::<Opened>()?;
    let Node::Enable(n) = opened.node else {
        return Some(Err(Errno::EISDIR));
    };
    if opened.flags & O_ACCMODE == 0 {
        return Some(Err(Errno::EBADF));
    }
    if buf.is_empty() {
        return Some(Ok(0));
    }
    let taken = buf.len().min(ATTRIBUTE_SIZE as usize);
    Some((|| {
        if !may {
            return Err(Errno::EPERM);
        }
        let on = boolean(&buf[..taken])?;
        opened.clocks.turn(n, on, (opened.raw)());
        *opened.position() += taken as u64;
        Ok(taken)
    })())
}

impl FileHandle for Opened {
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// What the switch holds now, from where the file is
    /// (`sysfs_kf_seq_show`).
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.node.directory() {
            return Err(Errno::EISDIR);
        }
        if self.flags & O_ACCMODE == 1 {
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
        Ok(self.stat)
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Ok(())
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Ok(())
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
    use paludarium_vfs::FileSystem;

    use std::sync::atomic::{AtomicU64, Ordering};

    fn sysfs() -> (Arc<AuxClocks>, Arc<dyn FileSystem>, Arc<AtomicU64>) {
        let clocks = Arc::new(AuxClocks::default());
        let raw = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&raw);
        let fs = backing(
            Arc::clone(&clocks),
            0,
            Arc::new(move || read.load(Ordering::SeqCst)),
        )
        .0;
        (clocks, fs, raw)
    }

    /// Only the switches and the directories on the way are there, with
    /// Linux's modes and sizes.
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
        assert_eq!(names(b"/"), [&b"."[..], b"..", b"kernel"]);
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
        assert_eq!(fs.mkdir(b"/x", 0o755), Err(Errno::EPERM));
        assert_eq!(
            fs.open(b"/x", O_CREAT | 1, 0o644).err(),
            Some(Errno::EACCES)
        );
        assert_eq!(fs.statfs(b"/").unwrap().kind, SYSFS_MAGIC);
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
