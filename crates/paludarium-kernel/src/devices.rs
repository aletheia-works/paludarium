//! `/dev`: the character devices null, zero, full, random and urandom, each
//! a kernel object, and `userfaultfd` ([`crate::userfaultfd::Device`]), the
//! links into `/proc/self/fd` that Linux systems have
//! there (`fd`, `stdin`, `stdout`, `stderr`), and the pseudo-terminals'
//! `ptmx` and devpts directory `pts` ([`crate::pty`]).
use crate::syscalls::Context;
use paludarium_host::{DirectoryEntry, FileHandle, FileStat, Host};
use paludarium_types::{Errno, GuestAddr};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The memory devices of major 1, by minor number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Null = 3,
    Zero = 5,
    Full = 7,
    Random = 8,
    Urandom = 9,
}
/// What a path under `/dev` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    Directory,
    Device(Kind),
    /// A symbolic link, and its target.
    Link(&'static [u8]),
    /// `/dev/ptmx`, and devpts's own `/dev/pts/ptmx`.
    Ptmx {
        devpts: bool,
    },
    /// `/dev/pts`.
    Pts,
    /// A name in `/dev/pts`: a slave's number, or `None` for a name no
    /// slave can have.
    Slave(Option<u32>),
    /// `/dev/mqueue`, the first IPC namespace's POSIX message queues.
    Mqueue,
    /// A name in `/dev/mqueue` ([`crate::mqueue::mounted_name`]).
    Queue,
    /// `/dev/userfaultfd`, a misc device (`userfaultfd_misc`).
    Userfaultfd,
    /// `/dev/tty`, the node that opens the controlling terminal
    /// ([`crate::pty::open_controlling`]); there with or without one.
    Tty,
}

/// The misc devices' major number (`MISC_MAJOR`).
const MISC_MAJOR: u64 = 10;
/// `/dev/userfaultfd`'s minor number: Linux gives it one at boot
/// (`MISC_DYNAMIC_MINOR`), which differs from kernel to kernel, so nothing
/// should depend on this one.
pub(crate) const USERFAULTFD_MINOR: u64 = 122;
/// The names in `/dev`, sorted as it lists them. Each has the inode number
/// two more than its place here, and `/dev` itself has 1, so that `stat` and
/// `getdents` agree.
const NAMES: [(&[u8], Entry); 14] = [
    (b"fd", Entry::Link(b"/proc/self/fd")),
    (b"full", Entry::Device(Kind::Full)),
    (b"mqueue", Entry::Mqueue),
    (b"null", Entry::Device(Kind::Null)),
    (b"ptmx", Entry::Ptmx { devpts: false }),
    (b"pts", Entry::Pts),
    (b"random", Entry::Device(Kind::Random)),
    (b"stderr", Entry::Link(b"/proc/self/fd/2")),
    (b"stdin", Entry::Link(b"/proc/self/fd/0")),
    (b"stdout", Entry::Link(b"/proc/self/fd/1")),
    (b"tty", Entry::Tty),
    (b"urandom", Entry::Device(Kind::Urandom)),
    (b"userfaultfd", Entry::Userfaultfd),
    (b"zero", Entry::Device(Kind::Zero)),
];
const DIRECTORY_INODE: u64 = 1;
fn inode(entry: Entry) -> u64 {
    NAMES
        .iter()
        .position(|&(_, e)| e == entry)
        .map_or(DIRECTORY_INODE, |i| i as u64 + 2)
}
/// Where the machine's own devpts is.
const PTS: &[u8] = b"/dev/pts";
/// What the name of the root of a devpts `mount` made starts with, below
/// [`PTS`], before its number.
const MADE: &[u8] = b"/\0p";
/// The root of the devpts file system `mount` made as the one with the
/// number `made` (0 is the machine's own, `/dev/pts`), as the kernel names
/// it: a path no program can name, since a name it gives ends at its first
/// NUL, and a name the kernel walks may only start with one
/// ([`paludarium_vfs::normalize_path`]). The letter after the NUL keeps it
/// apart from the root of a detached tree of mounts, which is a NUL and a
/// number alone. The files of that file system are below it, by their names.
pub(crate) fn pts_root(made: u64) -> Vec<u8> {
    match made {
        0 => PTS.to_vec(),
        made => [PTS, MADE, made.to_string().as_bytes()].concat(),
    }
}
/// The number of the devpts `mount` made that `path` is in
/// ([`pts_root`]), and its path from that file system's root (none for the
/// root itself); `None` for a path anywhere else, the machine's own
/// `/dev/pts` too.
pub(crate) fn pts_made(path: &[u8]) -> Option<(u64, &[u8])> {
    let named = path.strip_prefix(PTS)?.strip_prefix(MADE)?;
    let digits = named.iter().take_while(|b| b.is_ascii_digit()).count();
    let rest = &named[digits..];
    if !rest.is_empty() && rest[0] != b'/' {
        return None;
    }
    let made = std::str::from_utf8(&named[..digits]).ok()?.parse().ok()?;
    Some((made, rest))
}
pub(crate) fn entry(path: &[u8]) -> Option<Entry> {
    if path == b"/dev" || path == b"/dev/" {
        return Some(Entry::Directory);
    }
    // A file of a devpts `mount` made is what the same name is in the
    // machine's own; whose it is, the path tells ([`pts_made`]).
    if let Some((_, rest)) = pts_made(path) {
        return entry(&[PTS, rest].concat());
    }
    let name = path.strip_prefix(b"/dev/")?;
    if name == b"pts/" {
        return Some(Entry::Pts);
    }
    if name == b"mqueue/" {
        return Some(Entry::Mqueue);
    }
    if name.starts_with(b"mqueue/") {
        return crate::mqueue::mounted_name(path).map(|_| Entry::Queue);
    }
    if let Some(name) = name.strip_prefix(b"pts/") {
        if name == b"ptmx" {
            return Some(Entry::Ptmx { devpts: true });
        }
        if name.contains(&b'/') {
            return None;
        }
        // devpts names a slave by its number in decimal, without leading
        // zeros.
        let number = std::str::from_utf8(name)
            .ok()
            .filter(|digits| !digits.starts_with('0') || *digits == "0")
            .filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse().ok());
        return Some(Entry::Slave(number));
    }
    NAMES.iter().find(|(n, _)| *n == name).map(|&(_, e)| e)
}
/// A path through one of the links, with the link replaced by its target
/// (`/dev/fd/3` is `/proc/self/fd/3`); `None` for any other path, and for a
/// link itself.
pub(crate) fn through_link(path: &[u8]) -> Option<Vec<u8>> {
    let name = path.strip_prefix(b"/dev/")?;
    NAMES.iter().find_map(|&(link, entry)| {
        let Entry::Link(target) = entry else {
            return None;
        };
        let rest = name.strip_prefix(link)?;
        (rest.first() == Some(&b'/')).then(|| [target, rest].concat())
    })
}
/// `/dev`'s `stat`: a 0755 directory.
pub(crate) fn directory_stat() -> FileStat {
    FileStat {
        inode: DIRECTORY_INODE,
        mode: 0o040_755,
        links: 2,
        ..FileStat::default()
    }
}
/// What `chmod`, `chown` and `utimensat` changed of `/dev`'s own nodes and
/// of a devpts's directory and `ptmx`, by whose the node is and its inode:
/// one for the machine's devtmpfs and the devpts it starts with, and one
/// for each devpts `mount` made ([`crate::pty::Devpts::nodes`]). Linux
/// keeps them in the node's inode for as long as its file system lasts.
#[derive(Default)]
pub(crate) struct Changes {
    nodes: Mutex<BTreeMap<(bool, u64), Changed>>,
    /// Their extended attributes.
    pub(crate) xattrs: crate::kept_xattrs::KeptBy<(bool, u64)>,
}
/// `entry`, whose inode is `inode`, as [`Changes`] keeps it: a node of
/// devpts's has an inode one of devtmpfs's may have too.
fn node_key(entry: Entry, inode: u64) -> (bool, u64) {
    let devpts = matches!(entry, Entry::Pts | Entry::Ptmx { devpts: true });
    (devpts, inode)
}
#[derive(Clone, Copy, Default)]
struct Changed {
    /// The permission bits (the low 12 of `st_mode`).
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime_ns: Option<i128>,
}
impl Changes {
    /// `entry`'s `stat`, with what was changed of it.
    pub(crate) fn stat(&self, entry: Entry) -> FileStat {
        let stat = stat(entry);
        if !changeable(entry) {
            return stat;
        }
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(changed) = nodes.get(&node_key(entry, stat.inode)) else {
            return stat;
        };
        FileStat {
            mode: changed
                .mode
                .map_or(stat.mode, |mode| stat.mode & !0o7777 | mode),
            uid: changed.uid.unwrap_or(stat.uid),
            gid: changed.gid.unwrap_or(stat.gid),
            mtime_ns: changed.mtime_ns.unwrap_or(stat.mtime_ns),
            ..stat
        }
    }
    /// Keeps a new mode (its permission bits), owner, group or
    /// modification time of `entry`; `None` leaves one as it is.
    pub(crate) fn change(
        &self,
        entry: Entry,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        mtime_ns: Option<i128>,
    ) {
        if !changeable(entry) {
            return;
        }
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = nodes.entry(node_key(entry, stat(entry).inode)).or_default();
        changed.mode = mode.map(|mode| mode & 0o7777).or(changed.mode);
        changed.uid = uid.or(changed.uid);
        changed.gid = gid.or(changed.gid);
        changed.mtime_ns = mtime_ns.or(changed.mtime_ns);
    }
    /// Runs `f` on the extended attributes of `entry`; `EOPNOTSUPP` if it
    /// has none here.
    pub(crate) fn with_xattrs(
        &self,
        entry: Entry,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        if !changeable(entry) {
            return Err(Errno::EOPNOTSUPP);
        }
        self.xattrs.with(node_key(entry, stat(entry).inode), f);
        Ok(())
    }
}
/// One of `/dev`'s nodes as an open file of it shows it: its `fstat`, and
/// the `fchmod`, `fchown` and `futimens` that change it for every path to
/// it.
#[derive(Clone)]
pub(crate) struct Node {
    entry: Entry,
    changes: Arc<Changes>,
}
impl Node {
    pub(crate) fn new(entry: Entry, changes: &Arc<Changes>) -> Self {
        Self {
            entry,
            changes: Arc::clone(changes),
        }
    }
    pub(crate) fn stat(&self) -> FileStat {
        self.changes.stat(self.entry)
    }
    pub(crate) fn with_xattrs(
        &self,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        self.changes.with_xattrs(self.entry, f)
    }
    pub(crate) fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.change(Some(mode), None, None, None)
    }
    pub(crate) fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.change(None, uid, gid, None)
    }
    pub(crate) fn set_times(&self, mtime: Option<i128>) -> Result<(), Errno> {
        self.change(None, None, None, mtime)
    }
    fn change(
        &self,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        mtime_ns: Option<i128>,
    ) -> Result<(), Errno> {
        if !changeable(self.entry) {
            return Err(Errno::EPERM);
        }
        self.changes.change(self.entry, mode, uid, gid, mtime_ns);
        Ok(())
    }
}
/// Whether `entry` is a node [`Changes`] keeps, one of devtmpfs's own or
/// devpts's directory and `ptmx`: not a slave, which its terminal keeps, nor
/// the mqueue file system's.
pub(crate) fn changeable(entry: Entry) -> bool {
    !matches!(entry, Entry::Slave(_) | Entry::Mqueue | Entry::Queue)
}
pub(crate) fn stat(entry: Entry) -> FileStat {
    match entry {
        Entry::Directory => directory_stat(),
        // A device: 0666 with its number; a link: 0777, as large as its
        // target.
        Entry::Device(kind) => FileStat {
            inode: inode(entry),
            mode: 0o020_666,
            links: 1,
            rdev: 1 << 8 | kind as u64,
            ..FileStat::default()
        },
        Entry::Link(target) => FileStat {
            inode: inode(entry),
            mode: 0o120_777,
            links: 1,
            size: target.len() as u64,
            blocks: Some(0),
            ..FileStat::default()
        },
        Entry::Ptmx { devpts } => FileStat {
            inode: if devpts { 2 } else { inode(entry) },
            ..crate::pty::ptmx_stat(devpts)
        },
        Entry::Pts => crate::pty::directory_stat(),
        // Root's, 0600 as devtmpfs makes a misc device with no mode of its
        // own: whoever may open it makes contexts that take the kernel's
        // faults.
        Entry::Userfaultfd => FileStat {
            inode: inode(entry),
            mode: 0o020_600,
            links: 1,
            rdev: MISC_MAJOR << 8 | USERFAULTFD_MINOR,
            ..FileStat::default()
        },
        // 0666 as devtmpfs makes it (`tty_devnode`), root's and the `tty`
        // group's as udev leaves it, with `/dev/tty`'s number.
        Entry::Tty => FileStat {
            inode: inode(entry),
            mode: 0o020_666,
            gid: crate::pty::TTY_GROUP,
            links: 1,
            rdev: crate::pty::TTYAUX_MAJOR << 8,
            ..FileStat::default()
        },
        // A slave's own, which `crate::pty::slave_stat` gives; the
        // queues' own, which `crate::mqueue` gives.
        Entry::Slave(_) | Entry::Mqueue | Entry::Queue => FileStat::default(),
    }
}
/// `/dev`'s entries: `.`, `..` (the root, with inode `root`), then the
/// devices and links by name. The directories other file systems are
/// mounted on (`pts`, `shm`, `mqueue`) are not nodes of the kernel's
/// ([`crate::files::Files::dev_names`] has them).
pub(crate) fn entries(root: u64) -> Vec<DirectoryEntry> {
    const DT_CHR: u8 = 2;
    const DT_DIR: u8 = 4;
    const DT_LNK: u8 = 10;
    let named = NAMES.iter().filter_map(|&(name, entry)| {
        let kind = match entry {
            Entry::Pts | Entry::Mqueue => return None,
            Entry::Link(_) => DT_LNK,
            _ => DT_CHR,
        };
        Some((name, inode(entry), kind))
    });
    [(&b"."[..], DIRECTORY_INODE, DT_DIR), (b"..", root, DT_DIR)]
        .into_iter()
        .chain(named)
        .map(|(name, inode, kind)| DirectoryEntry {
            name: name.to_vec(),
            inode,
            kind,
        })
        .collect()
}

/// `random_ioctl`: the requests of random(4) on `/dev/random` and
/// `/dev/urandom`, however they were opened, with `EINVAL` for any other.
/// `None` for another file. The bytes are the host's, so entropy a caller
/// gives is read and goes nowhere, and the count stays that of a pool that is
/// ready ([`crate::sysctl::POOL_BITS`]).
pub(crate) fn ioctl(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    request: u64,
    argument: u64,
) -> Option<Result<u64, Errno>> {
    const GET_COUNT: u32 = 0x8004_5200;
    const ADD_TO_COUNT: u32 = 0x4004_5201;
    const ADD_ENTROPY: u32 = 0x4008_5203;
    const ZAP_COUNT: u32 = 0x5204;
    const CLEAR_POOL: u32 = 0x5206;
    const RESEED: u32 = 0x5207;
    let device = file.as_any()?.downcast_ref::<Device>()?;
    if !matches!(device.kind, Kind::Random | Kind::Urandom) {
        return None;
    }
    let int = |at: u64| {
        let mut bytes = [0; 4];
        let read = c.mem.read(GuestAddr(at), &mut bytes);
        read.map_err(|_| Errno::EFAULT)
            .map(|()| i32::from_le_bytes(bytes))
    };
    let request = request as u32;
    if request == GET_COUNT {
        let count = crate::sysctl::POOL_BITS.to_le_bytes();
        let written = c.mem.write(GuestAddr(argument), &count);
        return Some(written.map_err(|_| Errno::EFAULT).map(|()| 0));
    }
    if !matches!(
        request,
        ADD_TO_COUNT | ADD_ENTROPY | ZAP_COUNT | CLEAR_POOL | RESEED
    ) {
        return Some(Err(Errno::EINVAL));
    }
    if !c
        .process
        .credentials
        .capable(crate::credentials::CAP_SYS_ADMIN)
    {
        return Some(Err(Errno::EPERM));
    }
    let given = || {
        if matches!(request, ADD_TO_COUNT | ADD_ENTROPY) && int(argument)? < 0 {
            return Err(Errno::EINVAL);
        }
        if request == ADD_ENTROPY {
            let size = int(argument.wrapping_add(4))?;
            // A size below 0 is one past all memory, as Linux takes it unsigned.
            let size = u64::try_from(size).map_err(|_| Errno::EFAULT)?;
            let bytes = argument.wrapping_add(8);
            let mut piece = [0; 256];
            for at in (0..size).step_by(piece.len()) {
                let piece = &mut piece[..(size - at).min(256) as usize];
                let read = c.mem.read(GuestAddr(bytes.wrapping_add(at)), piece);
                read.map_err(|_| Errno::EFAULT)?;
            }
        }
        Ok(0)
    };
    Some(given())
}

/// Whether `file` is an open `kind`.
pub(crate) fn is(file: &dyn FileHandle, kind: Kind) -> bool {
    let device = file.as_any().and_then(|any| any.downcast_ref::<Device>());
    device.is_some_and(|device| device.kind == kind)
}

/// An open memory device: null reads nothing, zero and full read zeros,
/// random and urandom read the host's random bytes; full refuses writes with
/// ENOSPC, and the others take them all.
pub(crate) struct Device {
    kind: Kind,
    flags: AtomicU32,
    host: Option<Arc<dyn Host>>,
    node: Node,
}
impl Device {
    pub(crate) fn new(
        kind: Kind,
        flags: u32,
        host: Option<Arc<dyn Host>>,
        changes: &Arc<Changes>,
    ) -> Self {
        Self {
            kind,
            flags: AtomicU32::new(flags & !0x80000),
            host,
            node: Node::new(Entry::Device(kind), changes),
        }
    }
    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }
}
impl FileHandle for Device {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, bytes: &mut [u8]) -> Result<usize, Errno> {
        if !self.opened_to_read() {
            return Err(Errno::EBADF);
        }
        match self.kind {
            Kind::Null => Ok(0),
            Kind::Zero | Kind::Full => {
                bytes.fill(0);
                Ok(bytes.len())
            }
            Kind::Random | Kind::Urandom => {
                let host = self.host.as_ref().ok_or(Errno::EIO)?;
                host.random_bytes(bytes).map_err(|_| Errno::EIO)?;
                Ok(bytes.len())
            }
        }
    }
    fn write(&self, bytes: &[u8]) -> Result<usize, Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        if self.kind == Kind::Full {
            return Err(Errno(28)); // ENOSPC
        }
        Ok(bytes.len())
    }
    fn read_at(&self, _: u64, bytes: &mut [u8]) -> Result<usize, Errno> {
        self.read(bytes)
    }
    fn write_at(&self, _: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.write(bytes)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Ok(0)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.node.stat())
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.node.with_xattrs(f)
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.node.set_mode(mode)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.node.set_owner(uid, gid)
    }
    fn set_times(&self, _: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.node.set_times(mtime)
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
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.flags.store(
            (self.flags() & 3) | (flags & !3 & !0x80000),
            Ordering::SeqCst,
        );
        Ok(())
    }
    /// `random_poll`, the only device here with a poll: `POLLIN` and
    /// `POLLRDNORM`, its pool being ready. The others can join no epoll, and
    /// are always ready to poll (`DEFAULT_POLLMASK`).
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        match self.kind {
            Kind::Random => Ok((0x41, 1, 1)),
            _ => Err(Errno::EPERM),
        }
    }
}
#[cfg(test)]
mod device_tests {
    use super::*;
    fn null(flags: u32) -> Device {
        Device::new(Kind::Null, flags, None, &Arc::default())
    }
    #[test]
    fn read_eof() {
        assert_eq!(null(0).read(&mut [0; 8]), Ok(0));
    }
    #[test]
    fn write_consumes() {
        assert_eq!(null(1).write(b"abc"), Ok(3));
    }
    #[test]
    fn access_mode() {
        assert_eq!(null(1).read(&mut [0]), Err(Errno::EBADF));
        assert_eq!(null(0).write(b"x"), Err(Errno::EBADF));
    }
    #[test]
    fn read_write_mode() {
        let file = null(2);
        assert_eq!(file.read(&mut [0]), Ok(0));
        assert_eq!(file.write(b"x"), Ok(1));
    }
    #[test]
    fn character_stat_and_seek() {
        let file = null(0);
        assert_eq!(file.stat().unwrap().mode & 0o170000, 0o020000);
        assert_eq!(file.seek(100, 0), Ok(0));
        assert_eq!(file.truncate(0), Err(Errno::EINVAL));
    }
    #[test]
    fn flags_preserve_access_mode() {
        let file = null(0x80002);
        assert_eq!(file.flags(), 2);
        file.set_flags(0x800).unwrap();
        assert_eq!(file.flags(), 0x802);
    }
    #[test]
    fn readiness_and_empty_write() {
        let file = null(2);
        assert_eq!(file.readiness(), Err(Errno::EPERM));
        assert_eq!(
            Device::new(Kind::Random, 0, None, &Arc::default()).readiness(),
            Ok((0x41, 1, 1))
        );
        assert_eq!(file.write(b""), Ok(0));
    }
    #[test]
    fn zero_full_and_random() {
        let mut b = [7; 4];
        assert_eq!(
            Device::new(Kind::Zero, 2, None, &Arc::default()).read(&mut b),
            Ok(4)
        );
        assert_eq!(b, [0; 4]);
        let full = Device::new(Kind::Full, 2, None, &Arc::default());
        assert_eq!(full.write(b"x"), Err(Errno(28)));
        assert_eq!(full.stat().unwrap().rdev, 0x107);
        let host: Arc<dyn Host> = Arc::new(paludarium_host::testing::RecordingHost::new());
        assert_eq!(
            Device::new(Kind::Urandom, 0, Some(host), &Arc::default()).read(&mut b),
            Ok(4)
        );
    }
    #[test]
    fn dev_names_and_links() {
        assert_eq!(entry(b"/dev/zero"), Some(Entry::Device(Kind::Zero)));
        assert_eq!(entry(b"/dev/stdin"), Some(Entry::Link(b"/proc/self/fd/0")));
        assert_eq!(entry(b"/dev/zeros"), None);
        assert_eq!(
            through_link(b"/dev/fd/3"),
            Some(b"/proc/self/fd/3".to_vec())
        );
        assert_eq!(through_link(b"/dev/fd"), None);
        assert_eq!(through_link(b"/dev/fdx/3"), None);
        let listed = entries(7);
        let names: Vec<_> = listed.iter().map(|e| e.name.clone()).collect();
        assert_eq!(
            names[..4],
            [
                b".".to_vec(),
                b"..".to_vec(),
                b"fd".to_vec(),
                b"full".to_vec()
            ]
        );
        // Each entry's inode is the one its stat reports.
        assert_eq!(listed[1].inode, 7);
        assert_eq!(listed[0].inode, directory_stat().inode);
        // `pts`, `mqueue` and `shm`, which others are mounted on, are none
        // of them.
        for name in [&b"pts"[..], b"mqueue", b"shm"] {
            assert!(!listed.iter().any(|e| e.name == name));
        }
        assert_eq!(entry(b"/dev/shm"), None);
        for e in &listed[2..] {
            let path = [&b"/dev/"[..], &e.name].concat();
            assert_eq!(stat(entry(&path).unwrap()).inode, e.inode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_stay_with_the_node() {
        let changes = Arc::new(Changes::default());
        let full = Entry::Device(Kind::Full);
        changes.change(full, Some(0o100_600), Some(65534), None, Some(7));
        changes.change(full, None, None, Some(65534), None);
        let stat = changes.stat(full);
        assert_eq!(
            (stat.mode, stat.uid, stat.gid, stat.mtime_ns),
            (0o020_600, 65534, 65534, 7)
        );
        // Another node, and every open file of the node, see the same.
        assert_eq!(
            changes.stat(Entry::Device(Kind::Null)),
            super::stat(Entry::Device(Kind::Null))
        );
        let node = Node::new(full, &changes);
        assert_eq!(node.set_mode(0o644), Ok(()));
        assert_eq!(changes.stat(full).mode, 0o020_644);
        // devpts's own ptmx is not devtmpfs's.
        let ptmx = Entry::Ptmx { devpts: true };
        assert_eq!(Node::new(ptmx, &changes).set_mode(0o604), Ok(()));
        assert_eq!(changes.stat(ptmx).mode, 0o020_604);
        for own in [Entry::Ptmx { devpts: false }, Entry::Link(b"/proc/self/fd")] {
            assert_eq!(changes.stat(own), super::stat(own));
        }
        // devpts's directory has the inode `/dev` itself has.
        changes.change(Entry::Pts, Some(0o711), None, None, None);
        assert_eq!(changes.stat(Entry::Pts).mode, 0o040_711);
        assert_eq!(changes.stat(Entry::Directory).mode, 0o040_755);
    }

    #[test]
    fn terminal_nodes_belong_to_root_and_the_tty_group() {
        for path in [&b"/dev/tty"[..], b"/dev/ptmx"] {
            let node = stat(entry(path).unwrap());
            assert_eq!((node.uid, node.gid, node.mode & 0o7777), (0, 5, 0o666));
        }
        let devpts = stat(entry(b"/dev/pts/ptmx").unwrap());
        assert_eq!((devpts.uid, devpts.gid, devpts.mode & 0o7777), (0, 0, 0));
        assert_eq!(stat(entry(b"/dev/null").unwrap()).gid, 0);
    }
}
