//! Extended attributes, as Linux's `fs/xattr.c` handles them. They are kept
//! with a file in memory; what holds no attributes, as a mounted host
//! directory, behaves as a file system without them.
use super::{Followed, O_PATH, copy_struct, generated_stat, output_struct, path};
use crate::credentials::Credentials;
use crate::syscalls::Context;
use paludarium_host::{FileStat, Xattrs};
use paludarium_types::{Errno, GuestAddr};
use paludarium_vfs::{MountPin, Route};

const E2BIG: Errno = Errno(7);
const EAGAIN: Errno = Errno(11);
const ERANGE: Errno = Errno(34);
const ENODATA: Errno = Errno(61);
const XATTR_CREATE: u64 = 1;
const XATTR_REPLACE: u64 = 2;
const XATTR_NAME_MAX: usize = 255;
const XATTR_SIZE_MAX: u64 = 65536;
const XATTR_LIST_MAX: u64 = 65536;
const NAMESPACES: [&[u8]; 3] = [b"user.", b"trusted.", b"security."];
/// Those of a file system that has none, whatever name is asked for: procfs,
/// devpts, nsfs, mqueue, pipefs and the anonymous inodes.
const NO_NAMESPACES: [&[u8]; 0] = [];
/// pidfs's (`pidfs_xattr_handlers`).
const PIDFS_NAMESPACES: [&[u8]; 1] = [b"trusted."];
/// A BPF file system's, from Linux 7.2 (`bpf_fs_xattr_handlers`).
const BPF_NAMESPACES: [&[u8]; 2] = [b"trusted.", b"security."];
/// A socket's own (`sockfs_xattr_handlers`): `security.*` is left to a
/// security module, which there is none of.
const SOCKET_NAMESPACES: [&[u8]; 1] = [b"user."];
/// A socket's one `system.*` attribute, the name of the protocol it was
/// made with, which its inode is named for (`sockfs_xattr_handler`); it
/// cannot be set or removed.
const SOCKPROTONAME: &[u8] = b"system.sockprotoname";
/// What a BPF file system holds of `security.*`, and a socket of `user.*`,
/// for each inode (`SIMPLE_XATTR_MAX_NR`, `SIMPLE_XATTR_MAX_SIZE`), `ENOSPC`
/// past it.
const SIMPLE_XATTR_MAX_NR: usize = 128;
const SIMPLE_XATTR_MAX_SIZE: usize = 128 << 10;
const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
use crate::permissions::CAPS;
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 1;
const CAP_SETFCAP: u64 = 1 << 31;
const MAY_READ: u32 = 4;
const MAY_WRITE: u32 = 2;
const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
/// The size of `struct xattr_args` (`value`, `size`, `flags`) in its first
/// version, `XATTR_ARGS_SIZE_VER0`.
const XATTR_ARGS_SIZE_VER0: u64 = 16;

/// What a call works on, found before its name and value are looked at.
pub(super) enum Target {
    Path {
        path: Route,
        follow: bool,
        stat: FileStat,
        /// The descriptor whose link led to it, if one did ([`Self::opened_by`]).
        by: Option<Box<super::Descriptor>>,
    },
    /// A descriptor's file.
    File {
        d: super::Descriptor,
        stat: FileStat,
    },
    /// A file the kernel makes up, as under `/proc`, which holds none, or a
    /// node of `/dev`, which holds some.
    Generated {
        path: Route,
        follow: bool,
        stat: FileStat,
    },
}
impl Target {
    fn at_path(c: &Context<'_>, ptr: u64, follow: bool) -> Result<Self, Errno> {
        Self::at_name(c, AT_FDCWD as u64, path(c, ptr)?, follow)
    }
    /// What the path `raw` names from directory `dir`.
    fn at_name(c: &Context<'_>, dir: u64, raw: Vec<u8>, follow: bool) -> Result<Self, Errno> {
        let (path, found) = super::lookup_linked(c, dir, raw, follow)?;
        // A link in `/proc/self/fd` leads to the descriptor's file, whatever
        // its access, as an `O_PATH` one has none; one of `/proc` by the
        // descriptor, as its path may name another file by now. The link is
        // looked up once: the proc file system its file is in may have no
        // `self` for the caller.
        let link = if follow {
            super::linked_descriptor(c, &path)?
        } else {
            None
        };
        if let Some(d) = link {
            super::enter_own(&d);
            if super::held_on_mount(&d)
                || super::in_proc(&d.path)
                    && !d.file.as_any().is_some_and(|v| v.is::<super::LinkPath>())
            {
                // An `fd` whose task is gone has an inode still, though no `stat`.
                let stat = super::descriptor_stat(c, &d).or_else(|_| d.file.stat())?;
                return Ok(Self::File { d, stat });
            }
            let own = d.clone();
            return match super::descriptor_named(c.files, d)? {
                (Followed::Path { path, follow }, on) => {
                    let gone = super::link_gone(c.files, &own, &path, on.as_ref());
                    let target = Self::found(c, path, follow, None)?;
                    Ok(if gone { target } else { target.opened_by(own) })
                }
                (Followed::File(d), _) => {
                    let stat = d.file.stat()?;
                    Ok(Self::File { d, stat })
                }
            };
        }
        Self::found(c, path, follow, found.file)
    }
    /// What the `*xattrat` calls work on, as Linux's `path_*xattrat` finds
    /// it: the path at `ptr` from `dir`, the last symbolic link itself with
    /// `AT_SYMLINK_NOFOLLOW`. With `AT_EMPTY_PATH`, a null or empty path
    /// (`getname_maybe_null`) is descriptor `dir`'s file (EBADF if it has
    /// none, or only `O_PATH`). Only `setxattrat` and `getxattrat` take a
    /// negative `dir` as a directory to walk no further from: the working
    /// directory for `AT_FDCWD`, and EBADF for any other.
    pub(super) fn at(
        c: &Context<'_>,
        [dir, ptr, flags]: [u64; 3],
        walks: bool,
    ) -> Result<Self, Errno> {
        let raw = if flags & AT_EMPTY_PATH == 0 {
            Some(path(c, ptr)?)
        } else if ptr == 0 {
            None
        } else {
            Some(path(c, ptr)?).filter(|raw| !raw.is_empty())
        };
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        match raw {
            Some(raw) => Self::at_name(c, dir, raw, follow),
            None if !walks || dir as i64 >= 0 => Self::at_descriptor(c, dir),
            None if dir as i64 == i64::from(AT_FDCWD) => {
                let cwd = c.files.cwd_path()?;
                Self::found(c, cwd, follow, None)
            }
            None => Err(Errno::EBADF),
        }
    }
    /// The file at `path`, of which a walk to it may have given the status.
    fn found(
        c: &Context<'_>,
        path: Route,
        follow: bool,
        walked: Option<FileStat>,
    ) -> Result<Self, Errno> {
        if let Some((stat, ..)) = generated_stat(c, &path, follow)? {
            return Ok(Self::Generated { path, follow, stat });
        }
        // A walk leaves out the last name's status when it does not need it, and
        // what it found by a bind mount of the kernel's files is none of theirs.
        let stat = match walked.filter(|_| !super::generated(&path)) {
            Some(stat) => stat,
            None => match c.files.fs().metadata(&path, follow) {
                // A link on the way to a file the kernel generates.
                Err(e) => {
                    let target = super::generated_target(c, &path, follow, e)?;
                    return Self::found(c, target, follow, None);
                }
                Ok(stat) => stat,
            },
        };
        if super::in_proc(&path) {
            return Ok(Self::Generated { path, follow, stat });
        }
        let by = None;
        Ok(Self::Path {
            path,
            follow,
            stat,
            by,
        })
    }
    fn at_descriptor(c: &Context<'_>, fd: u64) -> Result<Self, Errno> {
        Self::of(c.files.descriptor(fd)?)
    }
    /// The open file `fd`, or the working directory for `AT_FDCWD`, as
    /// `path_setxattrat` and `path_getxattrat` walk no path from a number below 0.
    fn at_descriptor_or_here(c: &Context<'_>, fd: u64) -> Result<Self, Errno> {
        if fd as i32 == AT_FDCWD {
            return Self::found(c, c.files.cwd_path()?, true, None);
        }
        Self::at_descriptor(c, fd)
    }
    /// An open file's: `EBADF` for an `O_PATH` one.
    fn of(d: super::Descriptor) -> Result<Self, Errno> {
        if d.file.flags() & O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        let stat = d.file.stat()?;
        Ok(Self::File { d, stat })
    }
    /// A path that the link of the descriptor `d` led to: the mount `d` was
    /// opened on allows its changes, whatever shows the path now. A symbolic
    /// link's own does so while the path names that link ([`super::link_gone`]).
    fn opened_by(mut self, d: super::Descriptor) -> Self {
        if let Self::Path { by, .. } = &mut self
            && crate::permissions::held_read_only(&*d.file, &d.path).is_some()
        {
            *by = Some(Box::new(d));
        }
        self
    }
    /// `mnt_want_write` of its mount: `EROFS` on a read-only one. An open
    /// file's stays writable while the caller holds what this gives, which the
    /// change takes too; a path's is held by the change itself, which looks for
    /// it again.
    pub(super) fn want_write(&self, c: &Context<'_>) -> Result<Option<MountPin>, Errno> {
        match self {
            Self::Path { by: Some(d), .. } => {
                let writes = crate::permissions::want_write_opened(c.files, d)?;
                #[cfg(test)]
                crate::page_cache::between_steps();
                Ok(writes)
            }
            Self::Path { path, follow, .. } | Self::Generated { path, follow, .. } => {
                crate::permissions::want_write(c.files, path, *follow).map(|()| None)
            }
            Self::File { d, .. } => crate::permissions::want_write_opened(c.files, d),
        }
    }
    pub(super) fn stat(&self) -> &FileStat {
        match self {
            Self::Path { stat, .. } | Self::File { stat, .. } | Self::Generated { stat, .. } => {
                stat
            }
        }
    }
    /// Runs `f` on the inode flags; `EOPNOTSUPP` if it keeps none.
    pub(super) fn with_attributes(
        &self,
        c: &Context<'_>,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        match self {
            Self::Path { path, follow, .. } => c.files.fs().with_attributes(path, *follow, f),
            Self::File { d, .. } => d.file.with_attributes(f),
            Self::Generated { .. } => Err(Errno::EOPNOTSUPP),
        }
    }
    /// [`Self::with_attributes`] for an `f` that may change them.
    pub(super) fn change_attributes(
        &self,
        c: &Context<'_>,
        writes: Option<&MountPin>,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        match self {
            Self::Path { path, follow, .. } => {
                let fs = c.files.fs().allowed_by(writes);
                fs.change_attributes(path, *follow, f)
            }
            _ => self.with_attributes(c, f),
        }
    }
    /// Whether it is in a BPF file system, whose attributes are only
    /// `trusted.*` and `security.*`.
    fn on_bpffs(&self, c: &Context<'_>) -> bool {
        match self {
            Self::Path { path, follow, .. } => crate::bpf_fs::holds(c, path, *follow),
            Self::File { d, .. } => opened_on_bpffs(c, d),
            Self::Generated { .. } => false,
        }
    }
    fn is_pidfd(&self) -> bool {
        matches!(self, Self::File { d, .. }
            if d.file.as_any().is_some_and(|v| v.is::<crate::processes::PidFd>()))
    }
    /// Whether it is a socket of sockfs, and not the file one is bound to,
    /// of which a descriptor is `O_PATH` (`/proc/self/fd` leads to it) and
    /// has the path it was opened at. One by a socket's own link has none.
    fn on_sockfs(&self) -> bool {
        matches!(self, Self::File { d, stat }
            if stat.mode & S_IFMT == S_IFSOCK
                && (d.file.flags() & O_PATH == 0 || d.path.is_empty()))
    }
    /// The namespaces of attributes its file system has
    /// (`xattr_resolve_name`'s handlers).
    fn namespaces(&self, c: &Context<'_>) -> &'static [&'static [u8]] {
        if self.on_bpffs(c) {
            return &BPF_NAMESPACES;
        }
        if self.on_sockfs() {
            return &SOCKET_NAMESPACES;
        }
        let own = match self {
            Self::Path { .. } => None,
            Self::File { d, stat } => {
                // Asked of what a mount may hold too, a FIFO or a socket.
                let mounted = matches!(stat.mode & S_IFMT, 0o010000 | S_IFSOCK)
                    && (d.keeps.is_some() || d.file.mount_statfs().is_some());
                super::own_file_system(c, d, mounted, stat.mode)
            }
            // What such a link leads to is not procfs's, though its
            // attributes are not reached by the link yet.
            Self::Generated { path, follow, .. } if *follow && super::leads_elsewhere(c, path) => {
                None
            }
            Self::Generated { path, .. } => super::own_file_system_at(path),
        };
        match own {
            Some(super::PID_FS_MAGIC) => &PIDFS_NAMESPACES,
            Some(
                super::PROC_SUPER_MAGIC
                | super::DEVPTS_SUPER_MAGIC
                | super::NSFS_MAGIC
                | super::MQUEUE_MAGIC
                | super::PIPEFS_MAGIC
                | super::ANON_INODE_FS_MAGIC
                | crate::memfd::SECRETMEM_MAGIC
                | crate::memfd::HUGETLBFS_MAGIC,
            ) => &NO_NAMESPACES,
            _ => &NAMESPACES,
        }
    }
    /// Whether the caller may read or write it, as its file system's
    /// `permission` says: by its mode, but for a setting of `/proc/sys` and
    /// for a process's own `fd` that is open.
    fn permission(&self, c: &Context<'_>, mask: u32) -> Result<(), Errno> {
        let (path, opened) = match self {
            Self::Path { path, .. } | Self::Generated { path, .. } => (path.shown(), None),
            Self::File { d, .. } => (&d.path[..], Some(d)),
        };
        super::kernels_permission(c, path, opened, self.stat(), mask)
    }
    /// Whether its inode is the kernel's private one (`S_PRIVATE`), of whose
    /// attributes no security module is asked: one of no type, but not those
    /// made for one file alone (`anon_inode_make_secure_inode`), an
    /// io_uring's and a userfaultfd's.
    fn private(&self) -> bool {
        let own = matches!(self, Self::File { d, .. } if d.file.as_any().is_some_and(|v| {
            v.is::<crate::io_uring::Ring>() || v.is::<crate::userfaultfd::UserfaultFile>()
        }));
        self.stat().mode & S_IFMT == 0 && !own
    }
    /// For a socket of sockfs, the name of the protocol it was made with
    /// (`sock_alloc_file`: its `sk_prot_creator`'s), with its NUL.
    fn protocol_name(&self) -> Option<Vec<u8>> {
        let Self::File { d, .. } = self else {
            return None;
        };
        if !self.on_sockfs() {
            return None;
        }
        let any = d.file.as_any()?;
        let name = if let Some(socket) = any.downcast_ref::<crate::inet::InetSocket>() {
            socket.protocol_name()
        } else if let Some(socket) = any.downcast_ref::<crate::unix::UnixSocket>() {
            socket.protocol_name()
        } else if let Some(end) = any.downcast_ref::<crate::sockets::SocketPairEnd>() {
            end.protocol_name()
        } else if any.is::<crate::netlink::NetlinkSocket>() {
            "NETLINK"
        } else if any.is::<crate::mctp::MctpSocket>() {
            "MCTP"
        } else {
            return None;
        };
        let mut name = name.as_bytes().to_vec();
        name.push(0);
        Some(name)
    }
    /// Runs `f` on the attributes; `EOPNOTSUPP` if it holds none.
    fn with(&self, c: &Context<'_>, f: &mut dyn FnMut(&mut Xattrs)) -> Result<(), Errno> {
        match self {
            Self::Path { path, follow, .. } => c.files.fs().with_xattrs(path, *follow, f),
            // An open FIFO is its node, while that has its name.
            Self::File { d, stat } => {
                let path = super::descriptor_at(c.files, d);
                if super::fifo_named(c, &*d.file, &path, stat) {
                    c.files.fs().with_xattrs(&path, false, f)
                } else {
                    d.file.with_xattrs(f)
                }
            }
            Self::Generated { path, follow, .. } => {
                let entry = crate::devices::entry(&super::dev_followed(path, *follow));
                let target = super::dev_followed(path, *follow);
                c.files
                    .nodes_of(&target)
                    .with_xattrs(entry.ok_or(Errno::EOPNOTSUPP)?, f)
            }
        }
    }
    /// [`Self::with`] for an `f` that may change them.
    fn change(
        &self,
        c: &Context<'_>,
        writes: Option<&MountPin>,
        f: &mut dyn FnMut(&mut Xattrs),
    ) -> Result<(), Errno> {
        match self {
            Self::Path { path, follow, .. } => {
                let fs = c.files.fs().allowed_by(writes);
                fs.change_xattrs(path, *follow, f)
            }
            _ => self.with(c, f),
        }
    }
    /// The attributes, of which a file that holds none has no value.
    fn read<T>(&self, c: &Context<'_>, f: impl Fn(&Xattrs) -> T, none: T) -> Result<T, Errno> {
        let mut out = None;
        match self.with(c, &mut |map| out = Some(f(map))) {
            Err(Errno::EOPNOTSUPP) => Ok(none),
            Err(e) => Err(e),
            Ok(()) => out.ok_or(Errno::EIO),
        }
    }
}

/// `import_xattr_name`: from 1 to 255 bytes, or `ERANGE`. A name an
/// io_uring request read as it was prepared ([`super::with_names`]) is that
/// one.
pub(crate) fn name(c: &Context<'_>, ptr: u64) -> Result<Vec<u8>, Errno> {
    if let Some(name) = super::read_before(ptr) {
        if name.is_empty() || name.len() > XATTR_NAME_MAX {
            return Err(ERANGE);
        }
        return Ok(name);
    }
    let mut name = Vec::new();
    loop {
        let mut byte = [0];
        c.mem
            .read(GuestAddr(ptr.wrapping_add(name.len() as u64)), &mut byte)
            .map_err(|_| Errno::EFAULT)?;
        if byte[0] == 0 {
            break;
        }
        if name.len() == XATTR_NAME_MAX {
            return Err(ERANGE);
        }
        name.push(byte[0]);
    }
    if name.is_empty() {
        return Err(ERANGE);
    }
    Ok(name)
}

/// `setxattr_copy`'s value of `size` bytes at `addr`, as io_uring reads it
/// when it prepares a request: no more than `XATTR_SIZE_MAX` (`E2BIG`),
/// then the bytes (`EFAULT`).
pub(crate) fn value(c: &Context<'_>, addr: u64, size: u64) -> Result<Vec<u8>, Errno> {
    if size > XATTR_SIZE_MAX {
        return Err(E2BIG);
    }
    let mut value = vec![0; size as usize];
    c.mem
        .read(GuestAddr(addr), &mut value)
        .map_err(|_| Errno::EFAULT)?;
    Ok(value)
}

/// Whether the file `d` holds is in a BPF file system, wherever its mount is
/// now.
fn opened_on_bpffs(c: &Context<'_>, d: &super::Descriptor) -> bool {
    match d.file.mount_statfs() {
        Some((stats, _)) => stats.is_some_and(|s| s.kind == paludarium_vfs::BPF_FS_MAGIC),
        None => crate::bpf_fs::holds(c, &d.path, false),
    }
}

/// `xattr_resolve_name`: a namespace the file system of `target` has, with
/// a name in it.
fn namespace(c: &Context<'_>, target: &Target, name: &[u8]) -> Result<(), Errno> {
    // sockfs has a `security.` of its own, which gives no name's value.
    if name == b"security." && target.on_sockfs() {
        return Err(Errno::EINVAL);
    }
    match target.namespaces(c).iter().find(|n| name.starts_with(n)) {
        Some(n) if name.len() == n.len() => Err(Errno::EINVAL),
        Some(_) => Ok(()),
        None => Err(Errno::EOPNOTSUPP),
    }
}

/// `xattr_permission`: `security.*` and `system.*` are left to the security
/// module and the file system, `trusted.*` needs `CAP_SYS_ADMIN` and not the
/// file's access, and `user.*` is for regular files, directories and, since
/// Linux's dc0876b9846d, sockets, whose access it needs; those of a sticky
/// directory or a socket only its owner or a caller with `CAP_FOWNER` may
/// change (a socket's since edc664da652c).
fn permitted(c: &Context<'_>, target: &Target, name: &[u8], write: bool) -> Result<(), Errno> {
    let (creds, stat) = (&c.process.credentials, target.stat());
    // `may_write_xattr`: not an immutable or append-only file (EPERM).
    if write {
        super::attributes::unchangeable(stat)?;
    }
    if name.starts_with(b"security.") || name.starts_with(b"system.") {
        return Ok(());
    }
    let refused = if write { Errno::EPERM } else { ENODATA };
    // `trusted.*` asks nothing of the file's access once CAP_SYS_ADMIN is
    // there.
    if name.starts_with(b"trusted.") {
        return if creds.may_administer() {
            Ok(())
        } else {
            Err(refused)
        };
    }
    // A pidfd's inode is a regular file's, which its status hides.
    let regular = |kind| kind == 0o100000 || kind == 0 && target.is_pidfd();
    let kind = stat.mode & S_IFMT;
    if name.starts_with(b"user.") {
        if !regular(kind) && kind != 0o040000 && kind != S_IFSOCK {
            return Err(refused);
        }
        if (kind == S_IFSOCK || kind == 0o040000 && stat.mode & 0o1000 != 0)
            && write
            && !crate::permissions::owner_or_capable(creds, stat)
        {
            return Err(Errno::EPERM);
        }
    }
    let mask = if write { MAY_WRITE } else { MAY_READ };
    target.permission(c, mask)
}

/// What the capability module asks of a change to a `security.*`
/// attribute (`cap_inode_setxattr`, `cap_inode_removexattr`): `CAP_SYS_ADMIN`,
/// but for the file capabilities, which `cap_convert_nscap` checks as they
/// are written and which need `CAP_SETFCAP` over the file to be removed.
fn security_permitted(
    creds: &Credentials,
    target: &Target,
    name: &[u8],
    remove: bool,
) -> Result<(), Errno> {
    if !name.starts_with(b"security.") || target.private() {
        return Ok(());
    }
    let allowed = if name == CAPS {
        !remove || crate::permissions::capable(creds, target.stat(), CAP_SETFCAP)
    } else {
        creds.may_administer()
    };
    if allowed { Ok(()) } else { Err(Errno::EPERM) }
}

/// The revision of a `struct vfs_cap_data` (or `vfs_ns_cap_data`) value:
/// 2 or 3 for one of that revision's size whose magic names it, whatever
/// its effective flag (`is_v2header`, `is_v3header`).
fn revision(value: &[u8]) -> Option<u32> {
    let revision = match value.len() {
        20 => VFS_CAP_REVISION_2,
        24 => VFS_CAP_REVISION_3,
        _ => return None,
    };
    let magic = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
    (magic & !VFS_CAP_FLAGS_EFFECTIVE == revision).then_some(revision)
}

/// `value`'s capabilities as a value of `revision`, the effective flag kept,
/// with `root` as the root ID of a revision 3 one.
fn capabilities(value: &[u8], revision: u32, root: u32) -> Vec<u8> {
    let magic = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
    let mut out = (revision | magic & VFS_CAP_FLAGS_EFFECTIVE)
        .to_le_bytes()
        .to_vec();
    out.extend_from_slice(&value[4..20]);
    if revision == VFS_CAP_REVISION_3 {
        out.extend_from_slice(&root.to_le_bytes());
    }
    out
}

/// `cap_convert_nscap`: a value of file capabilities as it is written. It
/// must be of revision 2 or 3 (`EINVAL`), and the caller needs
/// `CAP_SETFCAP` in a user namespace that maps the file's owner and group
/// (`EPERM`). One with `CAP_SETFCAP` over the file system's namespace (the
/// first) keeps a revision 2 value; any other value becomes a revision 3 one
/// whose root is the kernel ID of the root it names in the caller's
/// namespace (0 for revision 2), which that namespace must map (`EINVAL`).
fn written_capabilities(
    creds: &Credentials,
    stat: &FileStat,
    value: Vec<u8>,
) -> Result<Vec<u8>, Errno> {
    let Some(revision) = revision(&value) else {
        return Err(Errno::EINVAL);
    };
    if !crate::permissions::capable(creds, stat, CAP_SETFCAP) {
        return Err(Errno::EPERM);
    }
    if revision == VFS_CAP_REVISION_2 && creds.capable(CAP_SETFCAP) {
        return Ok(value);
    }
    let root = if revision == VFS_CAP_REVISION_3 {
        u32::from_le_bytes([value[20], value[21], value[22], value[23]])
    } else {
        0
    };
    let root = creds
        .user
        .kernel_of(crate::users::Ids::User, root)
        .ok_or(Errno::EINVAL)?;
    Ok(capabilities(&value, VFS_CAP_REVISION_3, root))
}

/// `cap_inode_getsecurity`: the stored file capabilities as the caller's
/// user namespace reads them. A root that it maps to an ID other than 0
/// gives a revision 3 value with that ID; a root that is root there or in a
/// namespace above gives a revision 2 one; any other root is `EOVERFLOW`,
/// and a stored value of neither revision `EINVAL`.
fn read_capabilities(creds: &Credentials, stored: &[u8]) -> Result<Vec<u8>, Errno> {
    let root = match revision(stored) {
        Some(VFS_CAP_REVISION_2) => 0,
        Some(_) => u32::from_le_bytes([stored[20], stored[21], stored[22], stored[23]]),
        None => return Err(Errno::EINVAL),
    };
    match creds.user.id_of(crate::users::Ids::User, root) {
        Some(mapped) if mapped != 0 => Ok(capabilities(stored, VFS_CAP_REVISION_3, mapped)),
        _ if creds.user.root_here_or_above(root) => Ok(capabilities(stored, VFS_CAP_REVISION_2, 0)),
        _ => Err(Errno::EOVERFLOW),
    }
}

/// `getxattr`: the name, then the file (as since Linux 6.13), then the value.
fn get(
    c: &Context<'_>,
    target: impl FnOnce(&Context<'_>) -> Result<Target, Errno>,
    [ptr, addr, size]: [u64; 3],
) -> Result<u64, Errno> {
    let name = name(c, ptr)?;
    let target = target(c)?;
    permitted(c, &target, &name, false)?;
    let protocol = target.protocol_name().filter(|_| name == SOCKPROTONAME);
    if protocol.is_none() {
        namespace(c, &target, &name)?;
    }
    let mut value = match protocol {
        Some(protocol) => protocol,
        None => target
            .read(c, |map| map.get(&name).cloned(), None)?
            .ok_or(ENODATA)?,
    };
    if name == CAPS {
        value = read_capabilities(&c.process.credentials, &value)?;
    }
    let length = value.len() as u64;
    if size != 0 {
        if length > size.min(XATTR_SIZE_MAX) {
            return Err(ERANGE);
        }
        output_struct(c, addr, &value)?;
    }
    Ok(length)
}

fn list(c: &Context<'_>, target: &Target, addr: u64, size: u64) -> Result<u64, Errno> {
    let administers = c.process.credentials.may_administer();
    let names = target.read(
        c,
        |map| {
            let mut names = Vec::new();
            for name in map.keys() {
                if administers || !name.starts_with(b"trusted.") {
                    names.extend_from_slice(name);
                    names.push(0);
                }
            }
            names
        },
        Vec::new(),
    )?;
    // A socket's own attributes, then its protocol's name
    // (`sockfs_listxattr`).
    let mut names = names;
    if target.protocol_name().is_some() {
        names.extend_from_slice(SOCKPROTONAME);
        names.push(0);
    }
    let length = names.len() as u64;
    if size != 0 {
        // `listxattr` copies at most XATTR_LIST_MAX, and says so of a list
        // that does not fit a buffer of that size.
        if length > size.min(XATTR_LIST_MAX) {
            return Err(if size >= XATTR_LIST_MAX {
                E2BIG
            } else {
                ERANGE
            });
        }
        output_struct(c, addr, &names)?;
    }
    Ok(length)
}

fn set(
    c: &Context<'_>,
    target: impl FnOnce(&Context<'_>) -> Result<Target, Errno>,
    [ptr, addr, size, flags]: [u64; 4],
) -> Result<u64, Errno> {
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(Errno::EINVAL);
    }
    let name = name(c, ptr)?;
    if size > XATTR_SIZE_MAX {
        return Err(E2BIG);
    }
    // A value an io_uring request read as it was prepared is that one.
    let mut value = match super::read_before_sized(addr, size) {
        Some(value) => value,
        None => {
            let mut value = vec![0; size as usize];
            c.mem
                .read(GuestAddr(addr), &mut value)
                .map_err(|_| Errno::EFAULT)?;
            value
        }
    };
    let target = target(c)?;
    let writes = target.want_write(c)?;
    let creds = &c.process.credentials;
    // `vfs_setxattr` converts file capabilities before it checks anything
    // else of the change, an empty value too (since Linux's 0f4a9e682f7f; 7.0
    // stores it unchecked).
    if name == CAPS {
        value = written_capabilities(creds, target.stat(), value)?;
    }
    permitted(c, &target, &name, true)?;
    security_permitted(creds, &target, &name, false)?;
    namespace(c, &target, &name)?;
    let limited: Option<&[u8]> = if target.on_sockfs() {
        Some(b"user.")
    } else if name.starts_with(b"security.") && target.on_bpffs(c) {
        Some(b"security.")
    } else {
        None
    };
    let mut result = Ok(0);
    target.change(c, writes.as_ref(), &mut |map| {
        let there = map.contains_key(&name);
        if let Err(refused) = crate::kept_xattrs::changeable(&name) {
            result = Err(refused);
        } else if limited.is_some_and(|limited| !within_limits(map, limited, value.len())) {
            result = Err(Errno::ENOSPC);
        } else if flags & XATTR_CREATE != 0 && there {
            result = Err(Errno::EEXIST);
        } else if flags & XATTR_REPLACE != 0 && !there {
            result = Err(ENODATA);
        } else {
            result = crate::kept_xattrs::insert(map, &name, &value).map(|()| 0);
            if result.is_ok() {
                crate::inotify::xattrs_changed();
            }
        }
    })?;
    result
}

/// `simple_xattr_limits_inc`: whether an inode with the attributes `map`,
/// whose `namespace` is limited, has room there for another value of `size`
/// bytes. The new one is counted before any it replaces is let go, so one
/// at the limit has no room even to replace a value.
fn within_limits(map: &Xattrs, namespace: &[u8], size: usize) -> bool {
    let held = map.iter().filter(|(name, _)| name.starts_with(namespace));
    let (count, bytes) = held.fold((0, 0), |(n, b), (_, v)| (n + 1, b + v.len()));
    count < SIMPLE_XATTR_MAX_NR && bytes + size <= SIMPLE_XATTR_MAX_SIZE
}

/// `removexattr`: the name, then the file (as since Linux 6.13).
fn remove(
    c: &Context<'_>,
    target: impl FnOnce(&Context<'_>) -> Result<Target, Errno>,
    ptr: u64,
) -> Result<u64, Errno> {
    let name = name(c, ptr)?;
    let target = target(c)?;
    let writes = target.want_write(c)?;
    permitted(c, &target, &name, true)?;
    security_permitted(&c.process.credentials, &target, &name, true)?;
    // What a security module would answer of a socket's
    // (`sockfs_security_xattr_set`), which there is none of.
    if target.on_sockfs() && name.starts_with(b"security.") && name != b"security." {
        return Err(EAGAIN);
    }
    namespace(c, &target, &name)?;
    let mut result = Err(ENODATA);
    target.change(c, writes.as_ref(), &mut |map| {
        if let Err(refused) = crate::kept_xattrs::changeable(&name) {
            result = Err(refused);
        } else if crate::kept_xattrs::remove(map, &name) {
            result = Ok(0);
            crate::inotify::xattrs_changed();
        }
    })?;
    result
}

/// `struct xattr_args` at `addr` of `size` bytes: its `value`, `size` and
/// `flags`.
fn args(c: &Context<'_>, addr: u64, size: u64) -> Result<[u64; 3], Errno> {
    let args = copy_struct(c, addr, size, XATTR_ARGS_SIZE_VER0)?;
    let field = |at: usize, width: usize| {
        let mut bytes = [0; 8];
        bytes[..width].copy_from_slice(&args[at..at + width]);
        u64::from_le_bytes(bytes)
    };
    Ok([field(0, 8), field(8, 4), field(12, 4)])
}

/// `fgetxattr` of the open file `d`, which io_uring's
/// `IORING_OP_FGETXATTR` may have from a registered slot: the name at
/// `ptr`, the value to `addr`, `size` bytes at most.
pub(crate) fn get_open(c: &Context<'_>, d: &super::Descriptor, a: [u64; 3]) -> Result<u64, Errno> {
    get(c, |_| Target::of(d.clone()), a)
}

/// `fsetxattr` of the open file `d`, as [`get_open`] for
/// `IORING_OP_FSETXATTR`: the name, the value, its size and the flags.
pub(crate) fn set_open(c: &Context<'_>, d: &super::Descriptor, a: [u64; 4]) -> Result<u64, Errno> {
    set(c, |_| Target::of(d.clone()), a)
}

/// `at_flags` of the `*xattrat` calls: only these two, or `EINVAL`.
fn at_flags(flags: u64) -> Result<(), Errno> {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// The calls, with `n` from 188 to 199 (which, as since Linux 6.13, read a
/// name before they find the file), and `setxattrat` (463),
/// `getxattrat` (464), `listxattrat` (465) and `removexattrat` (466) of
/// Linux 6.13.
pub(super) fn call(c: &Context<'_>, n: u64, a: [u64; 6]) -> Result<u64, Errno> {
    let at = [a[0], a[1], a[2]];
    match n {
        188 | 189 => set(
            c,
            |c| Target::at_path(c, a[0], n == 188),
            [a[1], a[2], a[3], a[4]],
        ),
        190 => set(
            c,
            |c| Target::at_descriptor_or_here(c, a[0]),
            [a[1], a[2], a[3], a[4]],
        ),
        191 | 192 => get(
            c,
            |c| Target::at_path(c, a[0], n == 191),
            [a[1], a[2], a[3]],
        ),
        193 => get(
            c,
            |c| Target::at_descriptor_or_here(c, a[0]),
            [a[1], a[2], a[3]],
        ),
        194 | 195 => list(c, &Target::at_path(c, a[0], n == 194)?, a[1], a[2]),
        196 => list(c, &Target::at_descriptor(c, a[0])?, a[1], a[2]),
        197 | 198 => remove(c, |c| Target::at_path(c, a[0], n == 197), a[1]),
        199 => remove(c, |c| Target::at_descriptor(c, a[0]), a[1]),
        463 => {
            let [value, size, flags] = args(c, a[4], a[5])?;
            at_flags(a[2])?;
            set(c, |c| Target::at(c, at, true), [a[3], value, size, flags])
        }
        464 => {
            let [value, size, flags] = args(c, a[4], a[5])?;
            if flags != 0 {
                return Err(Errno::EINVAL);
            }
            at_flags(a[2])?;
            get(c, |c| Target::at(c, at, true), [a[3], value, size])
        }
        465 => {
            at_flags(a[2])?;
            list(c, &Target::at(c, at, false)?, a[3], a[4])
        }
        _ => {
            at_flags(a[2])?;
            remove(c, |c| Target::at(c, at, false), a[3])
        }
    }
}
