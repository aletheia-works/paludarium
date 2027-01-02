//! Landlock (`landlock_create_ruleset`, `landlock_add_rule`,
//! `landlock_restrict_self`), as Linux's `security/landlock` restricts a
//! thread's access to file hierarchies and to TCP and UDP ports, what
//! capabilities and namespaces it may use and what it may reach outside its
//! domain. This is ABI version 12: the file system access rights of versions 1
//! to 3 (`LANDLOCK_ACCESS_FS_EXECUTE` to `LANDLOCK_ACCESS_FS_TRUNCATE`, with
//! `REFER`), TCP `bind` and `connect` by port (version 4), `ioctl` on devices
//! (`LANDLOCK_ACCESS_FS_IOCTL_DEV`, version 5), the abstract unix socket and
//! signal scopes (version 6), the logging flags of `landlock_restrict_self`
//! (version 7, accepted; nothing is logged), `LANDLOCK_RESTRICT_SELF_TSYNC`
//! (version 8), finding a unix socket by its file (version 9), UDP ports and
//! the quiet masks, which are checked alone (version 10), `no_new_privs` set
//! with a ruleset (version 11) and the rights to use capabilities and
//! namespaces (version 12), with errata 1 to 5.
//!
//! A domain is a stack of up to 16 layers, one for each enforced ruleset.
//! Each layer handles some access rights and allows them only beneath the
//! files and directories its rules name; an access is allowed when every
//! layer that handles it has a rule granting it on the file or one of its
//! ancestors. Rules name objects by device and inode, as Linux ties them to
//! inodes, so they follow a renamed directory and every link of a file, and
//! ports by number.
//!
//! A domain made from another shares its layers, so what lives inside a
//! layer is what has that layer too: a scope keeps a thread from all else.
//!
//! The checks here ask what each layer allows at a place ([`Domain::rights`])
//! and compare that with what the call needs.
use crate::syscalls::Context;
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::{Errno, GuestAddr};
use paludarium_vfs::Route;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The ABI version `LANDLOCK_CREATE_RULESET_VERSION` reports.
const ABI: u64 = 12;
const CREATE_RULESET_VERSION: u64 = 1;
const CREATE_RULESET_ERRATA: u64 = 2;
/// The errata `LANDLOCK_CREATE_RULESET_ERRATA` reports, as Linux's
/// `security/landlock/errata`: 1, only TCP sockets meet the TCP rights (no
/// other stream protocol is here); 2, threads of one process may always
/// signal each other; 3, a disconnected directory widens no right (no bind
/// mount moves one here); 4, a whiteout needs `MAKE_REG`; 5, a layer that
/// handles no file right does not deny `REFER` (0ad8ea7fa7dc).
const ERRATA: u64 = 0b1_1111;
const RULE_PATH_BENEATH: u64 = 1;
const RULE_NET_PORT: u64 = 2;
const RULE_NAMESPACE: u64 = 3;
const RULE_CAPABILITY: u64 = 4;
const ADD_RULE_QUIET: u32 = 1;
/// Linux's `LANDLOCK_MAX_NUM_LAYERS`.
const MAX_LAYERS: usize = 16;

pub(crate) const EXECUTE: u64 = 1 << 0;
pub(crate) const WRITE_FILE: u64 = 1 << 1;
pub(crate) const READ_FILE: u64 = 1 << 2;
pub(crate) const READ_DIR: u64 = 1 << 3;
pub(crate) const REMOVE_DIR: u64 = 1 << 4;
pub(crate) const REMOVE_FILE: u64 = 1 << 5;
pub(crate) const MAKE_CHAR: u64 = 1 << 6;
pub(crate) const MAKE_DIR: u64 = 1 << 7;
pub(crate) const MAKE_REG: u64 = 1 << 8;
pub(crate) const MAKE_SOCK: u64 = 1 << 9;
pub(crate) const MAKE_FIFO: u64 = 1 << 10;
pub(crate) const MAKE_BLOCK: u64 = 1 << 11;
pub(crate) const MAKE_SYM: u64 = 1 << 12;
pub(crate) const REFER: u64 = 1 << 13;
pub(crate) const TRUNCATE: u64 = 1 << 14;
pub(crate) const IOCTL_DEV: u64 = 1 << 15;
/// Finding a unix socket by its file (ABI 9).
const RESOLVE_UNIX: u64 = 1 << 16;
/// Every file system access right of this ABI.
pub(crate) const FS: u64 = (1 << 17) - 1;
/// The rights a rule on a file that is not a directory may grant.
const ACCESS_FILE: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV | RESOLVE_UNIX;
const BIND_TCP: u64 = 1 << 0;
const CONNECT_TCP: u64 = 1 << 1;
const BIND_UDP: u64 = 1 << 2;
const CONNECT_SEND_UDP: u64 = 1 << 3;
/// Every network access right of this ABI.
const NET: u64 = (1 << 4) - 1;
pub(crate) const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub(crate) const SCOPE_SIGNAL: u64 = 1 << 1;
/// Every scope of this ABI.
const SCOPE: u64 = (1 << 2) - 1;
// LANDLOCK_PERMISSION_*.
const NAMESPACE_USE: u64 = 1 << 0;
const CAPABILITY_USE: u64 = 1 << 1;
const RESTRICT_SELF_LOG_SUBDOMAINS_OFF: u32 = 1 << 2;
const RESTRICT_SELF_TSYNC: u32 = 1 << 3;
const RESTRICT_SELF_NO_NEW_PRIVS: u32 = 1 << 4;
/// Every `landlock_restrict_self` flag of this ABI.
const RESTRICT_SELF: u32 = (1 << 5) - 1;

/// The ID of the next layer a `landlock_restrict_self` makes.
static LAYERS: AtomicU64 = AtomicU64::new(1);

/// A file or directory, as `stat` names it: device and inode.
pub(crate) type Object = (u64, u64);

/// A ruleset being built, behind a `[landlock-ruleset]` descriptor.
pub(crate) struct Ruleset {
    handled: u64,
    handled_net: u64,
    scoped: u64,
    /// Whether it names file and network rights whose denials are not to be
    /// logged, for rules to mark what that holds for.
    quiet: (bool, bool),
    rules: Mutex<BTreeMap<Object, u64>>,
    ports: Mutex<BTreeMap<u16, u64>>,
    /// The namespace types its rules leave usable, if it handles them.
    namespaces: Option<AtomicU64>,
    /// The capabilities its rules leave usable, if it handles them.
    capabilities: Option<AtomicU64>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}

/// An enforced ruleset.
#[derive(Debug)]
struct Layer {
    id: u64,
    /// The file system rights it handles, with `REFER` when there are any:
    /// such a layer denies `REFER` whether or not its ruleset named it.
    files: u64,
    /// The network rights it handles.
    net: u64,
    /// What it scopes.
    scopes: u64,
    /// What its rules allow on and beneath each object.
    rules: BTreeMap<Object, u64>,
    /// What its rules allow on each port.
    ports: BTreeMap<u16, u64>,
    /// The namespace types (`CLONE_NEW*`) it leaves usable.
    namespaces: u64,
    /// The capabilities it leaves usable.
    capabilities: u64,
}

/// The layers a thread is under, the oldest first.
#[derive(Debug)]
pub(crate) struct Domain(Vec<Arc<Layer>>);

impl Domain {
    /// What each layer allows of the file system rights `wanted` to one who
    /// is at all of `places`: what it does not handle, and what its rules on
    /// them add up to. Looks at no more of them than it takes.
    fn rights(
        &self,
        identity: Identity<'_>,
        places: impl Iterator<Item = Route>,
        wanted: u64,
    ) -> Vec<u64> {
        self.rights_among(places.filter_map(|place| (identity.object)(&place)), wanted)
    }
    /// [`Self::rights`] by the objects at those places. Looks at no more of them
    /// than it takes.
    fn rights_among(&self, mut objects: impl Iterator<Item = Object>, wanted: u64) -> Vec<u64> {
        let mut rights: Vec<u64> = self.0.iter().map(|l| wanted & !l.files).collect();
        while rights.iter().any(|r| *r != wanted) {
            let Some(object) = objects.next() else {
                break;
            };
            for (right, layer) in rights.iter_mut().zip(&self.0) {
                *right |= wanted & layer.rules.get(&object).copied().unwrap_or(0);
            }
        }
        rights
    }
    /// What all the layers allow of `wanted` on the file at `path`.
    fn allowed(&self, identity: Identity<'_>, path: &Route, wanted: u64) -> u64 {
        let rights = self.rights(identity, identity.upwards(path.clone()), wanted);
        rights.iter().fold(wanted, |all, r| all & r)
    }
    /// What all the layers allow of `wanted` on the file that `objects` are, with
    /// what is above it.
    fn allowed_among(&self, objects: impl Iterator<Item = Object>, wanted: u64) -> u64 {
        let rights = self.rights_among(objects, wanted);
        rights.iter().fold(wanted, |all, r| all & r)
    }
}

/// A thread's domain, kept with its credentials: threads, processes and
/// `execve` keep it, and it can only grow.
#[derive(Clone, Debug, Default)]
pub struct Landlock(Option<Arc<Domain>>);

impl PartialEq for Landlock {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}
impl Eq for Landlock {}

impl Landlock {
    /// Whether a domain handles any file system right, which then refuses
    /// `mount` and `umount2` (`hook_sb_mount`, `hook_sb_umount`).
    pub(crate) fn handles_fs(&self) -> bool {
        self.on_files().is_some()
    }
    /// The domain, if it handles any file system right.
    fn on_files(&self) -> Option<&Domain> {
        let domain = self.0.as_deref()?;
        domain.0.iter().any(|l| l.files != 0).then_some(domain)
    }
    /// The domain's layers, the oldest first.
    fn layers(&self) -> &[Arc<Layer>] {
        self.0.as_deref().map_or(&[], |d| &d.0)
    }
    /// `EPERM` unless every layer lets the thread make and enter namespaces
    /// of all the types in `flags` (`CLONE_NEW*`).
    pub(crate) fn namespaces(&self, flags: u64) -> Result<(), Errno> {
        let flags = flags & crate::namespaces::ALL;
        if self.layers().iter().any(|l| flags & !l.namespaces != 0) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
    /// Whether every layer leaves the capabilities `wanted` usable. They are
    /// held all the same, as `/proc` and `capget` show them.
    pub(crate) fn leaves(&self, wanted: u64) -> bool {
        self.layers()
            .iter()
            .all(|layer| wanted & !layer.capabilities == 0)
    }
    /// Whether a layer handles the network right `right`.
    fn handles_net(&self, right: u64) -> bool {
        self.layers().iter().any(|layer| layer.net & right != 0)
    }
    /// Whether every layer that handles the network right `right` allows it
    /// on `port`.
    fn on_port(&self, port: u16, right: u64) -> bool {
        let allows = |layer: &Layer| layer.ports.get(&port).is_some_and(|r| r & right != 0);
        self.layers()
            .iter()
            .all(|layer| layer.net & right == 0 || allows(layer))
    }
    /// Whether what this domain is for lives inside `layer`.
    fn inside(&self, layer: &Layer) -> bool {
        self.layers().iter().any(|l| l.id == layer.id)
    }
}

/// Whether `client` may not reach what belongs to `server` for `scope`: one
/// of the client's layers scopes it, and the server is not inside that one.
pub(crate) fn scoped(client: &Landlock, server: &Landlock, scope: u64) -> bool {
    client
        .layers()
        .iter()
        .any(|layer| layer.scopes & scope != 0 && !server.inside(layer))
}

/// A domain whose layers scope `scopes` and have the IDs `ids`, for tests.
#[cfg(test)]
pub(crate) fn scoping(scopes: &[u64], ids: &[u64]) -> Landlock {
    let layer = |(&scopes, &id): (&u64, &u64)| {
        Arc::new(Layer {
            id,
            files: 0,
            net: 0,
            scopes,
            rules: BTreeMap::new(),
            ports: BTreeMap::new(),
            namespaces: u64::MAX,
            capabilities: u64::MAX,
        })
    };
    Landlock(Some(Arc::new(Domain(
        scopes.iter().zip(ids).map(layer).collect(),
    ))))
}

/// Whether `tracer` may act on `tracee`, as far as their domains go: the
/// tracee is inside the newest of the tracer's layers, if it has any.
pub(crate) fn may_trace(tracer: &Landlock, tracee: &Landlock) -> bool {
    tracer
        .layers()
        .last()
        .is_none_or(|newest| tracee.inside(newest))
}

/// The directory that holds the file at the resolved path `path`: the one
/// it is in, and for the root of a mount the one the mount point is in; `/`
/// is its own.
pub(crate) fn parent(c: &Context<'_>, path: &Route) -> Route {
    Identity::of(c, &|_| None).parent(path)
}

/// `path`, the kernel's own name of a file, and the directories above it by
/// that name, up to `/`.
pub(crate) fn upwards(path: Route) -> impl Iterator<Item = Route> {
    std::iter::successors(Some(path), |at| (*at != b"/").then(|| at.parent()))
}

/// How a check names the object at a resolved path, and how it finds the
/// directory that holds a place: the one the file is in, also below what
/// covers that since (`Walks::holder`), for the root of a mount the one the
/// mount point is in, and none for the root.
#[derive(Clone, Copy)]
pub(crate) struct Identity<'a> {
    object: &'a dyn Fn(&Route) -> Option<Object>,
    files: &'a crate::files::Files,
}
impl<'a> Identity<'a> {
    /// One that names objects with `object` and goes up as the files of the
    /// caller hold one another.
    pub(crate) fn of(c: &'a Context<'_>, object: &'a dyn Fn(&Route) -> Option<Object>) -> Self {
        Self::on(c.files, object)
    }
    /// [`Self::of`] for a caller with no context.
    pub(crate) fn on(
        files: &'a crate::files::Files,
        object: &'a dyn Fn(&Route) -> Option<Object>,
    ) -> Self {
        Self { object, files }
    }
    /// `path` and the directories above it, up to the root.
    fn upwards(self, path: Route) -> impl Iterator<Item = Route> + 'a {
        std::iter::successors(Some(path), move |at| self.holder(at))
    }
    /// The directory that holds `path`; the root is its own.
    fn parent(self, path: &Route) -> Route {
        let held = self.holder(path);
        held.unwrap_or_else(|| Route::from_root("/"))
    }
    /// The directory that holds `at`, and none for the root. A place with no
    /// start is held by what its text tells, with no look at the mounts: the
    /// root for the empty path of a file that has none.
    fn holder(self, at: &Route) -> Option<Route> {
        if !at.keeps_start() {
            return (*at != b"/").then(|| at.parent());
        }
        // Each step up has a shorter path, so the way up ends.
        let held = self.files.fs().holder(at)?;
        (held.len() < at.len()).then_some(held)
    }
}

/// `request` on the file or directory at the resolved path `path`, `EACCES`
/// when a layer does not allow it.
pub(crate) fn check(c: &Context<'_>, path: &Route, request: u64) -> Result<(), Errno> {
    check_with(
        &c.process.credentials.landlock,
        Identity::of(c, &|p| crate::files::identity(c, p)),
        path,
        request,
    )
}

/// [`check`] for a caller with no context, naming objects with `identity`.
pub(crate) fn check_with(
    landlock: &Landlock,
    identity: Identity<'_>,
    path: &Route,
    request: u64,
) -> Result<(), Errno> {
    match &landlock.0 {
        Some(domain) if domain.allowed(identity, path, request) != request => Err(Errno::EACCES),
        _ => Ok(()),
    }
}

/// [`check`] by the objects of the file and of what is above it.
pub(crate) fn check_among(
    c: &Context<'_>,
    objects: impl Iterator<Item = Object>,
    request: u64,
) -> Result<(), Errno> {
    match &c.process.credentials.landlock.0 {
        Some(domain) if domain.allowed_among(objects, request) != request => Err(Errno::EACCES),
        _ => Ok(()),
    }
}

/// Whether the caller may reach the unix socket whose file is at the resolved
/// `path` and which a thread in `server` made (`EACCES`): each layer that
/// handles `RESOLVE_UNIX` has to allow it there, unless the server is inside
/// that layer.
pub(crate) fn resolve_unix(c: &Context<'_>, path: &Route, server: &Landlock) -> Result<(), Errno> {
    let Some(domain) = c.process.credentials.landlock.on_files() else {
        return Ok(());
    };
    let object = |p: &Route| crate::files::identity(c, p);
    let identity = Identity::of(c, &object);
    let rights = domain.rights(identity, identity.upwards(path.clone()), RESOLVE_UNIX);
    let mut layers = rights.iter().zip(&domain.0);
    if layers.all(|(right, layer)| *right != 0 || server.inside(layer)) {
        Ok(())
    } else {
        Err(Errno::EACCES)
    }
}

/// The rights an open needs (`READ_DIR` for a directory,
/// else `READ_FILE`, `WRITE_FILE` and `EXECUTE` as its mode asks) on the
/// file at `path`, with `stat` its status. Returns the rights the open file
/// description keeps (`TRUNCATE`, and `IOCTL_DEV` for a device), all of them
/// for a thread without a domain.
pub(crate) fn open(
    c: &Context<'_>,
    path: &Route,
    stat: &FileStat,
    read: bool,
    write: bool,
    exec: bool,
) -> Result<u64, Errno> {
    open_as(
        c,
        Identity::of(c, &|p| crate::files::identity(c, p)),
        path,
        stat,
        (read, write, exec),
    )
}

/// [`open`] with objects named by `identity`, to read, write and execute as
/// `access` tells.
pub(crate) fn open_as(
    c: &Context<'_>,
    identity: Identity<'_>,
    path: &Route,
    stat: &FileStat,
    access: (bool, bool, bool),
) -> Result<u64, Errno> {
    open_by(c, stat, access, |domain, full| {
        domain.allowed(identity, path, full)
    })
}

/// [`open`] by the objects of the file and of what is above it, to read, write
/// and execute as `access` tells.
pub(crate) fn open_among(
    c: &Context<'_>,
    objects: impl Iterator<Item = Object>,
    stat: &FileStat,
    access: (bool, bool, bool),
) -> Result<u64, Errno> {
    open_by(c, stat, access, |domain, full| {
        domain.allowed_among(objects, full)
    })
}

/// [`open`] where `allowed` tells what the domain allows of the rights it is
/// given.
fn open_by(
    c: &Context<'_>,
    stat: &FileStat,
    (read, write, exec): (bool, bool, bool),
    allowed: impl FnOnce(&Domain, u64) -> u64,
) -> Result<u64, Errno> {
    let Some(domain) = c.process.credentials.landlock.on_files() else {
        return Ok(FS);
    };
    let mut request = 0;
    if read {
        request = if stat.mode & 0o170000 == 0o040000 {
            READ_DIR
        } else {
            READ_FILE
        };
    }
    if write {
        request |= WRITE_FILE;
    }
    if exec {
        request |= EXECUTE;
    }
    let mut full = request | TRUNCATE;
    if is_device(stat) {
        full |= IOCTL_DEV;
    }
    let allowed = allowed(domain, full);
    if request & !allowed != 0 {
        return Err(Errno::EACCES);
    }
    Ok(allowed)
}

/// `is_device`: a character or block device.
pub(crate) fn is_device(stat: &FileStat) -> bool {
    matches!(stat.mode & 0o170000, 0o020000 | 0o060000)
}

/// `hook_file_ioctl`: `ioctl` command `command` on an open file description
/// whose open kept the rights `allowed`, with `stat` its status. A device
/// needs `IOCTL_DEV` unless the command is one `do_vfs_ioctl` answers for
/// every file (`is_masked_device_ioctl`); as Linux's, this holds whoever
/// calls, with or without a domain.
pub(crate) fn ioctl(allowed: u64, stat: &FileStat, command: u32) -> Result<(), Errno> {
    const MASKED: [u32; 14] = [
        0x5451,      // FIOCLEX
        0x5450,      // FIONCLEX
        0x5421,      // FIONBIO
        0x5452,      // FIOASYNC
        0x5460,      // FIOQSIZE
        0xc004_5877, // FIFREEZE
        0xc004_5878, // FITHAW
        0xc020_660b, // FS_IOC_FIEMAP
        0x2,         // FIGETBSZ
        0x4004_9409, // FICLONE
        0x4020_940d, // FICLONERANGE
        0xc018_9436, // FIDEDUPERANGE
        0x8011_1500, // FS_IOC_GETFSUUID
        0x8081_1501, // FS_IOC_GETFSSYSFSPATH
    ];
    if allowed & IOCTL_DEV != 0 || !is_device(stat) || MASKED.contains(&command) {
        Ok(())
    } else {
        Err(Errno(13))
    }
}

/// What a socket does with the address it is given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Names {
    Bind,
    Connect,
    /// Sends a datagram to it.
    Send,
}

/// Whether a TCP socket, or a UDP one for `udp`, of `v6` or IPv4 may do
/// `what` with the address `raw`, before the protocol looks at it: `EACCES`
/// when a layer does not allow the port, after what [`port_of`] finds wrong.
pub(crate) fn socket(
    c: &Context<'_>,
    (udp, v6): (bool, bool),
    raw: &[u8],
    what: Names,
) -> Result<(), Errno> {
    let right = match (udp, what) {
        (false, Names::Bind) => BIND_TCP,
        (false, _) => CONNECT_TCP,
        (true, Names::Bind) => BIND_UDP,
        (true, _) => CONNECT_SEND_UDP,
    };
    let landlock = &c.process.credentials.landlock;
    if !landlock.handles_net(right) {
        return Ok(());
    }
    match port_of(v6, raw, what)? {
        Some(port) if !landlock.on_port(port, right) => Err(Errno::EACCES),
        _ => Ok(()),
    }
}

/// Whether a UDP socket without a port may be given one as it connects or
/// sends: where it may bind to port 0, which asks for any.
pub(crate) fn any_udp_port(c: &Context<'_>) -> Result<(), Errno> {
    if c.process.credentials.landlock.on_port(0, BIND_UDP) {
        Ok(())
    } else {
        Err(Errno::EACCES)
    }
}

/// The port the address `raw` names for a socket of `v6` or IPv4 that does
/// `what` with it; none for one that asks for no port: `AF_UNSPEC` to
/// connect, which undoes a connection, and a family that is neither IPv4's
/// nor IPv6's, which is the protocol's to refuse. Too short an address is
/// `EINVAL`, and so is the other family's. A datagram to an `AF_UNSPEC`
/// address goes to IPv4's from an IPv4 socket and is `EACCES` from an IPv6
/// one, which another thread may be turning into an IPv4 one.
fn port_of(v6: bool, raw: &[u8], what: Names) -> Result<Option<u16>, Errno> {
    const UNSPEC: u16 = 0;
    const V4: u16 = 2;
    const V6: u16 = 10;
    const EAFNOSUPPORT: Errno = Errno(97);
    let &[a, b, ref rest @ ..] = raw else {
        return Err(Errno::EINVAL);
    };
    let family = u16::from_le_bytes([a, b]);
    let as_v6 = match (family, what) {
        (UNSPEC, Names::Connect) => return Ok(None),
        (UNSPEC, Names::Send) if v6 => return Err(Errno::EACCES),
        // It stands for the socket's own family.
        (UNSPEC, _) => v6,
        (V4, _) => false,
        (V6, _) => true,
        _ => return Ok(None),
    };
    // An IPv6 address may lack its last field, the scope.
    if raw.len() < if as_v6 { 24 } else { 16 } {
        return Err(Errno::EINVAL);
    }
    let binds = family == UNSPEC && what == Names::Bind;
    match rest {
        // IPv6 does not bind one, and IPv4 only the address 0.0.0.0.
        _ if binds && v6 => Err(EAFNOSUPPORT),
        [_, _, ip @ ..] if binds && !ip.starts_with(&[0; 4]) => Err(EAFNOSUPPORT),
        &[high, low, ..] if as_v6 == v6 => Ok(Some(u16::from_be_bytes([high, low]))),
        _ => Err(Errno::EINVAL),
    }
}

/// `get_mode_access`: the right to make a file of `mode` and device `rdev`.
/// A whiteout, a character device numbered 0, is guarded as a regular file
/// (erratum 4).
pub(crate) fn make_access(mode: u32, rdev: u64) -> u64 {
    match mode & 0o170000 {
        0o120000 => MAKE_SYM,
        0o040000 => MAKE_DIR,
        0o020000 if rdev == 0 => MAKE_REG,
        0o020000 => MAKE_CHAR,
        0o060000 => MAKE_BLOCK,
        0o010000 => MAKE_FIFO,
        0o140000 => MAKE_SOCK,
        _ => MAKE_REG,
    }
}

/// The right to remove the file of `stat`.
fn remove_access(stat: &FileStat) -> u64 {
    if is_directory(stat) {
        REMOVE_DIR
    } else {
        REMOVE_FILE
    }
}

fn is_directory(stat: &FileStat) -> bool {
    stat.mode & 0o170000 == 0o040000
}

/// How a file gets a name in another place.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Move {
    /// `link`: it keeps the old one.
    Link,
    /// `rename`, over a file that may be there.
    Rename,
    /// `RENAME_WHITEOUT`: a whiteout takes its place.
    Whiteout,
    /// `RENAME_EXCHANGE`: the file there takes its place.
    Exchange,
}
impl Move {
    /// What `renameat2` does with `flags`, which are valid.
    pub(crate) fn renaming(flags: u32) -> Self {
        match flags {
            2 => Self::Exchange,
            4.. => Self::Whiteout,
            _ => Self::Rename,
        }
    }
}

/// One of the two names of a move between directories.
struct End<'a> {
    path: &'a Route,
    /// The rights to make and remove names that the move needs in its
    /// directory.
    needs: u64,
    /// The status of the file that goes from here to the other end.
    leaves: Option<&'a FileStat>,
}

/// Moves the file at the resolved path `old` to `new`, given what is at
/// each. In one directory that needs the rights to make and remove the names
/// (`EACCES`); for two see [`between`].
pub(crate) fn moved(
    c: &Context<'_>,
    how: Move,
    old: (&Route, &FileStat),
    new: (&Route, Option<&FileStat>),
) -> Result<(), Errno> {
    moved_as(c, &|p| crate::files::identity(c, p), how, old, new)
}

/// [`moved`] with the objects that `object` names.
pub(crate) fn moved_as(
    c: &Context<'_>,
    object: &dyn Fn(&Route) -> Option<Object>,
    how: Move,
    (old, old_stat): (&Route, &FileStat),
    (new, new_stat): (&Route, Option<&FileStat>),
) -> Result<(), Errno> {
    let landlock = &c.process.credentials.landlock;
    let Some(domain) = landlock.on_files() else {
        return Ok(());
    };
    let made = |stat: &FileStat| make_access(stat.mode, stat.rdev);
    let removed = new_stat.map_or(0, remove_access);
    let (leaving, arriving) = match how {
        Move::Link => (0, 0),
        Move::Rename => (remove_access(old_stat), removed),
        // A whiteout is guarded as a regular file (erratum 4).
        Move::Whiteout => (remove_access(old_stat) | MAKE_REG, removed),
        Move::Exchange => {
            let other = new_stat.ok_or(Errno::ENOENT)?;
            (remove_access(old_stat) | made(other), removed)
        }
    };
    let arriving = arriving | made(old_stat);
    let identity = Identity::of(c, object);
    if identity.parent(old) == identity.parent(new) {
        return check_with(
            landlock,
            identity,
            &identity.parent(new),
            leaving | arriving,
        );
    }
    let from = End {
        path: old,
        needs: leaving,
        leaves: Some(old_stat),
    };
    let to = End {
        path: new,
        needs: arriving,
        leaves: new_stat.filter(|_| how == Move::Exchange),
    };
    let mount = c.files.fs().mount_root(&identity.parent(new));
    between(domain, identity, &mount, &from, &to)
}

/// A move between the directories of `a` and `b`, on the mount at `mount`.
/// Each directory has to allow what the move needs there (`EACCES`). Then
/// each has to allow `REFER`, and no file may gain a right by the move: else
/// it is `EXDEV`, on which a program copies the file instead.
fn between(
    domain: &Domain,
    identity: Identity<'_>,
    mount: &[u8],
    a: &End<'_>,
    b: &End<'_>,
) -> Result<(), Errno> {
    // What the rules on the root allow does not say that a file on another
    // mount had a right, so it is apart from what those below it allow.
    let root = Route::from_root("/");
    let below = |end: &End<'_>| {
        let above = identity.upwards(identity.parent(end.path));
        let places = above.filter(|p| *p != b"/" || mount == b"/");
        domain.rights(identity, places, FS)
    };
    let (at_a, at_b) = (below(a), below(b));
    let top = domain.rights(identity, std::iter::once(root), FS);
    let allowed = |below: &[u64]| below.iter().zip(&top).fold(FS, |all, (x, y)| all & (x | y));
    let (all_a, all_b) = (allowed(&at_a), allowed(&at_b));
    if a.needs & !all_a | b.needs & !all_b != 0 {
        return Err(Errno::EACCES);
    }
    if all_a & all_b == FS {
        return Ok(());
    }
    // A right is gained in a layer that allows it there and neither here nor
    // on the file itself. One that only directories have is none to a file.
    let gains = |end: &End<'_>, here: &[u64], there: &[u64]| {
        end.leaves.is_some_and(|stat| {
            let counts = if is_directory(stat) { FS } else { ACCESS_FILE };
            let own = domain.rights(identity, std::iter::once(end.path.clone()), FS);
            let had = here.iter().zip(&own).map(|(x, y)| x | y);
            there.iter().zip(had).any(|(t, h)| t & !h & counts != 0)
        })
    };
    if all_a & all_b & REFER == 0 || gains(a, &at_a, &at_b) || gains(b, &at_b, &at_a) {
        return Err(Errno(18)); // EXDEV
    }
    Ok(())
}

impl FileHandle for Ruleset {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Refusing
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(2)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// The ruleset behind descriptor `fd`: `EBADF` for none, `EBADFD` for
/// another kind of file.
fn ruleset(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = c.files.descriptor(u64::from(fd as u32))?.file;
    if file.as_any().is_some_and(|f| f.is::<Ruleset>()) {
        Ok(file)
    } else {
        Err(Errno(77))
    }
}

/// `landlock_create_ruleset(attr, size, flags)`.
pub(crate) fn sys_create_ruleset(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let (attr, size, flags) = (a[0], a[1], a[2] as u32 as u64);
    if flags != 0 {
        if attr != 0 || size != 0 {
            return Err(Errno::EINVAL);
        }
        return match flags {
            CREATE_RULESET_VERSION => Ok(ABI),
            CREATE_RULESET_ERRATA => Ok(ERRATA),
            _ => Err(Errno::EINVAL),
        };
    }
    // copy_min_struct_from_user: at least handled_access_fs, then
    // handled_access_net, scoped and, of each of the three, what of it is not
    // to be logged when denied, then handled_permissions, the fields of this
    // ABI; any other byte the caller gives must be zero.
    if attr == 0 {
        return Err(Errno::EFAULT);
    }
    if size < 8 {
        return Err(Errno::EINVAL);
    }
    if size > 4096 {
        return Err(Errno::E2BIG);
    }
    let bytes = crate::files::copy_known(c.mem, attr, size, 56)?;
    let field = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]));
    let (handled, handled_net, scoped) = (field(0), field(8), field(16));
    if handled & !FS != 0 || handled_net & !NET != 0 || scoped & !SCOPE != 0 {
        return Err(Errno::EINVAL);
    }
    let (quiet, quiet_net, quiet_scoped) = (field(24), field(32), field(40));
    if quiet & !handled != 0 || quiet_net & !handled_net != 0 || quiet_scoped & !scoped != 0 {
        return Err(Errno::EINVAL);
    }
    let permissions = field(48);
    if permissions & !(NAMESPACE_USE | CAPABILITY_USE) != 0 {
        return Err(Errno::EINVAL);
    }
    if handled | handled_net | scoped | permissions == 0 {
        return Err(Errno(42)); // ENOMSG
    }
    let ruleset = Arc::new(Ruleset {
        status: Default::default(),
        handled,
        handled_net,
        scoped,
        quiet: (quiet != 0, quiet_net != 0),
        rules: Mutex::default(),
        ports: Mutex::default(),
        namespaces: (permissions & NAMESPACE_USE != 0).then(AtomicU64::default),
        capabilities: (permissions & CAPABILITY_USE != 0).then(AtomicU64::default),
    });
    c.files
        .install(ruleset, true, c.group.nofile())
        .map(u64::from)
}

/// `landlock_add_rule(ruleset_fd, rule_type, rule_attr, flags)`. With
/// `LANDLOCK_ADD_RULE_QUIET` a rule may allow nothing, and its ruleset has to
/// name rights of its kind that are not to be logged; nothing is logged here.
pub(crate) fn sys_add_rule(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let quiet = match a[3] as u32 {
        0 => false,
        ADD_RULE_QUIET => true,
        _ => return Err(Errno::EINVAL),
    };
    let file = ruleset(c, a[0])?;
    let Some(ruleset) = file.as_any().and_then(|f| f.downcast_ref::<Ruleset>()) else {
        return Err(Errno(77));
    };
    match a[1] as u32 as u64 {
        RULE_PATH_BENEATH => {}
        RULE_NET_PORT => return add_port(c, ruleset, a[2], quiet),
        // The attributes of these say themselves what not to log.
        RULE_NAMESPACE if !quiet => {
            return add_usable(c, &ruleset.namespaces, NAMESPACE_USE, a[2]);
        }
        RULE_CAPABILITY if !quiet => {
            return add_usable(c, &ruleset.capabilities, CAPABILITY_USE, a[2]);
        }
        _ => return Err(Errno::EINVAL),
    }
    let mut attr = [0u8; 12];
    c.mem
        .read(GuestAddr(a[2]), &mut attr)
        .map_err(|_| Errno::EFAULT)?;
    let allowed = u64::from_le_bytes(attr[..8].try_into().unwrap_or([0; 8]));
    let parent_fd = i32::from_le_bytes(attr[8..].try_into().unwrap_or([0; 4]));
    if allowed == 0 && !quiet {
        return Err(Errno(42)); // ENOMSG
    }
    if allowed & !ruleset.handled != 0 || quiet && !ruleset.quiet.0 {
        return Err(Errno::EINVAL);
    }
    let (object, directory) = crate::files::rule_object(c, parent_fd)?;
    if !directory && allowed & !ACCESS_FILE != 0 {
        return Err(Errno::EINVAL);
    }
    *ruleset
        .rules
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(object)
        .or_insert(0) |= allowed;
    Ok(0)
}

/// `add_rule_net_port`: a `landlock_net_port_attr` at `at`, the rights
/// `allowed` on port `port`.
fn add_port(c: &Context<'_>, ruleset: &Ruleset, at: u64, quiet: bool) -> Result<u64, Errno> {
    let mut attr = [0u8; 16];
    c.mem
        .read(GuestAddr(at), &mut attr)
        .map_err(|_| Errno::EFAULT)?;
    let allowed = u64::from_le_bytes(attr[..8].try_into().unwrap_or([0; 8]));
    let port = u64::from_le_bytes(attr[8..].try_into().unwrap_or([0; 8]));
    if allowed == 0 && !quiet {
        return Err(Errno(42)); // ENOMSG
    }
    if allowed & !ruleset.handled_net != 0 || quiet && !ruleset.quiet.1 {
        return Err(Errno::EINVAL);
    }
    let Ok(port) = u16::try_from(port) else {
        return Err(Errno::EINVAL);
    };
    *ruleset
        .ports
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(port)
        .or_insert(0) |= allowed;
    Ok(0)
}

/// A rule of a `landlock_namespace_attr` or `landlock_capability_attr` at
/// `at`: the permission it is for, which has to be `own`, the namespace types
/// or capabilities it leaves usable, which `usable` gathers if the ruleset
/// handles them, and those whose denials are not to be logged. Ones there are
/// not change nothing.
fn add_usable(
    c: &Context<'_>,
    usable: &Option<AtomicU64>,
    own: u64,
    at: u64,
) -> Result<u64, Errno> {
    let [permission, allowed, quiet] = crate::syscalls::read_words::<3>(c.mem, at)?;
    if permission == 0 {
        return Err(Errno(42)); // ENOMSG
    }
    let usable = usable.as_ref().filter(|_| permission == own);
    let usable = usable.ok_or(Errno::EINVAL)?;
    if allowed | quiet == 0 {
        return Err(Errno(42));
    }
    usable.fetch_or(allowed, Ordering::SeqCst);
    Ok(0)
}

/// `landlock_restrict_self(ruleset_fd, flags)`: the thread's domain with the
/// ruleset as a new layer on top. An unknown flag is `EINVAL` before the
/// thread's privileges are asked (`EPERM`), as since Linux's c2fe8b60b8e4 (7.0
/// asks them first). `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` makes up for them:
/// the thread has `no_new_privs` from then on, once nothing can fail any more.
/// With `LANDLOCK_RESTRICT_SELF_TSYNC` every other thread's
/// too. The logging flags are taken and change nothing, as nothing is logged.
/// With `LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF`, and optionally
/// `LANDLOCK_RESTRICT_SELF_TSYNC`, a descriptor of -1 makes no new domain;
/// TSYNC then gives the other threads the caller's own, as Linux's does (the
/// check in its `syscalls.c` after 7.0, which the runner's kernel has).
pub(crate) fn sys_restrict_self(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    const CAP_SYS_ADMIN: u64 = 1 << 21;
    let flags = a[1] as u32;
    if flags & !RESTRICT_SELF != 0 {
        return Err(Errno::EINVAL);
    }
    let gives_up = c.process.no_new_privs || flags & RESTRICT_SELF_NO_NEW_PRIVS != 0;
    if !gives_up && !c.process.credentials.may_use(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    if a[0] as i32 == -1 && flags & !RESTRICT_SELF_TSYNC == RESTRICT_SELF_LOG_SUBDOMAINS_OFF {
        // Linux commits new credentials here too.
        if flags & RESTRICT_SELF_TSYNC != 0 {
            let domain = c.process.credentials.landlock.clone();
            c.process.credentials.landlock_sync = c.group.sync_landlock(c.tid, &domain);
            if c.process.no_new_privs {
                c.group.sync_no_new_privs();
            }
        } else {
            c.group.own_keyrings(c.tid);
        }
        return Ok(0);
    }
    let file = ruleset(c, a[0])?;
    let Some(ruleset) = file.as_any().and_then(|f| f.downcast_ref::<Ruleset>()) else {
        return Err(Errno(77));
    };
    let mut layers = c.process.credentials.landlock.layers().to_vec();
    if layers.len() >= MAX_LAYERS {
        return Err(Errno::E2BIG);
    }
    let rules = ruleset.rules.lock();
    let usable =
        |of: &Option<AtomicU64>| of.as_ref().map_or(u64::MAX, |of| of.load(Ordering::SeqCst));
    let ports = ruleset.ports.lock();
    layers.push(Arc::new(Layer {
        id: LAYERS.fetch_add(1, Ordering::Relaxed),
        files: match ruleset.handled {
            0 => 0,
            handled => handled | REFER,
        },
        net: ruleset.handled_net,
        scopes: ruleset.scoped,
        rules: rules.unwrap_or_else(PoisonError::into_inner).clone(),
        ports: ports.unwrap_or_else(PoisonError::into_inner).clone(),
        namespaces: usable(&ruleset.namespaces),
        capabilities: usable(&ruleset.capabilities),
    }));
    let domain = Landlock(Some(Arc::new(Domain(layers))));
    c.process.no_new_privs |= flags & RESTRICT_SELF_NO_NEW_PRIVS != 0;
    if flags & RESTRICT_SELF_TSYNC != 0 {
        // Every other thread takes the same domain when it next enters the
        // kernel, as Linux's task works do before they return to it; what
        // others see of them changes now.
        c.process.credentials.landlock_sync = c.group.sync_landlock(c.tid, &domain);
        if c.process.no_new_privs {
            c.group.sync_no_new_privs();
        }
    }
    c.process.credentials.landlock = domain;
    c.group
        .set_task_ids(c.tid, c.process.credentials.task_ids());
    if flags & RESTRICT_SELF_TSYNC == 0 {
        // With TSYNC, sync_landlock gave every thread new ones already.
        c.group.own_keyrings(c.tid);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_keeps_a_thread_inside_its_layer() {
        let none = Landlock::default();
        let parent = scoping(&[SCOPE_SIGNAL], &[1]);
        let child = scoping(&[SCOPE_SIGNAL, 0], &[1, 2]);
        let sibling = scoping(&[SCOPE_SIGNAL], &[3]);
        // No domain scopes nothing; a domain scoping signals reaches itself
        // and what descends from it, not what is outside.
        assert!(!scoped(&none, &parent, SCOPE_SIGNAL));
        assert!(scoped(&parent, &none, SCOPE_SIGNAL));
        assert!(!scoped(&parent, &child, SCOPE_SIGNAL));
        assert!(scoped(&parent, &sibling, SCOPE_SIGNAL));
        // Another scope is not asked for.
        assert!(!scoped(&parent, &none, SCOPE_ABSTRACT_UNIX_SOCKET));
        // The child's own layer scopes nothing, so its parent is reachable;
        // a layer that does scope keeps it from the parent.
        assert!(!scoped(&child, &parent, SCOPE_SIGNAL));
        let strict = scoping(&[0, SCOPE_SIGNAL], &[1, 4]);
        assert!(scoped(&strict, &parent, SCOPE_SIGNAL));
        // ptrace: a tracer reaches only what descends from its domain.
        assert!(may_trace(&none, &parent));
        assert!(may_trace(&parent, &child));
        assert!(!may_trace(&child, &parent));
        assert!(!may_trace(&parent, &none));
        assert!(!may_trace(&parent, &sibling));
    }

    /// The owner of a user namespace has every capability in it, as far as
    /// its domain leaves them usable, whoever it is used on.
    #[test]
    fn a_domain_takes_capabilities_from_a_namespaces_owner_too() {
        use crate::credentials::Credentials;
        const KILL: u64 = 1 << 5;
        let first = crate::users::first();
        let mut owner = Credentials {
            effective: 0,
            permitted: 0,
            ..Credentials::default()
        };
        let nested = crate::namespaces::Namespace::new_user(
            &Arc::default(),
            first,
            0xF000_2000,
            &owner,
            crate::users::Most::UNLIMITED,
        )
        .unwrap();
        let inside = owner.in_user_namespace(crate::users::UserNs(nested.clone()));
        let other = Credentials {
            uid: 7,
            euid: 7,
            suid: 7,
            ..inside
        };
        let uses = |owner: &Credentials| {
            (
                owner.capable_in(KILL, &nested),
                owner.task_ids().may_signal(&other.task_ids()),
            )
        };
        assert_eq!(uses(&owner), (true, true));
        let without = |kept: u64| {
            Landlock(Some(Arc::new(Domain(vec![Arc::new(Layer {
                namespaces: u64::MAX,
                capabilities: kept,
                id: 1,
                files: 0,
                net: 0,
                scopes: 0,
                rules: BTreeMap::new(),
                ports: BTreeMap::new(),
            })]))))
        };
        owner.landlock = without(KILL);
        assert_eq!(uses(&owner), (true, true));
        owner.landlock = without(!KILL);
        assert_eq!(uses(&owner), (false, false));
    }

    #[test]
    fn make_access_follows_the_file_type() {
        assert_eq!(make_access(0o100644, 0), MAKE_REG);
        assert_eq!(make_access(0, 0), MAKE_REG);
        assert_eq!(make_access(0o040755, 0), MAKE_DIR);
        assert_eq!(make_access(0o120777, 0), MAKE_SYM);
        assert_eq!(make_access(0o010644, 0), MAKE_FIFO);
        assert_eq!(make_access(0o140755, 0), MAKE_SOCK);
        // A whiteout is guarded as a regular file (erratum 4).
        assert_eq!(make_access(0o020000, 0), MAKE_REG);
        assert_eq!(make_access(0o020644, 0x0103), MAKE_CHAR);
        assert_eq!(make_access(0o060644, 0x0801), MAKE_BLOCK);
    }
}
