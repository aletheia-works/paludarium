//! AF_UNIX sockets made with `socket` or `socketpair`: `SOCK_STREAM` and
//! `SOCK_SEQPACKET` sockets that bind to a name, listen, accept and connect,
//! and `SOCK_DGRAM` sockets that bind, connect and send to such names, as
//! Linux's `af_unix.c` does. A `socketpair`'s two sockets start connected to
//! each other, unnamed ([`pair`]).
//!
//! Each socket holds one end of a socket pair ([`SocketPairEnd`]) from the
//! start, unconnected, and a stream or packet socket keeps the other: a
//! connection to a listener gives that other end to the socket the listener
//! accepts. Once connected, the socket reads, writes, passes descriptors and
//! takes options as a `socketpair` end does, through that end, which the file
//! shows as itself. A datagram socket's end is only its receive queue, which
//! what any socket sends to it joins ([`UnixSocket::receive_datagram`]).
use crate::events::{CLOEXEC, NONBLOCK, ReadinessHub};
use crate::sockets::SocketPairEnd;
use crate::syscalls::Context;
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::{Errno, GuestAddr};
use paludarium_vfs::Route;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

const EPROTONOSUPPORT: Errno = Errno(93);
const ESOCKTNOSUPPORT: Errno = Errno(94);
const EADDRINUSE: Errno = Errno(98);
const EISCONN: Errno = Errno(106);
const ENOTCONN: Errno = Errno(107);
const ECONNREFUSED: Errno = Errno(111);
const ECONNRESET: Errno = Errno(104);
const EOPNOTSUPP: Errno = Errno(95);
const EPERM: Errno = Errno(1);
const EPROTOTYPE: Errno = Errno(91);
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_SEQPACKET: u32 = 5;
/// The `sk_state`s an AF_UNIX socket has, as `sock_diag` shows them.
const TCP_ESTABLISHED: u8 = 1;
const TCP_CLOSE: u8 = 7;
const TCP_LISTEN: u8 = 10;
/// `net.unix.max_dgram_qlen`: a datagram socket's queue is full past it.
const MAX_DGRAM_QLEN: usize = 10;
const POLLHUP: u32 = 0x10;
/// `net.core.somaxconn`.
const SOMAXCONN: usize = 4096;
/// `offsetof(struct sockaddr_un, sun_path)`, and the whole structure.
const SUN_PATH: usize = 2;
const SOCKADDR_UN: usize = 110;

/// The abstract names bound in a network namespace, by socket type and
/// name, as Linux's `unix_socket_table` hashes them with the type, so that
/// sockets of different types can share one; and where an autobind looks
/// for the next free one. A socket bound to a path is found by its socket
/// file instead, by the file's mount and inode, as Linux's
/// `unix_find_socket_byinode`, in every namespace of the machine.
#[derive(Default)]
pub(crate) struct Names {
    bound: Mutex<Bound>,
    files: Arc<Mutex<BTreeMap<Inode, Weak<UnixSocket>>>>,
    next: AtomicU32,
    /// Every socket made in the namespace, as Linux's `net->unx.table`
    /// holds them, which `sock_diag` lists.
    all: Mutex<Vec<Weak<UnixSocket>>>,
    /// Sockets closed while another still holds them, or while what they
    /// sent waits ([`Kept`]).
    held: Mutex<Vec<Kept>>,
    /// How long `held` was after it was last pruned.
    held_left: AtomicUsize,
}
/// A closed socket that Linux keeps, and counts in use, until the socket
/// that holds it as its peer (`unix_peer`) lets go: it leaves the table,
/// and so `/proc/net/unix` and `sock_diag`, at once (`unix_release_sock`),
/// but leaves `sockstat`'s `used` and `protocols` only as it is freed
/// (`unix_sock_destructor`).
enum Held {
    /// A stream or packet socket's: until its connection's other end
    /// closes too.
    Connection(crate::sockets::PeerWatch),
    /// A datagram socket's: while a socket is connected to it.
    Target(Weak<UnixSocket>),
}
/// A closed socket still counted in use: while a socket holds it
/// ([`Held`]), or while a message it sent waits unread, as each holds a
/// share of its `sk_wmem_alloc` and Linux frees the socket (`sk_free`)
/// only once that is back to nothing.
struct Kept {
    stream: bool,
    by: Option<Held>,
    sent: crate::sockets::SentWatch,
}
type Bound = BTreeMap<(u32, Vec<u8>), Weak<UnixSocket>>;
/// How long [`Names`]' `held` may grow before making a socket prunes it.
pub(crate) const HELD_FEW: usize = 64;
#[cfg(test)]
thread_local! {
    /// The longest any namespace's list of held sockets has grown on this
    /// thread, for the tests.
    pub(crate) static HELD_MOST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// A socket file: its mount's device number, and its inode there.
type Inode = (u64, u64);
impl Names {
    fn lock(&self) -> MutexGuard<'_, Bound> {
        self.bound.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn files(&self) -> MutexGuard<'_, BTreeMap<Inode, Weak<UnixSocket>>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Adds `socket` to the namespace's sockets.
    fn register(&self, socket: &Arc<UnixSocket>) {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|socket| socket.strong_count() > 0);
        all.push(Arc::downgrade(socket));
    }
    /// How many closed sockets are still held ([`Held`]): streams, and
    /// the others.
    pub(crate) fn held(&self) -> (usize, usize) {
        let (streams, all) = self.let_go();
        (streams, all - streams)
    }
    /// Forgets the closed sockets nothing holds any more, and gives how
    /// many are left, and how many of them are streams. Socket calls that
    /// make sockets run it too, so a namespace's list stays as long as the
    /// sockets it has made, read from `/proc` or not. It takes each open
    /// socket's lock, so it runs only where no socket's is held.
    fn let_go(&self) -> (usize, usize) {
        // Declared first so that it goes last: its sockets may close as
        // they go, and a closing socket takes `held`.
        let open = self.sockets();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|kept| {
            kept.sent.waiting()
                || kept.by.as_ref().is_some_and(|by| match by {
                    Held::Connection(peer) => peer.open(),
                    Held::Target(target) => open.iter().any(|socket| {
                        let s = socket.lock();
                        s.to.as_ref()
                            .is_some_and(|(to, _)| Weak::ptr_eq(to, target))
                    }),
                })
        });
        let streams = held.iter().filter(|kept| kept.stream).count();
        self.held_left.store(held.len(), Ordering::Relaxed);
        (streams, held.len())
    }
    /// [`Names::let_go`], once `held` has doubled since it last ran (and
    /// holds more than a few), so that making sockets costs no more on
    /// average however many are open, while the list stays within twice
    /// what is held.
    fn let_go_when_long(&self) {
        let len = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        if len > (2 * self.held_left.load(Ordering::Relaxed)).max(HELD_FEW) {
            self.let_go();
        }
    }
    /// The namespace's sockets that are still open, oldest first.
    pub(crate) fn sockets(&self) -> Vec<Arc<UnixSocket>> {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|socket| socket.strong_count() > 0);
        all.iter().filter_map(Weak::upgrade).collect()
    }
    /// A new network namespace's: no abstract names, and the machine's
    /// socket files.
    pub(crate) fn nested(&self) -> Self {
        Self {
            files: Arc::clone(&self.files),
            ..Self::default()
        }
    }
}
/// A socket's name, once it is bound: the whole `sun_path` it gave,
/// starting with the abstract namespace's 0. What it sends carries this, so
/// that a receiver reads the name the sender has then, as Linux's
/// `unix_copy_addr` reads `skb->sk`'s.
pub(crate) type Address = Arc<OnceLock<Vec<u8>>>;

/// An AF_UNIX socket `socket` made.
pub(crate) struct UnixSocket {
    this: Weak<UnixSocket>,
    /// This socket's end of its pair, and the other, until a connection
    /// gives it to the socket the listener accepts.
    end: Arc<SocketPairEnd>,
    spare: Mutex<Option<Arc<SocketPairEnd>>>,
    name: Address,
    names: Arc<Names>,
    /// The network of the namespace it was made in, if there is one, which
    /// its interface requests act on.
    network: Option<Arc<crate::inet::Network>>,
    hub: Arc<ReadinessHub>,
    state: Mutex<State>,
    /// The Landlock domain of the thread that made it (the socket file's
    /// credentials), which abstract unix socket scoping and `RESOLVE_UNIX`
    /// look at.
    landlock: crate::landlock::Landlock,
    /// Its cookie, which `sock_diag` gives it when first asked
    /// (`sock_gen_cookie`).
    cookie: OnceLock<u64>,
    xattrs: crate::sockets::SocketXattrs,
}
/// What `/proc/net/unix` shows of a socket ([`UnixSocket::shown`]).
pub(crate) struct Shown {
    pub(crate) kind: u8,
    pub(crate) listening: bool,
    pub(crate) established: bool,
    /// None for a connection not yet accepted.
    pub(crate) inode: Option<u64>,
    /// The whole `sun_path` it is bound to.
    pub(crate) name: Option<Vec<u8>>,
}
/// What `sock_diag` tells of a socket ([`UnixSocket::diag`]).
pub(crate) struct Diag {
    pub(crate) kind: u8,
    /// Linux's `sk_state`: `TCP_ESTABLISHED`, `TCP_CLOSE` or `TCP_LISTEN`.
    pub(crate) state: u8,
    pub(crate) inode: u64,
    pub(crate) cookie: u64,
    /// The whole `sun_path` it is bound to.
    pub(crate) name: Option<Vec<u8>>,
    /// The inode and device of the socket file it is bound to.
    pub(crate) file: Option<(u64, u64)>,
    /// The inode of its peer, 0 for one that has closed.
    pub(crate) peer: Option<u64>,
    /// A listener's connections that wait: the inodes of their clients.
    pub(crate) waiting: Option<Vec<u64>>,
    /// What waits to be read and what it sent that waits, or a listener's
    /// connections that wait and its backlog.
    pub(crate) queues: (usize, usize),
    /// `SO_MEMINFO`.
    pub(crate) memory: [u32; 9],
    pub(crate) shutdown: u8,
    /// Its owner, as the kernel has it.
    pub(crate) uid: u32,
}
#[derive(Default)]
struct State {
    /// Once a stream or packet socket is connected, the peer's name, which
    /// it may take later, as `unix_getname` reads the peer's at the time.
    peer: Option<Address>,
    listen: Option<Listen>,
    /// The socket a datagram socket is connected to, which it sends to and
    /// which alone may send to it, and that socket's name; it stays when
    /// that socket goes, until a send finds it gone.
    to: Option<(Weak<UnixSocket>, Address)>,
    /// The socket file a socket bound to a path made, which finds it.
    file: Option<Inode>,
    /// A datagram socket's `sk_state` is `TCP_ESTABLISHED`: it connected,
    /// or another connected to it, as Linux's `unix_dgram_connect` sets
    /// both. It is `TCP_CLOSE` again once it disconnects, once a send finds
    /// the one it is connected to gone (`unix_dgram_sendmsg`), or, with no
    /// peer of its own, once one connected to it connects elsewhere
    /// (`unix_dgram_connect` leaving its old peer).
    established: bool,
}
/// A listening socket's connections that wait for `accept`.
struct Listen {
    /// The most that wait is one more (`unix_recvq_full`).
    backlog: usize,
    queue: VecDeque<Arc<UnixSocket>>,
    /// How many have come, each a wake-up: an accept is none.
    arrivals: u64,
}

/// `socket(AF_UNIX, type, protocol)`, as Linux's `unix_create`: protocol 0
/// or `PF_UNIX` (`EPROTONOSUPPORT`), `SOCK_STREAM`, `SOCK_SEQPACKET` or
/// `SOCK_DGRAM`, which `SOCK_RAW` makes too; another type is
/// `ESOCKTNOSUPPORT`.
pub(crate) fn socket(c: &Context<'_>, a: [u64; 6]) -> Result<Arc<dyn FileHandle>, Errno> {
    let kind = u32::try_from(a[1]).map_err(|_| Errno::EINVAL)?;
    if kind & !(NONBLOCK | CLOEXEC | 0xf) != 0 {
        return Err(Errno::EINVAL);
    }
    if a[2] > 1 {
        return Err(EPROTONOSUPPORT);
    }
    let kind = match kind & 0xf {
        SOCK_STREAM | SOCK_SEQPACKET | SOCK_DGRAM => kind,
        3 => kind & !0xf | SOCK_DGRAM,
        _ => return Err(ESOCKTNOSUPPORT),
    };
    let socket = UnixSocket::new(c, kind)?;
    socket.names.let_go_when_long();
    Ok(socket)
}

/// `socketpair(AF_UNIX, type)`'s two sockets, as Linux's `unix_socketpair`:
/// unnamed and connected to each other, a stream or packet socket's peer
/// the other, a datagram socket sending to the other and taking only what
/// it sends; either may then bind, and a datagram socket connect elsewhere.
pub(crate) fn pair(c: &Context<'_>, kind: u32) -> Result<[Arc<UnixSocket>; 2], Errno> {
    let ends = SocketPairEnd::pair(kind, Arc::clone(&c.files.readiness))?;
    ends[0].clock_from(c.shared_host);
    let creds = &c.process.credentials;
    for end in &ends {
        end.set_owner(Some(creds.fsuid), Some(creds.fsgid))?;
    }
    let names = [Address::default(), Address::default()];
    // SO_PEERCRED names the thread that made the pair, at both ends.
    let maker = crate::sockets::PeerRecord::of(c);
    let sockets: [Arc<UnixSocket>; 2] = std::array::from_fn(|side| {
        let end = Arc::clone(&ends[side]);
        end.set_peer(Some(Arc::clone(&maker)));
        let name = Arc::clone(&names[side]);
        Arc::new_cyclic(|this: &Weak<UnixSocket>| {
            end.attach(Weak::clone(this));
            end.connected();
            UnixSocket {
                this: Weak::clone(this),
                end,
                spare: Mutex::new(None),
                name,
                names: c.unix_names(),
                network: c.network(),
                hub: Arc::clone(&c.files.readiness),
                state: Mutex::default(),
                landlock: c.process.credentials.landlock.clone(),
                cookie: OnceLock::new(),
                xattrs: Default::default(),
            }
        })
    });
    for side in 0..2 {
        let other = &sockets[1 - side];
        let mut s = sockets[side].lock();
        if sockets[side].datagram() {
            s.to = Some((Arc::downgrade(other), other.address()));
            s.established = true;
        } else {
            s.peer = Some(other.address());
        }
        drop(s);
        sockets[side].names.register(&sockets[side]);
    }
    sockets[0].names.let_go_when_long();
    Ok(sockets)
}

/// The socket calls on an AF_UNIX socket: `connect`,
/// `accept`, `bind`, `listen`, `getsockname`, `getpeername` and `accept4`.
pub(crate) fn dispatch(
    c: &mut Context<'_>,
    number: u64,
    a: [u64; 6],
    socket: &Arc<UnixSocket>,
) -> Result<u64, Errno> {
    match number {
        42 => {
            let address = read_address(c, a[1], a[2])?;
            socket.connect(c, &address, false, None)
        }
        49 => {
            let address = read_address(c, a[1], a[2])?;
            socket.bind(c, &address).map(|()| 0)
        }
        // sock_no_listen.
        50 if socket.datagram() => Err(EOPNOTSUPP),
        50 => socket.listen(c, a[1] as u32 as i32).map(|()| 0),
        51 => {
            let name = socket.name.get().cloned();
            write_address(c, name.as_deref(), a[1], a[2]).map(|()| 0)
        }
        52 => {
            let peer = socket.peer_address()?;
            write_address(c, peer.as_deref(), a[1], a[2]).map(|()| 0)
        }
        _ => Err(Errno::ENOSYS),
    }
}

/// The address of `len` bytes at `at`, as `move_addr_to_kernel` copies it:
/// at most `sockaddr_storage`'s 128 bytes (`EINVAL`).
fn read_address(c: &Context<'_>, at: u64, len: u64) -> Result<Vec<u8>, Errno> {
    let len = usize::try_from(len as u32 as i32)
        .ok()
        .filter(|&len| len <= 128)
        .ok_or(Errno::EINVAL)?;
    let mut address = vec![0; len];
    c.mem
        .read(GuestAddr(at), &mut address)
        .map_err(|_| Errno::EFAULT)?;
    Ok(address)
}
/// The connection `accept` takes on `socket`, with `SOCK_NONBLOCK` of
/// `flags` and its peer's address written to `at` (none when 0) within the
/// room `len` gives; `nowait` is as for [`UnixSocket::accept`]. Also an
/// io_uring accept's (`crate::sockets::accept_file`).
pub(crate) fn accept_file(
    c: &mut Context<'_>,
    socket: &Arc<UnixSocket>,
    at: u64,
    len: u64,
    flags: u64,
    nowait: bool,
) -> Result<Arc<dyn FileHandle>, Errno> {
    // sock_no_accept.
    if socket.datagram() {
        return Err(EOPNOTSUPP);
    }
    let child = socket.accept(c, nowait)?;
    if flags & u64::from(NONBLOCK) != 0 {
        child.set_flags(child.flags() | NONBLOCK)?;
    }
    let peer = child.lock().peer.as_ref().and_then(|p| p.get().cloned());
    if at != 0 {
        write_address(c, peer.as_deref(), at, len)?;
    }
    Ok(child)
}
/// The `sockaddr_un` of `name`, `None` for an unnamed socket's.
fn sockaddr(name: Option<&[u8]>) -> Vec<u8> {
    let mut address = 1u16.to_le_bytes().to_vec();
    address.extend_from_slice(name.unwrap_or_default());
    address
}
/// An AF_UNIX address, as `unix_getname` gives it: the family, then the
/// name, none for an unnamed socket; cut to the room `len` holds, which
/// then gets the whole length.
fn write_address(c: &Context<'_>, name: Option<&[u8]>, at: u64, len: u64) -> Result<(), Errno> {
    let mut raw = [0; 4];
    c.mem
        .read(GuestAddr(len), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    let room = usize::try_from(i32::from_le_bytes(raw)).map_err(|_| Errno::EINVAL)?;
    let address = sockaddr(name);
    c.mem
        .write(GuestAddr(at), &address[..room.min(address.len())])
        .map_err(|_| Errno::EFAULT)?;
    c.mem
        .write(GuestAddr(len), &(address.len() as u32).to_le_bytes())
        .map_err(|_| Errno::EFAULT)
}
/// An address's checks before its name is looked at, as Linux's
/// `unix_validate_addr`: longer than the family, at most a `sockaddr_un`,
/// and AF_UNIX.
pub(crate) fn validate(address: &[u8]) -> Result<(), Errno> {
    if address.len() <= SUN_PATH
        || address.len() > SOCKADDR_UN
        || address[..2] != 1u16.to_le_bytes()
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}
/// The socket of `kind` a valid `address` names, as Linux's
/// `unix_find_other`: one bound to that abstract name among `names`, those
/// of the network namespace the looking socket was made in, as
/// `unix_find_abstract` looks in `sock_net` (`ECONNREFUSED` where none is),
/// or to the socket file a path leads to, in any namespace, as
/// `unix_find_bsd` looks it up: the path's error, `ECONNREFUSED` for a file
/// that is no socket's or one whose socket has gone, `EPROTOTYPE` for a
/// socket of another type, then Landlock's check of the path (`EACCES`).
pub(crate) fn find(
    c: &Context<'_>,
    names: &Names,
    address: &[u8],
    kind: u32,
) -> Result<Arc<UnixSocket>, Errno> {
    let name = &address[SUN_PATH..];
    if name[0] != 0 {
        let (path, device, stat) = crate::files::addressed(c, path_of(name))?;
        if stat.mode & 0o170000 != 0o140000 {
            return Err(ECONNREFUSED);
        }
        let socket = names
            .files()
            .get(&(device, stat.inode))
            .and_then(Weak::upgrade)
            .ok_or(ECONNREFUSED)?;
        if socket.end.kind() != kind {
            return Err(EPROTOTYPE);
        }
        crate::files::landlock_socket(c, &path, &socket.landlock)?;
        return Ok(socket);
    }
    names
        .lock()
        .get(&(kind, name.to_vec()))
        .and_then(Weak::upgrade)
        .ok_or(ECONNREFUSED)
}
/// Landlock's check of a datagram from `sender` to `other` by name
/// (`hook_unix_may_send`), which the socket the sender is connected to skips.
pub(crate) fn may_send(
    c: &Context<'_>,
    sender: &crate::sockets::SocketPairEnd,
    other: &UnixSocket,
) -> Result<(), Errno> {
    if sender
        .unix()
        .is_some_and(|own| own.connected_to(std::ptr::from_ref(other)))
    {
        Ok(())
    } else {
        other.landlock_scope(c)
    }
}
/// The path a `sun_path` that does not start with 0 names: up to its first
/// 0, as Linux's `unix_mkname_bsd` ends it.
fn path_of(name: &[u8]) -> Vec<u8> {
    name.iter().copied().take_while(|&b| b != 0).collect()
}
/// The socket file at `path` with inode `inode`, as [`Names`] keys it.
fn inode(c: &Context<'_>, path: &Route, inode: u64) -> Inode {
    (c.files.fs().device(path), inode)
}

impl UnixSocket {
    /// The name of the protocol it was made with
    /// ([`crate::sockets::SocketPairEnd::protocol_name`]).
    pub(crate) fn protocol_name(&self) -> &'static str {
        self.end.protocol_name()
    }
    fn new(c: &Context<'_>, kind: u32) -> Result<Arc<Self>, Errno> {
        let [end, spare] = SocketPairEnd::pair(kind, Arc::clone(&c.files.readiness))?;
        let creds = &c.process.credentials;
        end.set_owner(Some(creds.fsuid), Some(creds.fsgid))?;
        // SO_PEERCRED names no process until the socket listens or
        // connects; a datagram socket has no use for the other end.
        let datagram = kind & 0xf == SOCK_DGRAM;
        end.clock_from(c.shared_host);
        let spare = (!datagram).then_some(spare);
        let socket = Arc::new_cyclic(|this: &Weak<Self>| {
            end.attach(Weak::clone(this));
            Self {
                this: Weak::clone(this),
                end,
                spare: Mutex::new(spare),
                name: Address::default(),
                names: c.unix_names(),
                network: c.network(),
                hub: Arc::clone(&c.files.readiness),
                state: Mutex::default(),
                landlock: c.process.credentials.landlock.clone(),
                cookie: OnceLock::new(),
                xattrs: Default::default(),
            }
        });
        socket.names.register(&socket);
        Ok(socket)
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The network it was made in, if its namespace has one.
    pub(crate) fn network(&self) -> Option<&Arc<crate::inet::Network>> {
        self.network.as_ref()
    }
    /// The address of the socket it is connected to, or sends to (`None`
    /// for an unnamed one), `ENOTCONN` for none.
    fn peer_address(&self) -> Result<Option<Vec<u8>>, Errno> {
        let s = self.lock();
        Ok(if self.datagram() {
            let (_, name) = s.to.as_ref().ok_or(ENOTCONN)?;
            name.get().cloned()
        } else {
            s.peer.as_ref().ok_or(ENOTCONN)?.get().cloned()
        })
    }
    /// `SO_PEERNAME`: that address as a `sockaddr_un`.
    pub(crate) fn peer_name(&self) -> Result<Vec<u8>, Errno> {
        Ok(sockaddr(self.peer_address()?.as_deref()))
    }
    pub(crate) fn listening(&self) -> bool {
        self.lock().listen.is_some()
    }
    /// The ends of the connections that wait for `accept`.
    pub(crate) fn pending(&self) -> Vec<Arc<SocketPairEnd>> {
        self.lock().listen.as_ref().map_or_else(Vec::new, |listen| {
            listen
                .queue
                .iter()
                .map(|child| Arc::clone(&child.end))
                .collect()
        })
    }
    fn datagram(&self) -> bool {
        self.end.kind() == SOCK_DGRAM
    }
    /// The abstract names of the network namespace it was made in.
    pub(crate) fn names(&self) -> Arc<Names> {
        Arc::clone(&self.names)
    }
    /// The name it is bound to, which what it sends carries.
    pub(crate) fn address(&self) -> Address {
        Arc::clone(&self.name)
    }
    /// `bind`, as Linux's `unix_bind`: only the family is `unix_autobind`,
    /// which takes a free name of five hex digits (and keeps one the socket
    /// has); a name in the abstract namespace is taken unless another
    /// socket has it (`EADDRINUSE`), and once bound a socket binds no more
    /// (`EINVAL`). A path is bound as [`Self::bind_path`].
    fn bind(&self, c: &Context<'_>, address: &[u8]) -> Result<(), Errno> {
        if address.len() == SUN_PATH && address[..2] == 1u16.to_le_bytes() {
            return self.autobind();
        }
        validate(address)?;
        let name = &address[SUN_PATH..];
        if name[0] != 0 {
            return self.bind_path(c, &path_of(name));
        }
        let _s = self.lock();
        if self.name.get().is_some() {
            return Err(Errno::EINVAL);
        }
        let key = (self.end.kind(), name.to_vec());
        let mut bound = self.names.lock();
        if bound
            .get(&key)
            .is_some_and(|other| other.strong_count() > 0)
        {
            return Err(EADDRINUSE);
        }
        bound.insert(key, Weak::clone(&self.this));
        let _ = self.name.set(name.to_vec());
        Ok(())
    }
    /// `bind` to a path, as Linux's `unix_bind_bsd`: the socket file is made
    /// first, with mode 0777 less the umask, so a path that exists, even a
    /// dangling symbolic link, is `EADDRINUSE`, and one whose directory does
    /// not is that error; a socket already bound then takes the file away
    /// again and is `EINVAL`. Its name is the path, ended with a 0.
    fn bind_path(&self, c: &Context<'_>, path: &[u8]) -> Result<(), Errno> {
        const AT_FDCWD: u64 = -100i64 as u64;
        let creds = &c.process.credentials;
        let in_use = |e| if e == Errno::EEXIST { EADDRINUSE } else { e };
        let (walked, full) = crate::files::new_socket_name(c, path.to_vec()).map_err(in_use)?;
        crate::permissions::create(c, creds, AT_FDCWD, &walked, false).map_err(in_use)?;
        // A host that makes no socket file refuses it before its name.
        if c.files.fs().metadata(&full, false).is_ok() {
            return Err(EADDRINUSE);
        }
        // Landlock's MAKE_SOCK on its directory, for a name not there yet.
        crate::files::landlock_name(c, &full, crate::landlock::MAKE_SOCK)?;
        let new = creds.makes(0o777 & !c.files.umask());
        // What the file was made with, of its mount, is held until it is the
        // socket's name, or gone again.
        let (made, writes) =
            paludarium_vfs::keeping_writer(|| c.files.fs().make_socket(&full, new));
        let stat = made.map_err(in_use)?;
        let key = inode(c, &full, stat.inode);
        let mut s = self.lock();
        if self.name.get().is_some() {
            drop(s);
            #[cfg(test)]
            crate::page_cache::between_steps();
            let fs = c.files.fs().allowed_by(writes.as_ref());
            let _ = fs.unlink(&full, false);
            return Err(Errno::EINVAL);
        }
        self.names.files().insert(key, Weak::clone(&self.this));
        let mut name = path.to_vec();
        name.push(0);
        let _ = self.name.set(name);
        s.file = Some(key);
        Ok(())
    }
    pub(crate) fn autobind(&self) -> Result<(), Errno> {
        let _s = self.lock();
        if self.name.get().is_some() {
            return Ok(());
        }
        let mut bound = self.names.lock();
        for _ in 0..=0xfffff {
            let number = self.names.next.fetch_add(1, Ordering::SeqCst) & 0xfffff;
            let mut name = vec![0];
            name.extend_from_slice(format!("{number:05x}").as_bytes());
            let key = (self.end.kind(), name);
            if !bound
                .get(&key)
                .is_some_and(|other| other.strong_count() > 0)
            {
                let _ = self.name.set(key.1.clone());
                bound.insert(key, Weak::clone(&self.this));
                return Ok(());
            }
        }
        Err(Errno::ENOSPC)
    }
    /// `listen(backlog)`, as Linux's `unix_listen`: a socket with no name
    /// or a connected one is `EINVAL`, and a listener takes
    /// the new backlog, at most `somaxconn` (a negative one too), and the
    /// caller's credentials, which its clients' `SO_PEERCRED` then names
    /// (`init_peercred`).
    fn listen(&self, c: &Context<'_>, backlog: i32) -> Result<(), Errno> {
        let mut s = self.lock();
        if self.name.get().is_none() {
            return Err(Errno::EINVAL);
        }
        if s.peer.is_some() {
            return Err(Errno::EINVAL);
        }
        let backlog = usize::try_from(backlog).map_or(SOMAXCONN, |b| b.min(SOMAXCONN));
        match s.listen.as_mut() {
            Some(listen) => listen.backlog = backlog,
            None => {
                s.listen = Some(Listen {
                    backlog,
                    queue: VecDeque::new(),
                    arrivals: 0,
                });
            }
        }
        self.end.set_peer(Some(crate::sockets::PeerRecord::of(c)));
        drop(s);
        // A connect waiting for room may now find it.
        self.hub.changed();
        Ok(())
    }
    /// `connect`, as Linux's `unix_stream_connect` checks it: the address,
    /// then the listener of that name and type ([`find`]), whose full queue
    /// a nonblocking socket, or one `nowait` (an io_uring request's issue, as
    /// `O_NONBLOCK`), finds `EAGAIN` and a blocking one waits for, at
    /// most `SO_SNDTIMEO`; then this socket, `EISCONN` once connected,
    /// `EINVAL` listening. A datagram socket connects as
    /// [`Self::connect_datagram`]. The socket the listener accepts starts
    /// with `buffers`, or with what a new socket has as this begins, however
    /// long it waits.
    pub(crate) fn connect(
        &self,
        c: &mut Context<'_>,
        address: &[u8],
        nowait: bool,
        buffers: Option<[i32; 2]>,
    ) -> Result<u64, Errno> {
        if self.datagram() {
            return self.connect_datagram(c, address).map(|()| 0);
        }
        validate(address)?;
        let file: Arc<dyn FileHandle> = self.this.upgrade().ok_or(Errno::EBADF)? as _;
        let wait = crate::sockets::deadline(c, &file, false)?;
        let buffers = buffers.unwrap_or_else(|| c.files.readiness.buffers.defaults());
        loop {
            let ticket = c.files.readiness.token.value();
            let listener = find(c, &self.names, address, self.end.kind())?;
            match listener.take(self, c, buffers) {
                Ok(()) => return Ok(0),
                Err(e) if e == Errno::EAGAIN => {
                    if nowait || self.flags() & NONBLOCK != 0 {
                        return Err(e);
                    }
                    let Some(deadline) = wait.deadline(c)? else {
                        return Err(e);
                    };
                    crate::events::wait(c, ticket, deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    /// Whether its receiving is shut down, after which a listener refuses
    /// who connects, for good; those that wait are still accepted.
    fn takes_none(&self) -> bool {
        self.end.shutdown_mask(false) & 1 != 0
    }
    /// This listener takes a connection from `client`, if it listens and
    /// has room, as the rest of `unix_stream_connect` does: the client's
    /// other end goes to a new socket with this one's name, waiting to be
    /// accepted.
    fn take(&self, client: &UnixSocket, c: &Context<'_>, buffers: [i32; 2]) -> Result<(), Errno> {
        // A listener connecting to itself is refused as listening, once it
        // has room.
        if std::ptr::eq(self, client) {
            let s = self.lock();
            if self.takes_none() {
                return Err(ECONNREFUSED);
            }
            let listen = s.listen.as_ref().ok_or(ECONNREFUSED)?;
            return Err(if listen.queue.len() > listen.backlog {
                Errno::EAGAIN
            } else {
                Errno::EINVAL
            });
        }
        // Both states, locked in the order of their addresses, so that two
        // sockets connecting to each other cannot wait on each other.
        let (mut own, mut theirs) = if std::ptr::from_ref(self) < std::ptr::from_ref(client) {
            let own = self.lock();
            (own, client.lock())
        } else {
            let theirs = client.lock();
            (self.lock(), theirs)
        };
        let file = own.file;
        let Some(listen) = own.listen.as_mut().filter(|_| !self.takes_none()) else {
            return Err(ECONNREFUSED);
        };
        if listen.queue.len() > listen.backlog {
            return Err(Errno::EAGAIN);
        }
        if theirs.peer.is_some() {
            return Err(EISCONN);
        }
        if theirs.listen.is_some() {
            return Err(Errno::EINVAL);
        }
        self.landlock_scope(c)?;
        let spare = {
            let mut slot = client.spare.lock().unwrap_or_else(PoisonError::into_inner);
            let spare = slot.as_ref().ok_or(Errno::EINVAL)?;
            // The accepted socket is blocking until `accept4` says
            // otherwise, whatever the client's flags gave its pair; the end
            // leaves the client only once that is done.
            spare.set_flags(spare.flags() & !NONBLOCK)?;
            slot.take().ok_or(Errno::EINVAL)?
        };
        // As unix_stream_connect: the accepted socket names the connecting
        // process, the client the listener's (copy_peercred).
        client.end.set_peer(self.end.peer());
        spare.set_peer(Some(crate::sockets::PeerRecord::of(c)));
        // It also takes the listener's SO_PASSCRED, SO_PASSPIDFD and
        // SO_PASSSEC as they are now (sk_scm_recv_flags).
        spare.take_passing(&self.end);
        // And it is made by this `connect`, with the buffers of its start.
        spare.start_buffers(buffers);
        spare.set_embryo(true);
        let child = Arc::new_cyclic(|this: &Weak<Self>| {
            spare.attach(Weak::clone(this));
            Self {
                this: Weak::clone(this),
                end: Arc::clone(&spare),
                spare: Mutex::new(None),
                name: Arc::clone(&self.name),
                names: Arc::clone(&self.names),
                // As `unix_stream_connect` makes it, in the client's.
                network: client.network.clone(),
                hub: Arc::clone(&self.hub),
                // It has the listener's name and, as `unix_stream_connect`
                // copies `path`, its socket file, though the file finds
                // only the listener.
                state: Mutex::new(State {
                    peer: Some(Arc::clone(&client.name)),
                    file,
                    ..State::default()
                }),
                landlock: self.landlock.clone(),
                cookie: OnceLock::new(),
                xattrs: Default::default(),
            }
        });
        client.names.register(&child);
        theirs.peer = Some(Arc::clone(&self.name));
        drop(theirs);
        client.end.connected();
        spare.connected();
        listen.queue.push_back(child);
        listen.arrivals = listen.arrivals.wrapping_add(1);
        drop(own);
        self.end.arrived();
        Ok(())
    }
    /// A datagram socket's `connect`, as Linux's `unix_dgram_connect`: an
    /// `AF_UNSPEC` address of the family or more disconnects it; another is
    /// checked, the socket autobound when it passes credentials, and the
    /// socket of that name and type found ([`find`]), which must take what
    /// this one sends (`EPERM`). A connected socket connects again.
    fn connect_datagram(&self, c: &Context<'_>, address: &[u8]) -> Result<(), Errno> {
        if address.len() < SUN_PATH {
            return Err(Errno::EINVAL);
        }
        let to = if address[..2] == [0, 0] {
            None
        } else {
            validate(address)?;
            if self.end.passes_any() {
                self.autobind()?;
            }
            let other = find(c, &self.names, address, SOCK_DGRAM)?;
            if !self.connected_to(std::ptr::from_ref(&*other)) {
                other.landlock_scope(c)?;
            }
            if !other.may_receive_from(self) {
                return Err(EPERM);
            }
            Some(other)
        };
        let new = to.as_ref().map_or(std::ptr::null(), Arc::as_ptr);
        let old = {
            let mut s = self.lock();
            let old = s.to.take();
            match &to {
                Some(other) => {
                    s.to = Some((Arc::downgrade(other), other.address()));
                    s.established = true;
                }
                // Only a connected socket's state goes back to
                // `TCP_CLOSE`.
                None if old.is_some() => s.established = false,
                None => {}
            }
            old
        };
        // The socket it connects to is `TCP_ESTABLISHED` too.
        if let Some(other) = &to {
            other.lock().established = true;
        }
        if let Some((old, _)) = old
            && !std::ptr::eq(old.as_ptr(), new)
        {
            // The one it leaves is `TCP_CLOSE` unless connected itself.
            if let Some(gone) = old.upgrade() {
                let mut g = gone.lock();
                if g.to.is_none() {
                    g.established = false;
                }
            }
            self.disconnected(&old);
        }
        // What waits to send to the old peer may now send elsewhere.
        self.hub.changed();
        Ok(())
    }
    /// This datagram socket is no longer connected to `old`, as Linux's
    /// `unix_dgram_disconnected`: the datagrams it has not read go, and
    /// then, if `old` is connected back to it, `old` gets `ECONNRESET`.
    fn disconnected(&self, old: &Weak<UnixSocket>) {
        let Some(purged) = self.end.purge() else {
            return;
        };
        if let Some(old) = old.upgrade()
            && old.connected_to(self)
        {
            old.end.set_error(ECONNRESET);
        }
        drop(purged);
    }
    /// Whether this datagram socket takes what `sender` sends, as Linux's
    /// `unix_may_send`: unless it is connected to another socket, even one
    /// that has gone.
    fn may_receive_from(&self, sender: &UnixSocket) -> bool {
        self.lock()
            .to
            .as_ref()
            .is_none_or(|(to, _)| std::ptr::eq(to.as_ptr(), sender))
    }
    /// Landlock's `hook_unix_stream_connect` and `hook_unix_may_send`: a
    /// domain that scopes abstract unix sockets keeps the caller from this
    /// socket when it is bound to an abstract name and a thread outside the
    /// caller's domain made it (`EPERM`).
    fn landlock_scope(&self, c: &Context<'_>) -> Result<(), Errno> {
        let in_abstract = self.name.get().is_some_and(|name| name.first() == Some(&0));
        if in_abstract
            && crate::landlock::scoped(
                &c.process.credentials.landlock,
                &self.landlock,
                crate::landlock::SCOPE_ABSTRACT_UNIX_SOCKET,
            )
        {
            Err(EPERM)
        } else {
            Ok(())
        }
    }
    /// Whether this datagram socket is connected to `other`.
    fn connected_to(&self, other: *const UnixSocket) -> bool {
        self.lock()
            .to
            .as_ref()
            .is_some_and(|(to, _)| std::ptr::eq(to.as_ptr(), other))
    }
    /// The socket a datagram socket sends to with no address: `ENOTCONN`
    /// unless connected, and `ECONNREFUSED` once that socket has gone, which
    /// disconnects this one, as Linux's `unix_dgram_sendmsg` finds it dead.
    pub(crate) fn peer(&self) -> Result<Arc<UnixSocket>, Errno> {
        let mut s = self.lock();
        let (to, _) = s.to.as_ref().ok_or(ENOTCONN)?;
        if let Some(to) = to.upgrade() {
            return Ok(to);
        }
        let old = s.to.take();
        s.established = false;
        drop(s);
        if let Some((old, _)) = old {
            self.disconnected(&old);
        }
        Err(ECONNREFUSED)
    }
    /// A datagram from `sender`'s end, a socket's or a socket pair's, joins
    /// this datagram socket's queue, as the rest of Linux's
    /// `unix_dgram_sendmsg` checks it: this socket must take what the sender
    /// sends (`EPERM`) and not have shut reading down (`EPIPE`), and its
    /// queue past `max_dgram_qlen` is full (`EAGAIN`) unless it is the
    /// sender's own or connected to the sender.
    pub(crate) fn receive_datagram(
        &self,
        sender: &SocketPairEnd,
        buf: &[u8],
        passed: &mut crate::sockets::Passed,
        from: &crate::sockets::Sender,
    ) -> Result<usize, Errno> {
        // sk_filter, before the checks of this socket: a datagram it drops
        // is sent as far as the sender knows.
        let Some(keep) = self.end.filtered(buf, from) else {
            return Ok(buf.len());
        };
        let own = sender.unix();
        let own = own.as_deref().map_or(std::ptr::null(), std::ptr::from_ref);
        let free = {
            let s = self.lock();
            if let Some((to, _)) = &s.to
                && !std::ptr::eq(to.as_ptr(), own)
            {
                return Err(EPERM);
            }
            std::ptr::eq(self, own) || s.to.is_some()
        };
        let limit = (!free).then_some(MAX_DGRAM_QLEN);
        self.end.enqueue(sender, buf, keep, passed, from, limit)
    }
    /// What `sock_diag` tells of this socket, as Linux's `sk_diag_fill`
    /// finds it, or nothing for a connection a listener has not accepted
    /// yet, which has no inode (`sock_i_ino` is 0).
    pub(crate) fn diag(&self) -> Option<Diag> {
        if self.end.embryo() {
            return None;
        }
        let datagram = self.datagram();
        let (state, to, connected, waiting, backlog, file) = {
            let s = self.lock();
            let state = if s.listen.is_some() {
                TCP_LISTEN
            } else if (datagram && s.established) || (!datagram && s.peer.is_some()) {
                TCP_ESTABLISHED
            } else {
                TCP_CLOSE
            };
            let waiting = s
                .listen
                .as_ref()
                .map(|listen| listen.queue.iter().cloned().collect::<Vec<_>>());
            (
                state,
                s.to.as_ref().map(|(to, _)| Weak::clone(to)),
                !datagram && s.peer.is_some(),
                waiting,
                s.listen.as_ref().map(|listen| listen.backlog),
                s.file,
            )
        };
        let peer = if datagram {
            to.map(|to| to.upgrade().map_or(0, |to| to.end.inode()))
        } else {
            connected.then(|| self.end.peer_inode())
        };
        let queues = match (&waiting, backlog) {
            (Some(waiting), Some(backlog)) => (waiting.len(), backlog),
            _ => self.end.queue_lengths(),
        };
        Some(Diag {
            kind: self.end.kind() as u8,
            state,
            inode: self.end.inode(),
            cookie: self.cookie(),
            name: self.name.get().cloned(),
            file: file.map(|(device, inode)| (inode, device)),
            peer,
            waiting: waiting
                .map(|waiting| waiting.iter().map(|child| child.end.peer_inode()).collect()),
            queues,
            memory: self.end.memory(),
            shutdown: self.end.shutdown_mask(connected),
            uid: self.end.owner(),
        })
    }
    /// What `/proc/net/unix` shows of it, a connection that a listener has
    /// not accepted yet too.
    pub(crate) fn shown(&self) -> Shown {
        let diag = self.diag();
        let state = diag.as_ref().map_or(TCP_ESTABLISHED, |diag| diag.state);
        Shown {
            kind: self.end.kind() as u8,
            listening: state == TCP_LISTEN,
            established: state == TCP_ESTABLISHED,
            inode: diag.map(|diag| diag.inode),
            name: self.name.get().cloned(),
        }
    }
    /// Its cookie, given when first asked for, as `sock_gen_cookie`.
    pub(crate) fn cookie(&self) -> u64 {
        *self.cookie.get_or_init(crate::sockets::new_cookie)
    }
    /// Takes back the first connection waiting, for a test to give again.
    #[cfg(test)]
    pub(crate) fn hold_back(&self) -> Box<dyn FnOnce() + Send> {
        let child = self.lock().listen.as_mut().unwrap().queue.pop_front();
        let listener = self.this.upgrade().unwrap();
        Box::new(move || {
            let mut s = listener.lock();
            s.listen.as_mut().unwrap().queue.extend(child);
            drop(s);
            listener.hub.changed();
        })
    }
    /// `accept`, as Linux's `unix_accept`: `EINVAL` unless listening, then
    /// the first connection waiting, or `EAGAIN` when none does and the
    /// socket is nonblocking or `nowait` (as [`Self::connect`]), or once
    /// `SO_RCVTIMEO` has passed.
    fn accept(&self, c: &mut Context<'_>, nowait: bool) -> Result<Arc<Self>, Errno> {
        let file: Arc<dyn FileHandle> = self.this.upgrade().ok_or(Errno::EBADF)? as _;
        let wait = crate::sockets::deadline(c, &file, true)?;
        let mut slept = crate::waits::Slept::default()
            .looks_again(true)
            .timed(!wait.forever());
        loop {
            let ticket = c.files.readiness.token.value();
            let look = || match &self.lock().listen {
                Some(listen) if listen.queue.is_empty() => crate::waits::Found::Nothing,
                Some(_) => crate::waits::Found::First,
                None => crate::waits::Found::Other,
            };
            let child = slept.attempt(c.host, look, || {
                let mut s = self.lock();
                let listen = s.listen.as_mut().ok_or(Errno::EINVAL)?;
                listen.queue.pop_front().ok_or(Errno::EAGAIN)
            });
            if !matches!(child, Err(e) if e == Errno::EAGAIN) {
                let child = child?;
                // A connect waiting for room may now find it.
                self.hub.changed();
                // The socket accept makes is the caller's (`sock_alloc`).
                let creds = &c.process.credentials;
                child.end.set_owner(Some(creds.fsuid), Some(creds.fsgid))?;
                child.end.set_embryo(false);
                return Ok(child);
            }
            slept.nothing(c)?;
            if nowait || self.flags() & NONBLOCK != 0 {
                return Err(Errno::EAGAIN);
            }
            let Some(deadline) = wait.deadline(c)? else {
                return Err(Errno::EAGAIN);
            };
            slept.wait(c, ticket, deadline)?;
        }
    }
}
impl Drop for UnixSocket {
    /// The name goes, and a listener's connections not accepted are reset
    /// (`unix_release_sock`).
    fn drop(&mut self) {
        let s = std::mem::take(&mut *self.lock());
        let by = if self.datagram() {
            Some(Held::Target(Weak::clone(&self.this)))
        } else {
            let connected = s.peer.is_some() && s.listen.is_none();
            connected.then(|| Held::Connection(self.end.peer_watch()))
        };
        let sent = self.end.sent_watch();
        if by.is_some() || sent.waiting() {
            let mut all = self
                .names
                .held
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            all.push(Kept {
                stream: self.end.kind() == SOCK_STREAM,
                by,
                sent,
            });
            #[cfg(test)]
            HELD_MOST.with(|most| most.set(most.get().max(all.len())));
        }
        if let Some(name) = self.name.get() {
            let key = (self.end.kind(), name.clone());
            let mut bound = self.names.lock();
            if bound
                .get(&key)
                .is_some_and(|socket| std::ptr::eq(socket.as_ptr(), self))
            {
                bound.remove(&key);
            }
        }
        // The file stays, but finds no socket any more.
        if let Some(file) = &s.file {
            let mut files = self.names.files();
            if files
                .get(file)
                .is_some_and(|socket| std::ptr::eq(socket.as_ptr(), self))
            {
                files.remove(file);
            }
        }
        if let Some(listen) = s.listen {
            for child in &listen.queue {
                child.end.reset_peer();
            }
            drop(listen);
        }
    }
}
impl FileHandle for UnixSocket {
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.xattrs.with(f)
    }
    /// Its end's wake-ups, which are its own once it is connected or sends
    /// datagrams, and which a connection that comes to a listener is too.
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        self.end.watch_ways(waiter, paludarium_host::wake_key::ALL);
        true
    }
    /// As its end does; that it connected is a look ([`SocketPairEnd::connected`]),
    /// and a connection that came a wake-up ([`SocketPairEnd::arrived`]).
    fn tells_every_change(&self) -> bool {
        self.end.tells_every_change()
    }
    /// The end, which the socket calls that a connected socket shares with
    /// a `socketpair` end find.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(&*self.end)
    }
    /// A listener is readable while a connection waits, and no more; an
    /// unconnected socket is writable and hung up (`unix_poll` of a
    /// `TCP_CLOSE` socket); a connected one is its end. A datagram socket is
    /// its end, but not writable while the socket it is connected to has a
    /// full queue for it, as Linux's `unix_dgram_poll`.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        if self.datagram() {
            let (mut mask, input, output) = self.end.readiness()?;
            let to = self.lock().to.as_ref().and_then(|(to, _)| to.upgrade());
            if let Some(to) = to
                && !to.connected_to(self)
                && to.end.queue_full(MAX_DGRAM_QLEN)
            {
                mask &= !crate::events::ROOM_BAND;
            }
            return Ok((mask, input, output));
        }
        let s = self.lock();
        if let Some(listen) = &s.listen {
            let mask = u32::from(!listen.queue.is_empty()) * crate::events::INPUT;
            return Ok((mask, listen.arrivals, 0));
        }
        if s.peer.is_none() {
            return Ok((crate::events::ROOM_BAND | POLLHUP, 0, 0));
        }
        drop(s);
        self.end.readiness()
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.end.read(buf)
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.end.write(buf)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        self.end.stat()
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.end.set_mode(mode)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.end.set_owner(uid, gid)
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.end.set_times(atime, mtime)
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.end.flags()
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.end.set_flags(flags)
    }
}
