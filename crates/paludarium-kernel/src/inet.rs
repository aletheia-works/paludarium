//! `AF_INET` and `AF_INET6` sockets, when the session allows a network.
//!
//! A TCP socket connects through the host ([`paludarium_host::net`]) to the
//! destinations [`NetworkPolicy`] allows, and behaves as Linux's TCP does
//! for a client. Port 53, at any address, is the built-in DNS stub instead,
//! over UDP (the only destination a UDP socket has) and over TCP: a query is
//! answered from the host's resolver for an allowed name and with
//! `NXDOMAIN` for any other, so the guest's own resolver
//! (`/etc/resolv.conf`, or its default) works unchanged.
//!
//! On the guest's own loopback a TCP socket also binds, listens and accepts
//! ([`crate::loopback`]): a connection to a loopback address where a guest
//! socket listens reaches it in the kernel, whatever the policy allows.
use crate::deadlines::{Due, NEVER};
use crate::events::{CLOEXEC, INPUT, NONBLOCK, ROOM, ROOM_BAND, ReadinessHub};
use crate::fasync::{FileOwner, Notice, Reason, Registration};
use crate::interface::{Flow6, Route6};
use crate::loopback::segments::{Ask, Push, SenderTimer};
use crate::loopback::{Binding, Hop, Link, Ports};
use crate::socket_memory::HeldBytes;
use crate::sockets::{Timeout, Timestamps};
use crate::syscalls::Context;
use crate::tcp_info::{self, TcpInfo};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use paludarium_host::net::{Driver, Event, Lookup, Phase, Stream};
use paludarium_host::{FileHandle, FileStat, wake_key};
use paludarium_types::{Errno, GuestAddr};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, Weak};

mod arrival;
mod crossing;
pub(crate) use crossing::recheck as recheck_crossings;
pub(crate) mod frames;
pub(crate) mod icmp_limit;
pub(crate) mod kept;
mod sources;
use crate::multicast::{Member4, Member6, Membership, Membership6, Mode};
use crate::snmp::{Tcp, TcpExt};
use crate::sockets::Filtered;

/// The interface requests of `ioctl` ([`Network::interface`]).
pub(crate) const SIOCGIFFLAGS: u64 = 0x8913;
pub(crate) const SIOCSIFFLAGS: u64 = 0x8914;
pub(crate) const SIOCGIFINDEX: u64 = 0x8933;
const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_RAW: u32 = 3;
const IPPROTO_ICMP: u64 = 1;
const IPPROTO_TCP: u64 = 6;
const IPPROTO_UDP: u64 = 17;
const IPPROTO_ICMPV6: u64 = 58;
/// The protocol numbers a flow is hashed with ([`Network::flow6`]), as
/// the `u8` of `flowi6_proto`.
const FLOW_TCP: u8 = 6;
const FLOW_UDP: u8 = 17;
const ENOTSOCK: Errno = Errno(88);
const EDESTADDRREQ: Errno = Errno(89);
const ENOPROTOOPT: Errno = Errno(92);
const EPROTO: Errno = Errno(71);
const EPROTONOSUPPORT: Errno = Errno(93);
const ESOCKTNOSUPPORT: Errno = Errno(94);
const EOPNOTSUPP: Errno = Errno(95);
const EAFNOSUPPORT: Errno = Errno(97);
const EACCES: Errno = Errno(13);
const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
/// The first port any user may bind: `net.ipv4.ip_unprivileged_port_start`
/// as Linux starts it, which has no file here.
const FIRST_OPEN_PORT: u16 = 1024;
const EADDRNOTAVAIL: Errno = Errno(99);
const ENETUNREACH: Errno = Errno(101);
const ECONNABORTED: Errno = Errno(103);
const ECONNRESET: Errno = Errno(104);
const ENOBUFS: Errno = Errno(105);
const EISCONN: Errno = Errno(106);
const ENOTCONN: Errno = Errno(107);
const EALREADY: Errno = Errno(114);
const EINPROGRESS: Errno = Errno(115);
const ECONNREFUSED: Errno = Errno(111);
const ETIMEDOUT: Errno = Errno(110);
const EHOSTUNREACH: Errno = Errno(113);
/// The ICMP and ICMPv6 types of the messages made here: destination
/// unreachable, and, of ICMPv6, neighbour discovery's and MLDv2's.
const fn dest_unreach(v6: bool) -> u8 {
    if v6 { 1 } else { 3 }
}
const ROUTER_SOLICIT: u8 = 133;
const NEIGHBOUR_SOLICIT: u8 = 135;
const NEIGHBOUR_ADVERT: u8 = 136;
pub(crate) const MLD2_REPORT: u8 = 143;
/// A connection out through a veth end that no answer comes to.
struct Fail {
    stream: Weak<Stream>,
    client: Weak<InetSocket>,
    /// The address it leaves from.
    from: IpAddr,
    /// When its first SYN went, and when it fails, on the host's monotonic
    /// clock; and with what.
    start: u64,
    at: u64,
    error: Errno,
    /// How many of `most` it has made.
    tries: usize,
    most: SynTries,
    /// How many of `most`'s timeouts have passed and been counted
    /// (`TCPTimeouts`): the timer runs at each, whether or not a SYN goes
    /// again, as one waiting for its neighbour does not.
    timeouts: usize,
    /// For a last SYN that left and was lost, the veth end it went out
    /// through and its frame's length. One waiting for its neighbour has none, as
    /// Linux sends no SYN again while the first is in the neighbour's
    /// queue (`skb_still_in_host_queue`).
    sends: Option<(i32, usize)>,
    ends: Ends,
    /// Its SYNs are sent again, each by its route then
    /// ([`InetSocket::repath`]).
    repath: bool,
    /// The neighbour its SYN waits for until `at`, by its veth end, if it
    /// does.
    hop: Option<(i32, IpAddr)>,
    /// The SYN that goes next, if none waits for `hop` any more.
    asks: Option<Asks>,
}
/// A connection's SYN that goes at `at`, for what becomes of its neighbour
/// ([`InetSocket::asks_again`]).
struct Asks {
    at: u64,
    /// It is sent again, after a host unreachable the socket took no notice
    /// of ([`Fail::goes_on`]); else it is the one that waited, whose
    /// neighbour has resolved ([`Network::send_waiting_for`]).
    again: bool,
}
/// What a connection's SYNs go between.
#[derive(Clone, Copy)]
struct Ends {
    to: SocketAddr,
    from: SocketAddr,
    /// The binding the socket had before it connected.
    bound: Option<SocketAddr>,
}
/// What a SYN sent again after a timeout does ([`InetSocket::repath`]).
enum Tried {
    /// It finds an answer, which opens the connection, queues it or
    /// refuses it.
    Answered,
    /// No answer opens the connection: it is lost, and [`Fail`]'s `sends`
    /// says where it went out, or it waits for its neighbour ([`Fail`]'s
    /// `hop`), or a rejecting route drops it ([`Dest::Rejected`]).
    Lost,
    /// Its route does not lead to a neighbour through a veth end: it is not
    /// sent.
    Unsent,
    /// A reset answers it, which the socket takes no notice of
    /// ([`InetSocket::hears_reset`]).
    Unheard,
}
/// A SYN sent again ([`InetSocket::repath`]): the connecting stream, when
/// its first SYN went, and how many of its [`SynTries`] it has made.
type Retrying<'a> = (&'a Arc<Stream>, u64, usize);
impl Fail {
    /// When its SYN is next sent again, if that comes before it fails. None
    /// is while one waits for its neighbour, whatever hop another would
    /// take, nor before the one that goes next ([`Fail`]'s `asks`).
    fn next_try(&self) -> Option<u64> {
        if self.hop.is_some() || self.asks.is_some() {
            return None;
        }
        if !self.repath {
            return None;
        }
        let seconds = self.most.at(self.tries)?;
        let at = self.start.saturating_add(seconds * 1_000_000_000);
        (at < self.at).then_some(at)
    }
    /// When its next timeout comes, if that comes before it fails: before
    /// the neighbour's last probe does, where both end at once.
    fn next_timeout(&self) -> Option<u64> {
        let last = u64::from(self.hop.is_some());
        let seconds = self.most.at(self.timeouts)?;
        let at = self.start.saturating_add(seconds * 1_000_000_000);
        (at < self.at + last).then_some(at)
    }
    /// When something next happens to it: a timeout, a try, or its failure.
    fn due(&self) -> u64 {
        let asks = self.asks.as_ref().map(|asks| asks.at);
        [self.next_try(), self.next_timeout(), asks]
            .into_iter()
            .flatten()
            .fold(self.at, u64::min)
    }
    /// The connecting stream, unless it has gone or stopped connecting.
    fn waiting(&self) -> Option<Arc<Stream>> {
        let stream = self.stream.upgrade();
        stream.filter(|stream| stream.phase() == Phase::Connecting)
    }
    /// The socket took no notice of the host unreachable, or was not told of
    /// it, with the loopback down: the next SYN sent
    /// again waits for the neighbour anew, begun then or by another since
    /// ([`Network::asks_again`]), and brings another once that gives up;
    /// after the last, the handshake's tries run out.
    fn goes_on(&mut self) {
        const SECOND: u64 = 1_000_000_000;
        self.tried_until(self.at);
        let after = |seconds: u64| self.start.saturating_add(seconds * SECOND);
        let syn = self.most.all().find(|&at| after(at) > self.at);
        self.asks = syn.map(|syn| Asks {
            at: after(syn),
            again: true,
        });
        (self.at, self.error) = match syn {
            Some(syn) => (after(syn + ARP_TIMEOUT), EHOSTUNREACH),
            None => (after(self.most.over()), ETIMEDOUT),
        };
        // The neighbour dropped the SYN as it gave up.
        self.hop = None;
    }
    /// Its last SYN waits for `waits`' neighbour of the veth end `index`,
    /// and fails with it, or as its tries run out, if that comes first;
    /// with none, for nothing.
    fn waits_for(&mut self, index: i32, waits: Option<(u64, IpAddr)>) {
        let Some((gives_up, hop)) = waits else {
            return self.waits_for_none();
        };
        self.waits_for_none();
        if gives_up < self.at {
            (self.at, self.error) = (gives_up, EHOSTUNREACH);
        }
        self.hop = Some((index, hop));
    }
    /// Its last SYN waits for no neighbour: no error comes for it, and
    /// those sent again after it run out.
    fn waits_for_none(&mut self) {
        let over = self.start.saturating_add(self.most.over() * 1_000_000_000);
        (self.at, self.error) = (over, ETIMEDOUT);
        self.hop = None;
    }
    /// Its next SYN sent again looks its route up anew, if one is left.
    fn asks_next(&mut self) {
        self.asks = self.most.at(self.tries).map(|syn| Asks {
            at: self.start.saturating_add(syn * 1_000_000_000),
            again: true,
        });
    }
    /// The tries whose time had come at `at` are over, as its SYN waited.
    fn tried_until(&mut self, at: u64) {
        let after = |seconds: u64| self.start.saturating_add(seconds * 1_000_000_000);
        let past = self.most.all().filter(|&syn| after(syn) <= at);
        self.tries = self.tries.max(past.count());
    }
}
/// When a neighbour a SYN waits for gives up, and which it is: its veth end
/// and its address.
type Waits = (u64, (i32, IpAddr));
/// What became of a connection's first SYN: [`Fail`]'s `sends` and `repath`,
/// and what it waits for.
type FirstSyn = (Option<(i32, usize)>, bool, Option<Waits>);
/// A connection's client: its namespace, what its segments go with, the
/// receive buffer it connected with ([`State::buffer`]), and the MTUs its
/// SYN and the SYN-ACK to it go with ([`InetSocket::shake_mtus`]).
type Client<'a> = (
    &'a Network,
    crate::loopback::Sender,
    ((i32, bool), [usize; 2]),
);
/// When a neighbour nobody answers ARP or neighbour discovery for gives
/// up, in seconds after what first asked for it: its three probes, a
/// second apart (`mcast_probes` with `retrans_time`), fail, and each
/// handshake waiting on it, whenever it began, learns of it from ICMP's
/// host unreachable (`arp_error_report`, `tcp_v4_err`).
const ARP_TIMEOUT: u64 = 3;
/// When a client sends a dropped handshake again, and gives up: after as
/// long as `TCP_SYNCNT` says, by default `tcp_syn_retries`' 6, with the
/// four of `tcp_syn_linear_timeouts`.
#[derive(Clone, Copy)]
struct SynTries(u8);
impl SynTries {
    const DEFAULT: u8 = 6;
    /// When the try `index` from 0, or the timeout after the last, comes,
    /// in seconds after the first SYN: Linux's 1-second `TCP_TIMEOUT_INIT`,
    /// the first four times as it is, then doubled each time up to
    /// `TCP_RTO_MAX`.
    fn second(index: usize) -> u64 {
        let linear = index.min(4) as u64;
        let doubled = (0..index.saturating_sub(4) + 1).map(|k| (1 << k.min(7)).min(120));
        if index < 4 {
            linear + 1
        } else {
            linear + doubled.sum::<u64>()
        }
    }
    /// How many tries there are before it gives up: at the first timeout at
    /// which as long has passed as so many doubled ones would take
    /// (`retransmits_timed_out`), which the linear ones come to sooner.
    fn count(self) -> usize {
        let most = match self.0 {
            count @ 0..=6 => (2 << count) - 1,
            count => 127 + (u64::from(count) - 6) * 120,
        };
        (1..)
            .find(|&index| Self::second(index) >= most)
            .unwrap_or(1)
    }
    /// When the try `index` comes, `None` past the last.
    fn at(self, index: usize) -> Option<u64> {
        (index < self.count()).then(|| Self::second(index))
    }
    fn all(self) -> impl Iterator<Item = u64> {
        (0..self.count()).map(Self::second)
    }
    /// When the client gives up with `ETIMEDOUT`: the next try's time.
    fn over(self) -> u64 {
        Self::second(self.count())
    }
}
const EMSGSIZE: Errno = Errno(90);
/// A stamp's `ee_errno` (`__skb_complete_tx_timestamp`).
const ENOMSG: Errno = Errno(42);
/// Linux's default `net.core.somaxconn`, the most a `listen` backlog is.
const SOMAXCONN: u32 = 4096;
const POLLERR: u32 = 8;
const POLLHUP: u32 = 0x10;
const POLLRDHUP: u32 = 0x2000;
const MSG_OOB: u64 = 0x1;
const MSG_PEEK: u64 = 0x2;
const MSG_DONTROUTE: u64 = 0x4;
const MSG_TRUNC: u64 = 0x20;
const MSG_EOR: u64 = 0x80;
const MSG_CTRUNC: u32 = 0x8;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_FASTOPEN: u64 = 0x2000_0000;
const MSG_WAITALL: u64 = 0x100;
const MSG_ERRQUEUE: u64 = 0x2000;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_MORE: u64 = 0x8000;
/// The DNS port, whose datagrams the stub answers.
const DNS: u16 = 53;
/// How long a resolved name is reused before it is looked up again.
const LOOKUP_LIFETIME: u64 = 30_000_000_000;
/// How long after the stub last gave an address for a name the guest may
/// still connect to it under that name.
const NAME_LIFETIME: u64 = 600_000_000_000;

/// One entry of the allow list: a name (`*.` for its subdomains too) or an
/// address, and a port, or every port.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Rule {
    Name {
        name: String,
        subdomains: bool,
        port: Option<u16>,
    },
    Address {
        ip: IpAddr,
        port: Option<u16>,
    },
}

/// An allow-list entry that is not `host`, `host:port`, `[v6]` or
/// `[v6]:port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidRule(pub String);
impl std::fmt::Display for InvalidRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid network rule {:?}: expected host, host:port, [ipv6] or [ipv6]:port",
            self.0
        )
    }
}
impl std::error::Error for InvalidRule {}

/// The destinations a guest may reach. A session without one has no
/// network: `socket` refuses `AF_INET` and `AF_INET6`, as before.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkPolicy {
    rules: Vec<Rule>,
}
impl NetworkPolicy {
    /// A policy that allows nothing yet; names and addresses are added with
    /// [`Self::allow`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Allows `entry`: a host name (`github.com`), every subdomain of one
    /// (`*.github.com`), an IPv4 address or an IPv6 one (bare, or in
    /// brackets), each optionally with a port (`github.com:443`,
    /// `[::1]:8080`). Names are matched without regard to case; a name
    /// lets the guest resolve it and connect to the addresses it resolved.
    pub fn allow(mut self, entry: &str) -> Result<Self, InvalidRule> {
        let invalid = || InvalidRule(entry.to_owned());
        let port = |text: &str| {
            text.parse::<u16>()
                .ok()
                .filter(|&port| port != 0)
                .ok_or_else(invalid)
        };
        if let Ok(ip) = entry.parse::<IpAddr>() {
            self.rules.push(Rule::Address { ip, port: None });
            return Ok(self);
        }
        if let Some(rest) = entry.strip_prefix('[') {
            let (ip, tail) = rest.split_once(']').ok_or_else(invalid)?;
            let ip = ip.parse::<Ipv6Addr>().map_err(|_| invalid())?;
            let port = match tail {
                "" => None,
                tail => Some(port(tail.strip_prefix(':').ok_or_else(invalid)?)?),
            };
            self.rules.push(Rule::Address {
                ip: IpAddr::V6(ip),
                port,
            });
            return Ok(self);
        }
        let (host, port) = match entry.rsplit_once(':') {
            Some((host, text)) => (host, Some(port(text)?)),
            None => (entry, None),
        };
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            self.rules.push(Rule::Address {
                ip: IpAddr::V4(ip),
                port,
            });
            return Ok(self);
        }
        let (subdomains, name) = match host.strip_prefix("*.") {
            Some(name) => (true, name),
            None => (false, host),
        };
        let name = normal(name).ok_or_else(invalid)?;
        self.rules.push(Rule::Name {
            name,
            subdomains,
            port,
        });
        Ok(self)
    }
    /// Whether `name` (already normalised) is one the guest may resolve.
    fn allows_name(&self, name: &str) -> bool {
        self.rules.iter().any(|rule| match rule {
            Rule::Name {
                name: allowed,
                subdomains,
                ..
            } => matches_name(allowed, *subdomains, name),
            Rule::Address { .. } => false,
        })
    }
    /// The ports at which a rule reaches the host's loopback, where the
    /// host's own sockets listen: a loopback address's, or `localhost`'s
    /// and its subdomains'. A rule for every port names none.
    fn loopback_ports(&self) -> Vec<u16> {
        self.rules
            .iter()
            .filter_map(|rule| match rule {
                Rule::Address { ip, port } if plain(*ip).is_loopback() => *port,
                Rule::Name { name, port, .. }
                    if name == "localhost" || name.ends_with(".localhost") =>
                {
                    *port
                }
                _ => None,
            })
            .collect()
    }
}
/// A host name in lower case without its final dot, or `None` for one that
/// is not made of letters, digits, hyphens and dots.
fn normal(name: &str) -> Option<String> {
    let name = name.trim_suffix('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    valid.then_some(name)
}
/// Whether `name` is `allowed`, or with `subdomains` one of its subdomains
/// (not the name itself, as a certificate's wildcard).
fn matches_name(allowed: &str, subdomains: bool, name: &str) -> bool {
    if subdomains {
        name.strip_suffix(allowed)
            .is_some_and(|head| head.len() > 1 && head.ends_with('.'))
    } else {
        name == allowed
    }
}
/// Whether a name rule may reach `ip`, which the host resolved `name` to:
/// only a global address, so that no allowed name (nor a subdomain under a
/// `*.` rule, whose owner may point it anywhere) reaches the host's own
/// machine or networks; `localhost` and its subdomains may also reach the
/// loopback. Any address listed itself is reached without this.
fn reachable(name: &str, ip: IpAddr) -> bool {
    let local = name == "localhost" || name.ends_with(".localhost");
    match plain(ip) {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            if v4.is_loopback() {
                return local;
            }
            !(v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                // Shared address space (RFC 6598) and the reserved 240/4.
                || (a == 100 && (64..128).contains(&b))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return local;
            }
            let segments = v6.segments();
            let first = segments[0];
            // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) carry an IPv4
            // address, which must be reachable itself.
            let embedded = |high: u16, low: u16| {
                let [a, b] = high.to_be_bytes();
                let [c, d] = low.to_be_bytes();
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            };
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return reachable(name, embedded(segments[6], segments[7]));
            }
            if first == 0x2002 {
                return reachable(name, embedded(segments[1], segments[2]));
            }
            !(v6.is_unspecified()
                || v6.is_multicast()
                // Unique local (fc00::/7) and link-local (fe80::/10).
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80)
        }
    }
}
/// The IPv4 source of `from`, none for another or an unspecified one.
fn source4(from: Option<IpAddr>) -> Option<Ipv4Addr> {
    match from.map(plain) {
        Some(IpAddr::V4(ip)) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}
/// An IPv4 address that an IPv6 socket names as `::ffff:a.b.c.d` is that
/// IPv4 address.
/// `N` random bytes from `host`.
fn random<const N: usize>(host: &dyn paludarium_host::Host) -> [u8; N] {
    let mut b = [0; N];
    let _ = host.random_bytes(&mut b);
    b
}
fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A session's network: its policy, what the stub has resolved for it,
/// and the lookups in progress.
pub(crate) struct Network {
    policy: NetworkPolicy,
    /// Its namespace's cookie (`net_cookie`), which is the namespace's ID.
    cookie: u64,
    /// The names each address was resolved from, and when the stub last
    /// gave it, so that a connection to it is allowed as the names are for
    /// [`NAME_LIFETIME`].
    resolved: Mutex<BTreeMap<IpAddr, Vec<(String, u64)>>>,
    lookups: Mutex<BTreeMap<String, (Arc<Lookup>, u64)>>,
    /// The local ports the guest's TCP sockets hold, and its UDP ones.
    /// Locked after a socket's state, never before.
    tcp_ports: Mutex<Ports>,
    udp_ports: Mutex<Ports>,
    /// The loopback connections whose handshake a full queue dropped, to be
    /// tried again. Taken out before any socket's state is locked.
    syns: Mutex<Vec<Syn>>,
    /// The connections out through a veth end that no answer comes to,
    /// each with when it fails. Taken out before any socket's state is
    /// locked.
    fails: Mutex<Vec<Fail>>,
    /// The datagrams out through a veth end that wait for their neighbour,
    /// in the order they went, until it resolves or gives up. Taken out
    /// before any socket's state is locked.
    unreached: Mutex<Vec<Unreached>>,
    /// How many ICMP errors it sends ([`icmp_limit`]), and its settings of
    /// that.
    pub(crate) icmp_limits: Mutex<icmp_limit::Limits>,
    /// A nested network namespace's, which has nothing but its loopback
    /// and veth ends: no route to the host, and no
    /// DNS stub.
    isolated: bool,
    /// Whether its loopback interface is up.
    up: AtomicBool,
    /// Whether it has ever been up, and so has a queueing discipline.
    ever_up: AtomicBool,
    /// The loopback's addresses and their routes ([`crate::interface`]),
    /// which say what is local; locked after a socket's state, never
    /// before.
    addresses: Mutex<crate::interface::Addresses>,
    /// What has run out of the addresses and routes, as a socket found it
    /// ([`Self::addresses_at`]), for netlink to tell of
    /// ([`crate::netlink::expire`]); locked after the addresses.
    expired: Mutex<Vec<crate::interface::Event>>,
    /// The netlink sockets bound in it ([`crate::netlink`]), with its
    /// namespace IDs. Dropped before the devices, as `cleanup_net` tells
    /// `RTM_DELNSID` (`unhash_nsid`) before `default_device_exit_batch`
    /// takes a veth peer's end with `RTM_DELLINK`.
    pub(crate) netlink: crate::netlink::Ports,
    /// Its network devices ([`crate::netdev`]), each taken out alone:
    /// none of the other locks is taken while it is held.
    devices: Mutex<crate::netdev::Devices>,
    /// Its MCTP sockets' binds and tags ([`crate::mctp`]).
    pub(crate) mctp: crate::mctp::Endpoints,
    /// Its TCP and UDP sockets, oldest first, which `sock_diag` lists.
    sockets: Mutex<Vec<Weak<InetSocket>>>,
    /// Its netlink and MCTP sockets, which no other list here holds all
    /// of, for the count of the namespace's sockets (`sock_inuse_get`) and
    /// of its netlink ones. Its AF_UNIX sockets are in its
    /// [`crate::unix::Names`].
    made: Mutex<Vec<Weak<dyn FileHandle>>>,
    /// The user namespace that owns its network namespace, whose
    /// `CAP_NET_ADMIN` changes it; none for the first one's.
    owner: Option<Arc<crate::namespaces::Namespace>>,
    /// Its network namespace's place in its maker's count, which its sockets
    /// keep too.
    counted: OnceLock<Arc<crate::namespace_counts::Counted>>,
    /// Whose the files of its `/proc/net` are: that namespace's root as it
    /// was mapped when the network namespace was made, else the first's
    /// (`proc_net_ns_init`).
    pub(crate) proc_owner: (u32, u32),
    /// What its TCP connections ended with, for the next ones between the
    /// same addresses ([`crate::tcp_metrics`]).
    pub(crate) tcp_metrics: Arc<crate::tcp_metrics::Metrics>,
    /// Its counters of `/proc/net/snmp` and `snmp6` ([`crate::snmp`]).
    pub(crate) mib: Arc<crate::snmp::Mib>,
}
/// The flags `SIOCGIFFLAGS` gives the loopback: `IFF_LOOPBACK`, with
/// `IFF_UP` and `IFF_RUNNING` while it is up.
const IFF_UP: u16 = 0x1;
const IFF_LOOPBACK: u16 = 0x8;
const IFF_RUNNING: u16 = 0x40;
const ENODEV: Errno = Errno(19);
/// `CAP_NET_ADMIN`, which a classic filter on a TCP socket needs, and
/// `CAP_NET_RAW`, which rebinding a socket to a device needs.
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_NET_RAW: u64 = 1 << 13;
impl Network {
    pub(crate) fn new(policy: NetworkPolicy) -> Self {
        // The guest's ephemeral ports leave out those its connections reach
        // the host's loopback at, as Linux's leave out a port another socket
        // listens on: a connection there would reach the host's socket
        // instead of the guest's.
        let host = policy.loopback_ports();
        Self {
            policy,
            cookie: crate::namespaces::NET_NS_INIT_ID,
            resolved: Mutex::default(),
            lookups: Mutex::default(),
            tcp_ports: Mutex::new(Ports::beside(host.clone())),
            udp_ports: Mutex::new(Ports::beside(host)),
            syns: Mutex::default(),
            fails: Mutex::default(),
            unreached: Mutex::default(),
            icmp_limits: Mutex::default(),
            isolated: false,
            up: AtomicBool::new(true),
            ever_up: AtomicBool::new(true),
            addresses: Mutex::new(crate::interface::Addresses::first()),
            devices: {
                // Its loopback is up, and so in this group (`ip_mc_up`).
                let mut devices = crate::netdev::Devices::new();
                if let Some(lo) = devices.by_index_mut(crate::netdev::LOOPBACK_INDEX) {
                    lo.groups4
                        .join(crate::multicast::ALL_HOSTS, Mode::Exclude, 0, &mut lo.links);
                }
                Mutex::new(devices)
            },
            expired: Mutex::new(Vec::new()),
            netlink: crate::netlink::Ports::default(),
            mctp: crate::mctp::Endpoints::default(),
            sockets: Mutex::default(),
            made: Mutex::new(Vec::new()),
            owner: None,
            counted: OnceLock::new(),
            proc_owner: (0, 0),
            tcp_metrics: Arc::default(),
            mib: Arc::default(),
        }
    }
    /// A new network namespace's network: only a loopback, down and without
    /// `::1`, as Linux's `loopback_net_init` makes it. `owner` is the user
    /// namespace that owns the network namespace.
    pub(crate) fn isolated(owner: &Arc<crate::namespaces::Namespace>) -> Self {
        Self {
            cookie: crate::namespaces::next_namespace_id(),
            isolated: true,
            owner: Some(Arc::clone(owner)),
            proc_owner: {
                use crate::users::Ids;
                (
                    owner.kernel_of(Ids::User, 0).unwrap_or(0),
                    owner.kernel_of(Ids::Group, 0).unwrap_or(0),
                )
            },
            up: AtomicBool::new(false),
            ever_up: AtomicBool::new(false),
            addresses: Mutex::new(crate::interface::Addresses::isolated()),
            devices: Mutex::new(crate::netdev::Devices::new()),
            expired: Mutex::new(Vec::new()),
            ..Self::new(NetworkPolicy::default())
        }
    }
    /// Its namespace counts as `counted`, as long as anything holds this.
    pub(crate) fn counts_as(&self, counted: &Arc<crate::namespace_counts::Counted>) {
        let _ = self.counted.set(Arc::clone(counted));
    }
    /// Its namespace's cookie (`net_cookie`).
    pub(crate) fn cookie(&self) -> u64 {
        self.cookie
    }
    /// Where a connection or datagram to `to` goes ([`Self::route_of`]).
    /// An IPv6 one with no source yet, whose lookup fails, is
    /// `EADDRNOTAVAIL` where no device has an address to send from, as
    /// `ip6_dst_lookup_tail` picks the source, from every device's
    /// addresses, before it gives the lookup's error. Where a route goes,
    /// one from an IPv4-mapped source is `EAFNOSUPPORT`, as it ends.
    fn route(
        &self,
        to: SocketAddr,
        from: Option<IpAddr>,
        through: (u32, bool),
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> Result<Dest, Errno> {
        let found = self.route_of(to, from, through, keys, now);
        if found.is_err()
            && plain(to.ip()).is_ipv6()
            && from.is_none_or(|ip| plain(ip).is_unspecified())
            && !self.addresses_at(now).sources6()
        {
            return Err(EADDRNOTAVAIL);
        }
        if found.is_ok()
            && from.is_some_and(|ip| plain(ip).is_ipv4())
            && plain(to.ip()).is_ipv6()
            && !to.ip().is_unspecified()
        {
            return Err(EAFNOSUPPORT);
        }
        found
    }
    /// Where a connection or datagram to `to` goes: on the loopback, while
    /// it is up, to an address its local routes have, or the unspecified
    /// one, which goes to `127.0.0.1` or `::1`
    /// ([`crate::loopback::destination`]); else out through a veth end
    /// that a unicast or broadcast route of IPv4 goes through, as
    /// `__mkroute_output` makes the route: of the broadcast type to a
    /// broadcast route's address or the limited broadcast one, of the
    /// multicast type to a group ([`Cast`]), or that a unicast or
    /// multicast route of IPv6 goes through; else off the guest's
    /// networks, which only the first namespace has a route to.
    /// `ENETUNREACH` where no route goes, and a rejecting route's error
    /// where one takes it, in the first namespace too, before any goes off
    /// the guest's networks. An IPv4 unicast route through `lo` sends it
    /// out through `lo`, which takes it in as its own (as
    /// [`Self::route4_through`] says), while `lo` is down too where one of
    /// host scope has stayed, and a broadcast one, as `127.255.255.255`'s
    /// of the local table, or a unicast one to the limited broadcast
    /// address, sends a broadcast out through `lo`; an IPv6 one but to
    /// `::1` is a rejecting one ([`Dest::Rejected`]). Before all that, a group or the
    /// limited broadcast address from a source `from` of a device's goes
    /// out through that device without a route, as
    /// `ip_route_output_key_hash_rcu` takes the source's device for them.
    ///
    /// Through a device `oif` other than 0, an IPv6 destination's route is
    /// looked up through it, a local one too: strictly
    /// (`RT6_LOOKUP_F_IFACE`) where it is the socket's own (`strict`), or
    /// where the source is not chosen yet, or the destination a group, a
    /// link-local address or `::1` (`ip6_route_output_flags`), and then
    /// `ENETUNREACH` where none goes; else through it rather than another,
    /// among the routes of one prefix and metric. `::` is `::1` by then
    /// (`udpv6_sendmsg`). An IPv4 one goes through it as
    /// [`Self::route4_through`] routes it.
    ///
    /// Of an IPv6 multipath route, the hop the flow takes: from `from`, of
    /// the protocol and ports `keys`, with no flow label, as the guest's
    /// sockets send none ([`Self::flow6`]); of an IPv4 one, the hop a
    /// packet from `from` of `keys` takes
    /// ([`crate::interface::Addresses::output4`]).
    fn route_of(
        &self,
        to: SocketAddr,
        from: Option<IpAddr>,
        (oif, strict): (u32, bool),
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> Result<Dest, Errno> {
        let to = if oif != 0 && to.is_ipv6() && !from.is_some_and(|ip| plain(ip).is_ipv4()) {
            crate::loopback::destination(to).unwrap_or(to)
        } else {
            to
        };
        if let IpAddr::V6(ip) = to.ip()
            && oif != 0
            && !ip.is_unspecified()
        {
            use crate::interface::Kind;
            let (route, _) = self.route6(ip, from, (oif, strict), keys, now)?;
            return match route.kind {
                Kind::Local | Kind::Anycast if self.is_up() => Ok(Dest::Here(to)),
                Kind::Unicast | Kind::Multicast if route.oif != crate::netdev::LOOPBACK_OIF => {
                    let index = i32::try_from(route.oif).map_err(|_| ENETUNREACH)?;
                    let cast = if ip.is_multicast() {
                        Cast::Multicast
                    } else {
                        Cast::Unicast
                    };
                    Ok(Dest::Veth(index, cast))
                }
                Kind::Local | Kind::Anycast => Err(ENETUNREACH),
                _ if route.rejects() => Ok(Dest::Rejected),
                _ if self.isolated => Err(ENETUNREACH),
                _ => Ok(Dest::Away),
            };
        }
        if let IpAddr::V4(ip) = to.ip()
            && oif != 0
            && !ip.is_unspecified()
        {
            return self.route4_through(to, ip, (oif, keys.scope), now);
        }
        if let (Some(IpAddr::V4(src)), IpAddr::V4(ip)) = (from.map(plain), to.ip())
            && !src.is_unspecified()
            && (ip.is_multicast() || ip.is_broadcast())
            && let Some(index) = self.device_with4(src, now)
            && (index != crate::netdev::LOOPBACK_INDEX || self.is_up())
        {
            let cast = if ip.is_broadcast() {
                Cast::Broadcast
            } else {
                Cast::Multicast
            };
            return Ok(Dest::Veth(index, cast));
        }
        let up = self.is_up();
        let order = self.devices().order();
        let local = match to.ip() {
            ip if ip.is_unspecified() => crate::loopback::destination(to),
            IpAddr::V4(ip) => self.addresses_at(now).local4(ip).then_some(to),
            IpAddr::V6(ip) => self.addresses_at(now).local6(ip).then_some(to),
        };
        match local {
            Some(_) if !up => Err(ENETUNREACH),
            Some(to) => Ok(Dest::Here(to)),
            None => {
                use crate::interface::Kind;
                let found = match to.ip() {
                    IpAddr::V4(ip) => self
                        .addresses_at(now)
                        .output4(ip, 0, 0, source4(from), keys, &order)
                        .map(Some),
                    IpAddr::V6(ip) => match self.route6(ip, from, (0, false), keys, now) {
                        // An anycast address's route takes it in, as does a
                        // local one that covers an address no device has
                        // (`ip6_rt_get_dev_rcu`).
                        Ok((route, _)) if matches!(route.kind, Kind::Anycast | Kind::Local) => {
                            return if up {
                                Ok(Dest::Here(to))
                            } else {
                                Err(ENETUNREACH)
                            };
                        }
                        Ok((route, _)) if route.rejects() => return Ok(Dest::Rejected),
                        found => found.map(|_| None),
                    },
                };
                // A rejecting route's error (`fib_props`, `fib6_prop`).
                match &found {
                    Err(e) if *e != ENETUNREACH => return Err(*e),
                    // Out through `lo`, which takes it in as its own whatever
                    // its address, as through `lo` named
                    // ([`Self::route4_through`]).
                    Ok(Some(route))
                        if route.kind == Kind::Unicast
                            && route.oif == crate::netdev::LOOPBACK_OIF
                            && matches!(to.ip(), IpAddr::V4(ip)
                                if !ip.is_multicast() && !ip.is_broadcast()) =>
                    {
                        return Ok(Dest::Veth(crate::netdev::LOOPBACK_INDEX, Cast::Unicast));
                    }
                    // A broadcast out through `lo`, by the local table's
                    // broadcast route or to the limited broadcast address by
                    // a unicast one, comes back in on it once, as `lo` sends
                    // it with no copy looped back (`__mkroute_output` gives
                    // `ip_mc_output` to no loopback device).
                    Ok(Some(route))
                        if route.oif == crate::netdev::LOOPBACK_OIF
                            && (route.kind == Kind::Broadcast
                                || route.kind == Kind::Unicast
                                    && matches!(to.ip(), IpAddr::V4(ip) if ip.is_broadcast())) =>
                    {
                        return Ok(Dest::Veth(crate::netdev::LOOPBACK_INDEX, Cast::Broadcast));
                    }
                    _ => {}
                }
                if let IpAddr::V4(ip) = to.ip()
                    && let Ok(Some(route)) = found
                    && matches!(route.kind, Kind::Unicast | Kind::Broadcast)
                    && route.oif != crate::netdev::LOOPBACK_OIF
                    && let Ok(index) = i32::try_from(route.oif)
                {
                    let cast = if route.kind == Kind::Broadcast || ip.is_broadcast() {
                        Cast::Broadcast
                    } else if ip.is_multicast() {
                        Cast::Multicast
                    } else {
                        Cast::Unicast
                    };
                    return Ok(Dest::Veth(index, cast));
                }
                // IPv6's unicast routes through a veth end, and the
                // multicast one each end has (`addrconf_add_mroute`).
                if let IpAddr::V6(ip) = to.ip()
                    && let Ok((route, _)) = self.route6(ip, from, (0, false), keys, now)
                    && matches!(route.kind, Kind::Unicast | Kind::Multicast)
                    && route.oif != crate::netdev::LOOPBACK_OIF
                    && let Ok(index) = i32::try_from(route.oif)
                {
                    let cast = if ip.is_multicast() {
                        Cast::Multicast
                    } else {
                        Cast::Unicast
                    };
                    return Ok(Dest::Veth(index, cast));
                }
                if self.isolated {
                    Err(ENETUNREACH)
                } else {
                    Ok(Dest::Away)
                }
            }
        }
    }
    /// The `RTAX_HOPLIMIT` metric of the route [`Self::route`] finds out
    /// through a veth end to `to`, 0 for none: the TTL or hop limit of
    /// what a socket that sets neither sends there (`ip4_dst_hoplimit`,
    /// `ip6_dst_hoplimit`). The lookup is the same, so it finds the same
    /// route, a multipath one's hop too.
    fn hop_metric(
        &self,
        to: SocketAddr,
        from: Option<IpAddr>,
        through: (u32, bool),
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> u32 {
        self.hop_metrics(to, from, through, keys, now)[HOPLIMIT_METRIC]
    }
    /// The metrics of that route, each 0 for none.
    fn hop_metrics(
        &self,
        to: SocketAddr,
        from: Option<IpAddr>,
        (oif, strict): (u32, bool),
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> crate::interface::Metrics {
        let metrics = match to.ip() {
            // `__mkroute_output` takes none of a route to the limited
            // broadcast address, nor does a group's, which goes by its
            // source's device.
            IpAddr::V4(ip) if ip.is_broadcast() || ip.is_multicast() => {
                return crate::interface::NO_METRICS;
            }
            IpAddr::V6(ip) => self
                .route6(ip, from, (oif, strict), keys, now)
                .map(|(route, _)| route.metrics),
            IpAddr::V4(ip) if oif != 0 => self
                .addresses_at(now)
                .lookup4_scoped(ip, keys.scope, oif)
                .map(|route| route.metrics),
            IpAddr::V4(ip) => {
                let order = self.devices().order();
                self.addresses_at(now)
                    .output4(ip, 0, 0, source4(from), keys, &order)
                    .map(|route| route.metrics)
            }
        };
        metrics.unwrap_or_default()
    }
    /// The MTU of `hop`, of an IPv6 route (`v6`) or not (`ip6_mtu`,
    /// `ipv4_mtu`): the route's own metric, or its device's MTU now, which of
    /// a device gone is `blackhole_netdev`'s and of one too small for IPv6
    /// the least IPv6 takes; at most what a packet of its family holds.
    fn hop_mtu(&self, hop: Hop, v6: bool) -> u32 {
        const ETH_MIN_MTU: u32 = 68;
        let of_device = || {
            let devices = self.devices();
            let Some(device) = devices.by_index(hop.device) else {
                return ETH_MIN_MTU;
            };
            match &device.veth {
                None => arrival::LO_MTU as u32,
                Some(veth) if v6 => veth.mtu.max(1280),
                Some(veth) => veth.mtu,
            }
        };
        let mtu = if hop.mtu != 0 { hop.mtu } else { of_device() };
        mtu.min(if v6 { 65_575 } else { 65_535 })
    }
    /// The MTU of the packets of a connection from `from` to `to` out
    /// through the device `index`: their route's own, or else the
    /// device's.
    fn out_mtu(&self, index: i32, from: IpAddr, to: SocketAddr, now: Option<u64>) -> usize {
        let keys = crate::multipath::Flow::default();
        match self.hop_metrics(to, Some(from), (0, false), keys, now)[MTU_METRIC] {
            0 => self.veth_link(index).1,
            own => own as usize,
        }
    }
    /// The IPv6 route of [`Self::route`] to `ip`, and the state of the
    /// tables it was found in.
    fn route6(
        &self,
        ip: Ipv6Addr,
        from: Option<IpAddr>,
        (oif, strict): (u32, bool),
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> Result<(Route6, u64), Errno> {
        let flow = Self::flow6(from, keys);
        let strict = oif == 0
            || strict
            || from.is_none_or(|ip| ip.is_unspecified())
            || ip.is_multicast()
            || ip.is_unicast_link_local()
            || ip.is_loopback();
        let addresses = self.addresses_at(now);
        let route = if strict {
            addresses.lookup6_flow(ip, oif, &flow)?
        } else {
            addresses.lookup6_preferring(ip, oif, &flow)?
        };
        Ok((route, addresses.serial6()))
    }
    /// The route to the IPv6 address of `dest`, which [`Self::route`] gave
    /// for `to` from `from` of `keys`, as a connected UDP socket keeps it.
    fn kept6(
        &self,
        dest: Dest,
        to: SocketAddr,
        from: Option<IpAddr>,
        through: (u32, bool),
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> Option<Kept6> {
        let to = match dest {
            Dest::Here(to) => to,
            Dest::Veth(..) | Dest::Rejected => to,
            Dest::Away => return None,
        };
        let IpAddr::V6(ip) = to.ip() else {
            return None;
        };
        let (route, serial) = self.route6(ip, from, through, keys, now).ok()?;
        Some(Kept6 {
            dest,
            route,
            serial,
            from,
        })
    }
    /// Whether a packet through `oif` (any for 0) takes the route `kept` at
    /// `now` (`ip6_dst_check`, `ip6_sk_dst_check`).
    fn takes_kept6(&self, kept: &Kept6, oif: u32, now: Option<u64>) -> bool {
        let device = match kept.dest {
            Dest::Veth(index, _) => index.unsigned_abs(),
            _ => crate::netdev::LOOPBACK_OIF,
        };
        (oif == 0 || oif == device) && self.addresses_at(now).keeps6(&kept.route, kept.serial)
    }
    /// What a packet from `from` to `to` out through this namespace's veth
    /// end `index` finds at `now`, its neighbour first, its route's gateway
    /// or else `to` ([`Self::next_hop4`],
    /// [`crate::interface::Addresses::neigh_output`]), one of IPv6 as
    /// [`Self::reach6`] says:
    /// - Nothing answers, as nobody answers ARP for that neighbour
    ///   ([`Reach::Unanswered`]), unless the end has its carrier, so that
    ///   its peer is up (`veth_xmit`), the neighbour is an address of the peer's
    ///   namespace (`arp_process`: its local routes have it), and the peer
    ///   takes a packet from `from` in on it, as `ip_route_input` checks
    ///   the source with its reverse path filtering
    ///   ([`crate::interface::Addresses::validate_source4_on`]); a
    ///   request it answers teaches the peer this end's address for `from`
    ///   ([`crate::interface::Addresses::neigh_learn`]). A neighbour already
    ///   valid needs no ARP.
    /// - The packet is lost ([`Reach::Dropped`]) where its neighbour's
    ///   address is not the peer's, the peer has not its carrier, or the
    ///   peer drops it, as it does a martian from 0.0.0.0.
    /// - The packet comes there, and the answer back ([`Reach::Answered`])
    ///   only where that namespace's comes to this one ([`Self::back4`]);
    ///   else that answer goes nowhere ([`Reach::OneWay`]).
    ///
    /// An IPv4 packet out through `lo` ([`Self::route4_through`]) goes,
    /// making the loopback's neighbour ([`Self::output`]), and its answer
    /// is lost: the loopback takes it in as its own whatever its address
    /// (`rt_dst_alloc`), but the answer to an address not the namespace's
    /// own finds no route (`__ip_dev_find`), and to one that is, it comes
    /// in on that address's device, where the socket bound to `lo` takes
    /// it not.
    fn reach(&self, index: i32, from: IpAddr, to: IpAddr, flow: &Flow, now: Option<u64>) -> Reach {
        self.reach_by((index, None), from, to, flow, now)
    }
    /// [`Self::reach`] by the neighbour `via`, if one is given, whatever the
    /// route is now: a packet that waited for it keeps the route it was
    /// sent by (`neigh_update_process_arp_queue`).
    fn reach_by(
        &self,
        (index, via): (i32, Option<IpAddr>),
        from: IpAddr,
        to: IpAddr,
        flow: &Flow,
        now: Option<u64>,
    ) -> Reach {
        let (from, to) = match (plain(from), plain(to)) {
            (IpAddr::V4(from), IpAddr::V4(to)) => (from, to),
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                return self.reach6((index, via), from, to, flow, now);
            }
            _ => return Reach::Unanswered(None),
        };
        if index == crate::netdev::LOOPBACK_INDEX {
            self.output(IpAddr::V4(to), now);
            return Reach::Dropped;
        }
        let hop = via.unwrap_or_else(|| self.next_hop4(index, to, flow, now));
        let lladdr = match hop {
            IpAddr::V4(hop) => self.neighbour4(index, from, hop, now),
            IpAddr::V6(hop) => self.neighbour6(index, None, hop, now),
        };
        let Some(lladdr) = lladdr else {
            let gives_up = self.addresses().neigh_gives_up(index, hop);
            return Reach::Unanswered(gives_up.map(|at| (at, hop)));
        };
        let peer = self.veth_peer(index).and_then(|(peer, _)| peer);
        let Some((there, peer_index, _)) = peer.filter(|p| p.2 == lladdr) else {
            return Reach::Dropped;
        };
        let their_rpf = there.rp_filter(peer_index);
        // From no address (where no address fits, as `inet_select_addr`
        // finds none) the packet is a martian there
        // (`ip_route_input_slow`).
        if from.is_unspecified() {
            return Reach::Dropped;
        }
        let arrives = {
            let addresses = there.addresses_at(now);
            !to.is_loopback()
                && addresses.local4(to)
                && addresses
                    .validate_source4_on(from, 0, 0, their_rpf, peer_index)
                    .is_ok()
        };
        if !arrives {
            return Reach::Dropped;
        }
        // A datagram's answer is ICMP's port unreachable, routed with the
        // datagram (`icmp_route_lookup`): its ports as it has them, and the
        // hash its socket gave it.
        let error = flow.proto == FLOW_UDP;
        let (sport, dport) = if error {
            (flow.own_port, flow.dport)
        } else {
            (flow.dport, flow.own_port)
        };
        let answer = Flow {
            src: Some(IpAddr::V4(to)),
            oif: there.answer_oif(IpAddr::V4(to), flow, peer_index),
            proto: flow.proto,
            sport,
            dport,
            own_port: flow.dport,
            bound: 0,
            port: None,
            packet: error,
            socket_hash: if error { flow.socket_hash } else { 0 },
            answer_hash: 0,
            label: 0,
            scope: crate::interface::SCOPE_UNIVERSE,
        };
        let back = self.back4(&there, from, to, &answer, now);
        Self::answered(there, flow, (answer.oif, 0), back)
    }
    /// The Ethernet address of the IPv4 neighbour `hop` of the veth end
    /// `index`, for a packet from `from` at `now`, which resolves it as
    /// [`Self::reach`] says; none where nothing answers.
    fn neighbour4(
        &self,
        index: i32,
        from: Ipv4Addr,
        hop: Ipv4Addr,
        now: Option<u64>,
    ) -> Option<[u8; 6]> {
        let Arp {
            peer,
            answer,
            own_mac,
        } = self.arp(index, from, hop, now)?;
        let at = now.unwrap_or(0);
        let (lladdr, asked, events) = self.addresses_at(now).neigh_output(index, hop, answer, at);
        self.later(events);
        // The request goes out, and the peer that has the address answers
        // it (`arp_send`, `arp_process`).
        if asked {
            self.send_out(index, &[frames::ARP]);
            if answer.is_some()
                && let Some((there, peer_index, _)) = &peer
            {
                there.count(*peer_index, &[frames::ARP]);
            }
        }
        if asked
            && answer.is_some()
            && !from.is_unspecified()
            && let Some((there, peer_index, _)) = &peer
        {
            let events = there
                .addresses_at(now)
                .neigh_learn(*peer_index, from, own_mac, at);
            there.later(events);
        }
        lladdr
    }
    /// [`Self::neighbour4`] of an IPv6 neighbour, as [`Self::reach6`] says;
    /// with no `from`, as an IPv4 packet's through a gateway of IPv6 has
    /// none of the end's, from the end's link-local address
    /// (`ndisc_solicit`).
    fn neighbour6(
        &self,
        index: i32,
        from: Option<Ipv6Addr>,
        hop: Ipv6Addr,
        now: Option<u64>,
    ) -> Option<[u8; 6]> {
        let Nd {
            peer,
            answer,
            own_mac,
            asker,
        } = self.nd(index, from, hop, now)?;
        let at = now.unwrap_or(0);
        let (lladdr, asked, events) = self.addresses_at(now).neigh_output(index, hop, answer, at);
        self.later(events);
        if asked {
            self.solicit(index, asker, hop, at);
        }
        if asked && answer.is_some() {
            self.teach6(peer.as_ref(), asker, own_mac, at);
        }
        lladdr
    }
    /// The peer of this namespace's veth end `index`, if the end has its
    /// carrier, with its namespace, index and Ethernet address; and the
    /// end's own Ethernet address. `None` for no such end.
    #[allow(clippy::type_complexity)]
    fn veth_peer(&self, index: i32) -> Option<(Option<(Arc<Network>, i32, [u8; 6])>, [u8; 6])> {
        let (peer, own_mac) = {
            let devices = self.devices();
            let veth = devices.by_index(index).and_then(|d| d.veth.as_ref())?;
            let peer = veth
                .peer
                .clone()
                .filter(|_| veth.carrier)
                .and_then(|p| p.network.upgrade().map(|n| (n, p.index)));
            (peer, veth.mac)
        };
        let peer = peer.and_then(|(there, at)| {
            let mac = there
                .devices()
                .by_index(at)
                .and_then(|d| d.veth.as_ref())
                .map(|v| v.mac)?;
            Some((there, at, mac))
        });
        Some((peer, own_mac))
    }
    /// The router solicitation the veth end `index` sends at `now` from
    /// its link-local address, with its own Ethernet address
    /// (`ndisc_send_rs`), comes to its peer, which, as it forwards, learns
    /// of its sender (`ndisc_recv_rs`,
    /// [`crate::interface::Addresses::neigh_learn_rs`]); told of there. A
    /// peer that does not forward takes no notice.
    pub(crate) fn routers_solicited(&self, index: i32, now: u64) {
        let Some(from) = self.addresses_at(Some(now)).ns_source(index, None) else {
            return;
        };
        let Some((_, own_mac)) = self.veth_peer(index) else {
            return;
        };
        if self.carries(index) {
            self.mib.icmp_out(true, ROUTER_SOLICIT, 1);
        }
        let Some((there, at, _)) = self.nd_peer(index) else {
            return;
        };
        let forwards = there
            .devices()
            .by_index(at)
            .is_some_and(|d| d.conf6.forwarding != 0);
        // Only one that forwards is in the group of all routers.
        if !forwards {
            return;
        }
        there.mib.icmp_in(true, ROUTER_SOLICIT, 1);
        let events = there
            .addresses_at(Some(now))
            .neigh_learn_rs(at, from, own_mac, now);
        there.later(events);
    }
    /// [`Self::veth_peer`], where the peer takes IPv6.
    fn nd_peer(&self, index: i32) -> Option<(Arc<Network>, i32, [u8; 6])> {
        self.veth_peer(index)?.0.filter(|(there, at, _)| {
            there.devices().by_index(*at).is_some_and(|device| {
                device.conf6.disable_ipv6 == 0
                    && device.veth.as_ref().is_some_and(|v| v.mtu >= 1280)
            })
        })
    }
    /// The device named in the route lookup of an answer from this
    /// namespace's address `to` to a packet of the flow `flow`, which came
    /// in on the device `index`: the one its listener is bound to
    /// (`inet_csk_route_req`), 0 for none.
    fn answer_oif(&self, to: IpAddr, flow: &Flow, index: i32) -> u32 {
        flow.port.map_or(0, |port| {
            self.ports(false)
                .listener_device(SocketAddr::new(to, port), index.unsigned_abs())
        })
    }
    /// What a packet of the flow `flow` that comes to `there` finds, whose
    /// answer, routed with the device `oif` named, goes out through the
    /// first end of `back` there and comes in on the second, if it comes: a
    /// socket bound to a device takes it in on that alone.
    fn answered(
        there: Arc<Network>,
        flow: &Flow,
        (oif, hash): (u32, u32),
        back: Option<(i32, i32)>,
    ) -> Reach {
        match back {
            Some((index, own)) if flow.bound == 0 || flow.bound == own.unsigned_abs() => {
                Reach::Answered(there, Back { index, oif, hash })
            }
            _ => Reach::OneWay(there),
        }
    }
    /// The peer of the veth end `index` of `there`, where it is this
    /// namespace's and the end has its carrier.
    fn own_end(&self, there: &Network, index: i32) -> Option<i32> {
        let devices = there.devices();
        let veth = devices.by_index(index)?.veth.as_ref()?;
        let peer = veth.peer.as_ref().filter(|_| veth.carrier)?;
        core::ptr::eq(peer.network.as_ptr(), self).then_some(peer.index)
    }
    /// The veth end of `there` an answer from its address `to` to `from`,
    /// of the flow `flow`, goes out through, and the one of this namespace
    /// it comes in on, if it comes: `there` routes `from` out through an
    /// end whose peer is this namespace's, to a next hop that is this
    /// namespace's (but a loopback address), as ARP finds it, and this
    /// namespace takes the answer from `to` in there, at its address
    /// `from`. That pair need not be the one the packet took.
    fn back4(
        &self,
        there: &Network,
        from: Ipv4Addr,
        to: Ipv4Addr,
        flow: &Flow,
        now: Option<u64>,
    ) -> Option<(i32, i32)> {
        let back = if flow.oif == 0 {
            let order = there.devices().order();
            let route = there
                .addresses_at(now)
                .output4(from, 0, 0, Some(to), flow.keys(), &order)
                .ok()
                .filter(|r| r.kind == crate::interface::Kind::Unicast)?;
            i32::try_from(route.oif).ok()?
        } else {
            let at = SocketAddr::new(IpAddr::V4(from), 0);
            match there.route4_through(at, from, (flow.oif, flow.scope), now) {
                Ok(Dest::Veth(back, Cast::Unicast)) => back,
                _ => return None,
            }
        };
        let hop = there.next_hop4(back, from, flow, now);
        let own = self.own_end(there, back)?;
        let rpf = self.rp_filter(own);
        let addresses = self.addresses_at(now);
        let found = match hop {
            IpAddr::V4(hop) => !hop.is_loopback() && addresses.local4(hop),
            IpAddr::V6(hop) => addresses.nd_target(own, hop),
        };
        let comes = addresses.local4(from)
            && found
            && addresses.validate_source4_on(to, 0, 0, rpf, own).is_ok();
        comes.then_some((back, own))
    }
    /// The reverse path filtering of the device `index`: the more of its
    /// and `all`'s (`IN_DEV_RPFILTER`).
    pub(crate) fn rp_filter(&self, index: i32) -> i32 {
        let devices = self.devices();
        devices
            .by_index(index)
            .map_or(0, |d| d.conf4.rp_filter)
            .max(devices.all4.rp_filter)
    }
    /// What ARP finds out through this namespace's veth end `index` for
    /// `to`, asked from `from`: the peer and the end's own Ethernet address
    /// ([`Self::veth_peer`]); and the address of the peer's that answers,
    /// if it does, as `arp_process` takes no request for a loopback address
    /// (with `route_localnet` off) and asks the route in from `from`, which
    /// a request from 0.0.0.0 skips. `None` for no such end.
    fn arp(&self, index: i32, from: Ipv4Addr, to: Ipv4Addr, now: Option<u64>) -> Option<Arp> {
        let (peer, own_mac) = self.veth_peer(index)?;
        let answer = peer.as_ref().and_then(|(there, at, mac)| {
            let their_rpf = there.rp_filter(*at);
            let addresses = there.addresses_at(now);
            let answers = !to.is_loopback()
                && addresses.local4(to)
                && (from.is_unspecified()
                    || addresses
                        .validate_source4_on(from, 0, 0, their_rpf, *at)
                        .is_ok());
            answers.then_some(*mac)
        });
        Some(Arp {
            peer,
            answer,
            own_mac,
        })
    }
    /// A request with `NTF_USE` or `NTF_MANAGED` resolves the neighbour
    /// `to` of the veth end `index` at `now` (`neigh_event_send`): its
    /// probe goes without a packet, from the address `inet_select_addr`
    /// picks on the end for link scope (`arp_solicit`), and an answer
    /// makes it reachable, and teaches the peer, as a packet's does
    /// ([`Self::reach`]); each told of once the request is done.
    pub(crate) fn arp_resolve(&self, index: i32, to: Ipv4Addr, now: u64) {
        let from = {
            let order = self.devices().order();
            self.addresses()
                .select4(index, Some(to), crate::interface::SCOPE_LINK, &order)
                .unwrap_or(Ipv4Addr::UNSPECIFIED)
        };
        let Some(Arp {
            peer,
            answer,
            own_mac,
            ..
        }) = self.arp(index, from, to, Some(now))
        else {
            return;
        };
        let (_, asked, events) = self
            .addresses_at(Some(now))
            .neigh_output(index, to, answer, now);
        self.later(events);
        if asked
            && answer.is_some()
            && !from.is_unspecified()
            && let Some((there, peer_index, ..)) = &peer
        {
            let events = there
                .addresses_at(Some(now))
                .neigh_learn(*peer_index, from, own_mac, now);
            there.later(events);
        }
    }
    /// What an IPv6 packet from `from` to `to` out through this
    /// namespace's veth end `index` finds at `now`, as [`Self::reach`]
    /// tells for IPv4, its neighbour, its route's gateway or else `to`
    /// ([`Self::next_hop6`]), resolved by neighbour discovery
    /// ([`Self::nd`]):
    /// - Nothing answers ([`Reach::Unanswered`]) unless the end has its
    ///   carrier, a solicitation goes ([`crate::interface::Addresses::ns_source`]),
    ///   and the peer, taking IPv6, has that neighbour's address on its
    ///   end, not tentative (`ndisc_recv_ns`); its advertisement makes the neighbour
    ///   reachable, and the solicitation teaches the peer its sender
    ///   ([`Self::teach6`]).
    /// - The packet is lost ([`Reach::Dropped`]) where its neighbour's
    ///   address is not the peer's, the peer has not its carrier or takes
    ///   no IPv6, `from` or `to` is a loopback address (`ip6_rcv_core`),
    ///   or the peer's namespace has not `to`, not tentative (no local
    ///   route: `ip6_route_input`, and no forwarding).
    /// - The packet comes there, and the answer back ([`Reach::Answered`])
    ///   only where that namespace's comes to this one ([`Self::back6`]);
    ///   else that answer goes nowhere ([`Reach::OneWay`]).
    fn reach6(
        &self,
        (index, via): (i32, Option<IpAddr>),
        from: Ipv6Addr,
        to: Ipv6Addr,
        flow: &Flow,
        now: Option<u64>,
    ) -> Reach {
        let hop = match via {
            Some(IpAddr::V6(hop)) => hop,
            _ => self.next_hop6(index, to, flow, now),
        };
        let Some(lladdr) = self.neighbour6(index, Some(from), hop, now) else {
            let gives_up = self.addresses().neigh_gives_up(index, hop);
            return Reach::Unanswered(gives_up.map(|at| (at, IpAddr::V6(hop))));
        };
        let peer = self.nd_peer(index);
        let Some((there, peer_index, _)) = peer.filter(|p| p.2 == lladdr) else {
            return Reach::Dropped;
        };
        if from.is_loopback() || to.is_loopback() {
            return Reach::Dropped;
        }
        if !there.addresses_at(now).takes6(to) {
            return Reach::Dropped;
        }
        // To a link-local address the answer goes out through the device
        // the packet came in on, where the listener is bound to none
        // (`tcp_v6_init_req`, `icmp6_send`).
        let oif = match there.answer_oif(IpAddr::V6(to), flow, peer_index) {
            0 if from.is_unicast_link_local() => peer_index.unsigned_abs(),
            oif => oif,
        };
        // A datagram's answer is ICMPv6's port unreachable, routed with the
        // datagram (`icmp6_send`), as IPv4's ([`Self::reach`]).
        // A listener's answer to a connection goes by the hash of the
        // request it makes of it (`inet6_csk_route_req`); the reset of a
        // port nobody listens on has none (`tcp_v6_send_reset`).
        let listened = flow.port.is_some_and(|port| {
            let to = SocketAddr::new(IpAddr::V6(to), port);
            there.ports(false).listens(to, peer_index.unsigned_abs())
        });
        let hash = if listened { flow.answer_hash } else { 0 };
        let keys = if flow.proto == FLOW_UDP {
            crate::multipath::Flow {
                packet: true,
                socket_hash: flow.socket_hash,
                label: flow.label,
                ..crate::multipath::Flow::socket(FLOW_UDP, flow.own_port, flow.dport)
            }
        } else {
            crate::multipath::Flow {
                socket_hash: hash,
                ..flow.keys().reversed()
            }
        };
        let back = self.back6(&there, from, to, oif, keys, now);
        Self::answered(there, flow, (oif, hash), back)
    }
    /// [`Self::back4`] of an IPv6 answer of the protocol and ports `keys`, routed
    /// with the device `oif` named (0 for none): its next hop must be an
    /// address of the end it comes in on, as neighbour discovery finds it
    /// ([`crate::interface::Addresses::nd_target`]), and this namespace must
    /// take what is for `from` in ([`crate::interface::Addresses::takes6`]). An
    /// ICMPv6 error takes the hop of the
    /// packet it tells of (`icmp6_send`), and a listener's answer that of
    /// its request's random hash (`ip6_ecmp_set_mp_hash`).
    fn back6(
        &self,
        there: &Network,
        from: Ipv6Addr,
        to: Ipv6Addr,
        oif: u32,
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> Option<(i32, i32)> {
        let flow = Self::flow6(Some(IpAddr::V6(to)), keys);
        let route = there
            .addresses_at(now)
            .lookup6_flow(from, oif, &flow)
            .ok()
            .filter(|r| r.kind == crate::interface::Kind::Unicast)?;
        let back = i32::try_from(route.oif).ok()?;
        let own = self.own_end(there, back)?;
        let hop = route.gateway.unwrap_or(from);
        let addresses = self.addresses_at(now);
        (addresses.takes6(from) && addresses.nd_target(own, hop)).then_some((back, own))
    }
    /// The address that answers an IPv4 datagram from `from` to `to` which
    /// came in here on the device `iif`, `IP_PKTINFO`'s `ipi_spec_dst`
    /// (`fib_compute_spec_dst`): `to` itself when it is one of the
    /// namespace's own addresses, or the loopback took it as one (`own`),
    /// else, for a broadcast or a group, the source of the route back to
    /// `from`, or where none goes, or from an address of 0.0.0.0/8, the
    /// device's address; 0.0.0.0 for none.
    fn answering(
        &self,
        from: Ipv4Addr,
        to: Ipv4Addr,
        (iif, own): (u32, bool),
        now: Option<u64>,
    ) -> Ipv4Addr {
        let addresses = self.addresses_at(now);
        let local = || {
            addresses
                .lookup4(to)
                .is_ok_and(|route| route.kind == crate::interface::Kind::Local)
        };
        if own || local() {
            return to;
        }
        let order = self.devices().order();
        let zero = from.octets()[0] == 0;
        match addresses.lookup4(from) {
            Ok(route) if !zero => addresses.source4(&route, from, &order),
            _ => {
                let scope = if zero {
                    crate::interface::SCOPE_LINK
                } else {
                    crate::interface::SCOPE_UNIVERSE
                };
                addresses.select4(iif.cast_signed(), Some(from), scope, &order)
            }
        }
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
    }
    /// Whether the route to `ip` is that of an anycast address of the
    /// namespace's (`RTN_ANYCAST`), not one of its own.
    fn anycast6(&self, ip: IpAddr, now: Option<u64>) -> bool {
        let IpAddr::V6(ip) = plain(ip) else {
            return false;
        };
        let addresses = self.addresses_at(now);
        !addresses.local6(ip)
            && addresses
                .lookup6(ip)
                .is_ok_and(|route| route.kind == crate::interface::Kind::Anycast)
    }
    /// The device a packet to this namespace's own address `ip` comes in on:
    /// that of its local route, which for an IPv6 one is its address's
    /// device (`addrconf_f6i_alloc`); 0 for an IPv4 one.
    fn local_device(&self, ip: IpAddr, now: Option<u64>) -> u32 {
        match ip {
            IpAddr::V6(ip) => self
                .addresses_at(now)
                .lookup6(ip)
                .ok()
                .filter(|r| r.kind == crate::interface::Kind::Local)
                .map_or(0, |r| r.oif),
            IpAddr::V4(_) => 0,
        }
    }
    /// The device a packet to this namespace's own `to` comes in on: its
    /// local route's, the address's device, as an IPv6 one comes in on its
    /// route's `rt6i_idev` (`ip6_rcv_core`) and an IPv4 one's `rt_iif` is
    /// that route's device (`ip_route_output_key_hash_rcu` sets `orig_oif`
    /// to it); `lo` for none.
    fn arrival_device(&self, to: SocketAddr, now: Option<u64>) -> u32 {
        let device = match plain(to.ip()) {
            ip @ IpAddr::V6(_) => self.local_device(ip, now),
            IpAddr::V4(ip) => self
                .addresses_at(now)
                .lookup4(ip)
                .ok()
                .filter(|r| r.kind == crate::interface::Kind::Local)
                .map_or(0, |r| r.oif),
        };
        if device == 0 {
            crate::netdev::LOOPBACK_OIF
        } else {
            device
        }
    }
    /// The device `index` sends packets of `frames`' lengths, which its
    /// peer, in whatever namespace, takes in ([`crate::netdev::Devices::send`]).
    pub(crate) fn count(&self, index: i32, frames: &[usize]) {
        if frames.is_empty() {
            return;
        }
        let peer = self.devices().send(index, frames);
        if let Some(peer) = peer
            && let Some(there) = peer.network.upgrade()
        {
            there.devices().take(peer.index, frames);
        }
    }
    /// Whether the device `index` has its carrier, as the loopback always
    /// does.
    pub(crate) fn carries(&self, index: i32) -> bool {
        self.devices()
            .by_index(index)
            .and_then(|d| d.veth.as_ref())
            .is_none_or(|v| v.carrier)
    }
    /// The veth end `index` is to send a packet, or the fragments of one,
    /// of `frames`' lengths: with its carrier they go ([`Self::count`]);
    /// without, its queueing discipline drops the first (`noop_enqueue`),
    /// whose `NET_XMIT_CN` stops the rest (`ip_do_fragment`,
    /// `ip6_fragment`).
    pub(crate) fn send_out(&self, index: i32, frames: &[usize]) {
        if self.carries(index) {
            self.count(index, frames);
            return;
        }
        if let Some(device) = self.devices().by_index(index)
            && !frames.is_empty()
        {
            device.tx.drop_one();
        }
    }
    /// Whether the peer of the veth end `index` takes in a packet of
    /// `frame` bytes, as [`frames`] has its length: no longer than its MTU
    /// and a VLAN's header on Ethernet's (`is_skb_forwardable`). Without
    /// its carrier the end drops it itself ([`Self::send_out`]).
    fn lets_in(&self, index: i32, frame: usize) -> bool {
        const VLAN: usize = 4;
        frame <= self.peer_link(index).1 + frames::ETHERNET + VLAN || !self.carries(index)
    }
    /// The first packet of a datagram out through the veth end `index`,
    /// which its peer does not let in ([`Self::lets_in`]): both drop it, and
    /// its `NET_XMIT_DROP` stops the rest.
    fn kept_out(&self, index: i32) {
        let peer = {
            let devices = self.devices();
            let Some(device) = devices.by_index(index) else {
                return;
            };
            device.tx.drop_one();
            device.veth.as_ref().and_then(|v| v.peer.clone())
        };
        if let Some(peer) = peer
            && let Some(there) = peer.network.upgrade()
            && let Some(device) = there.devices().by_index(peer.index)
        {
            device.rx.drop_one();
        }
    }
    /// Whether the neighbour of a packet to `to` of the flow `flow`, out
    /// through the veth end `index` at `now`, is valid, so that the packet
    /// need not wait for it.
    fn resolved(&self, index: i32, to: IpAddr, flow: &Flow, now: Option<u64>) -> bool {
        let hop = match plain(to) {
            IpAddr::V4(to) => self.next_hop4(index, to, flow, now),
            IpAddr::V6(to) => IpAddr::V6(self.next_hop6(index, to, flow, now)),
        };
        self.addresses_at(now).neigh_valid(index, hop)
    }
    /// Where each side of a TCP connection from `from`, of this namespace,
    /// to a listener in `there` sends its packets ([`crate::loopback::Way`]):
    /// both through the loopback, or, out through the veth end `veth` here,
    /// the client through it and the server through its peer `dif` there.
    fn ways(
        &self,
        there: &Network,
        veth: Option<i32>,
        dif: u32,
        from: SocketAddr,
    ) -> [Option<crate::loopback::Way>; 2] {
        let ip = if plain(from.ip()).is_ipv4() { 20 } else { 40 };
        let tallies = |network: &Network, index: i32| {
            network
                .devices()
                .by_index(index)
                .map(|d| (Arc::clone(&d.tx), Arc::clone(&d.rx)))
        };
        let Some(index) = veth else {
            let lo = tallies(self, crate::netdev::LOOPBACK_INDEX).map(|(tx, _)| tx);
            let way = |tx: Arc<crate::netdev::Tally>| crate::loopback::Way {
                tx,
                rx: None,
                before: ip,
            };
            return [lo.clone().map(way), lo.map(way)];
        };
        let (Some(client), Some(server)) =
            (tallies(self, index), tallies(there, dif.cast_signed()))
        else {
            return [None, None];
        };
        let before = frames::ETHERNET + ip;
        [
            Some(crate::loopback::Way {
                tx: client.0,
                rx: Some(server.1),
                before,
            }),
            Some(crate::loopback::Way {
                tx: server.0,
                rx: Some(client.1),
                before,
            }),
        ]
    }
    /// The index the peer of this namespace's veth end `index` has in its
    /// own namespace, where a packet out through the end comes in; 0 for
    /// none.
    fn peer_index(&self, index: i32) -> u32 {
        self.devices()
            .by_index(index)
            .and_then(|d| d.veth.as_ref()?.peer.as_ref().map(|p| p.index))
            .and_then(|i| u32::try_from(i).ok())
            .unwrap_or(0)
    }
    /// Where an IPv4 packet to `to` (its address `ip`) goes through the
    /// device `oif`, as `ip_route_output_key_hash_rcu` routes it with one
    /// named: `ENODEV` for none of it, `ENETUNREACH` while it is down; to
    /// a local group (224.0.0.0/24) or the limited broadcast address out
    /// through it at once; else by the tables' routes through it only, of
    /// `scope` or narrower, and where none goes, out through it, on link. Through `lo` a
    /// unicast one goes so too, and comes back in on it, whatever its
    /// address; a group and the limited broadcast address come back in
    /// too, and so does an address its broadcast route has (as
    /// `127.255.255.255`); another kind of route through it is
    /// `ENETUNREACH`.
    fn route4_through(
        &self,
        to: SocketAddr,
        ip: Ipv4Addr,
        (oif, scope): (u32, u8),
        now: Option<u64>,
    ) -> Result<Dest, Errno> {
        use crate::interface::Kind;
        let lo = oif == crate::netdev::LOOPBACK_OIF;
        let index = i32::try_from(oif).map_err(|_| ENODEV)?;
        let up = {
            let devices = self.devices();
            let device = devices.by_index(index).ok_or(ENODEV)?;
            device.veth.as_ref().map_or_else(|| self.is_up(), |v| v.up)
        };
        if !up {
            return Err(ENETUNREACH);
        }
        let cast = if ip.is_broadcast() {
            Cast::Broadcast
        } else if ip.is_multicast() {
            Cast::Multicast
        } else {
            Cast::Unicast
        };
        if !lo && (u32::from(ip) & 0xffff_ff00 == 0xe000_0000 || ip.is_broadcast())
            || lo && cast != Cast::Unicast
        {
            return Ok(Dest::Veth(index, cast));
        }
        match self.addresses_at(now).lookup4_scoped(ip, scope, oif) {
            Ok(route) if route.kind == Kind::Local => {
                if self.is_up() {
                    Ok(Dest::Here(to))
                } else {
                    Err(ENETUNREACH)
                }
            }
            Ok(route)
                if matches!(route.kind, Kind::Unicast | Kind::Broadcast)
                    && route.oif != crate::netdev::LOOPBACK_OIF =>
            {
                let index = i32::try_from(route.oif).map_err(|_| ENETUNREACH)?;
                let cast = if route.kind == Kind::Broadcast {
                    Cast::Broadcast
                } else {
                    cast
                };
                Ok(Dest::Veth(index, cast))
            }
            // Out through `lo`, as its own route or on link takes it, or
            // its broadcast route, of the local table.
            Ok(route) if lo && route.kind == Kind::Unicast => Ok(Dest::Veth(index, cast)),
            Ok(route) if lo && route.kind == Kind::Broadcast => {
                Ok(Dest::Veth(index, Cast::Broadcast))
            }
            Ok(_) => Err(ENETUNREACH),
            // On link, through it.
            Err(_) => Ok(Dest::Veth(index, cast)),
        }
    }
    /// The flow of a packet from `from` (the address a socket is bound
    /// to, none for an unbound one) of the protocol and ports `keys`, which
    /// chooses among an IPv6 multipath route's hops (`rt6_multipath_hash`):
    /// its IPv6 source, or `::`; whether they come in a packet, with its
    /// flow label and hash.
    fn flow6(from: Option<IpAddr>, keys: crate::multipath::Flow) -> Flow6 {
        Flow6 {
            src: match from.map(plain) {
                Some(IpAddr::V6(ip)) => Some(ip),
                _ => None,
            },
            label: keys.label,
            proto: keys.proto,
            sport: keys.sport,
            dport: keys.dport,
            packet: keys.packet,
            socket_hash: keys.socket_hash,
        }
    }
    /// The neighbour an IPv4 packet to `to` out through the veth end
    /// `index` goes to at `now`, of the flow `flow`: its route's gateway,
    /// that of the hop of a multipath route [`Self::route`] took, where a
    /// route of link scope reaches it, else `to` itself (`rt_nexthop`).
    fn next_hop4(&self, index: i32, to: Ipv4Addr, flow: &Flow, now: Option<u64>) -> IpAddr {
        let order = self.devices().order();
        self.addresses_at(now)
            .output4(to, 0, flow.oif, source4(flow.src), flow.keys(), &order)
            .ok()
            .filter(|r| i64::from(r.oif) == i64::from(index) && r.uses_gateway)
            .and_then(|r| r.gateway)
            .unwrap_or(IpAddr::V4(to))
    }
    /// The neighbour a packet of the flow `flow` to `to` out through the
    /// veth end `index` goes to at `now`: the gateway of its route through
    /// that end, the hop of a multipath route [`Self::route`] took, else
    /// `to` itself (`rt6_nexthop`).
    fn next_hop6(&self, index: i32, to: Ipv6Addr, flow: &Flow, now: Option<u64>) -> Ipv6Addr {
        let keys = Self::flow6(flow.src, flow.keys());
        let index = index.unsigned_abs();
        let addresses = self.addresses_at(now);
        // Unless the flow names this device, its route took its hash's hop.
        let named = if flow.oif == index { index } else { 0 };
        addresses
            .lookup6_flow(to, named, &keys)
            .ok()
            .filter(|r| r.oif == index)
            .or_else(|| addresses.lookup6_flow(to, index, &keys).ok())
            .and_then(|r| r.gateway)
            .unwrap_or(to)
    }
    /// What neighbour discovery finds out through this namespace's veth
    /// end `index` for `to`, for a packet from `from` (none for a request's
    /// `NTF_USE`): the peer, if the end has its carrier and the peer takes
    /// IPv6 (it has an IPv6 device, an MTU of 1280 at least, and
    /// `disable_ipv6` off: `ipv6_rcv`), with its namespace, index and
    /// Ethernet address; the address its solicitation leaves from, if one
    /// goes; the peer's Ethernet address, if it answers, as it does for an
    /// address of its end not tentative (`ndisc_recv_ns`); and the end's
    /// own address. `None` for no such end.
    fn nd(&self, index: i32, from: Option<Ipv6Addr>, to: Ipv6Addr, now: Option<u64>) -> Option<Nd> {
        let (_, own_mac) = self.veth_peer(index)?;
        let peer = self.nd_peer(index);
        let asker = self
            .addresses_at(now)
            .ns_source(index, from.filter(|f| !f.is_unspecified()));
        let answer = asker.and(peer.as_ref()).and_then(|(there, at, mac)| {
            there.addresses_at(now).nd_target(*at, to).then_some(*mac)
        });
        Some(Nd {
            peer,
            answer,
            own_mac,
            asker,
        })
    }
    /// A solicitation from `asker` at `own_mac` answered by `peer`: the
    /// peer learns of its sender (`ndisc_recv_ns`), and its advertisement
    /// back goes out through that neighbour at once (`ndisc_send_na`'s
    /// `ip6_finish_output2`), which delays, its probe to be answered, as
    /// this end has `asker`; each told of there.
    fn teach6(
        &self,
        peer: Option<&(Arc<Network>, i32, [u8; 6])>,
        asker: Option<Ipv6Addr>,
        own_mac: [u8; 6],
        now: u64,
    ) {
        let (Some((there, peer_index, _)), Some(asker)) = (peer, asker) else {
            return;
        };
        // Its advertisement back.
        there.count(*peer_index, &[frames::NDISC]);
        there.mib.icmp_out(true, NEIGHBOUR_ADVERT, 1);
        self.mib.icmp_in(true, NEIGHBOUR_ADVERT, 1);
        let events = {
            let mut addresses = there.addresses_at(Some(now));
            let mut events = addresses.neigh_learn(*peer_index, asker, own_mac, now);
            let (_, _, more) = addresses.neigh_output(*peer_index, asker, Some(own_mac), now);
            events.extend(more);
            events
        };
        there.later(events);
    }
    /// A request with `NTF_USE` or `NTF_MANAGED` resolves the IPv6
    /// neighbour `to` of the veth end `index` at `now`, as
    /// [`Self::arp_resolve`] does IPv4's: its solicitation goes without a
    /// packet, from the end's link-local address (`ndisc_send_ns`'s
    /// `ipv6_get_lladdr`), if it has one.
    pub(crate) fn nd_resolve(&self, index: i32, to: Ipv6Addr, now: u64) {
        let Some(Nd {
            peer,
            answer,
            own_mac,
            asker,
        }) = self.nd(index, None, to, Some(now))
        else {
            return;
        };
        let (_, asked, events) = self
            .addresses_at(Some(now))
            .neigh_output(index, to, answer, now);
        self.later(events);
        if asked {
            self.solicit(index, asker, to, now);
        }
        if asked && answer.is_some() {
            self.teach6(peer.as_ref(), asker, own_mac, now);
        }
    }
    /// A solicitation for `to` goes out through the veth end `index` at
    /// `now` from `asker`, if it has one (none goes without): to `to`'s
    /// solicited-node group, whose neighbour it takes, as any multicast
    /// packet does ([`Self::noarp`]). Like ARP's request, it is counted as
    /// sent if the end has its carrier, else as `tx_dropped`
    /// ([`Self::send_out`]).
    fn solicit(&self, index: i32, asker: Option<Ipv6Addr>, to: Ipv6Addr, now: u64) {
        let Some(asker) = asker else {
            return;
        };
        self.send_out(index, &[frames::NDISC]);
        let group = crate::multicast::solicited(to);
        // ICMPv6 counts none its device drops, and the peer none to a group
        // it is not in.
        if self.carries(index) {
            self.mib.icmp_out(true, NEIGHBOUR_SOLICIT, 1);
            if let Some((there, at, _)) = self.nd_peer(index)
                && there.in_group6(at, asker, group)
            {
                there.mib.icmp_in(true, NEIGHBOUR_SOLICIT, 1);
            }
        }
        self.noarp(index, IpAddr::V6(group), Some(now));
    }
    /// The TTL of what the namespace sends itself, as ICMP does, to one
    /// address out through the device `out` by a route of the hoplimit
    /// metric `metric`: the metric, unless 0, else `ip_default_ttl`, or the
    /// device's `hop_limit`, or `all`'s for no device
    /// ([`InetSocket::unicast_ttl`] of a socket that sets none).
    fn stack_ttl(&self, v6: bool, out: i32, metric: u32) -> u8 {
        if let Ok(ttl @ 1..) = u8::try_from(metric) {
            return ttl;
        }
        if !v6 {
            return self.addresses().default_ttl4;
        }
        let devices = self.devices();
        let limit = devices
            .by_index(out)
            .map_or(devices.all6.hop_limit, |device| device.conf6.hop_limit);
        u8::try_from(limit).unwrap_or(arrival::HOPS)
    }
    /// This namespace answers what came from `from` to its `to` at `now`
    /// (a TCP handshake's, or ICMP's port unreachable): what it sends back
    /// takes its neighbour of `from`, as a packet of its own would
    /// ([`Self::reach`]), of the protocol and ports `keys`.
    fn reply(
        &self,
        answer: &Back,
        from: IpAddr,
        to: IpAddr,
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) {
        let flow = Flow {
            src: Some(to),
            oif: answer.oif,
            proto: keys.proto,
            sport: keys.sport,
            dport: keys.dport,
            own_port: keys.sport,
            bound: 0,
            port: None,
            packet: keys.packet,
            socket_hash: keys.socket_hash,
            answer_hash: 0,
            label: keys.label,
            scope: keys.scope,
        };
        let _ = self.reach(answer.index, to, from, &flow, now);
    }
    /// A broadcast or multicast packet goes out through the veth end
    /// `index` to `to` at `now`, taking its neighbour, which needs no ARP
    /// or neighbour discovery
    /// ([`crate::interface::Addresses::neigh_output`]).
    fn noarp(&self, index: i32, to: IpAddr, now: Option<u64>) {
        let (_, _, events) =
            self.addresses_at(now)
                .neigh_output(index, plain(to), None, now.unwrap_or(0));
        self.later(events);
    }
    /// The UDP sockets a broadcast datagram, or one to a group, from
    /// `from` to `to`, out through this namespace's device `index` at
    /// `now`, reaches ([`Ports::broadcast_receivers`]), each with whether
    /// it is this namespace's own copy: where it `loops`, this namespace's
    /// own, as `ip_mc_output` loops one back whether or not it goes out,
    /// one to a group only where the device has joined it and takes that
    /// source; then, where it
    /// `leaves` and the end has its carrier, the peer's namespace's. There
    /// `ip_route_input_slow` takes it as a broadcast: to the limited
    /// broadcast address, or to one its routes make a broadcast one, from
    /// a source its reverse path filtering takes, which it does not check
    /// for 0.0.0.0, a source only the limited one takes; or to a group the
    /// peer's end has joined ([`Self::takes_group4`],
    /// [`Self::takes_group6`]).
    fn copies(
        &self,
        index: i32,
        from: SocketAddr,
        to: SocketAddr,
        (loops, leaves): (bool, bool),
        now: Option<u64>,
    ) -> Vec<(Arc<InetSocket>, bool)> {
        // The sockets of a namespace its copy in on a device reaches.
        let reached = |network: &Network, dif: i32| -> Vec<Arc<InetSocket>> {
            let dif = dif.unsigned_abs();
            let mut found = network.ports(true).broadcast_receivers(to, from, dif);
            found.retain(|socket| socket.takes_cast(from.ip(), to.ip(), dif));
            if found.is_empty() {
                let v6 = plain(to.ip()).is_ipv6();
                network.mib.udp(v6, crate::snmp::Udp::IgnoredMulti);
            }
            found
        };
        let mut receivers = Vec::new();
        // Its own copy comes in on the end it went out through.
        let joined = match (from.ip(), to.ip()) {
            (IpAddr::V4(src), IpAddr::V4(group)) if group.is_multicast() => {
                self.in_group4(index, src, group)
            }
            // `ip6_rcv_core`: `::1` comes in on the loopback alone.
            (IpAddr::V6(src), IpAddr::V6(group)) => {
                let strays = src.is_loopback() && index != crate::netdev::LOOPBACK_INDEX;
                !strays && self.in_group6(index, src, group)
            }
            _ => true,
        };
        if loops && joined {
            receivers.extend(reached(self, index).into_iter().map(|s| (s, true)));
        }
        if !leaves {
            return receivers;
        }
        let peer = {
            let devices = self.devices();
            devices
                .by_index(index)
                .and_then(|d| d.veth.as_ref())
                .filter(|v| v.carrier)
                .and_then(|v| v.peer.clone())
        };
        let Some((there, at)) = peer.and_then(|p| p.network.upgrade().map(|n| (n, p.index))) else {
            return receivers;
        };
        let arrives = match (from.ip(), to.ip()) {
            (IpAddr::V4(src), IpAddr::V4(group)) if group.is_multicast() => {
                there.takes_group4(at, src, group, now)
            }
            (IpAddr::V6(src), IpAddr::V6(group)) => there.takes_group6(at, src, group, now),
            (IpAddr::V4(src), IpAddr::V4(dst)) => there.takes_broadcast4(at, src, dst, now),
            _ => false,
        };
        if arrives {
            receivers.extend(reached(&there, at).into_iter().map(|s| (s, false)));
        }
        receivers
    }
    /// Whether a packet from `src` to `dst` in through the veth end `index`
    /// is a broadcast that comes here ([`Self::copies`]).
    fn takes_broadcast4(&self, index: i32, src: Ipv4Addr, dst: Ipv4Addr, now: Option<u64>) -> bool {
        let rpf = self.rp_filter(index);
        let addresses = self.addresses_at(now);
        let broadcast = dst.is_broadcast()
            || (!src.is_unspecified()
                && !dst.is_unspecified()
                && !dst.is_loopback()
                && addresses
                    .lookup4(dst)
                    .is_ok_and(|r| r.kind == crate::interface::Kind::Broadcast));
        broadcast
            && !src.is_multicast()
            && !src.is_broadcast()
            && (src.is_unspecified()
                || addresses.validate_source4_on(src, 0, 0, rpf, index).is_ok())
    }
    /// Keeps what a packet changed for netlink to tell of, as what runs
    /// out is ([`Self::addresses_at`]).
    fn later(&self, events: Vec<crate::interface::Event>) {
        if !events.is_empty() {
            self.send_waiting(&events);
            self.expired
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(events);
        }
    }
    /// The datagrams that wait for a neighbour `events` tell has resolved
    /// go, in the order they were sent, as `__neigh_update` sends what
    /// waits for one that becomes valid: what becomes of it later, as its
    /// deletion, changes nothing for them. Called with no socket's state,
    /// nor this namespace's addresses, locked.
    pub(crate) fn send_waiting(&self, events: &[crate::interface::Event]) {
        for event in events {
            let crate::interface::Event::NewNeighbour(n) = event else {
                continue;
            };
            if n.state & crate::interface::NUD_VALID == 0 {
                continue;
            }
            self.send_waiting_for((n.index, n.ip));
        }
    }
    /// The SYNs that wait for `neighbour`, which has resolved, go as their
    /// sockets next run what is due ([`InetSocket::retry_syns`]): one of
    /// them may be connecting on this thread, its state locked.
    fn syns_go(&self, neighbour: (i32, IpAddr)) {
        let lock = || self.fails.lock().unwrap_or_else(PoisonError::into_inner);
        let waits = |fail: &Fail| fail.hop == Some(neighbour) && fail.asks.is_none();
        let clients: Vec<Weak<InetSocket>> = lock()
            .iter()
            .filter(|fail| waits(fail))
            .map(|fail| Weak::clone(&fail.client))
            .collect();
        // Not with the list locked, which a socket let go here takes.
        for client in clients.iter().filter_map(Weak::upgrade) {
            let Some(now) = client.now() else { continue };
            for fail in lock().iter_mut() {
                // One whose neighbour gave up before has no SYN there.
                if waits(fail) && now < fail.at && Weak::ptr_eq(&fail.client, &client.this) {
                    fail.asks = Some(Asks {
                        at: now,
                        again: false,
                    });
                    // With the list locked, as each of its times is set, so
                    // that none takes the place of a later one's.
                    client.try_at(now);
                }
            }
        }
    }
    /// Keeps `fail`, of `client`, until something next happens to it.
    fn keep_failing(&self, client: &InetSocket, fail: Fail) {
        let (at, hop) = (fail.due(), fail.hop);
        let mut fails = self.fails.lock().unwrap_or_else(PoisonError::into_inner);
        fails.push(fail);
        client.try_at(at);
        drop(fails);
        // A neighbour that resolved on another thread meanwhile told
        // nothing of it.
        if let Some(hop) = hop
            && self.addresses().neigh_valid(hop.0, hop.1)
        {
            self.syns_go(hop);
        }
    }
    /// The datagrams that wait for `neighbour`, which has resolved, go in
    /// the order they were sent ([`Self::send_waiting`]), and the SYNs
    /// ([`Self::syns_go`]). Each is taken out once, whichever thread finds
    /// it first.
    fn send_waiting_for(&self, neighbour: (i32, IpAddr)) {
        self.syns_go(neighbour);
        for u in self.no_longer_waits(|u| u.neighbour == neighbour) {
            // It counts where it comes to from now on.
            if let Some(socket) = u.socket.upgrade() {
                drop(u.held);
                crate::socket_memory::for_nobody(|| socket.send_resolved(u.out));
                continue;
            }
            // That of a socket closed meanwhile goes as well, unless its
            // neighbour gave up before: its socket is told of nothing.
            let now = u.host.clock(paludarium_host::ClockId::Monotonic).ok();
            if now.is_some_and(|now| now < u.at) {
                let reach = self.reach(
                    u.out.index,
                    u.out.from.ip(),
                    u.out.to.ip(),
                    &u.out.flow,
                    now,
                );
                // One whose neighbour is unresolved again waits again.
                let draw = u32::from_le_bytes(random(&*u.host));
                let held_again = u.held.let_go();
                let send = || self.unicast_out(u.out, reach, (now, draw), None);
                match crate::socket_memory::for_nobody(send) {
                    Some(Unsent::Waits(at, hop, out)) => {
                        if let Some(held) = held_again() {
                            self.wait_for_neighbour(Unreached {
                                neighbour: (out.index, hop),
                                at,
                                out,
                                held,
                                ..u
                            });
                        }
                    }
                    // Its socket has gone.
                    Some(Unsent::Refused(out, ..)) => self.mib.icmp_unheard(out.v6, 1),
                    Some(Unsent::KeptOut) | None => {}
                }
            }
        }
    }
    /// The datagram `u` waits for its neighbour until that gives up, unless
    /// that resolves first ([`Self::send_waiting`]). The oldest that wait
    /// for that neighbour are dropped, with no error, past
    /// [`UNRESOLVED_BYTES`] of them, each counted as its packets'
    /// `truesize` ([`Out::truesize`], `__neigh_event_send`), and those of
    /// sockets gone whose neighbour has given up are forgotten
    /// ([`Self::settle_unreached`]).
    fn wait_for_neighbour(&self, mut u: Unreached) {
        let neighbour = u.neighbour;
        let now = u
            .host
            .clock(paludarium_host::ClockId::Monotonic)
            .unwrap_or(0);
        u.sizes = u.out.truesizes();
        self.settle_unreached(now);
        let mut unreached = self
            .unreached
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut waiting: usize = unreached
            .iter()
            .filter(|u| u.neighbour == neighbour)
            .flat_map(|u| &u.sizes[u.out.lost..])
            .sum();
        // Its packets wait one by one, each dropping the oldest packets
        // that wait, its own first fragments too, past the limit.
        let sizes = core::mem::take(&mut u.sizes);
        unreached.push(u);
        let new = unreached.len() - 1;
        for (queued, &size) in sizes.iter().enumerate() {
            unreached[new].sizes.push(size);
            // One that waits again has lost its first fragments already.
            if queued < unreached[new].out.lost {
                continue;
            }
            while waiting + size > UNRESOLVED_BYTES {
                let Some(oldest) = unreached.iter_mut().enumerate().find_map(|(at, u)| {
                    let waits = if at == new { queued } else { u.sizes.len() };
                    (u.neighbour == neighbour && u.out.lost < waits).then_some(u)
                }) else {
                    break;
                };
                waiting -= oldest.sizes[oldest.out.lost];
                oldest.out.lost += 1;
            }
            waiting += size;
        }
        unreached.retain(|u| u.out.lost < u.sizes.len());
        for u in unreached.iter_mut().filter(|u| u.neighbour == neighbour) {
            u.held.shrink(u.sizes[u.out.lost..].iter().sum());
            if u.out.lost > 0 {
                u.out.bytes = Vec::new();
            }
        }
        fit_list(&mut unreached);
        self.settle_later(&unreached);
        drop(unreached);
        // A neighbour that resolved on another thread after `reach` found
        // it unresolved, and before this one waited, has told nothing of
        // it: it is sent now, as Linux's neighbour, locked meanwhile, would
        // have sent it.
        if self.addresses().neigh_valid(neighbour.0, neighbour.1) {
            self.send_waiting_for(neighbour);
        }
    }
    /// How many bytes each datagram that waits without its first fragment
    /// has storage for.
    #[cfg(test)]
    pub(crate) fn bytes_past_lost(&self) -> Vec<usize> {
        let unreached = self.unreached.lock().unwrap();
        let lost = unreached.iter().filter(|u| u.out.lost > 0);
        lost.map(|u| u.out.bytes.capacity()).collect()
    }
    /// Takes out the datagrams that wait for a neighbour and `which` finds,
    /// in the order they were sent.
    fn no_longer_waits(&self, which: impl Fn(&Unreached) -> bool) -> Vec<Unreached> {
        let mut unreached = self
            .unreached
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let taken = unreached.extract_if(.., |u| which(u)).collect();
        fit_list(&mut unreached);
        taken
    }
    /// Those of closed sockets among `unreached`, its list, which is locked,
    /// are settled ([`Self::settle_unreached`]) as the first one's neighbour
    /// gives up, though nothing asks for it then: they count against the
    /// memory limit until they are.
    fn settle_later(&self, unreached: &[Unreached]) {
        let orphans = unreached.iter().filter(|u| u.socket.strong_count() == 0);
        if let Some(first) = orphans.min_by_key(|u| u.at) {
            let due = Weak::clone(&first.network) as Weak<dyn Due>;
            let id = core::ptr::from_ref(self).addr();
            first.hub.deadlines.set(id, (NEVER, first.at), &due);
        }
    }
    /// What becomes, at the host's monotonic `now`, of the unicast
    /// datagram `out` as `reach` finds its neighbour: one dropped where it
    /// comes, or as it goes without the carrier, is counted as sent; else
    /// it comes to the socket that takes it there, or ICMP's port
    /// unreachable comes back where answers come, as many as the
    /// destination's limits let go ([`Self::icmp_allowed`], with `draw`).
    /// What its socket is told of is left to it: that it waits, and that
    /// the port was refused.
    ///
    /// The `stamps` it asks for are told of once it counts where it comes to
    /// ([`deliver`]).
    fn unicast_out(
        &self,
        mut out: Out,
        reach: Reach,
        (now, draw): (Option<u64>, u32),
        stamps: Option<Stamps<'_>>,
    ) -> Option<Unsent> {
        // One whose first fragments were dropped as it waited sends the
        // rest, which the destination never puts together.
        if out.lost > 0 {
            let frames = frames::udp(out.v6, out.len, out.mtu, frames::ETHERNET);
            let rest = &frames[out.lost.min(frames.len())..];
            match reach {
                Reach::Unanswered(gives_up) => {
                    return gives_up.map(|(at, hop)| Unsent::Waits(at, hop, out));
                }
                Reach::Dropped => self.send_out(out.index, rest),
                Reach::Answered(..) | Reach::OneWay(_) => self.count(out.index, rest),
            }
            return None;
        }
        if let Reach::Unanswered(gives_up) = reach {
            return gives_up.map(|(at, hop)| Unsent::Waits(at, hop, out));
        }
        let frames = out.frames();
        if out.sent.segment == 0 && !self.lets_in(out.index, frames[0]) {
            self.kept_out(out.index);
            let buffer = out.buffer.take();
            Leaving { buffer, stamps }.show();
            return Some(Unsent::KeptOut);
        }
        let (there, answer) = match reach {
            Reach::Answered(there, answer) => (there, Some(answer)),
            Reach::OneWay(there) => (there, None),
            Reach::Unanswered(_) | Reach::Dropped => {
                self.send_out(out.index, &frames);
                let buffer = out.buffer.take();
                Leaving { buffer, stamps }.show();
                return None;
            }
        };
        let buffer = out.buffer.take();
        let leaving = Leaving { buffer, stamps };
        let Out {
            index,
            from,
            to,
            ref bytes,
            len: _,
            ref flow,
            ref sent,
            own_mac,
            mtu,
            v6,
            lost: _,
            marks: _,
            ref page,
            buffer: _,
        } = out;
        let peer_index = self.peer_index(index);
        self.count(index, &frames);
        let receiver = there.ports(true).receiver(to, from, peer_index);
        if receiver.is_none() {
            there.mib.udp(v6, crate::snmp::Udp::NoPorts);
        }
        // ICMP's port unreachable comes back, where answers come, through
        // the peer's neighbour of `from`, out through the end its route
        // takes, routed with the datagram it tells of
        // (`icmp_route_lookup`, `icmp6_send`), unless the peer's limits
        // hold it back: its address's bucket too, of the address as IPv4
        // has it where it is mapped, unless `from` is the peer's own and
        // so its route goes through its loopback.
        let leaving = if receiver.is_none() {
            leaving.show();
            None
        } else {
            Some(leaving)
        };
        let sender = plain(from.ip());
        let refused = receiver.is_none()
            && answer.is_some()
            && there.icmp_allowed(
                icmp_limit::Error {
                    v6,
                    kind: if v6 { 1 } else { 3 },
                    code: if v6 { 4 } else { 3 },
                    peer: (!there.is_local(sender, now)).then_some(sender),
                },
                now,
                draw,
            );
        let mut icmp_ttl = 0;
        if refused && let Some(answer) = &answer {
            let keys = crate::multipath::Flow {
                packet: true,
                socket_hash: flow.socket_hash,
                label: flow.label,
                ..crate::multipath::Flow::socket(FLOW_UDP, from.port(), to.port())
            };
            there.reply(answer, from.ip(), to.ip(), keys, now);
            // Its TTL is the peer stack's, by its route back.
            let back = SocketAddr::new(from.ip(), 0);
            let metric = there.hop_metric(back, Some(to.ip()), (answer.oif, false), keys, now);
            icmp_ttl = there.stack_ttl(v6, answer.index, metric);
            let icmp = frames::unreachable(v6, bytes.len(), frames::ETHERNET);
            there.count(answer.index, &[icmp]);
            there.mib.icmp_out(v6, dest_unreach(v6), 1);
            self.mib.icmp_in(v6, dest_unreach(v6), 1);
        }
        match receiver.zip(leaving) {
            Some((receiver, leaving)) => {
                let way = arrival::Way::Veth {
                    index: peer_index,
                    src: own_mac,
                    dst: there.veth_link(peer_index as i32).0,
                    mtu,
                    crosses: !core::ptr::eq(&*there, self),
                };
                let copies = [(receiver, peer_index, way)];
                // Where the memory limit has no room for it, its process ends.
                let _ = deliver(copies, from, bytes, (sent, page.as_ref()), leaving);
            }
            None if refused => {
                let teller = there.teller(to.ip(), from.ip(), now);
                return Some(Unsent::Refused(out, icmp_ttl, teller));
            }
            None => {}
        }
        None
    }
    /// The address that an ICMP error of this namespace comes from, which
    /// tells `back` of a packet to `to`: `to` itself, but for an IPv6
    /// address that is no device's nor an anycast one, as one that a local
    /// route covers, the one that the route back gives (`icmp6_send`).
    fn teller(&self, to: IpAddr, back: IpAddr, now: Option<u64>) -> IpAddr {
        let order = self.devices().order();
        let anycast = self.anycast6(to, now);
        let addresses = self.addresses_at(now);
        match (to, back) {
            (IpAddr::V6(ip), IpAddr::V6(back))
                if ip.to_ipv4_mapped().is_none() && !anycast && !addresses.local6(ip) =>
            {
                let flow = crate::interface::Flow6::default();
                IpAddr::V6(addresses.source6_through(back, 0, &flow, &order))
            }
            _ => to,
        }
    }
    /// Whether an ICMP error it sends out through a veth end at the host's
    /// monotonic `now` goes, as its limits let it
    /// ([`icmp_limit::Limits::allow`]); any does while the time is
    /// unknown. One that tells of a packet that came in through the
    /// loopback is never limited, and so never asks. `draw` is a random
    /// number, which says how many credits it takes. The errors of closed
    /// sockets' datagrams whose neighbour gave up before go first
    /// ([`Self::settle_unreached`]).
    fn icmp_allowed(&self, error: icmp_limit::Error, now: Option<u64>, draw: u32) -> bool {
        let Some(now) = now else { return true };
        self.settle_unreached(now);
        self.icmp_allow(error, now, draw)
    }
    /// Whether `error` goes at the host's monotonic `now`, as the limits
    /// let it, with nothing settled before.
    fn icmp_allow(&self, error: icmp_limit::Error, now: u64, draw: u32) -> bool {
        let sent = self
            .icmp_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(error, now / 1_000_000, draw);
        if let Err(refused) = sent {
            self.mib.icmp_refused(error.v6, refused);
        }
        sent.is_ok()
    }
    /// The datagrams of closed sockets whose neighbour has given up by the
    /// host's monotonic `now` are forgotten, and their host unreachable
    /// errors take from the namespace's limits at the times it gave up, in
    /// that order, as Linux's still go then, though no socket hears of
    /// them (`neigh_invalidate`, `icmp_send`, `icmp_global_consume`).
    pub(crate) fn settle_unreached(&self, now: u64) {
        self.settle_unreached_drawing(now, |u| u32::from_le_bytes(random(&*u.host)));
    }
    /// [`Self::settle_unreached`], with `draw` giving each error's random
    /// number.
    fn settle_unreached_drawing(&self, now: u64, mut draw: impl FnMut(&Unreached) -> u32) {
        let mut gone = self.no_longer_waits(|u| u.socket.strong_count() == 0 && u.at <= now);
        gone.sort_by_key(|u| u.at);
        for u in &gone {
            self.unreached_errors(u, &mut draw);
        }
    }
    /// The host unreachable errors of `u`, whose neighbour has given up,
    /// at the time it did: one for each of an IPv6 datagram's packets that
    /// still waited, and one for an IPv4 datagram's first fragment alone
    /// (`icmp_send`). Whether the first went. They go to an address of the
    /// namespace's own, through its loopback, so no address's bucket limits
    /// them ([`icmp_limit::Error::peer`]).
    fn unreached_errors(&self, u: &Unreached, draw: &mut impl FnMut(&Unreached) -> u32) -> bool {
        let v6 = u.out.v6;
        let error = icmp_limit::Error {
            v6,
            kind: if v6 { 1 } else { 3 },
            code: if v6 { 3 } else { 1 },
            peer: None,
        };
        let errors = if v6 {
            u.sizes.len().saturating_sub(u.out.lost).max(1)
        } else {
            usize::from(u.out.lost == 0)
        };
        let (mut first, mut went) = (false, 0);
        for at in 0..errors {
            let allowed = self.icmp_allow(error, u.at, draw(u));
            first |= at == 0 && allowed;
            went += u64::from(allowed);
        }
        self.mib.icmp_out(v6, error.kind, went);
        if self.is_up() {
            self.mib.icmp_in(v6, error.kind, went);
            // Only a datagram's first fragment says whose it is.
            let heard = first && u.out.lost == 0 && u.socket.strong_count() > 0;
            self.mib.icmp_unheard(v6, went - u64::from(heard));
        }
        first
    }
    /// Whether `ip` is one of its own addresses at the host's monotonic
    /// `now`, which a route takes through its loopback.
    fn is_local(&self, ip: IpAddr, now: Option<u64>) -> bool {
        let addresses = self.addresses_at(now);
        match plain(ip) {
            IpAddr::V4(ip) => addresses.local4(ip),
            IpAddr::V6(ip) => addresses.local6(ip),
        }
    }
    /// An IPv6 packet from `from` of `past` bytes past its IPv6 header,
    /// dropped by a rejecting route ([`Dest::Rejected`]), which no route
    /// took (`ip6_pkt_drop`): ICMPv6's no route goes back to `from`
    /// through the loopback, quoting it (`icmp6_send`).
    fn rejected(&self, from: IpAddr, past: usize, now: Option<u64>) {
        let lo = crate::netdev::LOOPBACK_INDEX;
        self.mib.no_route(true, 1);
        self.output(from, now);
        self.count(lo, &[frames::error(true, past, 0)]);
        self.mib.icmp_out(true, dest_unreach(true), 1);
        self.mib.icmp_in(true, dest_unreach(true), 1);
    }
    /// A packet goes out through the loopback to `to` at the host's
    /// monotonic `now` ([`crate::interface::Addresses::output`]).
    fn output(&self, to: IpAddr, now: Option<u64>) {
        self.addresses().output(plain(to), now.unwrap_or(0));
    }
    /// Its network devices.
    pub(crate) fn devices(&self) -> MutexGuard<'_, crate::netdev::Devices> {
        self.devices.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether it has a device of `index` (`__dev_get_by_index`), which an
    /// address, route or neighbour request names.
    pub(crate) fn has_device(&self, index: impl TryInto<i32>) -> bool {
        index
            .try_into()
            .is_ok_and(|index| self.devices().by_index(index).is_some())
    }
    /// The loopback's addresses.
    pub(crate) fn addresses(&self) -> MutexGuard<'_, crate::interface::Addresses> {
        self.addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// The `IPV6_AUTOFLOWLABEL` of a socket that has set it to `own`, or
    /// none: while none, on where `auto_flowlabels` is 1 or 3
    /// (`ip6_default_np_autolabel`).
    fn auto_label(&self, own: Option<bool>) -> bool {
        let sysctl = self.addresses().auto_flowlabels6;
        own.unwrap_or(matches!(sysctl, 1 | 3))
    }
    /// Whether the IPv6 packets of a socket whose `IPV6_AUTOFLOWLABEL` is
    /// `own` carry an auto flow label: never where `auto_flowlabels` is 0,
    /// always where it is 3, else as the socket's [`Self::auto_label`]
    /// (`ip6_make_flowlabel`).
    fn labels(&self, own: Option<bool>) -> bool {
        let sysctl = self.addresses().auto_flowlabels6;
        match sysctl {
            0 => false,
            3 => true,
            _ => own.unwrap_or(sysctl == 1),
        }
    }
    /// The loopback's addresses at the host's monotonic `now`, which a
    /// socket uses: what has run out by then goes first, as Linux's work
    /// would have taken it on time, and what that tells is kept for
    /// netlink ([`crate::netlink::expire`]).
    pub(crate) fn addresses_at(
        &self,
        now: Option<u64>,
    ) -> MutexGuard<'_, crate::interface::Addresses> {
        let mut addresses = self.addresses();
        if let Some(now) = now {
            let events = addresses.expire(now);
            if !events.is_empty() {
                self.expired
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(events);
            }
        }
        addresses
    }
    /// What has run out by `now`, as [`Self::addresses_at`] takes it, after
    /// what a socket found before, in the order it went; then what the
    /// devices send of themselves meanwhile goes ([`Self::sync6`]), as it
    /// did while they were as they are.
    pub(crate) fn expire(&self, now: u64) -> Vec<crate::interface::Event> {
        let fresh = self.addresses().expire(now);
        let mut events =
            core::mem::take(&mut *self.expired.lock().unwrap_or_else(PoisonError::into_inner));
        events.extend(fresh);
        self.sync6();
        events
    }
    /// The address a packet to `to` of the protocol `proto` leaves from at
    /// `now`, from a socket bound to none: its route's source.
    ///
    /// For IPv4 through a device `oif` other than 0, as
    /// `ip_route_output_key_hash_rcu` takes it with a device named: an
    /// address of the device's (`inet_select_addr`) of link scope to a local
    /// group or the limited broadcast address, of the flow's scope
    /// (`keys.scope`) to another group, and to an address no route through
    /// it of that scope takes, on link; else its route's; 0.0.0.0 for none
    /// of these.
    ///
    /// For IPv6, its route's through the device, if one is named
    /// (`ip6_route_get_saddr`), looked up strictly, as no source is chosen
    /// yet; of a multipath route, the source of the hop the packet takes.
    pub(crate) fn source_through(
        &self,
        to: SocketAddr,
        oif: u32,
        keys: crate::multipath::Flow,
        now: Option<u64>,
    ) -> IpAddr {
        use crate::interface::SCOPE_LINK;
        let order = self.devices().order();
        let addresses = self.addresses_at(now);
        if let (IpAddr::V4(ip), Ok(index)) = (plain(to.ip()), i32::try_from(oif))
            && oif != 0
        {
            let local_group = u32::from(ip) & 0xffff_ff00 == 0xe000_0000 || ip.is_broadcast();
            let picked = if local_group {
                addresses.select4(index, None, SCOPE_LINK, &order)
            } else if ip.is_multicast() {
                addresses.select4(index, None, keys.scope, &order)
            } else {
                match addresses.lookup4_scoped(ip, keys.scope, oif) {
                    Ok(route) => addresses.source4(&route, ip, &order),
                    Err(_) => addresses.select4(index, None, SCOPE_LINK, &order),
                }
            };
            return IpAddr::V4(picked.unwrap_or(Ipv4Addr::UNSPECIFIED));
        }
        if let IpAddr::V6(ip) = to.ip() {
            let flow = Self::flow6(None, keys);
            return IpAddr::V6(addresses.source6_through(ip, oif, &flow, &order));
        }
        addresses.source(to.ip(), keys, &order)
    }
    /// Whether a socket may bind to `ip`: the unspecified address, an IPv4
    /// multicast or limited broadcast one, one a local or broadcast route
    /// has (any IPv4 one before there is a route at all, as Linux's
    /// `inet_addr_type` finds none), or an IPv6 address of the loopback.
    fn bindable(&self, ip: IpAddr, now: Option<u64>) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || self.addresses_at(now).bindable4(ip)
            }
            IpAddr::V6(ip) => ip.is_unspecified() || self.addresses_at(now).local6(ip),
        }
    }
    /// Whether IPv4's `inet_addr_type` makes `ip` a broadcast or multicast
    /// address: the limited broadcast address, a group, or one the local
    /// table has a broadcast route to.
    fn broadcast4(&self, ip: Ipv4Addr, now: Option<u64>) -> bool {
        ip.is_broadcast() || ip.is_multicast() || self.subnet_broadcast4(ip, now)
    }
    /// Whether the local table has a broadcast route to `ip`.
    fn subnet_broadcast4(&self, ip: Ipv4Addr, now: Option<u64>) -> bool {
        let addresses = self.addresses_at(now);
        addresses.has_table4(crate::interface::TABLE_LOCAL)
            && addresses.bindable4(ip)
            && !addresses.local4(ip)
    }
    /// Whether a socket on the device `index` (or none, 0) may bind the
    /// IPv6 address `ip` (`ipv6_chk_addr`): an address of this namespace's,
    /// of that device's where it is link-local or a loopback one.
    fn bindable6_on(&self, ip: Ipv6Addr, index: u32, now: Option<u64>) -> bool {
        match i32::try_from(index) {
            Ok(index) if index != 0 => self.addresses_at(now).local6_on(ip, index),
            _ => self.addresses_at(now).local6(ip),
        }
    }
    /// The user namespace whose `CAP_NET_ADMIN` changes this network, as
    /// Linux's `dev_ioctl` asks of `sock_net(sk)->user_ns`.
    pub(crate) fn owner(&self) -> &crate::namespaces::Namespace {
        self.owner.as_deref().unwrap_or(crate::users::first())
    }
    /// The loopback's settings ([`crate::netconf`]).
    pub(crate) fn lo_conf(&self) -> (crate::netdev::Conf4, crate::netdev::Conf6) {
        self.devices()
            .by_index(crate::netdev::LOOPBACK_INDEX)
            .map(|lo| (lo.conf4, lo.conf6))
            .unwrap_or_default()
    }
    /// The loopback's parameters of neighbour discovery
    /// ([`crate::neigh_parms`]).
    pub(crate) fn lo_neigh6(&self) -> crate::neigh_parms::Parms {
        self.devices()
            .by_index(crate::netdev::LOOPBACK_INDEX)
            .map_or_else(|| crate::neigh_parms::Parms::built(true), |lo| lo.neigh6)
    }
    /// Whether the loopback's IPv6 is off (`disable_ipv6`).
    pub(crate) fn ipv6_off(&self) -> bool {
        self.lo_conf().1.disable_ipv6 != 0
    }
    /// Whether the loopback is up.
    pub(crate) fn is_up(&self) -> bool {
        self.up.load(Ordering::SeqCst)
    }
    /// Whether the loopback has ever been up.
    pub(crate) fn has_been_up(&self) -> bool {
        self.ever_up.load(Ordering::SeqCst)
    }
    /// Brings the loopback up or down, as `SIOCSIFFLAGS` or netlink's
    /// `RTM_NEWLINK` with `IFF_UP` does, with what that does to its
    /// addresses ([`crate::interface::Addresses::up`] and `down`).
    /// `None` when it already is, else what happened to the addresses and
    /// routes at `now`, for netlink to tell ([`crate::netlink::set_up`]).
    pub(crate) fn set_up(&self, up: bool, now: u64) -> Option<Vec<crate::interface::Event>> {
        // What the loopback sent as it was goes first.
        self.sync6();
        // The devices, alone, before the addresses.
        let v6 = !self.ipv6_off();
        let mut addresses = self.addresses();
        if up == self.is_up() {
            return None;
        }
        let (first, rest) = if up {
            self.ever_up.store(true, Ordering::SeqCst);
            addresses.up_parts(now, v6)
        } else {
            (Vec::new(), addresses.down())
        };
        self.up.store(up, Ordering::SeqCst);
        drop(addresses);
        // `ip_mc_up`, after `inetdev_event` has given the loopback its
        // address, and `ip_mc_down`, before the routes go.
        let lo = crate::netdev::LOOPBACK_INDEX;
        self.change_group4(lo, crate::multicast::ALL_HOSTS, up, now);
        let mut events = first;
        events.extend(
            self.groups_told4()
                .into_iter()
                .map(crate::interface::Event::Group4),
        );
        events.extend(rest);
        Some(events)
    }
    /// Turns the loopback's IPv6 off or on, as a change of its
    /// `disable_ipv6` does (`dev_disable_change`): off, it loses its IPv6
    /// addresses and routes (`addrconf_ifdown`); on, while it is up, it
    /// takes `::1` and its permanent addresses' routes back at `now`
    /// (`NETDEV_UP`). What happened, for netlink to tell
    /// ([`crate::netlink::set_ipv6`]).
    pub(crate) fn set_ipv6(&self, on: bool, now: u64) -> Vec<crate::interface::Event> {
        let mut addresses = self.addresses();
        if !on {
            addresses.down6()
        } else if self.is_up() {
            addresses.up6(now)
        } else {
            Vec::new()
        }
    }
    /// `SIOCGIFFLAGS`, `SIOCSIFFLAGS` and `SIOCGIFINDEX` on the interface
    /// `name` (the `ifr_name` of a `struct ifreq`): the loopback `lo`, index
    /// 1, or a veth end ([`crate::netdev`]); `ENODEV` for another. Setting
    /// flags needs CAP_NET_ADMIN (`EPERM`, before the name is looked at) and
    /// takes only `IFF_UP`: a veth end comes up or goes down as
    /// `RTM_SETLINK` has it ([`crate::netlink::veth_set_up`]); the loopback
    /// with what that does to its addresses ([`Self::set_up`]): down, it
    /// loses every IPv6 address; up, it has `127.0.0.1/8` and `::1` back,
    /// made at `now`.
    pub(crate) fn interface(
        self: &Arc<Self>,
        name: &[u8],
        request: u64,
        flags: u16,
        may_administer: bool,
        now: u64,
    ) -> Result<u32, Errno> {
        // `dev_ioctl` checks the capability before it looks the name up.
        if request == SIOCSIFFLAGS && !may_administer {
            return Err(Errno::EPERM);
        }
        let Some(device) = self.devices().by_name(name).cloned() else {
            return Err(ENODEV);
        };
        let index = device.index;
        // A veth end's own flags; bringing it up or down tells both its
        // namespace and its peer's.
        if device.kind == crate::netdev::DeviceKind::Veth {
            return match request {
                SIOCGIFFLAGS => Ok(u32::from(crate::netlink::veth_ioctl_flags(&device))),
                SIOCSIFFLAGS => {
                    let mut notices = Vec::new();
                    crate::netlink::veth_set_up(
                        self,
                        self,
                        index,
                        flags & IFF_UP != 0,
                        now,
                        &mut notices,
                    );
                    crate::netlink::notify_link(self, notices);
                    // The groups that it and its peer then joined or left.
                    crate::netlink::tell_groups(self);
                    let peer = device.veth.as_ref().and_then(|v| v.peer.as_ref());
                    if let Some(network) = peer.and_then(|peer| peer.network.upgrade()) {
                        crate::netlink::tell_groups(&network);
                    }
                    Ok(0)
                }
                _ => Ok(index.unsigned_abs()),
            };
        }
        match request {
            SIOCGIFFLAGS => Ok(u32::from(if self.up.load(Ordering::SeqCst) {
                IFF_UP | IFF_LOOPBACK | IFF_RUNNING
            } else {
                IFF_LOOPBACK
            })),
            SIOCSIFFLAGS => {
                crate::netlink::set_up(self, flags & IFF_UP != 0, now);
                Ok(0)
            }
            _ => Ok(index.unsigned_abs()),
        }
    }
    /// How many dropped handshakes wait to be tried again.
    #[cfg(test)]
    pub(crate) fn syns(&self) -> usize {
        self.syns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
    fn ports(&self, datagram: bool) -> MutexGuard<'_, Ports> {
        if datagram {
            &self.udp_ports
        } else {
            &self.tcp_ports
        }
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether the guest may connect to `address` at `now`.
    fn allows(&self, address: SocketAddr, now: u64) -> bool {
        let ip = plain(address.ip());
        let resolved = self.resolved.lock().unwrap_or_else(PoisonError::into_inner);
        let names = resolved.get(&ip).map_or(&[][..], Vec::as_slice);
        let names = names
            .iter()
            .filter(|(_, given)| now.saturating_sub(*given) < NAME_LIFETIME)
            .map(|(name, _)| name);
        self.policy.rules.iter().any(|rule| match rule {
            Rule::Address { ip: allowed, port } => {
                plain(*allowed) == ip && port.is_none_or(|port| port == address.port())
            }
            Rule::Name {
                name,
                subdomains,
                port,
            } => {
                port.is_none_or(|port| port == address.port())
                    && names
                        .clone()
                        .any(|resolved| matches_name(name, *subdomains, resolved))
            }
        })
    }
    /// The lookup of `name`: one already made in the last
    /// [`LOOKUP_LIFETIME`], or a new one. Each socket waiting for it adds
    /// its own waker.
    fn lookup(&self, host: &dyn paludarium_host::Host, name: &str) -> Result<Arc<Lookup>, Errno> {
        let now = host.clock(paludarium_host::ClockId::Monotonic).unwrap_or(0);
        let mut lookups = self.lookups.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((lookup, started)) = lookups.get(name)
            && (lookup.result().is_none_or(|result| result.is_ok())
                && now.saturating_sub(*started) < LOOKUP_LIFETIME)
        {
            return Ok(Arc::clone(lookup));
        }
        let lookup = host.resolve(name)?;
        lookups.insert(name.to_owned(), (Arc::clone(&lookup), now));
        Ok(lookup)
    }
    /// Notes that the stub gave `addresses` for `name` at `now`, and
    /// forgets what has expired.
    fn note(&self, name: &str, addresses: &[IpAddr], now: u64) {
        let mut resolved = self.resolved.lock().unwrap_or_else(PoisonError::into_inner);
        resolved.retain(|_, names| {
            names.retain(|(_, given)| now.saturating_sub(*given) < NAME_LIFETIME);
            !names.is_empty()
        });
        for ip in addresses {
            let names = resolved.entry(plain(*ip)).or_default();
            names.retain(|(known, _)| known != name);
            names.push((name.to_owned(), now));
        }
    }
}

/// `socket(domain, type, protocol)` for `AF_INET` and `AF_INET6`, with
/// Linux's `inet_create` checks: a stream is TCP and a datagram UDP; an
/// ICMP datagram is `EACCES`, as outside `net.ipv4.ping_group_range`; a raw
/// socket is `EPERM`; any other type `ESOCKTNOSUPPORT`.
pub(crate) fn socket(
    c: &Context<'_>,
    a: [u64; 6],
    network: &Arc<Network>,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let flags = a[1] as u32 & (NONBLOCK | CLOEXEC);
    let family = if a[0] == u64::from(AF_INET) {
        Family::V4
    } else {
        Family::V6
    };
    let datagram = match (a[1] as u32 & 0xf, a[2]) {
        (SOCK_STREAM, 0 | IPPROTO_TCP) => false,
        (SOCK_DGRAM, 0 | IPPROTO_UDP) => true,
        (SOCK_DGRAM, IPPROTO_ICMP | IPPROTO_ICMPV6) => return Err(Errno(13)),
        // As an `int`, below 0 or from `IPPROTO_MAX` (`inet_create`).
        (_, 263..) => return Err(Errno::EINVAL),
        (SOCK_STREAM | SOCK_DGRAM, _) => return Err(EPROTONOSUPPORT),
        (SOCK_RAW, _) => return Err(Errno(1)),
        _ => return Err(ESOCKTNOSUPPORT),
    };
    let socket = InetSocket::new(
        family,
        datagram,
        network,
        c.shared_host,
        &c.files.readiness,
        flags,
    );
    socket.own(c);
    if datagram {
        let limits = &c.files.readiness.buffers;
        let mut options = socket.options();
        options.send_buffer = limits.get(crate::net_core::File::SendDefault);
        options.receive_buffer = limits.get(crate::net_core::File::ReceiveDefault);
    }
    Ok(socket)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

/// Where a TCP socket's connection stands, as Linux's `socket_state`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Connection {
    #[default]
    Unconnected,
    Connecting,
    Connected,
    /// It failed to connect, and `shutdown` came before another `connect`:
    /// it takes none until it is disconnected.
    ShutDown,
}

/// A DNS query the stub owes an answer, as one datagram from `from`.
struct Query {
    from: SocketAddr,
    /// Its place among what the socket has received ([`Came::received`]).
    seq: u64,
    id: [u8; 2],
    /// The header's flags word, the question as sent, and its name.
    flags: u16,
    question: Vec<u8>,
    name: String,
    kind: u16,
    answer: Answer,
    /// What it takes of the memory limit until it is answered, as the
    /// datagram it came in.
    held: HeldBytes,
}
enum Answer {
    Now(u8),
    Lookup(Arc<Lookup>),
}

/// A UDP datagram that waits for more (`up->pending` and the socket's write
/// queue): where it goes, as its first send or a later connect says
/// (`inet->cork.fl`), its bytes so far, what its first send gave of the
/// rest, and its last packet, whose room later bytes go in.
struct Cork {
    to: SocketAddr,
    /// Of an IPv4 destination (`AF_INET`), which an IPv6 socket's sends to
    /// an IPv6 one cannot add to.
    v4: bool,
    bytes: Vec<u8>,
    control: Vec<u8>,
    ids: (u32, u32),
    /// What its buffers hold the thread's page fragment with, from its
    /// first byte copied there.
    page: Option<Arc<PageHold>>,
    /// The length of its last packet so far, headers and all (`skb->len`).
    packet: usize,
    /// The MTU of the device it goes out through, and the IP header of
    /// each of its packets.
    mtu: usize,
    ip: usize,
    /// How many sends made it, each of which takes a stamp key
    /// (`sk_tskey`) where the socket numbers its stamps.
    sends: u32,
    /// The size of its segments, its first send's (`cork->gso_size`), or 0.
    segment: u16,
    /// Its first send had `MSG_DONTROUTE`, whose route it goes by.
    dont_route: bool,
    /// Its place in the send buffer.
    buffer: Option<InBuffer>,
    /// Its first send's `IPV6_DONTFRAG`.
    dont_fragment: bool,
    /// The socket's priority and mark as its first send found them.
    marks: (i32, i32),
}

impl Cork {
    /// A datagram of `bytes` to `to`, of IPv6 if `v6`, that its first send,
    /// with `control` from the task of `ids`, corks: copied with `page`, out
    /// through a device of MTU `mtu`.
    fn new(
        to: SocketAddr,
        bytes: &[u8],
        (control, ids): (&[u8], (u32, u32)),
        (page, mtu, segment): (Option<Arc<PageHold>>, usize, u16),
        v6: bool,
    ) -> Self {
        let (ip, udp, _) = datagram_overhead(v6);
        let parts = datagram_parts(bytes.len(), v6, mtu, segment != 0);
        let last = parts.last().map_or(0, |&(len, _)| len);
        Self {
            to,
            v4: !v6,
            bytes: bytes.to_vec(),
            control: control.to_vec(),
            ids,
            page,
            packet: ip + last + if parts.len() == 1 { udp } else { 0 },
            mtu,
            ip,
            sends: 1,
            segment,
            dont_route: false,
            buffer: None,
            dont_fragment: false,
            marks: (0, 0),
        }
    }
}

/// What a datagram send does ([`InetSocket::send_datagram_out`]), with the
/// control messages its sendmsg gave.
enum Step<'a> {
    /// Sends it.
    Send(&'a [u8]),
    /// Checks and copies it as its send would, then corks it to wait for
    /// more ([`Cork`]).
    Cork(&'a [u8]),
    /// Sends what waited, which its first send checked and copied: its
    /// page, how many sends made it, the size of its segments, and the
    /// socket's priority and mark then.
    Push(&'a [u8], Option<Arc<PageHold>>, u32, u16, (i32, i32)),
}
/// What a socket counts of its changes itself, together, as each look at an
/// idle UDP socket reads both.
#[derive(Default)]
struct Came {
    /// How many datagrams and queries have come, which orders them, and how
    /// many of the queries' answers were read, which [`InetSocket::changes`]
    /// counts from when they came.
    received: u64,
    /// How many of its wake-ups were for something that no other count shows:
    /// its own shutdown, an error, a disconnect. Counted under the lock as
    /// that changes ([`InetSocket::changes`]).
    others: u64,
}
/// What a TCP socket has been: once a listener it connects no more, and once
/// it has begun to connect, or was accepted, it listens no more (`EINVAL`),
/// also after a shutdown or `AF_UNSPEC` closed it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Role {
    #[default]
    Neither,
    Listener,
    Connector,
}

#[derive(Default)]
struct State {
    // TCP.
    connection: Connection,
    /// What the socket has been, which nothing undoes.
    role: Role,
    stream: Option<Arc<Stream>>,
    /// The stream's failure was seen: `error` holds it until it is taken.
    noted: bool,
    /// `sk_err`: the pending error, which `SO_ERROR` takes.
    error: Option<Errno>,
    /// `sk_err_soft` of a connection that is not on the loopback's link,
    /// which `SO_ERROR` takes after `error`.
    soft_error: Option<Errno>,
    read_shut: bool,
    /// A read has met the peer's end, which moves Linux's `copied_seq`
    /// past its FIN (`tcp_recvmsg`'s `found_fin_ok`).
    eof_read: bool,
    /// A UDP socket's `SHUT_WR` (TCP's is its stream's).
    write_shut: bool,
    /// What the connection has carried, for `tcp_info`.
    counts: Counts,
    // The guest's loopback.
    /// The address a TCP socket holds its local port on: its `bind`'s, or
    /// the one `listen` or a loopback connection took.
    bound: Option<SocketAddr>,
    /// The guest named the port itself, so that a disconnect keeps it
    /// (Linux's `SOCK_BINDPORT_LOCK`), or the address (`SOCK_BINDADDR_LOCK`).
    port_locked: bool,
    address_locked: bool,
    /// An IPv4 socket bound to a broadcast or multicast address sends from
    /// its route's source, not from that address, which stays its name
    /// (`inet_bind`'s `inet_saddr = 0`, "use device").
    device_source: bool,
    /// The address `bind` took though the namespace did not have it
    /// (`IP_FREEBIND`, `IP_TRANSPARENT`, `ip_nonlocal_bind`): only `bind`
    /// sets it, and a disconnect carries it with the binding. It says
    /// nothing once the socket holds another address
    /// ([`State::taken_absent`]).
    absent: Option<IpAddr>,
    /// The host's address a connection off the loopback gave the socket,
    /// which the namespace need not have, until a disconnect.
    hosts: Option<IpAddr>,
    /// The address a disconnect kept without its port, which the next
    /// automatic bind takes.
    address: Option<IpAddr>,
    /// The port a TCP socket gave up as its connection or its listening
    /// ended, 0 for none: its name shows it until it has another
    /// (`inet_sport`), though others may take it.
    last_port: u16,
    listen: Option<Listen>,
    /// The loopback connection the stream is a side of, once its listener
    /// has taken it.
    link: Option<(Arc<OnceLock<Arc<Link>>>, usize)>,
    // UDP.
    peer: Option<SocketAddr>,
    /// The address of the peer an IPv6 socket had before it disconnected,
    /// which its binding has too ([`Binding::old_peer`]): kept here, as the
    /// disconnect may unbind the socket, for the next bind or autobind.
    old_peer: Option<IpAddr>,
    /// A connected IPv6 socket's route, which its sends take while it holds.
    kept6: Option<Kept6>,
    /// The route a connected UDP socket keeps to an IPv4 address: the one its
    /// connect found, then each of its sends, until one finds none. Each send
    /// looks it up again: it is for what the socket tells of it.
    kept4: Option<Hop>,
    /// A UDP datagram corked by `MSG_MORE` or `UDP_CORK`, which later sends
    /// add to until one sends it (`up->pending`).
    cork: Option<Cork>,
    queries: VecDeque<Query>,
    /// Datagrams other guest sockets sent this one on the loopback.
    inbox: VecDeque<Datagram>,
    /// The IPv4 groups it is a member of (`mc_list`), the newest first.
    groups4: Vec<Member4>,
    /// The IPv6 ones (`ipv6_mc_list`), the newest first.
    groups6: Vec<Member6>,
    /// The IPv6 anycast addresses it has joined (`ipv6_ac_list`), the
    /// newest first.
    anycast6: Vec<crate::anycast::Member>,
    /// The errors `MSG_ERRQUEUE` reads (`sk_error_queue`), the oldest first.
    errors: VecDeque<QueuedError>,
    /// The key of the next datagram stamped with
    /// `SOF_TIMESTAMPING_OPT_ID` (`sk_tskey`), which setting that flag
    /// begins at 0; of a TCP socket, the byte its stamps' keys count from,
    /// `snd_una` or, with `SOF_TIMESTAMPING_OPT_ID_TCP`, `write_seq` as the
    /// flag was set.
    tskey: u32,
    /// The transmit stamps its connection has made, until they join the
    /// error queue ([`InetSocket::collect_stamps`]).
    transmitted: Option<Arc<Transmitted>>,
    /// What the inbox and the error queue take of `SO_RCVBUF`, as Linux's
    /// `sk_rmem_alloc`.
    rmem: usize,
    /// What read datagrams took of `rmem` that is not yet given back
    /// (`forward_deficit`; see [`release`]).
    deficit: usize,
    /// How many of the inbox's first datagrams wait in Linux's
    /// `reader_queue`, which reads take from; those that came since wait
    /// in `sk_receive_queue` until they are moved over ([`refill`]).
    reader: usize,
    came: Came,
    /// The socket filter and its lock (`sk_filter`, `SOCK_FILTER_LOCKED`).
    filtering: crate::sockets::FilterSlot,
    /// A connected socket's last IPv4 ID, from the random one `connect`
    /// gives (`inet_id`), and its flow hash (`sk_txhash`), which `connect`
    /// gives too and a disconnect keeps.
    ip_id: u16,
    txhash: u32,
    /// The receive buffer a TCP socket had as it began to connect, and
    /// whether the guest had set it: what its handshake offers, whenever its
    /// SYN goes again.
    buffer: (i32, bool),
    /// The source port a TCP connection's route hashes: its own, where it
    /// was bound to one before `connect`, else a random one
    /// (`FLOWI_FLAG_ANY_SPORT`).
    route_sport: u16,
    /// A connection's first sequence numbers and timestamps, once a filter
    /// may look at its handshake.
    names: Option<crate::loopback::Names>,
}

/// What a TCP connection has carried, for `tcp_info`: from its handshake's
/// first segment, or its creation on the side that accepted it.
#[derive(Default, Clone, Copy)]
struct Counts {
    /// When it began, on the host's monotonic clock.
    opened: Option<u64>,
    /// The bytes the guest wrote and read.
    written: u64,
    read: u64,
    /// When the guest last wrote and read bytes.
    wrote: Option<u64>,
    came: Option<u64>,
}
impl Counts {
    /// A connection that begins at `opened`.
    fn new(opened: Option<u64>) -> Self {
        Self {
            opened,
            ..Self::default()
        }
    }
}

/// Where a queued error comes from (`ee_origin`). `MSG_ZEROCOPY`'s
/// notices would be another (`SO_EE_ORIGIN_ZEROCOPY`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ErrorOrigin {
    /// The socket's own send (`SO_EE_ORIGIN_LOCAL`).
    Local = 1,
    /// An ICMP or ICMPv6 error (`SO_EE_ORIGIN_ICMP`, `SO_EE_ORIGIN_ICMP6`).
    Icmp = 2,
    Icmp6 = 3,
    /// A stamp of what the socket sent (`SO_EE_ORIGIN_TIMESTAMPING`).
    Timestamping = 4,
}

/// An error on a socket's error queue, as `MSG_ERRQUEUE` gives it.
#[derive(Clone, Debug)]
struct QueuedError {
    origin: ErrorOrigin,
    errno: Errno,
    /// The ICMP type and code; 0 for a local one.
    kind: u8,
    code: u8,
    /// `ee_info`: a local `EMSGSIZE`'s MTU, a stamp's kind
    /// (`SCM_TSTAMP_SND`, `SCM_TSTAMP_SCHED`), 0 for the ICMP errors here.
    info: u32,
    /// `ee_data`: a stamp's key, with `SOF_TIMESTAMPING_OPT_ID`; else 0.
    data: u32,
    /// When a stamp was made, in nanoseconds since the epoch (`skb->tstamp`).
    stamped: Option<u64>,
    /// The destination of the packet it tells of, which a receive names,
    /// of a port of 0 too.
    to: SocketAddr,
    /// Who sent an ICMP error (`SO_EE_OFFENDER`), and the device it came in
    /// on, which scopes a link-local address.
    offender: Option<IpAddr>,
    device: u32,
    /// What it holds of the payload of the packet it tells of.
    bytes: Vec<u8>,
    /// An ICMP error's own packet, whose control messages a receive gives.
    packet: Option<IcmpPacket>,
    /// What it takes of the receive buffer, as x86-64 Linux 7.0 counts the
    /// `truesize` of its `sk_buff`: a clone of the ICMP packet's, or a
    /// local one's, of an IP header's bytes (`ip_local_error`,
    /// `ipv6_local_error`).
    size: usize,
    /// For a stamp that holds its datagram's payload, the page fragment
    /// that payload was copied into, which its copy holds as the datagram's
    /// buffers do (`__skb_tstamp_tx`'s `skb_clone`).
    _page: Option<Arc<PageHold>>,
    /// What it takes of the memory limit while it waits.
    _held: HeldBytes,
}
/// The ICMP packet that brought an error, of which a receive from the error
/// queue gives the control messages the socket asks for, as of a datagram
/// (`ip_recv_error`, `ipv6_recv_error`).
#[derive(Clone, Copy, Debug)]
struct IcmpPacket {
    /// Its TTL, or hop limit.
    ttl: u8,
    /// Its type of service, or traffic class.
    tos: u8,
    /// Its destination: the source of the datagram it tells of, IPv4 for
    /// an IPv4 one.
    to: IpAddr,
    /// The real time it came (`skb->tstamp`).
    came: Option<u64>,
}
impl IcmpPacket {
    /// The packet of ICMP's error about the datagram `sent`, with the TTL
    /// or hop limit `ttl` of the stack that sends it: of IPv4, the type
    /// of service of the datagram's with the precedence of internetwork
    /// control (`icmp_send`); of IPv6, the traffic class of ICMPv6's own
    /// socket, 0 (`icmp6_send`).
    fn about(sent: &arrival::Sent, ttl: u8) -> Self {
        let to = plain(sent.from.ip());
        let tos = if to.is_ipv4() {
            sent.tos & 0x1e | 0xc0
        } else {
            0
        };
        Self {
            ttl,
            tos,
            to,
            came: None,
        }
    }
}
/// A transmit stamp an io_uring command took from the error queue
/// ([`InetSocket::take_tx_stamps`]).
#[derive(Debug)]
pub(crate) struct TakenStamp {
    error: QueuedError,
}
impl TakenStamp {
    /// `ee_data`: its key.
    pub(crate) fn key(&self) -> u32 {
        self.error.data
    }
    /// `ee_info`: its kind (`SCM_TSTAMP_*`).
    pub(crate) fn kind(&self) -> u32 {
        self.error.info
    }
    /// When it was made, in seconds and nanoseconds since the epoch.
    pub(crate) fn at(&self) -> (u64, u64) {
        let at = self.error.stamped.unwrap_or(0);
        (at / 1_000_000_000, at % 1_000_000_000)
    }
}
impl QueuedError {
    /// Whether it is an ICMP error, which `sk_err` follows
    /// (`is_icmp_err_skb`).
    fn icmp(&self) -> bool {
        matches!(self.origin, ErrorOrigin::Icmp | ErrorOrigin::Icmp6)
    }
    /// Its `IP_RECVERR` control message for a socket of `family`, or
    /// `IPV6_RECVERR`'s: a `sock_extended_err`, then the offender, which a
    /// local error has none of (`ip_recv_error`, `ipv6_recv_error`).
    fn control(&self, family: Family) -> Vec<u8> {
        let mut raw = Vec::with_capacity(44);
        raw.extend_from_slice(&(self.errno.0 as u32).to_le_bytes());
        raw.extend_from_slice(&[self.origin as u8, self.kind, self.code, 0]);
        raw.extend_from_slice(&self.info.to_le_bytes());
        raw.extend_from_slice(&self.data.to_le_bytes());
        match self.offender {
            Some(offender) => raw.extend_from_slice(&encode_address(
                family,
                scoped(SocketAddr::new(offender, 0), self.device),
            )),
            None => raw.resize(raw.len() + if family == Family::V4 { 16 } else { 28 }, 0),
        }
        raw
    }
}

/// A datagram from another guest socket.
#[derive(Clone)]
struct Datagram {
    from: SocketAddr,
    seq: u64,
    /// The real time it came, which a timestamp gives.
    came: Option<u64>,
    /// Its TTL, or hop limit, as it came.
    ttl: u8,
    /// Its type of service, or traffic class.
    tos: u8,
    /// Its mark and priority ([`arrival::Sent::marks`]).
    marks: (u32, u32),
    arrival: Arrival,
    bytes: Vec<u8>,
    /// An empty one a peek has seen, which one from `SO_PEEK_OFF` passes.
    peeked: bool,
    /// What it takes of the receive buffer ([`truesize`]).
    size: usize,
    /// The size of the segments it was sent in, for a socket that took it
    /// whole (`UDP_GRO`), else 0.
    segment: u16,
    /// The page fragment of its sender's thread that it holds, for one
    /// whose bytes were copied there ([`PageFragment`]).
    _page: Option<Arc<PageHold>>,
    /// What it takes of the memory limit while it waits.
    _held: HeldBytes,
}
/// Where a datagram came, which `IP_PKTINFO`, `IPV6_RECVPKTINFO` and the
/// `ORIGDSTADDR` options give.
#[derive(Clone, Copy)]
struct Arrival {
    /// Its destination, IPv4 for an IPv4-mapped one, and port.
    to: SocketAddr,
    /// The device it came in on: an IPv6 one's (`IP6CB(skb)->iif`), or an
    /// IPv4 one's route's, else its own (`inet_iif`).
    device: u32,
    /// For an IPv4 one, the address that answers it (`ipi_spec_dst`), had
    /// the socket `IP_PKTINFO` or `IPV6_RECVPKTINFO` as it came
    /// (`ipv4_pktinfo_prepare`); without, its device reads 0 too.
    answering: Option<Ipv4Addr>,
}
/// What a datagram of `len` bytes on the loopback takes of the receive
/// buffer, as x86-64 Linux 7.0 counts its `skb->truesize`: the `sk_buff`
/// (256 bytes) and its head, from the small head cache or the
/// smallest power of two that holds the headers, the bytes, the room
/// `__ip_append_data` (or `__ip6_append_data`) reserves and the
/// `skb_shared_info`, or past `SKB_MAX_ALLOC` a small head and the bytes in
/// page fragments. An IPv6 datagram too long for the loopback's MTU comes
/// as two fragments, reassembled.
fn truesize(len: usize, ipv4: bool) -> usize {
    use crate::skb::{MAX_ALLOC, SKB, SMALL_HEAD};
    const MTU: usize = 65_536;
    // The IP and UDP headers, and the link header's room and the tail's
    // (IPv4) or the fragment header's (IPv6).
    let (headers, reserved) = if ipv4 { (28, 31) } else { (48, 24) };
    if !ipv4 && len + headers > MTU {
        // The first fragment holds what fits in eights; the rest is small.
        let first = (MTU - headers - 8) & !7;
        return 2 * (SKB + SMALL_HEAD) + first;
    }
    let head = len + headers + reserved;
    if head >= MAX_ALLOC {
        return SKB + SMALL_HEAD + len;
    }
    crate::skb::truesize(head)
}

/// A listening socket's connections, as Linux's accept queue.
struct Listen {
    room: Arc<Room>,
    ready: VecDeque<Arc<InetSocket>>,
    arrivals: u64,
    /// The handshakes whose last acknowledgement the listener's filter has
    /// dropped so far, and those since opened that no one has looked at.
    requests: Vec<Arc<InetSocket>>,
}
/// A listener's queue as its requests see it, with no lock: they take
/// their place in it as they open.
#[derive(Default)]
struct Room {
    /// The connections that wait to be accepted (`sk_ack_backlog`).
    waiting: AtomicUsize,
    /// The most of them, less one (`sk_max_ack_backlog`).
    backlog: AtomicUsize,
    /// The handshakes a full queue dropped (`tcp_listendrop`).
    drops: AtomicU32,
    /// The timeouts of its SYN-ACK a request waits for data, 0 for none
    /// ([`Options::defer_accept`]).
    defer: Arc<AtomicU8>,
}
impl Room {
    fn backlog(&self) -> usize {
        self.backlog.load(Ordering::SeqCst)
    }
    fn dropped(&self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
    /// Takes a place for a request that opens, unless the queue is full,
    /// which drops its acknowledgement.
    fn take(&self) -> bool {
        let backlog = self.backlog();
        let mut waiting = self.waiting.load(Ordering::SeqCst);
        while waiting <= backlog {
            match self.waiting.compare_exchange(
                waiting,
                waiting + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(now) => waiting = now,
            }
        }
        self.dropped();
        false
    }
}
/// A loopback connection whose handshake found the listener's queue full,
/// which Linux drops (`tcp_conn_request`): the client sends it again at
/// [`SynTries`] after `start`, to whatever listens at `to` then.
struct Syn {
    stream: Weak<Stream>,
    /// The namespace whose listener it knocks at: this one's, or that of
    /// a veth end's peer.
    there: Weak<Network>,
    link: Arc<OnceLock<Arc<Link>>>,
    /// What tells the client of an urgent byte.
    notify: crate::loopback::Notify,
    from: SocketAddr,
    to: SocketAddr,
    /// The device it comes in on there.
    dif: u32,
    /// The veth end it goes out through, or `None` on the loopback.
    veth: Option<i32>,
    /// The connecting socket, whose SYN each try is.
    client: Weak<InetSocket>,
    start: u64,
    /// How many of `most` it has made.
    tries: usize,
    most: SynTries,
}
impl Syn {
    /// Its client's stream, while it still waits to connect.
    fn waiting(&self) -> Option<Arc<Stream>> {
        self.stream
            .upgrade()
            .filter(|stream| stream.phase() == Phase::Connecting && !stream.finished().1)
    }
    /// When it is next tried, or after the last try given up.
    fn next(&self) -> u64 {
        let seconds = SynTries::second(self.tries);
        self.start.saturating_add(seconds * 1_000_000_000)
    }
}
/// The route a connected IPv6 UDP socket keeps (`sk_dst_cache`,
/// `ip6_sk_dst_store_flow`): where it goes, the route and the state of the
/// tables it was found in, and the source it was looked up with, which
/// chose its hop.
#[derive(Clone, Copy)]
struct Kept6 {
    dest: Dest,
    route: Route6,
    serial: u64,
    from: Option<IpAddr>,
}
/// Where `RTAX_HOPLIMIT` (10) is in a route's metrics.
const HOPLIMIT_METRIC: usize = 9;
/// Where `RTAX_MTU` (2) is in them.
const MTU_METRIC: usize = 1;
/// The route out through `device` of `metrics`, as a socket keeps it.
fn hop(device: i32, metrics: crate::interface::Metrics) -> Hop {
    Hop {
        device,
        hoplimit: metrics[HOPLIMIT_METRIC],
        mtu: metrics[MTU_METRIC],
    }
}
/// The loopback's route, which has no metrics.
const LO_HOP: Hop = Hop {
    device: crate::netdev::LOOPBACK_INDEX,
    hoplimit: 0,
    mtu: 0,
};
/// Where a connection or datagram goes ([`Network::route`]).
#[derive(Clone, Copy)]
enum Dest {
    /// To an address of its own namespace, through the loopback.
    Here(SocketAddr),
    /// Off the guest's networks, to the host's.
    Away,
    /// Out through the namespace's veth end of this index.
    Veth(i32, Cast),
    /// Into an IPv6 route that Linux made a rejecting one
    /// ([`crate::interface::Route6::rejects`]): it is sent and dropped,
    /// and ICMPv6's no route comes back through the loopback.
    Rejected,
}
/// The type of a route out through a veth end ([`Network::route`]), whose
/// flags (`RTCF_BROADCAST`, `RTCF_MULTICAST`) TCP refuses
/// (`tcp_v4_connect`: `ENETUNREACH`) and UDP takes only to a group, or
/// with `SO_BROADCAST` (`EACCES`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cast {
    Unicast,
    Broadcast,
    Multicast,
}
/// What the route a packet takes is looked up with, which chooses among a
/// multipath route's hops: the source (the address a socket is bound to,
/// none for an unbound one), the device named (0 for none), the protocol
/// and the ports.
struct Flow {
    src: Option<IpAddr>,
    oif: u32,
    proto: u8,
    /// The ports a hash takes: the socket's own, or the random one a
    /// connection that has none yet hashes (`FLOWI_FLAG_ANY_SPORT`), and
    /// the destination's.
    sport: u16,
    dport: u16,
    /// The socket's own port, which answers go to and hash.
    own_port: u16,
    /// The device the socket is bound to, 0 for none.
    bound: u32,
    /// The port a TCP connection goes to, whose listener's answer goes out
    /// through the device that is bound to; else answers go by their route
    /// alone.
    port: Option<u16>,
    /// Whether its lookup takes a packet, as an ICMP error's takes the one
    /// it tells of (`icmp_route_lookup`), and the flow hash its packets
    /// carry: the socket's (`sk_txhash`), 0 for none.
    packet: bool,
    socket_hash: u32,
    /// The hash the request a listener makes of a TCP connection has
    /// (`tcp_conn_request`: `net_tx_rndhash`), which chooses its answer's
    /// hop for IPv6; 0 for any other flow.
    answer_hash: u32,
    /// The IPv6 flow label of the packet: of an ICMPv6 error's, the
    /// packet it tells of (`ip6_multipath_l3_keys`), as the datagram it
    /// sends goes ([`arrival::Sent::label`]); a lookup of a flow alone takes
    /// none, as no socket here sets one (`flowi6_get_flowlabel`).
    label: u32,
    /// The narrowest scope of the IPv4 routes it takes
    /// ([`crate::multipath::Flow::scope`]).
    scope: u8,
}
impl Flow {
    /// The keys of its hash besides its addresses: a packet's with its flow
    /// label.
    fn keys(&self) -> crate::multipath::Flow {
        crate::multipath::Flow {
            packet: self.packet,
            socket_hash: self.socket_hash,
            label: if self.packet { self.label } else { 0 },
            scope: self.scope,
            ..crate::multipath::Flow::socket(self.proto, self.sport, self.dport)
        }
    }
}
/// A unicast datagram out through the veth end `index`, as its socket
/// sent it, to go as [`Network::reach`] finds its neighbour
/// ([`InetSocket::unicast_out`]).
struct Out {
    index: i32,
    from: SocketAddr,
    to: SocketAddr,
    /// None once its first fragment was dropped, as nobody reads the rest.
    bytes: Vec<u8>,
    /// How many bytes it was sent with.
    len: usize,
    flow: Flow,
    sent: arrival::Sent,
    own_mac: [u8; 6],
    mtu: usize,
    v6: bool,
    /// How many of its first fragments were dropped as it waited for its
    /// neighbour: the rest still go, and come to nothing.
    lost: usize,
    /// The stamps it asks for, made as its first packet goes.
    marks: Option<Marks>,
    /// The page fragment its bytes were copied into, which it holds.
    page: Option<Arc<PageHold>>,
    /// Its place in its socket's send buffer, which it keeps while it waits
    /// for its neighbour.
    buffer: Option<InBuffer>,
}
impl Out {
    /// What each of its packets takes of what may wait for a neighbour,
    /// as x86-64 Linux 7.0 counts its `skb->truesize`: one packet, as on
    /// the loopback ([`truesize`]), when it fits the end's MTU, else each
    /// fragment `__ip_append_data` (or `__ip6_append_data`) makes, a head
    /// holding its IP header, its part of the UDP header and bytes, and
    /// the room for the link header (and an IPv6 fragment header).
    fn truesizes(&self) -> Vec<usize> {
        packet_truesizes(self.len, self.v6, self.mtu)
    }
    /// The lengths of its packets ([`frames::datagram`]).
    fn frames(&self) -> Vec<usize> {
        let how = (frames::ETHERNET, self.sent.segment != 0);
        frames::datagram(self.v6, self.len, self.mtu, how)
    }
}
/// What a UDP datagram of `len` bytes, of IPv4 if `v4`, takes of the
/// receive buffer it comes to: `paged`, one sent with a segment size or a
/// segment cut from it, a small head and its page fragments, as Linux master
/// counts it, else what [`truesize`] gives.
fn arrival_truesize(len: usize, v4: bool, paged: bool) -> usize {
    if paged {
        crate::skb::SKB + crate::skb::SMALL_HEAD + len
    } else {
        truesize(len, v4)
    }
}
/// What each packet of a UDP datagram of `len` bytes, of IPv6 if `v6`,
/// out through a device of MTU `mtu` takes, as x86-64 Linux 7.0 counts
/// its `skb->truesize`: one packet, as on the loopback ([`truesize`]), when
/// it fits the MTU, else each fragment `__ip_append_data` (or
/// `__ip6_append_data`) makes, a head holding its IP header, its part of
/// the UDP header and bytes, and the room for the link header (and an
/// IPv6 fragment header).
fn packet_truesizes(len: usize, v6: bool, mtu: usize) -> Vec<usize> {
    let (ip, udp, room) = if v6 { (40, 8, 24) } else { (20, 8, 31) };
    if ip + udp + len <= mtu {
        return vec![truesize(len, !v6)];
    }
    // Each fragment but the last holds what fits in eights.
    let most = if v6 {
        ((mtu - ip) & !7) - 8
    } else {
        (mtu - ip) & !7
    };
    let mut left = udp + len;
    let mut sizes = Vec::new();
    while left > 0 {
        let part = left.min(most);
        let head = ip + part + room;
        sizes.push(if head >= crate::skb::MAX_ALLOC {
            crate::skb::SKB + crate::skb::SMALL_HEAD + part
        } else {
            crate::skb::truesize(head)
        });
        left -= part;
    }
    sizes
}
/// Gives back the storage `list` has far more of than what it holds needs
/// ([`paludarium_host::net::fit`]).
fn fit_list<T>(list: &mut Vec<T>) {
    let mut queue = VecDeque::from(core::mem::take(list));
    paludarium_host::net::fit(&mut queue);
    *list = queue.into();
}
/// A datagram that waits for its neighbour until `at`, when that gives up
/// (`neigh_invalidate`), or goes once that resolves (`__neigh_update`).
struct Unreached {
    /// The socket it came from: once that is closed, it still goes when
    /// its neighbour resolves, as Linux's waits in the neighbour's queue.
    socket: Weak<InetSocket>,
    /// The host's clock, its times and its namespace, for when it has
    /// outlived its socket.
    host: Arc<dyn paludarium_host::Host>,
    hub: Arc<ReadinessHub>,
    network: Weak<Network>,
    at: u64,
    /// The veth end and address of the neighbour it waits for.
    neighbour: (i32, IpAddr),
    out: Out,
    /// What each of its packets takes of the neighbour's queue
    /// ([`Out::truesizes`]), set as it begins to wait.
    sizes: Vec<usize>,
    /// What it takes of the memory limit meanwhile.
    held: HeldBytes,
}
/// What a socket is left to tell of a unicast datagram that did not
/// come anywhere ([`Network::unicast_out`]).
enum Unsent {
    /// It waits for its neighbour, at the address given, until the time
    /// given ([`Reach::Unanswered`]).
    Waits(u64, IpAddr, Out),
    /// Nobody takes its port, and ICMP's port unreachable comes back, with
    /// the TTL and from the address given.
    Refused(Out, u8, IpAddr),
    /// The peer does not let it in ([`Network::lets_in`]).
    KeptOut,
}
/// How many bytes of datagrams, by their `truesize`, wait for one
/// neighbour at most (`unres_qlen_bytes`): the oldest go
/// past it.
const UNRESOLVED_BYTES: usize = 212_992;
/// Which of ICMP's destination unreachable errors comes back.
#[derive(Clone, Copy)]
enum Unreachable {
    /// No socket has the port (`ICMP_PORT_UNREACH`, `ICMPV6_PORT_UNREACH`),
    /// from the address given ([`Network::teller`]).
    Port(IpAddr),
    /// The neighbour gave up (`ICMP_HOST_UNREACH`, `ICMPV6_ADDR_UNREACH`),
    /// from this namespace's own address the datagram went from.
    Host(IpAddr),
    /// A rejecting route dropped it (`ICMPV6_NOROUTE`), from this
    /// namespace's own address the datagram went from: not a hard error
    /// (`icmpv6_err_convert`).
    NoRoute(IpAddr),
}
/// Where an answer goes out: through the veth end `index`, by a lookup with
/// the device `oif` named (0 for none).
struct Back {
    index: i32,
    oif: u32,
    /// The hash of the request it answers for ([`Flow::answer_hash`]), 0
    /// for none.
    hash: u32,
}
/// What a packet out through a veth end finds ([`Network::reach`]).
enum Reach {
    /// It comes to this namespace, and its answers come back.
    Answered(Arc<Network>, Back),
    /// It comes to this namespace, and its answers go nowhere.
    OneWay(Arc<Network>),
    /// ARP is answered, and the packet dropped where it comes.
    Dropped,
    /// Nobody answers ARP, or neighbour discovery, for its neighbour: it
    /// waits for that neighbour, at the address given, until the time
    /// given, when it gives up
    /// ([`crate::interface::Addresses::neigh_gives_up`]), if it is one.
    Unanswered(Option<(u64, IpAddr)>),
}
/// What ARP finds out through a veth end ([`Network::arp`]).
struct Arp {
    peer: Option<(Arc<Network>, i32, [u8; 6])>,
    answer: Option<[u8; 6]>,
    own_mac: [u8; 6],
}
/// What neighbour discovery finds out through a veth end ([`Network::nd`]).
struct Nd {
    peer: Option<(Arc<Network>, i32, [u8; 6])>,
    answer: Option<[u8; 6]>,
    own_mac: [u8; 6],
    asker: Option<Ipv6Addr>,
}
/// What a handshake found.
enum Knock {
    Taken,
    Full,
    Refused,
}
impl Listen {
    fn new(backlog: usize) -> Self {
        let room = Room::default();
        room.backlog.store(backlog, Ordering::SeqCst);
        Self {
            room: Arc::new(room),
            ready: VecDeque::new(),
            arrivals: 0,
            requests: Vec::new(),
        }
    }
    fn has_room(&self) -> bool {
        self.waiting() <= self.room.backlog()
    }
    /// What of its `defer` a new connection goes by: nothing once more
    /// requests wait than its backlog, as it then answers with a cookie
    /// and keeps none (`inet_csk_reqsk_queue_is_full`, `tcp_syncookies`).
    fn defers(&self, defer: u8, mib: &crate::snmp::Mib) -> u8 {
        let waiting = |child: &&Arc<InetSocket>| child.requested().0;
        if defer == 0 || self.requests.iter().filter(waiting).count() <= self.room.backlog() {
            return defer;
        }
        for item in [
            TcpExt::ReqQFullDoCookies,
            TcpExt::SyncookiesSent,
            TcpExt::SyncookiesRecv,
        ] {
            mib.tcp_ext(item, 1);
        }
        0
    }
    /// A connection open at once joins the queue.
    fn push(&mut self, child: Arc<InetSocket>) {
        self.room.waiting.fetch_add(1, Ordering::SeqCst);
        self.ready.push_back(child);
        self.arrivals += 1;
    }
    /// The requests that have opened.
    fn opened(&self) -> usize {
        let opened = |child: &&Arc<InetSocket>| child.requested().1.is_some();
        self.requests.iter().filter(opened).count()
    }
    /// The connections that wait to be accepted: those in the queue and
    /// the requests that have opened.
    fn waiting(&self) -> usize {
        self.room.waiting.load(Ordering::SeqCst)
    }
    /// Puts the requests that have opened in the queue, in order, and forgets
    /// those that were dropped.
    fn settle(&mut self) {
        if self.requests.is_empty() {
            return;
        }
        let mut opened: Vec<(u64, Arc<InetSocket>)> = Vec::new();
        self.requests.retain(|child| {
            let (waits, place) = child.requested();
            opened.extend(place.map(|place| (place, Arc::clone(child))));
            waits
        });
        opened.sort_by_key(|(place, _)| *place);
        self.arrivals += opened.len() as u64;
        self.ready
            .extend(opened.into_iter().map(|(_, child)| child));
    }
    /// Ends listening, as Linux's `inet_csk_listen_stop`: each connection
    /// not yet accepted is reset. One whose handshake was dropped learns at
    /// its next try.
    fn stop(self) {
        for child in self.requests {
            match child.requested() {
                (_, Some(_)) => child.abort(),
                _ => child.forget(),
            }
        }
        for child in self.ready {
            child.abort();
        }
    }
}
impl State {
    /// `size` bytes of the receive buffer are free again, which one of the
    /// error queue took.
    fn give_room(&mut self, size: usize) {
        self.rmem -= size;
        if let Some(transmitted) = &self.transmitted {
            transmitted.lock().taken -= size;
        }
    }
    /// The transmit stamps its connection makes follow `options` from now
    /// on.
    fn stamps_follow(&self, options: &Options) {
        if let Some(transmitted) = &self.transmitted {
            transmitted.follow(options, self.tskey);
        }
    }
    /// The address `bind` took though the namespace did not have it, while
    /// the socket still holds it, with its port or without: none for every
    /// other socket, one whose address was taken away since among them.
    fn taken_absent(&self) -> Option<IpAddr> {
        let ip = self.absent?;
        let held = self.bound.map(|bound| bound.ip()).or(self.address);
        (held.map(plain) == Some(ip)).then_some(ip)
    }
    /// Whether its source is its route's or the host's, not one that its
    /// namespace has to have.
    fn routed_source(&self) -> bool {
        let hosts = self.hosts.is_some() && self.hosts == self.bound.map(|b| b.ip());
        self.device_source || hosts
    }
    /// The source a route from this socket is looked up with: the address
    /// it is bound to, unless that is one it sends from the route's source
    /// instead of.
    fn source(&self) -> Option<IpAddr> {
        self.bound.filter(|_| !self.device_source).map(|b| b.ip())
    }
    /// Notes the failure of the stream, once, and that one that opened has
    /// no soft error of the tries before it (`tcp_ack`).
    fn note(&mut self) {
        match self.stream.as_ref().map(|stream| stream.phase()) {
            Some(Phase::Failed(error)) if !self.noted => {
                self.noted = true;
                self.error = Some(error);
            }
            Some(Phase::Open) => self.soft_error = None,
            _ => {}
        }
    }
    /// Takes the pending error, also one the stream failed with only now:
    /// after a call noted it, and before the stream refused the call.
    fn take_error(&mut self) -> Option<Errno> {
        self.note();
        self.error.take()
    }
}

/// How long each timeout of a SYN-ACK is, in seconds: twice the one before,
/// from `TCP_TIMEOUT_INIT` to at most `TCP_RTO_MAX`.
fn synack_timeouts() -> impl Iterator<Item = i32> {
    (0..127).map(|tries| (1 << tries.min(7)).min(120))
}
/// The timeouts of a SYN-ACK that `seconds` take, at most 127
/// (`secs_to_retrans`, `MAX_TCP_SYNCNT`).
fn timeouts_of(seconds: i32) -> u8 {
    let mut left = seconds;
    synack_timeouts()
        .take_while(|timeout| {
            let more = left > 0;
            left = left.saturating_sub(*timeout);
            more
        })
        .count() as u8
}
/// The seconds `timeouts` of a SYN-ACK take (`retrans_to_secs`).
fn seconds_of(timeouts: u8) -> i32 {
    synack_timeouts().take(timeouts.into()).sum()
}

/// The `int` options a TCP or UDP socket keeps, with Linux's defaults.
#[derive(Clone, Copy)]
struct Options {
    reuse_address: bool,
    reuse_port: bool,
    keep_alive: bool,
    broadcast: bool,
    out_of_band_inline: bool,
    priority: i32,
    /// `SO_MARK`, which an accepted connection takes from its listener
    /// (`inet_request_mark`). No policy rule matches it here.
    mark: i32,
    /// `SO_DONTROUTE` (`SOCK_LOCALROUTE`): an IPv4 lookup of its own takes
    /// only routes of link scope or narrower ([`Options::route_scope`]).
    /// An accepted connection takes it from its listener (`sk_clone_lock`
    /// copies `sk_flags`).
    dont_route: bool,
    linger: Option<i32>,
    send_buffer: i32,
    receive_buffer: i32,
    /// The guest set `SO_SNDBUF` or `SO_RCVBUF`, which Linux's
    /// `SOCK_SNDBUF_LOCK` and `SOCK_RCVBUF_LOCK` keep from autotuning.
    send_buffer_set: bool,
    receive_buffer_set: bool,
    receive_timeout: Timeout,
    send_timeout: Timeout,
    no_delay: bool,
    cork: bool,
    /// `UDP_CORK`: a UDP socket's sends wait for more until it is cleared.
    udp_cork: bool,
    /// `UDP_SEGMENT`: the size of the segments a UDP socket's datagrams
    /// are cut into, or 0 for none (`up->gso_size`).
    udp_segment: u16,
    /// `UDP_GRO`: a UDP socket takes a datagram sent in segments whole, and
    /// says their size (`GRO_ENABLED`, `ACCEPT_L4`).
    udp_gro: bool,
    keep_idle: i32,
    keep_interval: i32,
    keep_count: i32,
    quick_ack: bool,
    user_timeout: i32,
    /// `TCP_SYNCNT` ([`SynTries`]), 0 for the namespace's default.
    syn_count: u8,
    /// `TCP_DEFER_ACCEPT`, as timeouts of the SYN-ACK
    /// (`rskq_defer_accept`): a listener's, which no connection takes from
    /// it.
    defer_accept: u8,
    /// `IP_BIND_ADDRESS_NO_PORT`: a `bind` to port 0 takes no port, which
    /// the connect or send that needs one does.
    port_later: bool,
    /// `IP_LOCAL_PORT_RANGE`: the first and last port that one taken for
    /// the socket is of, where the namespace's range has them, 0 for its.
    port_range: (u16, u16),
    type_of_service: i32,
    /// `IPV6_TCLASS`: the traffic class of what an IPv6 socket sends.
    traffic_class: u8,
    v6_only: bool,
    /// The device the socket is bound to (`sk_bound_dev_if`), which a
    /// link-local address's scope ID gives, or 0.
    device: u32,
    /// `IPV6_MULTICAST_IF` (`mcast_oif`) and `IPV6_UNICAST_IF`
    /// (`ucast_oif`): the device a datagram to a group, or to another
    /// address, goes out through where nothing else names one; 0 for none.
    multicast_device: u32,
    unicast_device: u32,
    /// `IP_MULTICAST_IF`: the device (`mc_index`) a datagram to an IPv4
    /// group goes out through where the socket has none, 0 for none, and
    /// the address (`mc_addr`) it leaves from where it is bound to none.
    multicast4: (u32, Ipv4Addr),
    /// `IP_UNICAST_IF` (`uc_index`): the device a datagram to an IPv4
    /// address other than a group goes out through where the socket has
    /// none of its own, 0 for none.
    unicast4: u32,
    /// `IP_FREEBIND` and `IP_TRANSPARENT`, and IPv6's, which are the same:
    /// it may bind an address its namespace does not have
    /// ([`InetSocket::binds_any`]), and, transparent, send to an IPv4
    /// address from one.
    freebind: bool,
    transparent: bool,
    /// `IP_MULTICAST_TTL`, `IP_MULTICAST_LOOP` (whether an IPv4 socket's
    /// datagram to a group comes back here) and `IP_MULTICAST_ALL` (whether
    /// it takes the groups the devices are in for other sockets).
    multicast_ttl: u8,
    multicast_loop: bool,
    multicast_all: bool,
    /// `IPV6_MULTICAST_HOPS`, `IPV6_MULTICAST_LOOP` and
    /// `IPV6_MULTICAST_ALL`.
    multicast_hops: u8,
    multicast_loop6: bool,
    multicast_all6: bool,
    /// The sticky `IPV6_PKTINFO`'s device (`sticky_pktinfo`), which a
    /// datagram goes out through after the socket's own; its address sends
    /// from nowhere.
    pktinfo_device: u32,
    /// `SO_TIMESTAMP`, its kin and `SO_TIMESTAMPING`.
    timestamps: Timestamps,
    /// `SO_RCVMARK` and `SO_RCVPRIORITY`.
    receive_mark: bool,
    receive_priority: bool,
    /// `IP_TTL` (`uc_ttl`) and `IPV6_UNICAST_HOPS` (`hop_limit`): the TTL
    /// and hop limit of what the socket sends to one address, -1 for the
    /// namespace's `ip_default_ttl` and the output device's `hop_limit`.
    unicast_ttl: i32,
    unicast_hops: i32,
    /// `IP_MINTTL` (`min_ttl`) and `IPV6_MINHOPCOUNT` (`min_hopcount`): the
    /// least TTL or hop limit of the TCP segments the socket takes, 0 for
    /// any.
    min_ttl: u8,
    min_hopcount: u8,
    /// `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER` (`pmtudisc`): what the
    /// packets it sends to an IPv4 or an IPv6 address do about the MTU of
    /// their way, one of `IP_PMTUDISC_DONT` (0) to `IP_PMTUDISC_OMIT` (5).
    mtu_discover: u8,
    mtu_discover6: u8,
    /// `IPV6_DONTFRAG`: an IPv6 datagram never goes in fragments.
    dont_fragment: bool,
    /// `IP_RECVTTL` and `IPV6_RECVHOPLIMIT`: a datagram comes with its TTL
    /// (`IP_TTL`), or an IPv6 one with its hop limit (`IPV6_HOPLIMIT`).
    receive_ttl: bool,
    receive_hops: bool,
    /// `IP_RECVTOS` and `IPV6_RECVTCLASS`: a datagram comes with its type
    /// of service (`IP_TOS`, a byte), or an IPv6 one with its traffic class
    /// (`IPV6_TCLASS`, an `int`).
    receive_tos: bool,
    /// `IP_RECVOPTS`: a datagram comes with its IP options
    /// (`ip_cmsg_recv_opts`), of which the packets here carry none, so it
    /// adds no message.
    receive_options: bool,
    receive_tclass: bool,
    /// `IP_PKTINFO` and `IPV6_RECVPKTINFO`: a datagram comes with where it
    /// came (`IP_PKTINFO`, an `in_pktinfo`), or with an IPv6 socket's
    /// `IPV6_PKTINFO` (an `in6_pktinfo`), of an IPv4 one too.
    pktinfo: bool,
    receive_pktinfo: bool,
    /// `IP_RECVORIGDSTADDR` and `IPV6_RECVORIGDSTADDR`: a datagram comes
    /// with its destination (`IP_ORIGDSTADDR`, `IPV6_ORIGDSTADDR`).
    receive_destination: bool,
    receive_destination6: bool,
    /// `IP_RECVERR` and `IPV6_RECVERR`: an IPv4 packet's errors, or an
    /// IPv6 one's, are queued for `MSG_ERRQUEUE`, and ICMP's are the
    /// pending error of a socket not connected too.
    receive_errors: bool,
    receive_errors6: bool,
    /// `IP_RECVERR_RFC4884` and `IPV6_RECVERR_RFC4884`: an ICMP error's
    /// extension structure is told of in `ee_rfc4884`, which the errors
    /// here, with none, leave 0 (`ip_icmp_error_rfc4884`).
    rfc4884: bool,
    rfc4884_6: bool,
    /// `IPV6_AUTOFLOWLABEL`, once set (`autoflowlabel_set`): whether what
    /// the socket sends to an IPv6 address carries an auto flow label;
    /// while none, as the namespace's `auto_flowlabels` says
    /// ([`Network::labels`]).
    auto_label: Option<bool>,
    /// Those that change nothing here ([`kept`]).
    kept: kept::Kept,
}
/// `IP_PMTUDISC_WANT` and `IP_PMTUDISC_DO`: a packet is marked not to be
/// fragmented where its sender need not do so itself, or always.
const WANT: u8 = 1;
const DO: u8 = 2;
/// `IP_PMTUDISC_PROBE`: from here on a socket goes by its device's MTU
/// (`ip_sk_use_pmtu`).
const PROBE: u8 = 3;
impl Options {
    /// How often a connection's SYN is sent again.
    fn syn_tries(&self) -> SynTries {
        SynTries(match self.syn_count {
            0 => SynTries::DEFAULT,
            count => count,
        })
    }
    /// What its packets carry of its own: the priority and the mark.
    fn marks(&self) -> (u32, u32) {
        (self.priority as u32, self.mark as u32)
    }
    /// The receive buffer, and whether the guest set it (`SOCK_RCVBUF_LOCK`).
    fn receive_space(&self) -> (i32, bool) {
        (self.receive_buffer, self.receive_buffer_set)
    }
    /// The most bytes a datagram in packets of at most `mtu` bytes holds,
    /// to an IPv6 address if `v6`: what one packet does where it may not go
    /// in fragments, as its way to discover the MTU says, or for IPv6
    /// `dont_fragment`.
    fn most(&self, v6: bool, mtu: usize, dont_fragment: bool) -> usize {
        let (discover, headers) = if v6 {
            (self.mtu_discover6, 48)
        } else {
            (self.mtu_discover, 28)
        };
        // `IP_PMTUDISC_DONT`, `IP_PMTUDISC_WANT` and `IP_PMTUDISC_OMIT`.
        if matches!(discover, 0 | 1 | 5) && !(v6 && dont_fragment) {
            datagram_most(v6)
        } else {
            datagram_most(v6).min(mtu.saturating_sub(headers))
        }
    }
    /// The narrowest scope of the IPv4 routes its lookups take
    /// (`ip_sock_rt_scope`): link scope with `SO_DONTROUTE`, else any; and
    /// link scope for a datagram sent with `MSG_DONTROUTE` too
    /// (`ip_sendmsg_scope`). IPv6's lookups take any.
    fn route_scope(&self, dont_route: bool) -> u8 {
        if self.dont_route || dont_route {
            crate::interface::SCOPE_LINK
        } else {
            crate::interface::SCOPE_UNIVERSE
        }
    }
    /// The device a datagram to the IPv6 address `to` goes out through, of
    /// no scope ID (`udpv6_sendmsg`, `ip6_datagram_flow_key_init`): the
    /// socket's, else the sticky `IPV6_PKTINFO`'s, else
    /// `IPV6_MULTICAST_IF`'s to a group and `IPV6_UNICAST_IF`'s to another
    /// address; 0 for none.
    fn device6(&self, to: Ipv6Addr) -> u32 {
        let last = if to.is_multicast() {
            self.multicast_device
        } else {
            self.unicast_device
        };
        [self.device, self.pktinfo_device, last]
            .into_iter()
            .find(|&device| device != 0)
            .unwrap_or(0)
    }
    /// The device a datagram to an IPv4 address other than a group goes
    /// out through, the socket's `device` where it has one (`udp_sendmsg`,
    /// `__ip4_datagram_connect`): else `IP_UNICAST_IF`'s; 0 for none.
    fn device4(&self, device: u32) -> u32 {
        if device != 0 { device } else { self.unicast4 }
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            reuse_address: false,
            reuse_port: false,
            keep_alive: false,
            broadcast: false,
            out_of_band_inline: false,
            priority: 0,
            mark: 0,
            dont_route: false,
            linger: None,
            send_buffer: 16384,
            receive_buffer: 131_072,
            send_buffer_set: false,
            receive_buffer_set: false,
            receive_timeout: Timeout::Forever,
            send_timeout: Timeout::Forever,
            no_delay: false,
            cork: false,
            udp_cork: false,
            udp_segment: 0,
            udp_gro: false,
            keep_idle: 7200,
            keep_interval: 75,
            keep_count: 9,
            quick_ack: true,
            user_timeout: 0,
            syn_count: 0,
            defer_accept: 0,
            port_later: false,
            port_range: (0, 0),
            type_of_service: 0,
            traffic_class: 0,
            v6_only: false,
            device: 0,
            multicast_device: 0,
            unicast_device: 0,
            multicast4: (0, Ipv4Addr::UNSPECIFIED),
            unicast4: 0,
            freebind: false,
            transparent: false,
            multicast_ttl: 1,
            multicast_loop: true,
            multicast_all: true,
            multicast_hops: 1,
            multicast_loop6: true,
            multicast_all6: true,
            pktinfo_device: 0,
            timestamps: Timestamps::default(),
            receive_mark: false,
            receive_priority: false,
            unicast_ttl: -1,
            unicast_hops: -1,
            min_ttl: 0,
            min_hopcount: 0,
            mtu_discover: WANT,
            mtu_discover6: WANT,
            dont_fragment: false,
            receive_ttl: false,
            receive_hops: false,
            receive_tos: false,
            receive_options: false,
            receive_tclass: false,
            pktinfo: false,
            receive_pktinfo: false,
            receive_destination: false,
            receive_destination6: false,
            receive_errors: false,
            receive_errors6: false,
            rfc4884: false,
            rfc4884_6: false,
            auto_label: None,
            kept: kept::Kept::default(),
        }
    }
}

impl Filtered for InetSocket {
    fn with_filter<R>(&self, f: impl FnOnce(&mut crate::sockets::FilterSlot) -> R) -> R {
        f(&mut self.lock().filtering)
    }
    fn filter_socket(&self) -> (crate::bpf_prog::FilterSocket, u32) {
        (
            crate::bpf_prog::FilterSocket::Inet(Weak::clone(&self.this)),
            self.uid.load(Ordering::SeqCst),
        )
    }
}

#[cfg(test)]
thread_local! {
    /// What a test does before each wake-up of a socket that the thread gives.
    pub(crate) static BEFORE_WAKE: std::cell::Cell<Option<Box<dyn Fn()>>> =
        const { std::cell::Cell::new(None) };
    /// What a test does once, as a disconnect is about to look at how the
    /// connection stands.
    pub(crate) static BEFORE_PHASE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}
/// A loopback connection, once it has opened, and the socket's side of it.
type JoinedSide = (Arc<OnceLock<Arc<Link>>>, usize);
/// Signal-driven I/O of a socket, as Linux's `sock_wake_async` sends it:
/// the owner and signal `F_SETOWN` and `F_SETSIG` set, the descriptor
/// `O_ASYNC` was set through, and its `SOCKWQ_ASYNC_WAITDATA` and
/// `SOCKWQ_ASYNC_NOSPACE` bits.
#[derive(Default)]
struct Signals {
    owner: Mutex<FileOwner>,
    registration: Mutex<Option<Registration>>,
    /// A blocking read waits for data, which then signals nothing.
    waiting: AtomicBool,
    /// A write or poll found the buffer full, so room signals `POLL_OUT`.
    no_space: AtomicBool,
    /// Where `F_SETOWN`'s owner lives, for an urgent byte's `SIGURG`.
    processes: Mutex<Weak<crate::processes::Processes>>,
    /// How many times an error was reported (`sk_error_report`), each a
    /// wake-up of `EPOLLERR` that an edge-triggered wait sees.
    reports: AtomicU64,
    /// How many of a UDP socket's datagrams have left its send buffer, or
    /// were dropped from it.
    departures: AtomicU64,
    hub: Arc<ReadinessHub>,
    /// The epoll interests told of the socket's first wake-up since they
    /// looked, as Linux's socket callbacks wake its wait queue
    /// ([`FileHandle::watch_wakes`]).
    wakes: paludarium_host::WakeWatchers,
    /// `TCP_NOTSENT_LOWAT`: 0 for the namespace's `tcp_notsent_lowat`.
    own_lowat: AtomicU32,
    /// The namespace's `tcp_notsent_lowat`.
    namespace_lowat: Arc<AtomicU32>,
    /// The loopback connection and side whose unsent bytes the mark counts.
    link: Mutex<Option<JoinedSide>>,
    /// Whether the socket's connection is the host's, whose bytes come
    /// before the emulator takes them in, and whether an epoll watches it:
    /// with both, the machine's wake-ups are placed in time
    /// ([`Self::time_host_wakes`]).
    host: AtomicBool,
    /// Set the first time an epoll watches the connection and never
    /// cleared: once placed in time, the machine's wake-ups stay so
    /// ([`paludarium_host::fs::WakeClock::time`]), as for a timerfd.
    watched: AtomicBool,
}
/// A UDP datagram's place in its socket's send buffer, from when its bytes
/// are copied there: its socket hears that it left as this goes, whether it
/// was sent, dropped on its way or failed to go (`sock_wfree`). What has it
/// lets go of it before it comes anywhere ([`Leaving::tell`]).
struct InBuffer(Arc<Signals>);
impl Drop for InBuffer {
    fn drop(&mut self) {
        self.0.left();
    }
}
/// Asks for a look at the socket ([`paludarium_host::WakeWatchers::look`])
/// once a call that may change what a poll of it gives, and wakes nobody,
/// is over.
struct Looks<'a>(&'a Signals);
impl Drop for Looks<'_> {
    fn drop(&mut self) {
        self.0.wakes.look();
    }
}
impl Signals {
    /// The socket's `TCP_NOTSENT_LOWAT`, or while that is 0 its network
    /// namespace's `tcp_notsent_lowat` (`tcp_notsent_lowat`).
    fn notsent_lowat(&self) -> u64 {
        u64::from(match self.own_lowat.load(Ordering::SeqCst) {
            0 => self.namespace_lowat.load(Ordering::SeqCst),
            own => own,
        })
    }
    /// Whether room that came as bytes left wakes the writer: twice what
    /// was left unsent then is below the mark (`sk_stream_write_space`'s
    /// `__sk_stream_is_writeable`). On the loopback it runs under the
    /// connection's lock, so it reads what the connection kept for it;
    /// else what is unsent is the host's stream's, as `host_unsent` gives
    /// it.
    fn room_free(&self, host_unsent: impl FnOnce() -> usize) -> bool {
        let joined = {
            let link = self.link.lock().unwrap_or_else(PoisonError::into_inner);
            link.as_ref()
                .and_then(|(slot, side)| Some((Arc::clone(slot.get()?), *side)))
        };
        let unsent = match joined {
            Some((link, side)) => link.unsent_at_arrival(side),
            None => host_unsent() as u64,
        };
        unsent << 1 < self.notsent_lowat()
    }
    /// Places the machine's wake-ups in time once an epoll watches a
    /// connection to the host, so that bytes the host took in are listed
    /// at the time they came ([`Event::ReceivedAt`]), as a timer's expiry
    /// is; the calling host thread runs a guest call of the socket's
    /// machine.
    fn time_host_wakes(&self) {
        if self.host.load(Ordering::SeqCst) && self.watched.load(Ordering::SeqCst) {
            paludarium_host::WakeClock::time();
        }
    }
    /// The waiters, to wake.
    fn waiters(&self) -> &paludarium_host::WakeWatchers {
        #[cfg(test)]
        if let Some(before) = BEFORE_WAKE.take() {
            before();
            BEFORE_WAKE.set(Some(before));
        }
        &self.wakes
    }
    /// `sk_error_report`: counts the report, wakes every waiter, then
    /// signals `POLL_ERR` with `O_ASYNC`.
    fn error(&self) {
        self.reports.fetch_add(1, Ordering::SeqCst);
        self.waiters().woke_all();
        self.send(Reason::Error);
    }
    /// An urgent byte came, as Linux's `sk_send_sigurg`: `SIGURG` to the
    /// owner, if any, and then `POLL_PRI` with `O_ASYNC`.
    fn urgent(&self) {
        self.waiters().woke(wake_key::SOCKET_INPUT);
        let owner = self
            .owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if owner.id == 0 {
            return;
        }
        let processes = self
            .processes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        if let Some(processes) = processes {
            processes.send_urgent(&owner);
        }
        self.send(Reason::Priority);
    }
    fn on(&self) -> bool {
        self.registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
    /// `SOCK_WAKE_IO`: signals `reason`, if `O_ASYNC` is on.
    fn send(&self, reason: Reason) {
        let to = self
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(to) = to {
            let owner = self
                .owner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            Notice { to, owner, reason }.send();
        }
    }
    /// The socket's waiters wake for `reason`, as Linux's `sk_data_ready`;
    /// then `SOCK_WAKE_WAITD`: no signal while a read waits, which the data
    /// wakes.
    fn waking(&self, reason: Reason) {
        self.waiters().woke(if reason == Reason::Out {
            wake_key::SOCKET_OUTPUT
        } else {
            wake_key::SOCKET_INPUT
        });
        if !self.waiting.load(Ordering::SeqCst) {
            self.send(reason);
        }
    }
    /// [`Self::waking`] for input that came to the host at `at` on its
    /// monotonic clock, before the emulator took it in: placed at that
    /// time once the machine's wake-ups are placed in time.
    fn waking_at(&self, at: u64) {
        self.waiters().woke_with(wake_key::SOCKET_INPUT, || {
            paludarium_host::wake_stamp_at(at)
        });
        if !self.waiting.load(Ordering::SeqCst) {
            self.send(Reason::In);
        }
    }
    /// Tells that a datagram has left the send buffer ([`InBuffer`]), counted
    /// first, for a wait beside this ([`InetSocket::changes`]). A UDP socket
    /// always has room here, so only an epoll waits for it.
    fn left(&self) {
        self.departures.fetch_add(1, Ordering::SeqCst);
        if self.wakes.watched() {
            self.waiters().woke(wake_key::SOCKET_OUTPUT);
            self.hub.changed();
        }
    }
    /// `SOCK_WAKE_SPACE`: `POLL_OUT` once, if the buffer was found full.
    fn space(&self) {
        if self.no_space.swap(false, Ordering::SeqCst) {
            self.send(Reason::Out);
        }
    }
    /// `sk_clear_bit(SOCKWQ_ASYNC_NOSPACE)`, as each send on a TCP
    /// connection makes it: room after it signals only once a write or poll
    /// finds none again.
    fn sending(&self) {
        self.no_space.store(false, Ordering::SeqCst);
    }
    /// `sk_set_bit(SOCKWQ_ASYNC_NOSPACE)`, which acts only with `O_ASYNC`.
    fn full(&self) {
        if self.on() {
            self.no_space.store(true, Ordering::SeqCst);
        }
    }
}
/// How many of `len` bytes a write to the host takes while `unsent` wait
/// in its stream, before they reach `lowat` (`TCP_NOTSENT_LOWAT`). The
/// stream's bytes count as buffers of [`tcp_info::SND_MSS`], as its
/// `TCP_INFO` counts its segments: the last one, if part full, fills
/// first, and each new one needs fewer than `lowat` bytes waiting
/// (`sk_stream_memory_free`). No window of the peer's lets buffers go at
/// once, as the host takes them.
fn host_below_lowat(unsent: u64, len: u64, lowat: u64) -> u64 {
    let goal = u64::from(tcp_info::SND_MSS);
    let tail = unsent % goal;
    let mut taken = if tail > 0 { len.min(goal - tail) } else { 0 };
    let mut waiting = unsent + taken;
    while taken < len && waiting < lowat {
        let piece = (len - taken).min(goal);
        taken += piece;
        waiting += piece;
    }
    taken
}
/// The host's real time, which stamps what a stream receives.
fn realtime(host: &Arc<dyn paludarium_host::Host>) -> paludarium_host::net::Clock {
    let host = Arc::clone(host);
    Arc::new(move || host.clock(paludarium_host::ClockId::Realtime).ok())
}
/// What a stream's change signals, as Linux's TCP does: `POLL_OUT` when the
/// connection opens (`tcp_finish_connect`), `POLL_ERR` when it fails
/// (`sk_error_report`), `POLL_IN` for data (`sk_data_ready`), for the
/// peer's end `POLL_IN`, or `POLL_HUP` once this side has shut down too
/// (`tcp_fin`), and then `POLL_IN` as for data (`tcp_data_queue` queues the
/// FIN), and `POLL_OUT` for room after a full buffer, on the loopback
/// once below the low-water mark too (`sk_stream_write_space`).
fn stream_waker(
    signals: &Arc<Signals>,
    hub: &Arc<ReadinessHub>,
    stream: &Arc<Stream>,
) -> Arc<dyn Fn(Event) + Send + Sync> {
    let (signals, hub, stream) = (Arc::clone(signals), Arc::clone(hub), Arc::downgrade(stream));
    Arc::new(move |event| {
        let stream = Weak::upgrade(&stream);
        match event {
            // What is unsent fell, which `tcp_poll` looks at, but Linux
            // wakes nobody until the peer has the bytes.
            Event::Out => return signals.wakes.look(),
            // `tcp_finish_connect`'s `sk_state_change` wakes every waiter.
            Event::Connected => {
                signals.waiters().woke_all();
                signals.send(Reason::Out);
            }
            Event::Failed => signals.error(),
            // Bytes short of `SO_RCVLOWAT` wake no one (`tcp_data_ready`).
            Event::Received | Event::ReceivedAt(_)
                if stream.as_ref().is_some_and(|s| s.unheard()) => {}
            Event::Received => signals.waking(Reason::In),
            // `tcp_data_ready` wakes its waiters as the segment comes.
            Event::ReceivedAt(at) => signals.waking_at(at),
            // `tcp_fin`'s `sk_state_change` wakes every waiter, whatever
            // the interest, as a hang-up needs none.
            Event::Ended => {
                signals.waiters().woke_all();
                signals.waking(
                    if stream.as_ref().is_some_and(|s| s.readiness().write_closed) {
                        Reason::HangUp
                    } else {
                        Reason::In
                    },
                );
                signals.waking(Reason::In);
            }
            Event::Sent => {
                let unsent = || stream.as_ref().map_or(0, |s| s.queued().1);
                if stream.as_ref().is_some_and(|s| s.readiness().writable)
                    && signals.room_free(unsent)
                {
                    signals.waiters().woke(wake_key::SOCKET_OUTPUT);
                    signals.space();
                }
            }
        }
        hub.changed();
    })
}

/// A TCP or UDP socket of the guest.
pub(crate) struct InetSocket {
    /// This socket, for the bindings that name it.
    this: Weak<InetSocket>,
    family: Family,
    datagram: bool,
    network: Arc<Network>,
    /// For the stub's lookups, which a plain `write` can start.
    host: Arc<dyn paludarium_host::Host>,
    hub: Arc<ReadinessHub>,
    flags: AtomicU32,
    inode: u64,
    mode: AtomicU32,
    /// `fchown`, and whose thread made it (`sock_alloc`).
    uid: AtomicU32,
    gid: AtomicU32,
    /// The modification time `futimens` gives it; 0 until then, as
    /// `sock_alloc` leaves it.
    mtime: Mutex<i128>,
    state: Mutex<State>,
    /// The datagrams it dropped as they came (`sk_drops`): those its
    /// filter dropped and those its full receive buffer did.
    drops: AtomicU32,
    options: Mutex<Options>,
    signals: Arc<Signals>,
    /// Its cookie, which `sock_diag` gives it when first asked
    /// (`sock_gen_cookie`).
    cookie: OnceLock<u64>,
    xattrs: crate::sockets::SocketXattrs,
    /// A connection in its listener's queue, which has no socket file yet
    /// (`sk_ino` 0 until `sock_graft`).
    embryo: AtomicBool,
    /// `SO_PEEK_OFF`: where a peek starts, or below 0 at the first byte.
    /// While it is not below 0 each peek moves it on and each read back.
    /// Read and written with the state locked.
    peek_offset: AtomicI32,
}

impl InetSocket {
    /// The name of the protocol it was made with, which its family and
    /// type choose (`tcp_prot`, `udp_prot`, `tcpv6_prot`, `udpv6_prot`).
    pub(crate) fn protocol_name(&self) -> &'static str {
        match (self.family == Family::V6, self.datagram) {
            (false, false) => "TCP",
            (false, true) => "UDP",
            (true, false) => "TCPv6",
            (true, true) => "UDPv6",
        }
    }
    /// The socket is the calling thread's.
    fn own(&self, c: &Context<'_>) {
        let creds = &c.process.credentials;
        self.uid.store(creds.fsuid, Ordering::SeqCst);
        self.gid.store(creds.fsgid, Ordering::SeqCst);
    }
    fn new(
        family: Family,
        datagram: bool,
        network: &Arc<Network>,
        host: &Arc<dyn paludarium_host::Host>,
        hub: &Arc<ReadinessHub>,
        flags: u32,
    ) -> Arc<Self> {
        let socket = Arc::new_cyclic(|this| Self {
            this: Weak::clone(this),
            family,
            datagram,
            network: Arc::clone(network),
            host: Arc::clone(host),
            hub: Arc::clone(hub),
            flags: AtomicU32::new(2 | (flags & NONBLOCK)),
            inode: crate::files::anonymous_inode(),
            mode: AtomicU32::new(0o140777),
            mtime: Mutex::new(0),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            state: Mutex::new(State::default()),
            drops: AtomicU32::new(0),
            // `inet6_create` does not set `IP_MULTICAST_ALL`.
            options: Mutex::new(Options {
                multicast_all: family == Family::V4,
                ..Options::default()
            }),
            signals: Arc::new(Signals {
                hub: Arc::clone(hub),
                namespace_lowat: Arc::clone(&network.addresses().notsent_lowat),
                ..Signals::default()
            }),
            cookie: OnceLock::new(),
            xattrs: Default::default(),
            embryo: AtomicBool::new(false),
            peek_offset: AtomicI32::new(-1),
        });
        let mut sockets = network
            .sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        sockets.retain(|socket| socket.strong_count() > 0);
        sockets.push(Arc::downgrade(&socket));
        drop(sockets);
        socket
    }
    /// Its cookie, given when first asked for, as `sock_gen_cookie`.
    pub(crate) fn cookie(&self) -> u64 {
        *self.cookie.get_or_init(crate::sockets::new_cookie)
    }
    /// Random bytes from the host.
    fn random<const N: usize>(&self) -> [u8; N] {
        random(&*self.host)
    }
    /// Whether it is of AF_INET.
    pub(crate) fn is_v4(&self) -> bool {
        self.family == Family::V4
    }
    /// The network it was made in.
    pub(crate) fn network(&self) -> &Arc<Network> {
        &self.network
    }
    /// `F_GETOWN` and `F_GETSIG`.
    pub(crate) fn file_owner(&self) -> FileOwner {
        self.signals
            .owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// `F_SETOWN` and `F_SETSIG`, with where the owner lives.
    pub(crate) fn set_file_owner(
        &self,
        owner: FileOwner,
        processes: &Arc<crate::processes::Processes>,
    ) {
        *self
            .signals
            .owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = owner;
        *self
            .signals
            .processes
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(processes);
    }
    /// What tells this socket that an urgent byte reached it.
    fn urgent_notify(&self) -> crate::loopback::Notify {
        let (signals, hub) = (Arc::clone(&self.signals), Arc::clone(&self.hub));
        Arc::new(move || {
            signals.urgent();
            hub.changed();
        })
    }
    /// Lets the route it keeps go (`sk_dst_reset`): a connected datagram
    /// socket's, and a connection's on the guest's own networks until its
    /// next segment looks one up.
    fn drop_route(&self, s: &mut State) {
        s.kept6 = None;
        s.kept4 = None;
        if let Some((link, side)) = Self::joined(s) {
            link.drop_route(side);
        }
    }
    /// Whether what its connection has written and not sent, doubled for
    /// a wakeup or a poll (`wake` 1), is below the low-water mark
    /// (`tcp_stream_memory_free`): on the loopback, what its segments have
    /// not sent; to the host, what waits in its stream for the host. One
    /// with neither has nothing unsent.
    fn memory_free(&self, s: &State, wake: u32) -> bool {
        let lowat = self.signals.notsent_lowat();
        match (Self::joined(s), &s.stream) {
            (Some((link, side)), _) => link.unsent(side) << wake < lowat,
            (None, Some(stream)) => (stream.queued().1 as u64) << wake < lowat,
            (None, None) => true,
        }
    }
    /// How many of `len` bytes a write takes below the low-water mark: on
    /// the loopback as its segments are ([`Link::below_lowat`]), to the
    /// host by its stream ([`host_below_lowat`]).
    fn lowat_takes(&self, s: &State, len: usize) -> usize {
        let lowat = self.signals.notsent_lowat();
        match (Self::joined(s), &s.stream) {
            (Some((link, side)), _) => link.below_lowat(side, len as u64, lowat) as usize,
            (None, Some(stream)) => {
                host_below_lowat(stream.queued().1 as u64, len as u64, lowat) as usize
            }
            (None, None) => len,
        }
    }
    /// This socket's loopback connection and side, once it has opened.
    fn joined(s: &State) -> Option<(Arc<Link>, usize)> {
        let (slot, side) = s.link.as_ref()?;
        Some((Arc::clone(slot.get()?), *side))
    }
    /// `F_SETFL` turning `O_ASYNC` on, with its registration, or off.
    pub(crate) fn set_async(&self, registration: Option<Registration>) {
        *self
            .signals
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = registration;
    }
    /// A blocking read of this socket starts or stops waiting for data.
    pub(crate) fn wait_data(&self, waits: bool) {
        self.signals
            .waiting
            .store(waits && self.signals.on(), Ordering::SeqCst);
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether this is a UDP socket, not a TCP one.
    pub(crate) fn is_datagram(&self) -> bool {
        self.datagram
    }
    /// Takes the pending error (`sock_error`), as `SO_ERROR` does.
    pub(crate) fn take_error(&self) -> Option<Errno> {
        self.lock().take_error()
    }
    /// Takes the error `SO_ERROR` reports: the pending one, else a TCP
    /// connection's soft error, which it clears (`sk_err_soft`).
    fn take_reported_error(&self) -> Option<Errno> {
        if let Some(error) = self.take_error() {
            return Some(error);
        }
        let joined = Self::joined(&self.lock());
        match joined {
            Some((link, side)) => link.take_soft_error(side),
            None => self.lock().soft_error.take(),
        }
    }
    /// Makes `error` the pending error without reporting it, as
    /// `do_recvmmsg` writes `sk_err`.
    pub(crate) fn store_error(&self, error: Errno) {
        let _looks = Looks(&self.signals);
        let mut s = self.lock();
        s.note();
        s.error = Some(error);
    }
    /// Takes the first queued error, as `MSG_ERRQUEUE` does
    /// (`sock_dequeue_err_skb`): the pending error becomes the next one's
    /// where that is an ICMP error, and none where the one taken was and
    /// the next is not; while more wait, they are told of again.
    fn take_queued_error(&self) -> Option<QueuedError> {
        let mut s = self.lock();
        Self::collect_stamps(&mut s);
        let error = s.errors.pop_front()?;
        paludarium_host::net::fit(&mut s.errors);
        s.give_room(error.size);
        match s.errors.front().filter(|next| next.icmp()) {
            Some(next) => s.error = Some(next.errno),
            None if error.icmp() => s.error = None,
            None => {}
        }
        let more = !s.errors.is_empty();
        s.came.others += u64::from(more);
        drop(s);
        if more {
            self.report_error();
        }
        Some(error)
    }
    /// Moves the transmit stamps its connection has made to the error
    /// queue, where each has its room already ([`Transmitted::push`]).
    fn collect_stamps(s: &mut State) {
        let Some(made) = s.transmitted.as_ref().map(|queue| queue.take()) else {
            return;
        };
        for (made, size, held) in made {
            s.rmem += size;
            s.errors.push_back(QueuedError {
                origin: ErrorOrigin::Timestamping,
                errno: ENOMSG,
                kind: 0,
                code: 0,
                info: made.kind,
                data: made.key as u32,
                stamped: made.at,
                to: made.to,
                offender: Some(made.from),
                packet: None,
                device: made.device,
                size,
                bytes: made.bytes,
                _page: made.page,
                _held: held,
            });
        }
    }
    /// The options, and the state locked before another can change them: what
    /// follows them there is in the order they were set.
    fn options_then_state(&self) -> (Options, MutexGuard<'_, State>) {
        let options = self.options();
        let s = self.lock();
        (*options, s)
    }
    /// Runs `meanwhile` with the state locked, given whether another holds
    /// the options.
    #[cfg(test)]
    pub(crate) fn with_state_locked(&self, meanwhile: impl FnOnce(&dyn Fn() -> bool)) {
        let _s = self.lock();
        meanwhile(&|| self.options.try_lock().is_err());
    }
    /// What tells this socket of a transmit stamp its connection made.
    fn stamp_notify(&self) -> crate::loopback::Notify {
        let (signals, hub) = (Arc::clone(&self.signals), Arc::clone(&self.hub));
        Arc::new(move || {
            signals.error();
            hub.changed();
        })
    }
    /// Has `link` make `side`'s transmit stamps, which come to this
    /// socket, of the packets between its bound address and its peer.
    fn stamped_by(&self, s: &mut State, options: &Options, (link, side): (&Arc<Link>, usize)) {
        let (Some(stream), Some(bound)) = (s.stream.as_ref(), s.bound) else {
            return;
        };
        let peer = stream.peer();
        let queue = s
            .transmitted
            .get_or_insert_with(|| Arc::new(Transmitted::new(&self.hub)));
        queue.follow(options, s.tskey);
        // Only the socket keeps it: no stamps are made once that has closed.
        let queue = Arc::downgrade(queue);
        let (peer, own) = (
            SocketAddr::new(plain(peer.ip()), peer.port()),
            SocketAddr::new(plain(bound.ip()), bound.port()),
        );
        let way = self.network.way(own.ip(), peer, self.now());
        let ids = (
            self.uid.load(Ordering::SeqCst),
            self.gid.load(Ordering::SeqCst),
        );
        let sent = arrival::Sent::new(
            own,
            peer,
            options.type_of_service as u8,
            None,
            1,
            options.marks(),
            ids,
        );
        // Its packets leave by the device theirs come in on.
        let device = match way {
            arrival::Way::Loopback => ([0; 6], [0; 6], crate::netdev::LOOPBACK_OIF),
            arrival::Way::Veth {
                index, src, dst, ..
            } => (src, dst, index),
            // Only a datagram's copy comes so.
            arrival::Way::Looped { index, .. } => ([0; 6], [0; 6], index),
        };
        let wscale = link.offer(side).2;
        let id = std::sync::atomic::AtomicU16::new(u16::from_le_bytes(self.random()));
        let host = Arc::clone(&self.host);
        let report = self.stamp_notify();
        let network = Arc::downgrade(&self.network);
        link.set_stamper(side, move |stream, link, names| {
            Arc::new(arrival::Stamping {
                sent,
                names,
                from: side,
                stream,
                wscale,
                link,
                network,
                device,
                id,
                host,
                queue,
                report,
            }) as Arc<dyn crate::loopback::segments::Stamper>
        });
    }
    /// How many datagrams were dropped (`sk_drops`).
    #[cfg(test)]
    pub(crate) fn dropped(&self) -> u32 {
        self.drops.load(Ordering::SeqCst)
    }
    /// The UDP counters of its namespace, of IPv4 (`/proc/net/snmp`).
    #[cfg(test)]
    pub(crate) fn udp_counts(&self) -> [u64; 9] {
        self.network.mib.udp_counts(false)
    }
    /// How much of the receive buffer is taken.
    #[cfg(test)]
    pub(crate) fn buffered(&self) -> usize {
        let mut s = self.lock();
        Self::collect_stamps(&mut s);
        s.rmem
    }
    /// How many queries to the DNS stub it has storage for.
    #[cfg(test)]
    pub(crate) fn query_room(&self) -> usize {
        self.lock().queries.capacity()
    }
    /// How many urgent bytes came to a connection on the loopback.
    fn urgent_bytes(s: &State) -> u64 {
        Self::joined(s).map_or(0, |(link, side)| link.urgent_state(side).3)
    }
    /// How often what a poll of the socket gives has changed, for input and
    /// for output. Read under the lock that what they count changes under,
    /// so that a wait beside the change, before the wake-up that tells of it,
    /// sees both, and the wake-up reports it no second time.
    fn changes(s: &State) -> (u64, u64) {
        if let Some(listen) = &s.listen {
            return (
                s.came.others + listen.arrivals + listen.opened() as u64,
                s.came.others,
            );
        }
        if let Some(stream) = &s.stream {
            let ready = stream.readiness();
            let input = ready.arrivals + Self::urgent_bytes(s);
            return (s.came.others + input, s.came.others + ready.departures);
        }
        Self::datagram_changes(s)
    }
    /// [`Self::changes`] of a UDP socket, which has no more to look at.
    #[inline]
    fn datagram_changes(s: &State) -> (u64, u64) {
        let mut input = s.came.others + s.came.received;
        if !s.queries.is_empty() {
            let answered = s.queries.iter().filter(|query| match &query.answer {
                Answer::Now(_) => true,
                Answer::Lookup(lookup) => lookup.done(),
            });
            input += answered.count() as u64;
        }
        (input, s.came.others)
    }
    /// Tells of an error (`sk_error_report`).
    fn report_error(&self) {
        self.signals.error();
        self.hub.changed();
    }
    /// How many times an error was reported to the socket
    /// (`sk_error_report`), which an io_uring command waits for the next
    /// of as an edge (`EPOLLET`).
    pub(crate) fn error_reports(&self) -> u64 {
        self.signals.reports.load(Ordering::SeqCst)
    }
    /// Takes from the error queue the transmit stamps that hold no bytes
    /// and have a time the flags report, in order, leaving the rest where
    /// they were (`io_uring_cmd_timestamp`, `skb_has_tx_timestamp`): no
    /// device here makes hardware stamps. What they take of the receive
    /// buffer stays taken until they are given up ([`Self::give_up`]) or
    /// put back ([`Self::put_back`]).
    pub(crate) fn take_tx_stamps(&self) -> Vec<TakenStamp> {
        let options = *self.options();
        let mut s = self.lock();
        Self::collect_stamps(&mut s);
        if !options.timestamps.reports_software() {
            return Vec::new();
        }
        let mut taken = Vec::new();
        let mut left = VecDeque::new();
        for error in std::mem::take(&mut s.errors) {
            if error.origin == ErrorOrigin::Timestamping
                && error.errno == ENOMSG
                && error.bytes.is_empty()
                && error.stamped.is_some_and(|at| at != 0)
            {
                taken.push(TakenStamp { error });
            } else {
                left.push_back(error);
            }
        }
        s.errors = left;
        taken
    }
    /// Gives up a stamp [`Self::take_tx_stamps`] took (`consume_skb`).
    pub(crate) fn give_up(&self, stamp: TakenStamp) {
        self.lock().give_room(stamp.error.size);
    }
    /// Puts back at the queue's head the stamps [`Self::take_tx_stamps`]
    /// took and did not give up, in their order (`skb_queue_splice`).
    pub(crate) fn put_back(&self, stamps: Vec<TakenStamp>) {
        let _looks = Looks(&self.signals);
        let mut s = self.lock();
        for stamp in stamps.into_iter().rev() {
            s.errors.push_front(stamp.error);
        }
    }
    /// ICMP's destination unreachable error `which` for the datagram of
    /// `bytes` this socket sent to `to`, which comes back in on `device`
    /// (`__udp4_lib_err`, `__udp6_lib_err`). A socket connected elsewhere,
    /// or bound to another address than the datagram named as its source, is
    /// not the one it finds. One that asked for the errors of the
    /// packet's family (`IP_RECVERR`, `IPV6_RECVERR`) queues it, with as
    /// much of the payload as the error holds, and takes it as its pending
    /// error; else only a socket connected there takes it, and only the
    /// port's, which is a hard error (`icmp_err_convert`).
    fn unreachable(
        &self,
        which: Unreachable,
        to: SocketAddr,
        bytes: &[u8],
        (device, packet): (u32, IcmpPacket),
    ) {
        let options = *self.options();
        let mut s = self.lock();
        let to_peer = s.peer == Some(to);
        let own = s.source().map(plain).filter(|ip| !ip.is_unspecified());
        if s.peer.is_some() && !to_peer || own.is_some_and(|ip| ip != packet.to) {
            self.network.mib.icmp_unheard(plain(to.ip()).is_ipv6(), 1);
            return;
        }
        let v4 = to.is_ipv4();
        let errno = match which {
            Unreachable::Port(_) => ECONNREFUSED,
            Unreachable::Host(_) => EHOSTUNREACH,
            Unreachable::NoRoute(_) => ENETUNREACH,
        };
        if if v4 {
            options.receive_errors
        } else {
            options.receive_errors6
        } {
            let (code, offender) = match which {
                Unreachable::Port(from) => (if v4 { 3 } else { 4 }, from),
                Unreachable::Host(from) => (if v4 { 1 } else { 3 }, from),
                Unreachable::NoRoute(from) => (0, from),
            };
            let kept = &bytes[..bytes.len().min(icmp_room(v4))];
            // The error is still the pending one where the queue has no
            // room for it.
            queue_error(
                &self.hub,
                &mut s,
                &options,
                QueuedError {
                    origin: if v4 {
                        ErrorOrigin::Icmp
                    } else {
                        ErrorOrigin::Icmp6
                    },
                    errno,
                    kind: if v4 { 3 } else { 1 },
                    code,
                    info: 0,
                    data: 0,
                    stamped: None,
                    to,
                    offender: Some(offender),
                    device,
                    bytes: kept.to_vec(),
                    packet: Some(IcmpPacket {
                        came: self.host.clock(paludarium_host::ClockId::Realtime).ok(),
                        ..packet
                    }),
                    size: icmp_truesize(kept.len(), v4),
                    _page: None,
                    _held: HeldBytes::default(),
                },
            );
        } else if !to_peer || errno != ECONNREFUSED {
            return;
        }
        s.error = Some(errno);
        s.came.others += 1;
        drop(s);
        self.report_error();
    }
    /// What becomes of the unicast datagram `out` as `reach` finds its
    /// neighbour ([`Network::unicast_out`]): one nobody answers for waits
    /// for it, and is dropped unsent once that gives up
    /// ([`Self::wait_for_neighbour`]), and ICMP's port unreachable comes
    /// back to this socket for one no socket takes where answers come.
    ///
    /// Whether the peer let it in ([`Network::lets_in`]), as far as is known
    /// now.
    fn unicast_out(&self, out: Out, reach: Reach) -> bool {
        // Stamped as its first packet goes out through the end: not while
        // it waits for its neighbour, nor once that packet was dropped as it
        // waited.
        let mut stamps = None;
        if let Some(marks) = out.marks
            && out.lost == 0
            && !matches!(reach, Reach::Unanswered(_))
        {
            let dst = self.network.peer_link(out.index).0;
            let device = (out.index as u32, out.mtu);
            let sent = (&out.sent, out.page.as_ref());
            stamps = Some(self.stamp(marks, sent, &out.bytes, (dst, out.own_mac), device));
        }
        let draw = u32::from_le_bytes(self.random());
        let when = (self.now(), draw);
        match self.network.unicast_out(out, reach, when, stamps) {
            Some(Unsent::Waits(at, hop, out)) => {
                if self.now().is_some() {
                    self.wait_for_neighbour(at, (out.index, hop), out);
                }
            }
            Some(Unsent::Refused(out, ttl, teller)) => {
                let packet = IcmpPacket::about(&out.sent, ttl);
                let device = (out.index as u32, packet);
                self.unreachable(Unreachable::Port(teller), out.to, &out.bytes, device);
            }
            Some(Unsent::KeptOut) => return false,
            None => {}
        }
        true
    }
    /// The datagram `out`, whose neighbour has resolved while it waited,
    /// goes now ([`Network::send_waiting`]).
    fn send_resolved(&self, out: Out) {
        let reach =
            self.network
                .reach(out.index, out.from.ip(), out.to.ip(), &out.flow, self.now());
        self.unicast_out(out, reach);
    }
    /// The datagram `out` waits for its `neighbour` until `at`, when that
    /// gives up and ICMP's host unreachable comes back for it
    /// ([`Self::deliver_unreached`]), unless that resolves first
    /// ([`Network::wait_for_neighbour`]).
    fn wait_for_neighbour(&self, at: u64, neighbour: (i32, IpAddr), out: Out) {
        // Those whose neighbour has given up leave their room first.
        if let Some(now) = self.now() {
            self.network.settle_unreached(now);
        }
        // One the memory limit has no room for is dropped, and the process
        // that sent it ends.
        let Ok(held) = self.hub.hold_sent(out.truesizes()[out.lost..].iter().sum()) else {
            return;
        };
        self.network.wait_for_neighbour(Unreached {
            socket: Weak::clone(&self.this),
            host: Arc::clone(&self.host),
            hub: Arc::clone(&self.hub),
            network: Arc::downgrade(&self.network),
            at,
            neighbour,
            out,
            sizes: Vec::new(),
            held,
        });
        self.try_at(self.next_unreached().unwrap_or(at));
    }
    /// When the first of this socket's datagrams that wait for a neighbour
    /// fails.
    fn next_unreached(&self) -> Option<u64> {
        self.network
            .unreached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|u| core::ptr::eq(u.socket.as_ptr(), self))
            .map(|u| u.at)
            .min()
    }
    /// The datagrams whose neighbour has given up are dropped, each in the
    /// order they went with ICMP's host unreachable back to its socket
    /// from this namespace, through its loopback (`ipv4_link_failure`,
    /// `ndisc_error_report`): with the loopback down it never comes, nor
    /// where the namespace's limit holds it back
    /// ([`Network::unreached_errors`]), which they take from at the times
    /// their neighbours gave up, those of closed sockets too. Run at their
    /// times ([`Due`]), with no socket's state locked.
    fn deliver_unreached(&self) {
        let Some(now) = self.now() else { return };
        let mut failed = self.network.no_longer_waits(|u| u.at <= now);
        failed.sort_by_key(|u| u.at);
        let back = self.network.is_up();
        for mut u in failed {
            // Dropped, it leaves its room to the error that tells of it.
            drop(core::mem::take(&mut u.held));
            let told = self
                .network
                .unreached_errors(&u, &mut |_| u32::from_le_bytes(self.random()));
            // Without its first fragment, the error tells of no datagram
            // (`icmp_send`, and `__udp6_lib_err` finds no socket).
            if back
                && told
                && u.out.lost == 0
                && let Some(socket) = u.socket.upgrade()
            {
                // This stack's error, to its own address, comes in on the
                // loopback.
                let lo = crate::netdev::LOOPBACK_INDEX;
                let ttl = self.network.stack_ttl(u.out.v6, lo, 0);
                let packet = IcmpPacket::about(&u.out.sent, ttl);
                socket.unreachable(
                    Unreachable::Host(plain(u.out.from.ip())),
                    u.out.to,
                    &u.out.bytes,
                    (crate::netdev::LOOPBACK_OIF, packet),
                );
            }
        }
    }
    /// A corked datagram's stamp key is its first send's, and each later
    /// send that added to it took one more (`__ip_append_data`'s
    /// `hold_tskey`), which its push, `step`, now passes over, where it is
    /// `stamped` with keys the socket numbers.
    fn passed_keys(
        s: &mut State,
        options: &Options,
        control: &DatagramControl,
        stamped: bool,
        step: &Step<'_>,
    ) {
        if let Step::Push(_, _, sends, ..) = step
            && stamped
            && options.timestamps.numbered()
            && control.key.is_none()
        {
            s.tskey = s.tskey.wrapping_add(sends - 1);
        }
    }
    /// The stamps a datagram this socket sends now asks for: its control
    /// messages' `SOF_TIMESTAMPING_TX_RECORD_MASK` flags, else the
    /// socket's (`ipcm_init_sk`, `__sock_cmsg_send`). One that asks for any
    /// takes its key, with `SOF_TIMESTAMPING_OPT_ID`: its control message's
    /// (`SCM_TS_OPT_ID`), else the socket's next (`__ip_append_data`,
    /// `__ip6_append_data`). No device here makes the hardware or
    /// completion stamps, which number it all the same.
    fn marks(s: &mut State, options: &Options, control: &DatagramControl) -> Option<Marks> {
        let timestamps = options.timestamps;
        let record = control
            .record
            .unwrap_or(timestamps.flags() & crate::sockets::SOF_TX_RECORD);
        let (any, scheduled, sent) = Timestamps::sent_marks(record);
        if !any {
            return None;
        }
        let key = if timestamps.numbered() {
            control.key.unwrap_or_else(|| {
                let key = s.tskey;
                s.tskey = key.wrapping_add(1);
                key
            })
        } else {
            0
        };
        Some(Marks {
            scheduled,
            sent,
            key,
        })
    }
    /// The stamps `marks` asks for of the datagram `sent` made of
    /// `payload`, as the device `device` of MTU `mtu` sends it, with the
    /// link header from `link.1` to `link.0`: first as it goes to the
    /// device's queue (`__dev_queue_xmit`), then as the device sends it
    /// (`skb_tx_timestamp`), each a `SO_EE_ORIGIN_TIMESTAMPING` notice of
    /// `ENOMSG` stamped now (`__skb_tstamp_tx`,
    /// `__skb_complete_tx_timestamp`). With `SOF_TIMESTAMPING_OPT_TSONLY`
    /// it holds nothing and comes from no device; else it holds the first
    /// packet whole, from its link header on, and takes of the receive
    /// buffer what that packet does. Its key goes with
    /// `SOF_TIMESTAMPING_OPT_ID`. They take nothing yet ([`deliver`]).
    fn stamp(
        &self,
        marks: Marks,
        (sent, page): (&arrival::Sent, Option<&Arc<PageHold>>),
        payload: &[u8],
        link: ([u8; 6], [u8; 6]),
        (device, mtu): (u32, usize),
    ) -> Stamps<'_> {
        let options = *self.options();
        let timestamps = options.timestamps;
        let stamped = self.host.clock(paludarium_host::ClockId::Realtime).ok();
        let (bytes, size, device) = if timestamps.stamps_only() {
            (Vec::new(), crate::skb::truesize(0), 0)
        } else {
            let frame = sent.sent_frame(payload, link, mtu, &self.host);
            let size = packet_truesizes(payload.len(), sent.to.is_ipv6(), mtu)[0];
            (frame, size, device)
        };
        let data = if timestamps.numbered() { marks.key } else { 0 };
        let mut stamps = Stamps {
            socket: self,
            buffer: usize::try_from(options.receive_buffer).unwrap_or(0),
            made: Vec::new(),
            queued: 0,
        };
        // `SCM_TSTAMP_SCHED`, then `SCM_TSTAMP_SND`.
        for (info, wanted) in [(1, marks.scheduled), (0, marks.sent)] {
            if !wanted {
                continue;
            }
            stamps.made.push(QueuedError {
                origin: ErrorOrigin::Timestamping,
                errno: ENOMSG,
                kind: 0,
                code: 0,
                info,
                data,
                stamped,
                to: sent.to,
                offender: Some(sent.from.ip()),
                packet: None,
                device,
                bytes: bytes.clone(),
                size,
                _page: page.filter(|_| !timestamps.stamps_only()).cloned(),
                _held: HeldBytes::default(),
            });
        }
        stamps
    }
    /// Queues the `EMSGSIZE` of a datagram to `to` too long for any packet,
    /// of a route of MTU `mtu`, where the socket asked for the errors of
    /// its family (`ip_local_error`, `ipv6_local_error`), an IPv4 route's
    /// MTU being at most 65535 (`ipv4_mtu`). Its port is an IPv4 one's
    /// connected peer's, 0 for none, and an IPv6 one's own. It is no
    /// pending error. Whether one was queued: not where the receive buffer
    /// has no room for it ([`queue_error`]).
    fn too_long(&self, s: &mut State, options: &Options, to: SocketAddr, mtu: usize) -> bool {
        let v4 = to.is_ipv4();
        if !(if v4 {
            options.receive_errors
        } else {
            options.receive_errors6
        }) {
            return false;
        }
        let port = if v4 {
            s.peer.map_or(0, |peer| peer.port())
        } else {
            to.port()
        };
        queue_error(
            &self.hub,
            s,
            options,
            QueuedError {
                origin: ErrorOrigin::Local,
                errno: EMSGSIZE,
                kind: 0,
                code: 0,
                info: u32::try_from(if v4 { mtu.min(65_535) } else { mtu }).unwrap_or(u32::MAX),
                data: 0,
                stamped: None,
                to: SocketAddr::new(to.ip(), port),
                offender: None,
                packet: None,
                device: 0,
                bytes: Vec::new(),
                size: crate::skb::truesize(if v4 { 20 } else { 40 }),
                _page: None,
                _held: HeldBytes::default(),
            },
        )
    }
    /// The ports of this socket's protocol, without the holds in
    /// `TIME_WAIT` that have ended.
    fn ports(&self) -> MutexGuard<'_, Ports> {
        let mut ports = self.network.ports(self.datagram);
        if let Some(now) = self.now() {
            ports.expire(now);
        }
        ports
    }
    /// The host's monotonic time; without it, no hold in `TIME_WAIT` begins.
    fn now(&self) -> Option<u64> {
        self.host.clock(paludarium_host::ClockId::Monotonic).ok()
    }
    /// Runs what is due, so that what the socket shows next is as of now.
    /// Called with no socket's state locked.
    fn settle(&self) {
        self.hub.deadlines.run(|| self.now());
    }
    fn options(&self) -> MutexGuard<'_, Options> {
        self.options.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn nonblocking(&self) -> bool {
        self.flags.load(Ordering::SeqCst) & NONBLOCK != 0
    }
    /// `SO_RCVTIMEO` or `SO_SNDTIMEO`.
    pub(crate) fn timeout(&self, receive: bool) -> Timeout {
        let options = self.options();
        if receive {
            options.receive_timeout
        } else {
            options.send_timeout
        }
    }
    /// Sets `SO_PEEK_OFF`.
    fn set_peek(&self, value: i32) {
        let _state = self.lock();
        self.peek_offset.store(value, Ordering::SeqCst);
    }
    /// The stream `SO_RCVLOWAT` is kept with: that of a TCP connection of
    /// the loopback, and of no other socket. One the host carries, a
    /// listener and a socket not connected have none, and refuse the
    /// option as before.
    fn marked(&self) -> Option<Arc<Stream>> {
        let s = self.lock();
        Self::joined(&s).and(s.stream.clone())
    }
    /// `SO_RCVLOWAT`: how many bytes a connection's reader waits for, 1
    /// unless the guest set more on a connection of the loopback.
    pub(crate) fn low_water(&self) -> usize {
        self.lock().stream.as_ref().map_or(1, |stream| stream.low())
    }
    /// Sets `SO_RCVLOWAT` on `stream`, a negative one the largest there is
    /// and 0 one, as Linux's `tcp_set_rcvlowat`: at most half the receive
    /// buffer, or half of the largest it may grow to unless the guest set
    /// it, which then grows to hold that many bytes. Where the bytes are
    /// there already it wakes the waiters.
    fn set_low_water(&self, stream: &Stream, options: &mut Options, value: i32) {
        let most = if options.receive_buffer_set {
            options.receive_buffer.cast_unsigned() / 2
        } else {
            tcp_info::RMEM_MAX / 2
        };
        let low = u32::try_from(value).unwrap_or(i32::MAX as u32).min(most);
        if stream.set_low(low as usize) {
            self.signals.waking(Reason::In);
        }
        self.hub.changed();
        if !options.receive_buffer_set {
            // At most `RMEM_MAX`, so it fits.
            options.receive_buffer = options.receive_buffer.max((low * 2).cast_signed());
            self.lock().stamps_follow(options);
        }
    }
    /// Whether what has come wakes a read that sleeps under a mark above
    /// 1: as many bytes as the mark, or fewer while no more can come
    /// ([`Stream::unheard`]), an urgent byte ahead, an error, or the end.
    fn heard(&self) -> bool {
        let s = self.lock();
        s.read_shut
            || s.error.is_some()
            || Self::joined(&s).is_some_and(|(link, side)| link.urgent_state(side).2.is_some())
            || s.stream.as_ref().is_none_or(|stream| !stream.unheard())
    }
    /// Whether a read that has some bytes takes no more: an error waits,
    /// which the next call is to find, the urgent mark is next, or the input
    /// is over and read.
    fn spent(s: &State, stream: &Stream) -> bool {
        let ready = stream.readiness();
        s.error.is_some()
            || ready.failed
            || Self::joined(s).is_some_and(|(link, side)| link.urgent_state(side).2 == Some(0))
            || (stream.queued().0 == 0 && (s.read_shut || ready.read_closed))
    }
    /// `SO_PEEK_OFF`, as it is between two receives.
    fn peek(&self) -> i32 {
        let _state = self.lock();
        self.peek_offset.load(Ordering::SeqCst)
    }
    /// Puts `SO_PEEK_OFF` back by the `count` bytes a peek moved it on,
    /// which then could not be copied out: not below 0.
    pub(crate) fn unpeek(&self, count: usize) {
        let _state = self.lock();
        let at = self.peek_offset.load(Ordering::SeqCst);
        if at >= 0 {
            let count = i32::try_from(count).unwrap_or(i32::MAX);
            self.peek_offset
                .store(at.saturating_sub(count).max(0), Ordering::SeqCst);
        }
    }
    /// Where a receive that `take`s so starts with `SO_PEEK_OFF` at `at`,
    /// if not at the first byte.
    fn starts(at: i32, take: Take) -> Option<usize> {
        match take {
            Take::Look => usize::try_from(at).ok(),
            Take::On((start, _)) => Some(start),
            _ => None,
        }
    }
    /// Whether a peek for all that goes on from `start`, once `read` bytes
    /// had been read, is over with what it has: another call took bytes
    /// since, the urgent mark is next, or nothing more is there and an
    /// error waits, which the next call is to find, or `len` more bytes
    /// cannot come before a read ([`Stream::full`]).
    fn peeked_all(s: &State, stream: &Stream, (start, read): (usize, u64), len: usize) -> bool {
        let mark = Self::joined(s).and_then(|(link, side)| link.urgent_state(side).2);
        s.counts.read != read
            || mark == Some(start)
            || (stream.queued().0 <= start
                && (s.error.is_some() || stream.full(start.saturating_add(len))))
    }
    /// Moves `SO_PEEK_OFF` from `at`, where the receive found it, by the
    /// `count` bytes it returned: on for a peek, back for a read, not
    /// below 0. The caller has held the state's lock since it read `at`.
    fn move_peek(&self, at: i32, count: usize, take: Take) {
        let count = i32::try_from(count).unwrap_or(i32::MAX);
        let to = match take {
            _ if at < 0 => return,
            Take::Look | Take::On(_) => at.saturating_add(count),
            Take::Away | Take::More => at.saturating_sub(count).max(0),
            Take::Spliced | Take::Ahead => return,
        };
        self.peek_offset.store(to, Ordering::SeqCst);
    }
    /// Whether this is a TCP socket, whose writes go on until all is sent.
    pub(crate) fn is_stream(&self) -> bool {
        !self.datagram
    }

    /// [`crate::sockets::look`] for a read. Past an urgent byte, whether
    /// there is something to take depends on the call.
    pub(crate) fn look(&self) -> crate::waits::Found {
        let s = self.lock();
        let Some(stream) = s.stream.as_ref().filter(|_| !self.datagram && !s.read_shut) else {
            return crate::waits::Found::Other;
        };
        if Self::joined(&s).is_some_and(|(link, side)| link.urgent_state(side).2.is_some()) {
            return crate::waits::Found::Other;
        }
        // A peek from `SO_PEEK_OFF` may find nothing past the bytes there.
        if self.peek_offset.load(Ordering::SeqCst) >= 0 {
            return crate::waits::Found::Other;
        }
        // Nor does a read under `SO_RCVLOWAT` take fewer than it waits for.
        if stream.low() > 1 {
            return crate::waits::Found::Other;
        }
        let (ready, phase) = stream.look();
        let open = s.error.is_none() && phase == Phase::Open && !ready.read_closed;
        // The bytes last: none come after the end.
        crate::sockets::found(stream.queued().0 != 0, open)
    }
    /// Receives into `buf`: `EAGAIN` while nothing has come. A failed
    /// connection gives its error once and then the end, as Linux's
    /// `tcp_recvmsg`; a socket never connected is `ENOTCONN`. Whether the
    /// call `waits` matters to a UDP socket shut down for reading, and how
    /// many bytes of `buf` there is `room` to copy out to a UDP socket's
    /// counters, to `SO_PEEK_OFF` and to [`Take::More`].
    fn receive(
        &self,
        buf: &mut Target<'_>,
        (take, whole): (Take, bool),
        waits: bool,
        room: usize,
    ) -> Result<Received, Errno> {
        if self.datagram {
            return self.receive_datagram(buf, (take, whole), waits, room);
        }
        self.settle();
        let inline = self.options().out_of_band_inline;
        let peek = take.leaves();
        let mut s = self.lock();
        let at = self.peek_offset.load(Ordering::SeqCst);
        let from = Self::starts(at, take).unwrap_or(0);
        s.note();
        let Some(stream) = s.stream.clone() else {
            // An error kept over a disconnect goes first ([`Self::renew`]).
            return match s.error.take() {
                Some(error) => Err(error),
                None if s.read_shut => Ok(Received::bytes(0)),
                None => Err(ENOTCONN),
            };
        };
        if let Take::On(peeked) = take
            && Self::peeked_all(&s, &stream, peeked, buf.len())
        {
            return Ok(Received::bytes(0));
        }
        if take == Take::More && Self::spent(&s, &stream) {
            return Ok(Received::bytes(0));
        }
        let ends = !peek && buf.len() > 0;
        let queued = stream.queued().0.saturating_sub(from);
        // `tcp_recvmsg_locked` with nothing queued: the peer's end, then an
        // error, then the socket's own shutdown.
        let ended = s.error.is_some() && stream.ended();
        if queued == 0 && (s.read_shut || ended) {
            if !ended && let Some(error) = s.error.take() {
                return Err(error);
            }
            s.eof_read |= ends && stream.readiness().read_closed;
            return Ok(Received::bytes(0));
        }
        // At least a byte, so that nothing queued yet still waits.
        let mut buf = buf.sized(queued.max(1))?;
        if take == Take::More && room < buf.len() {
            let ahead = match Self::joined(&s) {
                Some((link, side)) => link.read(side, &stream, buf, (Some(0), inline))?.0,
                None => stream.peek_from(0, buf)?.0,
            };
            if ahead > room {
                return Ok(Received::bytes(0));
            }
            buf = &mut buf[..ahead];
        }
        let read = match Self::joined(&s) {
            Some((link, side)) => link.read(side, &stream, buf, (peek.then_some(from), inline)),
            None if peek => stream
                .peek_from(from, buf)
                .map(|(n, stamp)| (n, 0, false, stamp)),
            None => stream
                .read_stamped(buf, false)
                .map(|(n, stamp)| (n, 0, false, stamp)),
        };
        match read {
            Ok((n, passed, at_mark, came)) => {
                s.eof_read |= n == 0 && ends && stream.readiness().read_closed;
                if n > 0 && !peek {
                    s.counts.read += n as u64;
                    s.counts.came = self.now();
                }
                // What the call returns, unless its copy faults.
                if n <= room {
                    self.move_peek(at, n, take);
                }
                Ok(Received {
                    at_mark,
                    came,
                    peeked: (from + passed + n, s.counts.read),
                    ..Received::bytes(n)
                })
            }
            Err(e) if e == Errno::EAGAIN => Err(e),
            // The error is for the call after one that has bytes.
            Err(_) if matches!(take, Take::On(_) | Take::More) => Ok(Received::bytes(0)),
            Err(_) => match s.take_error() {
                Some(error) => Err(error),
                None => Ok(Received::bytes(0)),
            },
        }
    }
    /// Receives the urgent byte, for `MSG_OOB`, as Linux's `tcp_recv_urg`:
    /// `ENOTCONN` for a listener, `EINVAL` with `SO_OOBINLINE` or none
    /// waiting; `peek` leaves it. Only the guest's own loopback carries one.
    fn receive_urgent(&self, buf: &mut Target<'_>, peek: bool) -> Result<Received, Errno> {
        self.settle();
        let inline = self.options().out_of_band_inline;
        let s = self.lock();
        if s.listen.is_some() {
            return Err(ENOTCONN);
        }
        if inline {
            return Err(Errno::EINVAL);
        }
        let (link, side) = Self::joined(&s).ok_or(Errno::EINVAL)?;
        let byte = link.take_urgent(side, peek).ok_or(Errno::EINVAL)?;
        let buf = buf.sized(1)?;
        let count = usize::from(!buf.is_empty());
        if let Some(first) = buf.first_mut() {
            *first = byte;
        }
        Ok(Received {
            urgent: true,
            ..Received::bytes(count)
        })
    }
    /// A `send` of `bytes` with `MSG_OOB`, from where no task calls.
    #[cfg(test)]
    pub(crate) fn send_urgent(&self, bytes: &[u8]) -> Result<usize, Errno> {
        let push = Push {
            urgent: true,
            ..Push::default()
        };
        self.send_ended(bytes, None, (push, None), (0, 0))
            .map(|(n, _)| n)
    }
    /// Whether the next read is at the urgent mark, for `SIOCATMARK`.
    pub(crate) fn at_mark(&self) -> bool {
        self.settle();
        Self::joined(&self.lock()).is_some_and(|(link, side)| link.urgent_state(side).1)
    }
    /// `write` for the task whose real user and group IDs are `ids`.
    pub(crate) fn write_as(
        &self,
        fragment: Option<&mut PageFragment>,
        buf: &[u8],
        ids: (u32, u32),
    ) -> Result<usize, Errno> {
        if self.datagram {
            return self.send_datagram((buf, false, None), (None, fragment), (ids, 0, false), &[]);
        }
        self.send(buf, None, (Push::default(), None), ids)
    }
    /// [`Self::write_as`] of a TCP socket, with where its bytes end
    /// ([`Self::send_ended`]).
    pub(crate) fn write_ended(
        &self,
        buf: &[u8],
        ids: (u32, u32),
    ) -> Result<(usize, Option<u64>), Errno> {
        self.send_ended(buf, None, (Push::default(), None), ids)
    }
    /// [`sent_before_fault`] with this TCP socket's size goal and unsent
    /// bytes on its loopback connection and the thread's `fragment`, or for
    /// one the host carries with [`crate::tcp_info::SND_MSS`], none, and
    /// a new page: the host's kernel holds its pages.
    pub(crate) fn sent_before_fault(
        &self,
        fragment: &PageFragment,
        readable: usize,
        len: usize,
    ) -> usize {
        let joined = Self::joined(&self.lock());
        let (goal, tail, page) = match joined {
            Some((link, side)) => {
                let (goal, tail) = link.send_room(side);
                (goal, tail, fragment.start())
            }
            None => (crate::tcp_info::SND_MSS, 0, 0),
        };
        sent_before_fault(goal, tail, page, readable, len)
    }
    /// `write` of `bytes` to this socket, which for one on a loopback
    /// connection copies its pieces into the thread's `fragment`
    /// ([`PageFragment`]) and moves it past them.
    pub(crate) fn sent_through(
        &self,
        fragment: &mut PageFragment,
        bytes: &[u8],
        write: impl FnOnce(&[u8]) -> Result<(usize, Option<u64>), Errno>,
    ) -> Result<usize, Errno> {
        let joined = if self.datagram {
            None
        } else {
            Self::joined(&self.lock())
        };
        let Some((link, side)) = joined else {
            return write(bytes).map(|(n, _)| n);
        };
        let page = fragment.start();
        let (goal, tail) = link.send_room(side);
        let (n, end) = write(bytes)?;
        if n > 0 {
            let (_, after, new) = pieces(goal, tail, page, n as u64, n as u64);
            let end = end.unwrap_or_else(|| link.written(side));
            fragment.copied(page, (after, new), (&link, side, end));
        }
        Ok(n)
    }
    /// Sends `bytes` as `push` says, the last of them urgent with
    /// `MSG_OOB`: a TCP socket
    /// never connected, or shut down for sending, is `EPIPE`; a failed one
    /// gives its pending error first. Only the guest's own loopback carries
    /// the urgent byte as such. A datagram goes to `to`, or the peer, for
    /// the task whose real user and group IDs are `ids`, as its receivers'
    /// filters see it.
    fn send(
        &self,
        bytes: &[u8],
        to: Option<SocketAddr>,
        (push, record): (Push, Option<u32>),
        ids: (u32, u32),
    ) -> Result<usize, Errno> {
        self.send_ended(bytes, to, (push, record), ids)
            .map(|(n, _)| n)
    }
    /// [`Self::send`], which for TCP also gives where its bytes end in all
    /// the socket has written to its stream, as its write saw it however
    /// others write at once ([`Stream::write_ended`]).
    fn send_ended(
        &self,
        bytes: &[u8],
        to: Option<SocketAddr>,
        (push, record): (Push, Option<u32>),
        ids: (u32, u32),
    ) -> Result<(usize, Option<u64>), Errno> {
        if self.datagram {
            let n = self.send_datagram((bytes, false, None), (to, None), (ids, 0, false), &[])?;
            return Ok((n, None));
        }
        self.settle();
        let (options, mut s) = self.options_then_state();
        let (no_delay, cork) = (options.no_delay, options.cork);
        // `tcp_tx_timestamp`: the stamps the socket asks for, or a control
        // message's in place of its record flags.
        let flags = options.timestamps.flags();
        let flags = record.map_or(flags, |record| {
            flags & !crate::sockets::SOF_TX_RECORD | record
        });
        let ask = Ask {
            scheduled: flags & crate::sockets::SOF_TX_SCHED != 0,
            sent: flags & crate::sockets::SOF_TX_SOFTWARE != 0,
            acked: flags & crate::sockets::SOF_TX_ACK != 0,
            keyed: flags & crate::sockets::SOF_TX_RECORD != 0,
        };
        s.note();
        let stream = Self::sending_stream(&mut s)?;
        // Read before the write: a connection open then was open for it,
        // so its EAGAIN is a full buffer and not one still connecting,
        // which Linux's `sk_stream_wait_connect` refuses without
        // `SOCKWQ_ASYNC_NOSPACE`.
        let was_open = stream.phase() == Phase::Open;
        if let Some((link, side)) = Self::joined(&s) {
            if ask.keyed {
                self.stamped_by(&mut s, &options, (&link, side));
            }
            let push = Push {
                no_delay,
                cork,
                ask,
                ..push
            };
            link.sending(side, push);
        }
        let whole = bytes.is_empty();
        // Pieces past the low-water mark wait (`sk_stream_memory_free`), on
        // a connection open for sending: a shut or failed one gives its
        // error first, as `tcp_sendmsg_locked` checks those before room.
        let sending = was_open && !stream.readiness().write_closed;
        // `tcp_sendmsg_locked` forgets, before it sends, that a write or
        // poll found no room.
        if sending {
            self.signals.sending();
        }
        let takes = if sending {
            self.lowat_takes(&s, bytes.len())
        } else {
            bytes.len()
        };
        let bytes = &bytes[..takes];
        let written = if bytes.is_empty() && !whole {
            Err(Errno::EAGAIN)
        } else {
            // Before its bytes reach the peer, which would read the urgent
            // one with them.
            stream.write_ended(bytes, |n| {
                if let Some((link, side)) = Self::joined(&s) {
                    let last = bytes[..n].last().copied().filter(|_| push.urgent);
                    link.wrote(side, n, last);
                }
            })
        };
        // The memory limit has no room for them: none is queued. A failed
        // connection's error, which may be the same, is not that.
        if written == Err(Errno::ENOMEM) && !matches!(stream.phase(), Phase::Failed(_)) {
            return Err(crate::socket_memory::over());
        }
        let end = written.as_ref().ok().map(|&(_, end)| end);
        let written = written.map(|(n, _)| n);
        if let Ok(n) = written
            && n > 0
        {
            s.counts.written += n as u64;
            s.counts.wrote = self.now();
        }
        written
            .map(|n| (n, end))
            .map_err(|e| self.refused_send(&mut s, &stream, e, was_open))
    }
    /// The error of a TCP send that `stream`, open before it if `was_open`,
    /// refused with `e`.
    fn refused_send(&self, s: &mut State, stream: &Stream, e: Errno, was_open: bool) -> Errno {
        if e == Errno::EAGAIN {
            if was_open {
                self.signals.full();
            }
            e
        } else if e != Errno::EPIPE || matches!(stream.phase(), Phase::Failed(_)) {
            // A failed connection's error goes once, as `sk_stream_error`
            // takes it.
            s.take_error().unwrap_or(Errno::EPIPE)
        } else {
            e
        }
    }
    /// The stream a TCP send goes to: none while there is no connection, nor
    /// where `shutdown` came before that opened, and then the send is the
    /// pending error, or `EPIPE`.
    fn sending_stream(s: &mut State) -> Result<Arc<Stream>, Errno> {
        match &s.stream {
            Some(stream) if !s.write_shut || stream.phase() != Phase::Open => {
                Ok(Arc::clone(stream))
            }
            _ => Err(s.error.take().unwrap_or(Errno::EPIPE)),
        }
    }
    /// What a TCP send looks at before the first of its bytes, as
    /// `tcp_sendmsg_locked`: a connection that is open, for sending too,
    /// and, for `room`, has some.
    pub(crate) fn check_stream_send(&self, room: bool) -> Result<(), Errno> {
        self.settle();
        let mut s = self.lock();
        s.note();
        let stream = Self::sending_stream(&mut s)?;
        let was_open = stream.phase() == Phase::Open;
        let checked = match stream.check_write() {
            Ok(()) if room && self.lowat_takes(&s, 1) == 0 => Err(Errno::EAGAIN),
            Err(e) if e == Errno::EAGAIN && was_open && !room => Ok(()),
            checked => checked,
        };
        checked.map_err(|e| self.refused_send(&mut s, &stream, e, was_open))
    }

    /// Starts connecting to `address`, or goes on with a connection already
    /// started; waits for it unless the socket is nonblocking or `nowait`
    /// (an io_uring request's issue, as `O_NONBLOCK`). As Linux's
    /// `__inet_stream_connect`: `EISCONN` once connected or listening,
    /// `EALREADY` while still connecting, `EINPROGRESS` when a nonblocking
    /// one starts, and the pending error, or `ECONNABORTED`, when it failed;
    /// `EINVAL` once a failed one was shut down.
    /// A loopback address where a guest socket listens is reached in the
    /// kernel; one where none does is refused, unless the policy allows the
    /// host's.
    fn connect(
        &self,
        c: &mut Context<'_>,
        address: Option<SocketAddr>,
        nowait: bool,
    ) -> Result<u64, Errno> {
        let _looks = Looks(&self.signals);
        let address = address.map(|address| self.meant(address));
        if self.datagram {
            return self.connect_datagram(address);
        }
        let Some(address) = address else {
            // AF_UNSPEC disconnects.
            self.renew(&mut self.lock());
            return Ok(0);
        };
        let mut options = {
            let mut options = self.options();
            options.kept.no_cookie |= options.kept.fast_connect;
            *options
        };
        let wait = crate::sockets::wait_for(c, self.timeout(false))?;
        self.settle();
        let stream = {
            let mut s = self.lock();
            s.note();
            if s.listen.is_some() {
                return Err(EISCONN);
            }
            let connection = s.connection;
            let pending = match connection {
                Connection::Connected => return Err(EISCONN),
                Connection::Connecting => EALREADY,
                Connection::ShutDown => return Err(Errno::EINVAL),
                Connection::Unconnected => {
                    let plain_to = SocketAddr::new(plain(address.ip()), address.port());
                    // An IPv6 group's address is not reached, whatever its
                    // route.
                    if plain_to.is_ipv6() && plain_to.ip().is_multicast() {
                        return Err(ENETUNREACH);
                    }
                    let device = connect_device(address, options.device, 0)?;
                    if device != options.device {
                        // The options' lock comes before the state's.
                        drop(s);
                        self.put_device(device);
                        options.device = device;
                        s = self.lock();
                    }
                    // `tcp_v4_connect` looks the route up from the bound
                    // source, which an IPv6 socket's IPv4-mapped broadcast
                    // or multicast address fails.
                    if plain_to.is_ipv4()
                        && let Some(bound) = s.bound
                    {
                        self.checked_source(bound, s.routed_source(), &options)?;
                    } else if plain_to.is_ipv4()
                        && !options.transparent
                        && !s.device_source
                        && let Some(ip) = s.address.map(plain).filter(IpAddr::is_ipv4)
                        && !ip.is_unspecified()
                        && self.elsewhere(Some(ip))
                    {
                        // The address a disconnect kept without its port
                        // is the source as well.
                        return Err(ENETUNREACH);
                    }
                    // `ip_route_connect`, `tcp_v6_connect`: one with no port
                    // of its own yet hashes a random one
                    // (`FLOWI_FLAG_ANY_SPORT`), as IPv4's lookups after its
                    // port is bound do too.
                    s.route_sport = match s.bound {
                        Some(bound) => bound.port(),
                        None => u16::from_le_bytes(self.random()),
                    };
                    // The socket's flow hash (`sk_set_txhash`), which its
                    // SYN goes with, and which chooses an IPv6 hop
                    // (`tcp_v6_connect`).
                    s.txhash = u32::from_le_bytes(self.random()).max(1);
                    s.buffer = options.receive_space();
                    let keys = Self::connecting(&s, plain_to, &options);
                    let dest = self.routed(
                        plain_to,
                        self.network
                            .route(plain_to, s.source(), (device, true), keys, self.now()),
                    )?;
                    // Nor is an IPv4 one's, or the broadcast address, where
                    // a route takes it. The host is not asked.
                    if let (Dest::Away, IpAddr::V4(ip)) = (&dest, plain_to.ip())
                        && (ip.is_multicast() || ip.is_broadcast())
                    {
                        return Err(ENETUNREACH);
                    }
                    if s.role == Role::Listener {
                        // What no route takes is told of first.
                        let unreachable = match dest {
                            Dest::Veth(_, Cast::Broadcast | Cast::Multicast) => true,
                            // Where the policy lets nothing go, as below.
                            Dest::Away if address.port() != DNS => {
                                let now = c.host.clock(paludarium_host::ClockId::Monotonic)?;
                                !self.network.allows(address, now)
                            }
                            _ => false,
                        };
                        let mapped = self.family == Family::V6 && plain_to.is_ipv4();
                        if unreachable || options.v6_only && mapped {
                            return Err(ENETUNREACH);
                        }
                        return Err(Errno::EINVAL);
                    }
                    let to = match dest {
                        Dest::Here(to) => Some(to),
                        Dest::Away | Dest::Veth(..) | Dest::Rejected => None,
                    };
                    // The handshake's first segment goes out through the
                    // loopback, whatever answers it.
                    if let Some(to) = to {
                        self.network.output(to.ip(), self.now());
                    }
                    let opened = match dest {
                        Dest::Here(to) => self.open_loopback(&mut s, to, &options)?,
                        Dest::Rejected => Some(self.open_rejected(&mut s, plain_to, &options)?),
                        // The host has no such address: nothing answers.
                        Dest::Away if self.bound_elsewhere(&s) => {
                            let bound = s.bound;
                            let from = self.loopback_source(&mut s, plain_to, &options)?;
                            let ends = Ends {
                                to: plain_to,
                                from,
                                bound,
                            };
                            let failing = (options.syn_tries().over(), ETIMEDOUT);
                            Some(self.unanswered(ends, &options, failing, (None, false, None)))
                        }
                        Dest::Away => None,
                        // `tcp_v4_connect` takes no broadcast or multicast
                        // route, and `tcp_v6_connect` no multicast address.
                        Dest::Veth(_, Cast::Broadcast | Cast::Multicast) => {
                            return Err(ENETUNREACH);
                        }
                        Dest::Veth(index, Cast::Unicast) => {
                            if self.leaves_from_elsewhere(&s, index) {
                                return Err(ENETUNREACH);
                            }
                            match self.open_veth(&mut s, index, plain_to, &options)? {
                                Some(stream) => Some(stream),
                                // The far namespace answers with a reset.
                                None => {
                                    self.counts_syn();
                                    return self.refused(&mut s, address);
                                }
                            }
                        }
                    };
                    let loopback = opened.is_some();
                    let stream = match opened {
                        Some(stream) => {
                            self.counts_syn();
                            stream
                        }
                        None if address.port() == DNS => {
                            self.network.mib.tcp(Tcp::ActiveOpens, 1);
                            let stream = DnsOverTcp::open(address, &self.network, &self.host);
                            self.hub.limit(&stream);
                            stream
                        }
                        None => {
                            let now = c.host.clock(paludarium_host::ClockId::Monotonic)?;
                            // A loopback port a guest socket holds is the
                            // guest's, though the policy allows the host's
                            // loopback there: an entry with no port.
                            let held = to.is_some_and(|to| self.ports().held(to, &self.this));
                            if !held && self.network.allows(address, now) {
                                let stream = c.host.connect(address, self.hub.stream_memory())?;
                                // Its segments are the host's.
                                self.network.mib.tcp(Tcp::ActiveOpens, 1);
                                stream.set_waker(stream_waker(&self.signals, &self.hub, &stream));
                                stream.set_clock(realtime(&self.host));
                                stream.set_arrival_times(c.host.clocks_are_real());
                                self.signals.host.store(true, Ordering::SeqCst);
                                self.signals.time_host_wakes();
                                stream
                            } else if let Some(to) = to {
                                // Nothing listens there on the guest's own
                                // loopback, or it is held, and the loopback
                                // answers with a reset, back
                                // to the address the connection leaves from.
                                let from = match s.bound.map(|b| b.ip()).or(s.address) {
                                    Some(ip) if !ip.is_unspecified() => ip,
                                    _ => self.network.source_through(to, 0, keys, self.now()),
                                };
                                self.network.output(from, self.now());
                                // The SYN, and the reset that answers it,
                                // through the loopback.
                                let ip = if plain(to.ip()).is_ipv4() { 20 } else { 40 };
                                self.network.count(
                                    crate::netdev::LOOPBACK_INDEX,
                                    &[ip + frames::SYN, ip + frames::RESET],
                                );
                                self.counts_syn();
                                self.network.mib.refuses(&self.network.mib);
                                return self.refused(&mut s, address);
                            } else {
                                return Err(ENETUNREACH);
                            }
                        }
                    };
                    if address.port() == DNS && !loopback {
                        stream.set_waker(stream_waker(&self.signals, &self.hub, &stream));
                        stream.set_clock(realtime(&self.host));
                    }
                    stream.set_nodelay(options.no_delay);
                    // What `shutdown` marked while there was no connection
                    // stays (`sk_shutdown`).
                    if let Some(old) = s.stream.replace(Arc::clone(&stream)) {
                        old.close();
                        s.read_shut = false;
                        s.write_shut = false;
                    }
                    s.noted = false;
                    s.error = None;
                    s.eof_read = false;
                    s.counts = Counts::new(self.now());
                    s.connection = Connection::Connecting;
                    s.role = Role::Connector;
                    if let Some((link, side)) = Self::joined(&s) {
                        link.set_sender(side, self.sender(&options, Self::ends(&s)));
                        link.set_user_timeout(side, options.user_timeout as u32);
                        if s.filtering.filter.is_some() {
                            self.tapped(&options, &s, None);
                        }
                    }
                    // The stub's own stream is open at once.
                    if address.port() == DNS && !loopback {
                        stream.connected(None);
                    }
                    // Linux sends the handshake's first segment and takes
                    // the answer only once connect has returned, even on its
                    // loopback, so a nonblocking one is in progress however
                    // soon its listener, or the host, opens the connection.
                    if nowait || self.nonblocking() {
                        return Err(EINPROGRESS);
                    }
                    EINPROGRESS
                }
            };
            (s.stream.clone(), pending)
        };
        let (Some(stream), pending) = stream else {
            return Err(ECONNABORTED);
        };
        loop {
            let ticket = c.files.readiness.token.value();
            self.settle();
            match stream.phase() {
                Phase::Open => {
                    self.lock().connection = Connection::Connected;
                    return Ok(0);
                }
                // Linux then disconnects the socket, which is as new.
                Phase::Failed(_) => {
                    let mut s = self.lock();
                    let error = s.take_error().unwrap_or(ECONNABORTED);
                    self.renew(&mut s);
                    return Err(error);
                }
                Phase::Connecting if nowait || self.nonblocking() => return Err(pending),
                // Past `SO_SNDTIMEO`, Linux's `__inet_stream_connect` gives
                // the error of the state it found: `EALREADY` once one was
                // in progress.
                Phase::Connecting => {
                    let Some(deadline) = wait.deadline(c)? else {
                        return Err(pending);
                    };
                    crate::events::wait(c, ticket, deadline)?;
                }
            }
        }
    }
    /// `shutdown(how)`: `ENOTCONN` for a socket with no open connection;
    /// one still connecting is abandoned, as Linux disconnects it.
    fn shutdown(&self, how: u64) -> Result<u64, Errno> {
        if how > 2 {
            return Err(Errno::EINVAL);
        }
        let mut s = self.lock();
        // Linux's `inet_shutdown` marks a UDP socket either way, and is
        // ENOTCONN for one not connected, whose waiters it wakes all the same.
        if self.datagram {
            s.read_shut |= how != 1;
            s.write_shut |= how != 0;
            s.came.others += 1;
            let connected = s.peer.is_some();
            drop(s);
            self.signals.waiters().woke_all();
            self.hub.changed();
            return if connected { Ok(0) } else { Err(ENOTCONN) };
        }
        s.note();
        let result = match s.stream.clone() {
            // A listener stops for SHUT_RD, as Linux's `inet_shutdown`
            // disconnects it, and ignores SHUT_WR.
            _ if s.listen.is_some() => {
                if how != 1 {
                    self.renew(&mut s);
                }
                Ok(0)
            }
            // Marked all the same, also once it connects.
            None => {
                s.read_shut |= how != 1;
                s.write_shut |= how != 0;
                Err(ENOTCONN)
            }
            Some(stream) => match stream.phase() {
                Phase::Connecting => {
                    self.renew(&mut s);
                    Ok(0)
                }
                Phase::Failed(_) => {
                    if s.connection == Connection::Connecting {
                        s.connection = Connection::ShutDown;
                    }
                    Err(ENOTCONN)
                }
                Phase::Open if closed(&stream) => Err(ENOTCONN),
                Phase::Open => {
                    if how != 1 {
                        s.read_shut = true;
                        if let Some((link, side)) = Self::joined(&s) {
                            link.shut_reading(side);
                        }
                    }
                    if how != 0 {
                        stream.shutdown_write();
                    }
                    Ok(0)
                }
            },
        };
        s.came.others += 1;
        drop(s);
        // `inet_shutdown` wakes every waiter, whatever it found.
        self.signals.waiters().woke_all();
        self.hub.changed();
        result
    }
    /// The port it has (`inet_num`), 0 for none.
    fn held_port(&self) -> u16 {
        let s = self.lock();
        let connected = s.stream.as_ref().and_then(|stream| stream.local());
        connected.or(s.bound).map_or(0, |own| own.port())
    }
    /// Whether it listens or is connected.
    fn taken(&self) -> bool {
        self.settle();
        let mut s = self.lock();
        s.note();
        s.listen.is_some() || matches!(s.connection, Connection::Connected)
    }
    /// The socket's own address: the host's once connected, or the
    /// loopback connection's, else the one it is bound to, else the
    /// unspecified one with port 0.
    fn local(&self) -> SocketAddr {
        let s = self.lock();
        let ip = || s.address.unwrap_or(self.unspecified());
        s.stream
            .as_ref()
            .and_then(|stream| stream.local())
            .or(s.bound)
            .unwrap_or_else(|| SocketAddr::new(ip(), s.last_port))
    }
    /// The peer's address: `ENOTCONN` unless the connection is open.
    fn peer(&self) -> Result<SocketAddr, Errno> {
        let s = self.lock();
        if self.datagram {
            return s.peer.ok_or(ENOTCONN);
        }
        match &s.stream {
            Some(stream) if stream.phase() == Phase::Open && !closed(stream) => Ok(stream.peer()),
            _ => Err(ENOTCONN),
        }
    }

    /// The address a send or a connection to `to` goes to: `::` is
    /// `::ffff:127.0.0.1` from a socket bound to an IPv4-mapped address
    /// (`udpv6_sendmsg`, `tcp_v6_connect`).
    fn meant(&self, to: SocketAddr) -> SocketAddr {
        let mapped = || {
            let s = self.lock();
            let held = s.bound.map(|bound| bound.ip()).or(s.address);
            held.is_some_and(|ip| plain(ip).is_ipv4())
        };
        if to.is_ipv6() && to.ip().is_unspecified() && mapped() {
            SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), to.port()))
        } else {
            to
        }
    }

    /// `connect` of a UDP socket: it binds a port on every address if it had
    /// none, even when the connect then fails, and then sends to `address`
    /// and takes datagrams only from it, from that port on the source
    /// address of the route: the loopback's, or elsewhere the host's
    /// (`inet_dgram_connect`, `ip4_datagram_connect`). AF_UNSPEC disconnects
    /// (`__udp_disconnect`), keeping the port and address the guest bound
    /// itself, no device, and of an IPv6 socket its peer's address
    /// ([`State::old_peer`]).
    fn connect_datagram(&self, address: Option<SocketAddr>) -> Result<u64, Errno> {
        if address.is_none() {
            // The options' lock comes before the state's.
            self.put_device(0);
        }
        let options = *self.options();
        let mut s = self.lock();
        let Some(address) = address else {
            let peer = s.peer.take();
            if self.family == Family::V6 {
                s.old_peer = peer.map(|peer| peer.ip()).or(s.old_peer);
            }
            s.kept6 = None;
            s.kept4 = None;
            let bindings = State {
                bound: s.bound.take(),
                port_locked: s.port_locked,
                address_locked: s.address_locked,
                device_source: s.device_source,
                absent: s.absent,
                address: s.address.take(),
                ..State::default()
            };
            self.keep_locked(&mut s, &bindings);
            self.ports().keep_peer(&self.this, s.old_peer);
            return Ok(0);
        };
        // Linux binds the port first, before it looks the route up.
        let bound = self.autobind(&mut s, &options)?;
        let to = SocketAddr::new(plain(address.ip()), address.port());
        if self.family == Family::V6 && options.v6_only && to.is_ipv4() {
            return Err(ENETUNREACH);
        }
        let device = connect_device(address, options.device, options.multicast_device)?;
        if device != options.device {
            // The options' lock comes before the state's.
            drop(s);
            self.put_device(device);
            s = self.lock();
        }
        // Linux master puts the device back where the route fails
        // (`__ip6_datagram_connect`, since "ipv6: fix device binding after
        // failed datagram connect").
        let connected = self.connect_datagram_to(&mut s, address, bound, device, &options);
        if connected.is_ok() {
            // `ip4_datagram_connect` and `ip6_datagram_connect`: a new flow
            // hash (`sk_set_txhash`, never 0), and a random first ID.
            s.txhash = u32::from_le_bytes(self.random()).max(1);
            s.ip_id = u16::from_le_bytes(self.random());
        }
        if connected.is_err() && device != options.device {
            drop(s);
            self.put_device(options.device);
        }
        connected
    }
    /// The rest of [`Self::connect_datagram`] to `address`, from the port
    /// `bound`, through `device`, once the scope ID has been taken.
    fn connect_datagram_to(
        &self,
        s: &mut State,
        address: SocketAddr,
        bound: SocketAddr,
        device: u32,
        options: &Options,
    ) -> Result<u64, Errno> {
        let to = SocketAddr::new(plain(address.ip()), address.port());
        if to.is_ipv4() {
            // `__ip4_datagram_connect` lets the route go before it looks
            // for one, which may fail.
            s.kept6 = None;
            s.kept4 = None;
            self.checked_source(bound, s.routed_source(), options)?;
        }
        // Bound to a broadcast or multicast address, the socket keeps it as
        // its name, which takes the datagrams (`__ip4_datagram_connect`
        // sets only an unset `inet_rcv_saddr`).
        let keep = s.device_source;
        let name = |from: SocketAddr| if keep { bound } else { from };
        let mut source = (!keep).then_some(bound.ip());
        let oif = match to.ip() {
            IpAddr::V6(ip) => Options { device, ..*options }.device6(ip),
            IpAddr::V4(ip) if ip.is_multicast() => {
                let oif;
                (oif, source) = self.routed(to, self.group_route(ip, source, options))?;
                oif
            }
            IpAddr::V4(_) => options.device4(device),
        };
        let through = (oif, device != 0);
        // `ip4_datagram_connect` looks up as `ip_sock_rt_scope` says.
        let keys = crate::multipath::Flow {
            scope: options.route_scope(false),
            ..crate::multipath::Flow::socket(FLOW_UDP, bound.port(), to.port())
        };
        let route = self.routed(
            to,
            self.network.route(to, source, through, keys, self.now()),
        )?;
        // `ip6_datagram_dst_update`; IPv4's is looked up again from the
        // source, which gives what a send's own lookup does.
        let kept = self
            .network
            .kept6(route, to, source, through, keys, self.now());
        let kept4 = match route {
            Dest::Here(to) if to.is_ipv4() => Some(LO_HOP),
            Dest::Veth(index, _) if to.is_ipv4() => Some(hop(
                index,
                self.network
                    .hop_metrics(to, source, through, keys, self.now()),
            )),
            _ => None,
        };
        match route {
            Dest::Here(to) => {
                let from =
                    self.datagram_source(s, (to, oif, options.route_scope(false)), options, None)?;
                let name = name(from);
                self.ports().connect(&self.this, name, Some(to));
                s.bound = Some(name);
                s.peer = Some(to);
                s.kept6 = kept;
                s.kept4 = kept4;
                corked_to(s, to);
            }
            // Out through a veth end, or into a rejecting route, from the
            // address its route leaves from, which Linux's
            // `__mkroute_output` takes from no loopback address (`EINVAL`).
            Dest::Veth(..) | Dest::Rejected => {
                let from =
                    self.datagram_source(s, (to, oif, options.route_scope(false)), options, None)?;
                if to.is_ipv6() && from.ip().is_unspecified() {
                    return Err(EADDRNOTAVAIL);
                }
                if let Dest::Veth(index, cast) = route {
                    if self.leaves_from_elsewhere(s, index) {
                        return Err(ENETUNREACH);
                    }
                    if to.is_ipv4()
                        && plain(from.ip()).is_loopback()
                        && index != crate::netdev::LOOPBACK_INDEX
                    {
                        return Err(Errno::EINVAL);
                    }
                    // `ip4_datagram_connect`.
                    if cast == Cast::Broadcast && !options.broadcast {
                        return Err(Errno::EACCES);
                    }
                }
                let name = name(from);
                self.ports().connect(&self.this, name, Some(to));
                s.bound = Some(name);
                s.peer = Some(to);
                s.kept6 = kept;
                s.kept4 = kept4;
                corked_to(s, to);
            }
            Dest::Away => {
                // Off the loopback the port moves to the host's address the
                // route leaves from (`ip_route_connect`), unless the guest
                // bound an address. Only for a peer the policy allows, so
                // that a guest without one learns nothing of the host's
                // addresses; then, and on a host that cannot tell, the port
                // stays on every address. Connected there, the socket takes
                // no datagram from the loopback.
                let now = self.host.clock(paludarium_host::ClockId::Monotonic)?;
                let route = if bound.ip().is_unspecified() && self.network.allows(to, now) {
                    self.host.route_source(to)?
                } else {
                    None
                };
                let route = route.map(plain);
                // One that an earlier connection gave stays the socket's.
                s.hosts = route.or(s.hosts);
                let from = route.map_or(bound, |ip| SocketAddr::new(ip, bound.port()));
                self.ports().connect(&self.this, from, Some(to));
                s.bound = Some(from);
                s.peer = Some(address);
                corked_to(s, address);
                // No route of the guest's networks to keep, nor the one an
                // earlier connect kept (`ip6_datagram_dst_update`).
                s.kept6 = None;
                s.kept4 = None;
            }
        }
        Ok(0)
    }
    /// The check Linux's `ip_route_output_key_hash_rcu` makes, for IPv4,
    /// of the source an IPv6 socket bound to an IPv4-mapped broadcast or
    /// multicast address has: `__inet6_bind` keeps that address as
    /// `inet_saddr`, where IPv4's `inet_bind` drops it. So the limited
    /// broadcast address and a group are `EINVAL`, and a subnet's
    /// broadcast address, which no device has, `ENETUNREACH`. So is any
    /// other address the namespace does not have, of an IPv4 socket too,
    /// unless it is transparent (`FLOWI_FLAG_ANYSRC`), whether it was there
    /// as `bind` took it or not: but for a socket `routed` already, or whose
    /// source is the route's.
    fn checked_source(
        &self,
        bound: SocketAddr,
        routed: bool,
        options: &Options,
    ) -> Result<(), Errno> {
        let IpAddr::V4(ip) = bound.ip() else {
            return Ok(());
        };
        // One that is here is one look, with no clock read: one whose time is
        // over counts until the route's lookup, which comes next, takes it
        // away.
        let named = !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast();
        let checked = named && !routed && !options.transparent;
        if checked && !self.network.addresses().is_local4(ip) {
            let now = self.now();
            let here = self.network.addresses_at(now).is_local4(ip);
            if !here && !self.network.broadcast4(ip, now) {
                return Err(ENETUNREACH);
            }
        }
        if self.family != Family::V6 {
            return Ok(());
        }
        if ip.is_broadcast() || ip.is_multicast() {
            return Err(Errno::EINVAL);
        }
        if !options.transparent && self.network.subnet_broadcast4(ip, self.now()) {
            return Err(ENETUNREACH);
        }
        Ok(())
    }
    /// The checks `ip6_datagram_send_ctl` makes of an `IPV6_PKTINFO` of the
    /// source `ip` (`::` for the socket's) and `device` in a send `to` an
    /// IPv6 address, and the device it goes out through, 0 for none yet:
    /// `EINVAL` for another one than the address's or the socket's own, or
    /// for a link-local source and no device, `ENODEV` for a device there is
    /// not, and `EINVAL` for a source the namespace does not have, or one of
    /// link scope that the device does not, unless the socket may bind any.
    /// One before it may have named the device `by`; of what waited and
    /// `pushes` only the device is told.
    fn named_source6(
        &self,
        ip: Ipv6Addr,
        device: i32,
        (to, by, pushes): (SocketAddr, u32, bool),
        options: &Options,
    ) -> Result<u32, Errno> {
        let own = match to {
            _ if by != 0 => by,
            SocketAddr::V6(to) if to.scope_id() != 0 && needs_scope_id(*to.ip()) => to.scope_id(),
            _ if options.device != 0 => options.device,
            _ => options.pktinfo_device,
        };
        let device = device.cast_unsigned();
        if device != 0 && own != 0 && device != own {
            return Err(Errno::EINVAL);
        }
        let by = if device != 0 { device } else { own };
        if pushes {
            return Ok(by);
        }
        if by != 0 && !self.network.has_device(by) {
            return Err(ENODEV);
        }
        if by == 0 && ip.segments()[0] & 0xffc0 == 0xfe80 {
            return Err(Errno::EINVAL);
        }
        let now = self.now();
        let here = ip.is_unspecified()
            || self.network.bindable6_on(ip, by, now)
            || self.binds_any(options, true)
            || self.network.anycast6(IpAddr::V6(ip), now);
        if here { Ok(by) } else { Err(Errno::EINVAL) }
    }
    /// The check `ip_route_output_key_hash_rcu` makes of the source `ip`
    /// that a send names, of none too: a group and the limited broadcast
    /// address are `EINVAL`, and one the namespace does not have is
    /// `ENETUNREACH`, unless the socket is transparent.
    fn named_source(&self, ip: Ipv4Addr, options: &Options) -> Result<(), Errno> {
        if ip.is_unspecified() {
            return Ok(());
        }
        if ip.is_multicast() || ip.is_broadcast() {
            return Err(Errno::EINVAL);
        }
        if options.transparent || self.network.addresses_at(self.now()).is_local4(ip) {
            return Ok(());
        }
        Err(ENETUNREACH)
    }
    /// Binds a port if the socket has none ([`Self::autobind`]).
    fn take_port(&self) -> Result<(), Errno> {
        let options = *self.options();
        self.autobind(&mut self.lock(), &options).map(|_| ())
    }
    /// This socket's address, with a port bound now on every address, or
    /// on the one the guest kept, if it had none (Linux's `inet_autobind`).
    fn autobind(&self, s: &mut State, options: &Options) -> Result<SocketAddr, Errno> {
        if let Some(bound) = s.bound {
            return Ok(bound);
        }
        let every = SocketAddr::new(s.address.take().unwrap_or(self.unspecified()), 0);
        // Linux's autobind finds no free port with EAGAIN.
        let bound = self
            .ports()
            .bind(Binding {
                old_peer: s.old_peer,
                ..self.binding(every, options)
            })
            .map_err(|_| Errno::EAGAIN)?;
        s.bound = Some(bound);
        Ok(bound)
    }
    fn unspecified(&self) -> IpAddr {
        match self.family {
            Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
    /// `found`, a route lookup to `to`: where no route goes, a packet of
    /// `to`'s IP version that no route took (`ip_route_connect`,
    /// `ip4_datagram_connect` and `udp_sendmsg` count their lookup's
    /// `ENETUNREACH`, as IPv6's `ip6_dst_lookup_tail` does for every
    /// protocol). A rejecting route's error does not count.
    fn routed<T>(&self, to: SocketAddr, found: Result<T, Errno>) -> Result<T, Errno> {
        if matches!(found, Err(ENETUNREACH)) {
            self.network.mib.no_route(plain(to.ip()).is_ipv6(), 1);
        }
        found
    }
    /// The device a datagram to the IPv4 group `group` is routed through
    /// (0 for that of its source or its route), and the source it is routed
    /// with, `source` the address this socket is bound to
    /// (`__ip4_datagram_connect`, `udp_sendmsg`): `IP_MULTICAST_IF`'s device
    /// and address, where the socket has none of its own. `ENETUNREACH` for
    /// a source no device has (`ip_route_output_key_hash_rcu`). One a source
    /// or a route takes through `lo` is routed through that, as
    /// [`Network::route`] takes no group there.
    fn group_route(
        &self,
        group: Ipv4Addr,
        source: Option<IpAddr>,
        options: &Options,
    ) -> Result<(u32, Option<IpAddr>), Errno> {
        let (index, address) = options.multicast4;
        let oif = if options.device != 0 {
            options.device
        } else {
            index
        };
        let some = |ip: &Ipv4Addr| !ip.is_unspecified();
        let source = match source.map(plain) {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        }
        .filter(some)
        .or(Some(address).filter(some));
        let now = self.now();
        let on_lo = match source {
            Some(ip) => {
                let device = self.network.device_with4(ip, now).ok_or(ENETUNREACH)?;
                device == crate::netdev::LOOPBACK_INDEX
            }
            None => oif == 0 && self.network.group_on_lo(group, now),
        };
        let oif = if oif == 0 && on_lo {
            crate::netdev::LOOPBACK_OIF
        } else {
            oif
        };
        Ok((oif, source.map(IpAddr::V4)))
    }
    /// The address a datagram to `to` through the device `oif` (any for 0)
    /// leaves from: this socket's port, on the address it is bound to, or
    /// else, bound to none or to one it sends from the route's source
    /// instead of, `IP_MULTICAST_IF`'s to an IPv4 group, or the route's
    /// source address, looked up at `scope` (`flowi4_scope`). What an
    /// `IP_PKTINFO` `named` goes before all that, and one that names no
    /// source is as of a socket bound to none.
    fn datagram_source(
        &self,
        s: &mut State,
        (to, oif, scope): (SocketAddr, u32, u8),
        options: &Options,
        named: Option<IpAddr>,
    ) -> Result<SocketAddr, Errno> {
        let bound = self.autobind(s, options)?;
        let none = match named {
            Some(ip) if !ip.is_unspecified() => {
                return Ok(SocketAddr::new(ip, bound.port()));
            }
            Some(_) => true,
            None => bound.ip().is_unspecified() || s.device_source,
        };
        let group = matches!(to.ip(), IpAddr::V4(ip) if ip.is_multicast());
        let ip = if none {
            let address = options.multicast4.1;
            if group && !address.is_unspecified() {
                IpAddr::V4(address)
            } else {
                let keys = crate::multipath::Flow {
                    scope,
                    ..crate::multipath::Flow::socket(FLOW_UDP, bound.port(), to.port())
                };
                self.network.source_through(to, oif, keys, self.now())
            }
        } else {
            bound.ip()
        };
        Ok(SocketAddr::new(ip, bound.port()))
    }
    /// Copies a datagram of `len` bytes, of IPv6 if `v6`, out through a
    /// device of MTU `mtu`, as `__ip_append_data` (or `__ip6_append_data`)
    /// does: what goes in page fragments goes in its thread's `fragment`,
    /// if any, in pieces ([`datagram_pieces`]). With a `fault`, the bytes
    /// from there cannot be read: the copy is `EFAULT`, and the fragment
    /// stays past the pieces before it, which no buffer holds. Else it
    /// gives what the datagram's buffers hold the fragment's page with,
    /// for one with bytes there. A datagram the host carries has no
    /// fragment: the host's kernel holds its pages.
    fn copy_datagram(
        fragment: Option<&mut PageFragment>,
        (len, fault): (usize, Option<usize>),
        (v6, mtu, segmented): (bool, usize, bool),
    ) -> Result<Option<Arc<PageHold>>, Errno> {
        let copied = |whole: bool| if whole { Ok(()) } else { Err(Errno::EFAULT) };
        let Some(fragment) = fragment.filter(|_| segmented || datagram_paged(len, v6)) else {
            return copied(fault.is_none()).map(|()| None);
        };
        let page = fragment.start();
        let parts = datagram_parts(len, v6, mtu, segmented);
        let Some((whole, after, new)) = datagram_pieces(&parts, page, fault.unwrap_or(len)) else {
            return copied(fault.is_none()).map(|()| None);
        };
        let hold = whole.then(|| Arc::new(PageHold));
        fragment.copied_datagram(page, (after, new), hold.as_ref());
        copied(whole).map(|()| hold)
    }
    /// Adds `bytes` to the corked datagram, of which those from `fault` on
    /// cannot be read, as `__ip_append_data` does: past the most a datagram
    /// holds ([`Options::most`]) it is `EMSGSIZE`, an error queued as a datagram's own would be;
    /// else each byte goes in the room its last packet has up to the MTU,
    /// in page fragments of the thread's `fragment`, or in a new packet,
    /// whose head takes them where it would be shorter than
    /// [`crate::skb::MAX_ALLOC`]. The copy stops at the first piece that
    /// faults (`EFAULT`).
    fn add_to_cork(
        &self,
        bytes: &[u8],
        fault: Option<usize>,
        fragment: Option<&mut PageFragment>,
    ) -> Result<(), Errno> {
        let options = *self.options();
        let mut s = self.lock();
        let Some(cork) = s.cork.as_mut() else {
            return Ok(());
        };
        let v6 = !cork.v4;
        let most = options.most(v6, cork.mtu, cork.dont_fragment);
        if cork.bytes.len() + bytes.len() > most {
            let (to, mtu) = (cork.to, cork.mtu);
            let to = SocketAddr::new(plain(to.ip()), to.port());
            if self.too_long(&mut s, &options, to, mtu) {
                drop(s);
                self.report_error();
            }
            return Err(EMSGSIZE);
        }
        let (mtu, ip) = (cork.mtu, cork.ip);
        let room = datagram_overhead(v6).2;
        let most_packet = ((mtu - ip) & !7) + ip - if v6 { 8 } else { 0 };
        let readable = fault.unwrap_or(bytes.len());
        let mut pages = fragment.map(|fragment| {
            let page = fragment.start();
            (fragment, page, page, false)
        });
        let (mut at, mut left, mut packet) = (0, bytes.len(), cork.packet);
        let mut whole = true;
        while left > 0 {
            let mut copy = mtu.saturating_sub(packet);
            if copy < left {
                copy = most_packet.saturating_sub(packet);
            }
            if copy == 0 {
                // A new packet, which takes what the last has past the most
                // a fragment holds (`fraggap`).
                let gap = packet.saturating_sub(most_packet);
                let data = (left + gap).min(most_packet - ip);
                if data + ip + room < crate::skb::MAX_ALLOC {
                    let take = data - gap;
                    if at + take > readable {
                        whole = false;
                        break;
                    }
                    (at, left, packet) = (at + take, left - take, data + ip);
                } else {
                    // Its head holds the IP header and the gap, and its
                    // bytes go in page fragments.
                    packet = ip + gap;
                }
                continue;
            }
            let mut piece = copy.min(left);
            if let Some((_, _, page, new)) = pages.as_mut() {
                if *page + 32 > FRAGMENT {
                    (*page, *new) = (0, true);
                }
                piece = piece.min((FRAGMENT - *page) as usize);
                if at + piece > readable {
                    whole = false;
                    break;
                }
                *page += piece as u64;
            } else if at + piece > readable {
                whole = false;
                break;
            }
            (at, left, packet) = (at + piece, left - piece, packet + piece);
        }
        if let Some((fragment, start, after, new)) = pages {
            if whole && (after != start || new) && cork.page.is_none() {
                cork.page = Some(Arc::new(PageHold));
            }
            let hold = cork.page.as_ref().filter(|_| whole);
            fragment.copied_datagram(start, (after, new), hold);
        }
        if !whole {
            return Err(Errno::EFAULT);
        }
        cork.bytes.extend_from_slice(bytes);
        cork.packet = packet;
        cork.sends += 1;
        Ok(())
    }
    /// Sends the corked datagram, if any, as its first send's address and
    /// control messages, or a later connect, say (`udp_push_pending_frames`),
    /// counted as any datagram sent.
    fn push_cork(&self) -> Result<usize, Errno> {
        let Some(mut cork) = self.lock().cork.take() else {
            return Ok(0);
        };
        let mut buffer = cork.buffer.take();
        let page = cork.page.clone();
        let step = Step::Push(&cork.control, page, cork.sends, cork.segment, cork.marks);
        let sent = self.send_datagram_out(
            (&cork.bytes, false, None),
            (Some(cork.to), None),
            (cork.ids, true, cork.dont_route),
            (step, &mut buffer),
        );
        self.went(sent, !cork.v4, cork.bytes.len())
    }
    /// Sends a datagram to `to`, or the connected peer: on the loopback to
    /// the guest socket that takes it, if any, as Linux's loopback delivers
    /// it at once; else a DNS query to the stub, to port 53 at any address.
    /// Any other destination is `ENETUNREACH`. Then, as Linux's
    /// `sock_alloc_send_pskb` checks them, a connected socket's pending
    /// error goes first, and a socket shut down for sending is `EPIPE`.
    ///
    /// Of the send's `flags`, `MSG_DONTROUTE` sends an IPv4 one by a route
    /// of link scope or narrower ([`Options::route_scope`]). With
    /// `MSG_MORE`, or while `UDP_CORK` is set, the datagram
    /// waits for more, once checked and copied as its send would be; a send
    /// while one waits adds to it, and one without either sends it
    /// (`udp_sendmsg`'s `corkreq`).
    fn send_datagram(
        &self,
        (bytes, past_packet, fault): (&[u8], bool, Option<Fault>),
        (to, fragment): (Option<SocketAddr>, Option<&mut PageFragment>),
        (ids, flags, may_mark): ((u32, u32), u64, bool),
        control: &[u8],
    ) -> Result<usize, Errno> {
        let corking = flags & MSG_MORE != 0 || self.options().udp_cork;
        let dont_route = flags & MSG_DONTROUTE != 0;
        let waits = self.lock().cork.as_ref().map(|cork| cork.v4);
        let fault = match fault {
            // What waits, another thread's too, stays as it is.
            Some(Fault::Look) if waits.is_some() => return Err(Errno::EFAULT),
            Some(Fault::Look) => Some(0),
            Some(Fault::At(at)) => Some(at),
            None => None,
        };
        if let Some(waits_v4) = waits {
            // An IPv6 socket's send to an IPv4 address adds to no IPv6
            // datagram (`udp_sendmsg`: `EINVAL`), and IPv4 takes no more
            // than 65535 bytes at once, before what waits (`EMSGSIZE`);
            // else the send's address is not looked at.
            if !waits_v4 && to.is_some_and(|to| plain(to.ip()).is_ipv4()) {
                return Err(Errno::EINVAL);
            }
            if waits_v4 && bytes.len() > 65_535 {
                return Err(EMSGSIZE);
            }
            // What cannot be added drops all that waits
            // (`udp_flush_pending_frames`).
            if let Err(error) = self.add_to_cork(bytes, fault, fragment) {
                let dropped = self.lock().cork.take();
                drop(dropped);
                return Err(error);
            }
            if !corking {
                self.push_cork()?;
            }
            return Ok(bytes.len());
        }
        if corking {
            let step = Step::Cork(control);
            let sender = (ids, may_mark, dont_route);
            return self.send_datagram_out(
                (bytes, false, fault),
                (to, fragment),
                sender,
                (step, &mut None),
            );
        }
        let v6 = to
            .or_else(|| self.lock().peer)
            .map(|to| plain(to.ip()).is_ipv6());
        let step = Step::Send(control);
        let sender = (ids, may_mark, dont_route);
        let sent = self.send_datagram_out(
            (bytes, past_packet, fault),
            (to, fragment),
            sender,
            (step, &mut None),
        );
        match v6 {
            Some(v6) => self.went(sent, v6, bytes.len()),
            None => sent,
        }
    }
    /// What the send of a datagram of `len` bytes, of IPv6 if `v6`, says of
    /// what became of it, `sent`, and counts (`udp_send_skb`,
    /// `udp_v6_send_skb`): one dropped on its way out (`ENOBUFS`) is counted
    /// so, and is only an error for a socket that asked for the errors of
    /// its family.
    fn went(&self, sent: Result<usize, Errno>, v6: bool, len: usize) -> Result<usize, Errno> {
        use crate::snmp::Udp::{OutDatagrams, SndbufErrors};
        match sent {
            Ok(sent) => {
                self.network.mib.udp(v6, OutDatagrams);
                Ok(sent)
            }
            Err(ENOBUFS) => {
                self.network.mib.udp(v6, SndbufErrors);
                let options = self.options();
                let asked = if v6 {
                    options.receive_errors6
                } else {
                    options.receive_errors
                };
                if asked { Err(ENOBUFS) } else { Ok(len) }
            }
            Err(error) => Err(error),
        }
    }
    /// Sends a datagram ([`Self::send_datagram`]), uncounted. With a
    /// `fault`, only its bytes before that could be read: the send is
    /// `EFAULT` where Linux copies it, once its length, route and socket
    /// are checked ([`datagram_bytes`]). A guest's datagram is copied
    /// through its thread's `fragment` ([`Self::copy_datagram`]).
    ///
    /// As `step` says, it may instead be corked to wait for more, or be
    /// what waited ([`Step`]), which is in the send buffer already. Another
    /// is from when its bytes are copied: whatever becomes of it then, its
    /// socket hears of it ([`InBuffer`]), once that is let go.
    fn send_datagram_out(
        &self,
        bytes: (&[u8], bool, Option<usize>),
        to: (Option<SocketAddr>, Option<&mut PageFragment>),
        sender: ((u32, u32), bool, bool),
        (step, buffer): (Step<'_>, &mut Option<InBuffer>),
    ) -> Result<usize, Errno> {
        let sent = self.datagram_out(bytes, to, sender, (step, buffer))?;
        // One the memory limit had no room for where it went to was not
        // sent, and its process ends: no more goes.
        if crate::socket_memory::is_over() {
            return Err(Errno::ENOMEM);
        }
        Ok(sent)
    }
    /// [`Self::send_datagram_out`], but one its process ends for may be told
    /// as sent.
    fn datagram_out(
        &self,
        (bytes, past_packet, fault): (&[u8], bool, Option<usize>),
        (to, mut fragment): (Option<SocketAddr>, Option<&mut PageFragment>),
        (ids, may_mark, dont_route): ((u32, u32), bool, bool),
        (step, buffer): (Step<'_>, &mut Option<InBuffer>),
    ) -> Result<usize, Errno> {
        let mut options = *self.options();
        let marks = match &step {
            Step::Push(.., marks) => *marks,
            _ => (options.priority, options.mark),
        };
        (options.priority, options.mark) = marks;
        let mut stamps = None;
        let mut s = self.lock();
        // Its port comes first, before it has an address
        // (`inet_send_prepare`).
        let sport = self.autobind(&mut s, &options)?.port();
        let connected = to.is_none();
        let to = to.or(s.peer).ok_or_else(|| {
            // IPv4 looks at the length before it wants an address.
            if self.family == Family::V4 && bytes.len() > 65_535 {
                EMSGSIZE
            } else {
                EDESTADDRREQ
            }
        })?;
        let (raw_control, corks) = match &step {
            Step::Send(control) | Step::Push(control, ..) => (*control, false),
            Step::Cork(control) => (*control, true),
        };
        // What waited was checked as its first part went: its buffer was
        // made then (`sock_alloc_send_skb`).
        let sendable = |s: &mut State| match s.error.take() {
            _ if matches!(step, Step::Push(..)) => Ok(()),
            Some(error) => Err(error),
            None if s.write_shut => Err(Errno::EPIPE),
            None => Ok(()),
        };
        // Where the datagram is copied in, once its route, source and
        // socket are checked: a byte that cannot be read is `EFAULT`. What
        // waited was copied as it was added.
        let mut copied = |v6: bool, mtu: usize, segment: u16| match &step {
            Step::Push(_, page, ..) => Ok(page.clone()),
            _ => Self::copy_datagram(
                fragment.as_deref_mut(),
                (bytes.len(), fault),
                (v6, mtu, segment != 0),
            ),
        };
        // A datagram that goes in one packet of `mtu` bytes goes from its
        // own pages when asked to, and `EMSGSIZE` where they are more than
        // the packet holds (`zerocopy_fill_skb_from_iter`), which queues no
        // error. One that goes in fragments is copied, as is one that waits
        // for more, whose checksum no device takes.
        let fits = |v6: bool, mtu: usize| {
            let headers = if v6 { 48 } else { 28 };
            if past_packet && !corks && bytes.len() + headers <= mtu {
                return Err(crate::sockets::refuse_for_pieces());
            }
            Ok(())
        };
        let plain_to = SocketAddr::new(plain(to.ip()), to.port());
        // `udp_sendmsg`'s first check, which queues no error.
        if plain_to.is_ipv4()
            && !(self.family == Family::V6 && options.v6_only)
            && bytes.len() > 65_535
        {
            return Err(EMSGSIZE);
        }
        // `udpv6_sendmsg` hands a datagram to an IPv4 address to
        // `udp_sendmsg` after IPV6_V6ONLY's check; that checks its length,
        // then looks its route up from the bound source.
        // Then sendmsg's control messages, by the destination's family
        // (`udp_sendmsg`, `udpv6_sendmsg`).
        let control = DatagramControl::read(
            raw_control,
            plain_to.is_ipv4(),
            self.family == Family::V6,
            (options.timestamps.numbered(), may_mark),
        )?;
        // The device answers to it may come in on: the socket's own.
        let device = options.device;
        // The source and device its `IP_PKTINFO` names, in place of the
        // socket's: nothing leaves through a device there is not.
        // One that waited was checked as its first part came.
        let pushes = matches!(step, Step::Push(..));
        let mut named = None;
        if let Some((device, ip)) = control.source4 {
            if bytes.len() > 65_535 {
                return Err(EMSGSIZE);
            }
            if !pushes {
                self.routed(plain_to, self.named_source(ip, &options))?;
            }
            if device != 0 {
                if !self.network.has_device(device) {
                    return Err(ENODEV);
                }
                options.device = device.cast_unsigned();
            }
            named = Some(IpAddr::V4(ip));
        }
        // Each `IPV6_PKTINFO` in turn: `::` leaves the source, and no device
        // the device, that there is.
        let mut by = 0;
        for &(device, ip) in &control.sources6 {
            by = self.named_source6(ip, device, (to, by, pushes), &options)?;
            if !ip.is_unspecified() {
                named = Some(IpAddr::V6(ip));
            }
        }
        if plain_to.is_ipv4()
            && !options.v6_only
            && bytes.len() <= 65_535
            && named.is_none()
            && let Some(bound) = s.bound
        {
            // One sent as connected from an address that was never here goes
            // by the route `connect` found, though the socket is no longer
            // transparent, and one that waited is checked as it is pushed. An
            // address that goes takes a connected socket's route with it, but
            // not that of a datagram that waits.
            let routed = match s.taken_absent() {
                Some(_) => connected,
                None => s.routed_source() || matches!(step, Step::Push(..)),
            };
            if let Err(error) = self.checked_source(bound, routed, &options) {
                // The route kept went with the address (`sk_dst_check`).
                if connected
                    && !plain_to.ip().is_multicast()
                    && options.route_scope(dont_route) != crate::interface::SCOPE_LINK
                {
                    s.kept4 = None;
                }
                return Err(error);
            }
        }
        // The size of its segments: a corked one's first send's, else
        // `UDP_SEGMENT`'s control message's, else the socket's. A datagram
        // that has one goes in a packet as long as any may be
        // (`IP_MAX_MTU`, `IP6_MAX_MTU`), and its device cuts it.
        let segment = match &step {
            Step::Push(.., segment, _) => *segment,
            _ => control.segment.unwrap_or(options.udp_segment),
        };
        let carried = |v6: bool, mtu: usize| match (segment, v6) {
            (0, _) => mtu,
            (_, false) => 65_535,
            (_, true) => 65_575,
        };
        // The most it holds then; what waited was checked as it was added.
        let dont_fragment = control.dont_fragment.unwrap_or(options.dont_fragment);
        let most = |v6: bool, mtu: usize| match &step {
            Step::Push(..) => datagram_most(v6),
            _ => options.most(v6, mtu, dont_fragment),
        };
        // Out through the scope ID's device, of an address that needs one,
        // else the socket's, the sticky `IPV6_PKTINFO`'s, or the one for a
        // group or another address (`udpv6_sendmsg`).
        let mut source = match named {
            Some(ip) => Some(ip).filter(|ip| !ip.is_unspecified()),
            None => s.source(),
        };
        let bound = source;
        let oif = match (to, plain_to.ip()) {
            _ if by != 0 => by,
            (SocketAddr::V6(v6), _) if v6.scope_id() != 0 && needs_scope_id(*v6.ip()) => {
                v6.scope_id()
            }
            (_, IpAddr::V6(ip)) => options.device6(ip),
            (_, IpAddr::V4(ip)) if ip.is_multicast() => {
                let oif;
                (oif, source) = self.routed(plain_to, self.group_route(ip, source, &options))?;
                oif
            }
            (_, IpAddr::V4(_)) => options.device4(options.device),
        };
        let through = (oif, options.device != 0);
        let mut flow = Flow {
            src: bound,
            oif,
            proto: FLOW_UDP,
            sport,
            dport: plain_to.port(),
            own_port: sport,
            bound: device,
            port: None,
            packet: false,
            socket_hash: s.txhash,
            answer_hash: 0,
            label: 0,
            scope: options.route_scope(dont_route),
        };
        // A connected socket's send takes the route it keeps, if that holds,
        // or keeps the one it looks up (`ip6_sk_dst_lookup_flow`): but one to
        // a group, where the socket has no device of its own.
        let own = options.device != 0 || options.pktinfo_device != 0;
        // One with a control message of IPv6's goes as of a socket that is
        // not connected.
        let keeps = connected
            && !control.of_ip
            && control.sources6.is_empty()
            && plain_to.is_ipv6()
            && (own || !plain_to.ip().is_multicast());
        let now = self.now();
        let kept = s
            .kept6
            .filter(|kept| keeps && self.network.takes_kept6(kept, oif, now));
        let mut keep4 = None;
        // The route's own MTU, 0 for its device's.
        let own_mtu;
        let (route, metric) = match kept {
            Some(kept) => {
                flow.src = kept.from;
                own_mtu = match kept.route.metrics[MTU_METRIC] {
                    0 => 0,
                    _ => self.network.addresses().metrics6(&kept.route)[MTU_METRIC],
                };
                (kept.dest, kept.route.metrics[HOPLIMIT_METRIC])
            }
            None => {
                // `udp_sendmsg` keeps what it finds of one sent as
                // connected, but to a group, on the link alone, or with a
                // control message of IP's.
                let keeps4 = connected
                    && plain_to.is_ipv4()
                    && !plain_to.ip().is_multicast()
                    && !control.of_ip
                    && options.route_scope(dont_route) != crate::interface::SCOPE_LINK;
                if keeps4 {
                    s.kept4 = None;
                }
                // One that no longer holds goes, whether another is found or
                // not (`sk_dst_check`); one of another device stays.
                if keeps
                    && let Some(kept) = s.kept6
                    && !self.network.takes_kept6(&kept, 0, now)
                {
                    s.kept6 = None;
                }
                let route = self.routed(
                    plain_to,
                    self.network
                        .route(plain_to, source, through, flow.keys(), now),
                )?;
                if keeps {
                    s.kept6 =
                        self.network
                            .kept6(route, plain_to, source, through, flow.keys(), now);
                }
                let found = match route {
                    Dest::Veth(index, _) => {
                        let keys = flow.keys();
                        let metrics = self
                            .network
                            .hop_metrics(plain_to, source, through, keys, now);
                        Some(hop(index, metrics))
                    }
                    Dest::Here(_) => Some(LO_HOP),
                    _ => None,
                };
                // Kept once the rest of the lookup passes.
                keep4 = found.filter(|_| keeps4);
                let found = found.unwrap_or_default();
                own_mtu = found.mtu;
                (route, found.hoplimit)
            }
        };
        if let Dest::Veth(index, cast) = route {
            let v6 = plain_to.is_ipv6();
            if self.family == Family::V6 && options.v6_only && !v6 {
                return Err(ENETUNREACH);
            }
            let absent = match named {
                // One that waited goes by the route that its first part found.
                Some(_) if matches!(step, Step::Push(..)) => None,
                Some(_) => bound,
                None => s.taken_absent(),
            };
            if index != crate::netdev::LOOPBACK_INDEX && self.elsewhere(absent) {
                return Err(ENETUNREACH);
            }
            // The route's source, then its type, then what a datagram holds
            // (`__ip_append_data`). IPv6's source may be none
            // (`ip6_dst_lookup_tail`: `EADDRNOTAVAIL`).
            let scope = options.route_scope(dont_route);
            let from = self.datagram_source(&mut s, (plain_to, oif, scope), &options, named)?;
            if v6 && from.ip().is_unspecified() {
                return Err(EADDRNOTAVAIL);
            }
            let on_lo = index == crate::netdev::LOOPBACK_INDEX;
            if !v6 && plain(from.ip()).is_loopback() && !on_lo {
                return Err(Errno::EINVAL);
            }
            if cast == Cast::Broadcast && !options.broadcast {
                return Err(Errno::EACCES);
            }
            s.kept4 = keep4.or(s.kept4);
            let (own_mac, mut link_mtu) = self.network.veth_link(index);
            // `ip_setup_cork`, `ip6_setup_cork`: the route's own MTU, but for
            // a socket that probes or goes by its device's.
            let discover = if v6 {
                options.mtu_discover6
            } else {
                options.mtu_discover
            };
            if own_mtu != 0 && discover < PROBE {
                link_mtu = own_mtu as usize;
            }
            let mtu = carried(v6, link_mtu);
            if bytes.len() > most(v6, mtu) {
                if self.too_long(&mut s, &options, plain_to, mtu) {
                    drop(s);
                    self.report_error();
                }
                return Err(EMSGSIZE);
            }
            sendable(&mut s)?;
            buffer.get_or_insert_with(|| InBuffer(Arc::clone(&self.signals)));
            let hold = copied(v6, mtu, segment)?;
            fits(v6, mtu)?;
            if corks {
                let cork = (hold, mtu, segment);
                let cork = Cork::new(to, bytes, (raw_control, ids), cork, v6);
                s.cork = Some(Cork {
                    dont_route,
                    dont_fragment,
                    marks,
                    buffer: buffer.take(),
                    ..cork
                });
                return Ok(bytes.len());
            }
            let mut sent = self.sent(
                &mut s,
                (from, plain_to),
                (&options, &control),
                ids,
                (index, metric),
            );
            let marks = Self::marks(&mut s, &options, &control);
            Self::passed_keys(&mut s, &options, &control, marks.is_some(), &step);
            sent.segment = segments(segment, bytes.len(), v6, link_mtu)?;
            sent.paged = segment != 0;
            if v6 {
                flow.label = sent.label();
            }
            // A broadcast one, or one to a group, reaches each socket that
            // takes it, here and across the pair, before `sendto` returns,
            // as both copies go through the backlog of the sending CPU.
            //
            // So does one that goes out through a device to another's
            // broadcast address, which the neighbour table knows as one
            // (`arp_constructor`), but for its own copy.
            let past = oif != 0
                && cast == Cast::Unicast
                && !on_lo
                && matches!(plain_to.ip(), IpAddr::V4(ip) if self.network.subnet_broadcast4(ip, self.now()));
            if cast != Cast::Unicast || past {
                let now = self.now();
                drop(s);
                let group = cast == Cast::Multicast;
                let hops = if v6 {
                    options.multicast_hops
                } else {
                    options.multicast_ttl
                };
                // A control message's TTL goes to a group too.
                if group && control.ttl(v6).is_none() {
                    sent.ttl = hops;
                }
                let dst = if group {
                    crate::multicast::ethernet(plain_to.ip())
                } else {
                    [0xff; 6]
                };
                // An IPv6 socket's is `IPV6_MULTICAST_LOOP` (`sk_mc_loop`).
                let loops = !group
                    || if self.family == Family::V6 {
                        options.multicast_loop6
                    } else {
                        options.multicast_loop
                    };
                // `ip6_finish_output2`: one of a scope no wider than the
                // interface stays, and one of no hops where its own copy has
                // come back; `ip_mc_output`: one of no hops.
                let (loops, leaves) = match plain_to.ip() {
                    IpAddr::V6(ip) => {
                        let scope = crate::multicast::scope6(ip);
                        let own = loops
                            && matches!(from.ip(), IpAddr::V6(src)
                                if self.network.in_group6(index, src, ip));
                        (loops && scope != 0, scope > 1 && (hops != 0 || !own))
                    }
                    IpAddr::V4(_) if on_lo => (true, false),
                    IpAddr::V4(_) if past => (false, true),
                    IpAddr::V4(_) => (loops, !group || hops != 0),
                };
                let from = SocketAddr::new(plain(from.ip()), from.port());
                let frames =
                    frames::datagram(v6, bytes.len(), mtu, (frames::ETHERNET, sent.segment != 0));
                let kept_out = !on_lo
                    && leaves
                    && sent.segment == 0
                    && !self.network.lets_in(index, frames[0]);
                let comes = leaves && !kept_out;
                let copies = self
                    .network
                    .copies(index, from, plain_to, (loops, comes), now);
                if on_lo {
                    self.network.output(plain_to.ip(), now);
                } else if leaves {
                    self.network.noarp(index, plain_to.ip(), now);
                    // Once out through the end, whoever takes it; its own
                    // copy loops back without the driver
                    // (`dev_loopback_xmit`).
                    if kept_out {
                        self.network.kept_out(index);
                    } else {
                        self.network.send_out(index, &frames);
                    }
                }
                // Stamped as it goes out through the loopback or the end;
                // a copy looped back is not (`dev_loopback_xmit`).
                let mut stamps = None;
                if let Some(marks) = marks
                    && (on_lo || leaves)
                {
                    let link = if on_lo {
                        ([0; 6], [0; 6])
                    } else {
                        (dst, own_mac)
                    };
                    let sent = (&sent, hold.as_ref());
                    stamps = Some(self.stamp(marks, sent, bytes, link, (index as u32, mtu)));
                }
                let peer_index = self.network.peer_index(index);
                let crosses = self.network.crosses(index);
                let copies = copies.into_iter().map(|(receiver, own)| {
                    let way = match own {
                        true if on_lo => arrival::Way::Loopback,
                        true => arrival::Way::Looped {
                            index: index as u32,
                            mtu,
                        },
                        false => arrival::Way::Veth {
                            index: peer_index,
                            src: own_mac,
                            dst,
                            mtu,
                            crosses,
                        },
                    };
                    let iif = if own { index as u32 } else { peer_index };
                    (receiver, iif, way)
                });
                let leaving = Leaving {
                    buffer: buffer.take(),
                    stamps,
                };
                deliver(copies, from, bytes, (&sent, hold.as_ref()), leaving)?;
                if kept_out {
                    return Err(ENOBUFS);
                }
                return Ok(bytes.len());
            }
            // Out through `lo`, which takes it in as its own whatever its
            // address (`rt_dst_alloc`: `RTCF_LOCAL`, `ip_local_deliver`), on
            // `lo`; nothing answers from an address not the namespace's
            // own, as no route leaves from it (`__ip_dev_find`).
            if on_lo {
                drop(s);
                sent.local = true;
                let now = self.now();
                self.network.output(plain_to.ip(), now);
                let how = (0, sent.segment != 0);
                self.network
                    .count(index, &frames::datagram(v6, bytes.len(), mtu, how));
                let stamps = marks.map(|marks| {
                    let sent = (&sent, hold.as_ref());
                    self.stamp(marks, sent, bytes, ([0; 6], [0; 6]), (index as u32, mtu))
                });
                let from = SocketAddr::new(plain(from.ip()), from.port());
                let lo = crate::netdev::LOOPBACK_OIF;
                match self.ports().receiver(plain_to, from, lo) {
                    Some(receiver) => {
                        let copies = [(receiver, lo, arrival::Way::Loopback)];
                        let leaving = Leaving {
                            buffer: buffer.take(),
                            stamps,
                        };
                        deliver(copies, from, bytes, (&sent, hold.as_ref()), leaving)?;
                    }
                    None => {
                        Leaving {
                            buffer: buffer.take(),
                            stamps,
                        }
                        .show();
                        self.network.mib.udp(v6, crate::snmp::Udp::NoPorts);
                    }
                }
                return Ok(bytes.len());
            }
            drop(s);
            // One that had to wait for its neighbour first leaves later, as
            // the neighbour resolves, and its send has nothing to say of it.
            let now = self.now();
            let resolved = !self.network.lets_in(index, frames::ETHERNET + mtu)
                && self.network.resolved(index, plain_to.ip(), &flow, now);
            let reach = self.network.reach(index, from.ip(), to.ip(), &flow, now);
            let out = Out {
                index,
                from,
                to: plain_to,
                bytes: bytes.to_vec(),
                len: bytes.len(),
                flow,
                sent,
                own_mac,
                mtu,
                v6,
                lost: 0,
                marks,
                page: hold,
                buffer: buffer.take(),
            };
            if !self.unicast_out(out, reach) && resolved {
                return Err(ENOBUFS);
            }
            return Ok(bytes.len());
        }
        // Into a rejecting route: sent, and dropped before any device has
        // it, so with no stamp; ICMPv6's no route comes back from the
        // address it left from (`ip6_pkt_discard_out`), which the socket
        // takes as a datagram's error ([`Self::unreachable`]).
        if matches!(route, Dest::Rejected) {
            let mtu = carried(true, arrival::LO_MTU);
            if bytes.len() > most(true, mtu) {
                if self.too_long(&mut s, &options, plain_to, mtu) {
                    drop(s);
                    self.report_error();
                }
                return Err(EMSGSIZE);
            }
            let scope = options.route_scope(dont_route);
            let from = self.datagram_source(&mut s, (plain_to, oif, scope), &options, named)?;
            if from.ip().is_unspecified() {
                return Err(EADDRNOTAVAIL);
            }
            sendable(&mut s)?;
            buffer.get_or_insert_with(|| InBuffer(Arc::clone(&self.signals)));
            let hold = copied(true, mtu, segment)?;
            fits(true, mtu)?;
            if corks {
                let cork = (hold, mtu, segment);
                let cork = Cork::new(to, bytes, (raw_control, ids), cork, true);
                s.cork = Some(Cork {
                    dont_fragment,
                    marks,
                    buffer: buffer.take(),
                    ..cork
                });
                return Ok(bytes.len());
            }
            let mut sent = self.sent(
                &mut s,
                (from, plain_to),
                (&options, &control),
                ids,
                (crate::netdev::LOOPBACK_INDEX, 0),
            );
            let marks = Self::marks(&mut s, &options, &control);
            Self::passed_keys(&mut s, &options, &control, marks.is_some(), &step);
            sent.segment = segments(segment, bytes.len(), true, arrival::LO_MTU)?;
            drop(s);
            self.network
                .rejected(from.ip(), frames::UDP + bytes.len(), self.now());
            // It has left before its error comes back.
            drop(buffer.take());
            let lo = crate::netdev::LOOPBACK_INDEX;
            let packet = IcmpPacket::about(&sent, self.network.stack_ttl(true, lo, 0));
            let back = (crate::netdev::LOOPBACK_OIF, packet);
            self.unreachable(Unreachable::NoRoute(from.ip()), plain_to, bytes, back);
            return Ok(bytes.len());
        }
        if let Dest::Here(dest) = route {
            if self.family == Family::V6 && options.v6_only && dest.is_ipv4() {
                return Err(ENETUNREACH);
            }
            s.kept4 = keep4.or(s.kept4);
            let mtu = carried(dest.is_ipv6(), arrival::LO_MTU);
            if bytes.len() > most(dest.is_ipv6(), mtu) {
                if self.too_long(&mut s, &options, dest, mtu) {
                    drop(s);
                    self.report_error();
                }
                return Err(EMSGSIZE);
            }
            sendable(&mut s)?;
            let scope = options.route_scope(dont_route);
            let from = self.datagram_source(&mut s, (dest, oif, scope), &options, named)?;
            buffer.get_or_insert_with(|| InBuffer(Arc::clone(&self.signals)));
            let hold = copied(dest.is_ipv6(), mtu, segment)?;
            fits(dest.is_ipv6(), mtu)?;
            if corks {
                let cork = Cork::new(
                    to,
                    bytes,
                    (raw_control, ids),
                    (hold, mtu, segment),
                    dest.is_ipv6(),
                );
                s.cork = Some(Cork {
                    dont_route,
                    dont_fragment,
                    marks,
                    buffer: buffer.take(),
                    ..cork
                });
                return Ok(bytes.len());
            }
            let mut sent = self.sent(
                &mut s,
                (from, dest),
                (&options, &control),
                ids,
                (crate::netdev::LOOPBACK_INDEX, 0),
            );
            let marks = Self::marks(&mut s, &options, &control);
            Self::passed_keys(&mut s, &options, &control, marks.is_some(), &step);
            sent.segment = segments(segment, bytes.len(), dest.is_ipv6(), arrival::LO_MTU)?;
            sent.paged = segment != 0;
            // As the binding is now, under the lock the source came from.
            let absent = s.taken_absent();
            drop(s);
            let now = self.now();
            self.network.output(dest.ip(), now);
            stamps = marks.map(|marks| {
                let lo = (crate::netdev::LOOPBACK_INDEX as u32, arrival::LO_MTU);
                self.stamp(marks, (&sent, hold.as_ref()), bytes, ([0; 6], [0; 6]), lo)
            });
            // Through the loopback, whatever own address it is to.
            let lo = crate::netdev::LOOPBACK_INDEX;
            let v6 = dest.is_ipv6();
            let how = (0, sent.segment != 0);
            self.network
                .count(lo, &frames::datagram(v6, bytes.len(), mtu, how));
            let dif = self.network.arrival_device(dest, now);
            let receiver = self.ports().receiver(dest, from, dif);
            if let Some(receiver) = receiver {
                // An IPv4 one comes in on its route's device (`inet_iif`),
                // which its local route sets (`orig_oif`).
                let iif = if v6 {
                    self.network.local_device(dest.ip(), now)
                } else {
                    dif
                };
                let copies = [(receiver, iif, arrival::Way::Loopback)];
                let leaving = Leaving {
                    buffer: buffer.take(),
                    stamps,
                };
                deliver(copies, from, bytes, (&sent, hold.as_ref()), leaving)?;
                return Ok(bytes.len());
            }
            // A nested namespace has no stub.
            if dest.port() != DNS || self.network.isolated {
                Leaving {
                    buffer: buffer.take(),
                    stamps,
                }
                .show();
                self.network.mib.udp(v6, crate::snmp::Udp::NoPorts);
                // The loopback answers with ICMP's port unreachable, which
                // goes back out through it, and which only a socket
                // connected there, or asking for errors, learns of
                // (`__udp4_lib_err`).
                // To an address this namespace does not have, it goes
                // nowhere here.
                if self.elsewhere(absent) {
                    return Ok(bytes.len());
                }
                self.network.output(from.ip(), now);
                self.network
                    .count(lo, &[frames::unreachable(v6, bytes.len(), 0)]);
                self.network.mib.icmp_out(v6, dest_unreach(v6), 1);
                self.network.mib.icmp_in(v6, dest_unreach(v6), 1);
                let packet = IcmpPacket::about(&sent, self.network.stack_ttl(v6, lo, 0));
                let device = (crate::netdev::LOOPBACK_OIF, packet);
                self.unreachable(Unreachable::Port(dest.ip()), dest, bytes, device);
                return Ok(bytes.len());
            }
            // The stub's answer too goes to that address, not to the socket.
            if self.elsewhere(absent) {
                Leaving {
                    buffer: buffer.take(),
                    stamps,
                }
                .show();
                return Ok(bytes.len());
            }
        } else if to.port() != DNS {
            return Err(ENETUNREACH);
        } else {
            sendable(&mut s)?;
            buffer.get_or_insert_with(|| InBuffer(Arc::clone(&self.signals)));
            // The host carries it: its kernel holds the pages.
            if fault.is_some() {
                return Err(Errno::EFAULT);
            }
            // From an address that is not here, its answer goes elsewhere,
            // once its segments are checked as any datagram's.
            let v6 = plain(to.ip()).is_ipv6();
            // `__mkroute_output`, as no route off the guest's networks is
            // through `lo`.
            if bound.is_some_and(|ip| named.is_some() && ip.is_ipv4() && ip.is_loopback()) {
                return Err(Errno::EINVAL);
            }
            if !corks && self.bound_elsewhere(&s) {
                segments(segment, bytes.len(), v6, arrival::LO_MTU)?;
                return Ok(bytes.len());
            }
            if corks {
                let cork = Cork::new(
                    to,
                    bytes,
                    (raw_control, ids),
                    (None, arrival::LO_MTU, segment),
                    v6,
                );
                s.cork = Some(Cork {
                    dont_route,
                    dont_fragment,
                    marks,
                    buffer: buffer.take(),
                    ..cork
                });
                return Ok(bytes.len());
            }
            drop(s);
        }
        // The stub takes each segment as the datagram of its own that the
        // wire carries, checked as any datagram's are as it goes.
        let v6 = plain(to.ip()).is_ipv6();
        let pieces: Vec<&[u8]> = match segments(segment, bytes.len(), v6, arrival::LO_MTU)? {
            0 => vec![bytes],
            size => bytes.chunks(usize::from(size)).collect(),
        };
        // They all count before any goes, as a receiver's do ([`count`]),
        // and the socket hears of its stamps before an answer can come.
        let takes = |piece: &[u8]| arrival_truesize(piece.len(), !v6, segment != 0);
        let queries: Vec<_> = pieces
            .into_iter()
            .filter_map(|piece| Some((parse_query(piece, to)?, takes(piece))))
            .collect();
        let whole = queries.iter().map(|(_, size)| size).sum();
        let mut held = self.hub.hold_sent(whole)?;
        Leaving {
            buffer: buffer.take(),
            stamps,
        }
        .show();
        if queries.is_empty() {
            return Ok(bytes.len());
        }
        let mut ready = 0;
        let mut s = self.lock();
        for (mut query, size) in queries {
            query.held = held.split(size);
            query.seq = s.came.received;
            s.came.received += 1;
            start_lookup(&self.network, self.host.as_ref(), &mut query);
            // An answer signals POLL_IN as a datagram's arrival does, and
            // then wakes this socket's waits, so that a poll the answer ends
            // finds the signal pending: at once, or when the host's lookup
            // ends.
            match &query.answer {
                Answer::Now(_) => ready += 1,
                Answer::Lookup(lookup) => {
                    let (signals, hub) = (Arc::clone(&self.signals), Arc::clone(&self.hub));
                    if !lookup.add_waker(Arc::new(move || {
                        signals.waking(Reason::In);
                        hub.changed();
                    })) {
                        ready += 1;
                    }
                }
            }
            s.queries.push_back(query);
        }
        drop(s);
        for _ in 0..ready {
            self.signals.waking(Reason::In);
        }
        self.hub.changed();
        Ok(bytes.len())
    }
    /// Whether it takes a datagram from `from` to `to` that came in on the
    /// device `dif`: any but one to a group ([`crate::multicast::allows`],
    /// `allows6`).
    fn takes_cast(&self, from: IpAddr, to: IpAddr, dif: u32) -> bool {
        if !to.is_multicast() {
            return true;
        }
        let options = *self.options();
        let s = self.lock();
        match (from, to) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                crate::multicast::allows(&s.groups4, options.multicast_all, (from, to), dif)
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                crate::multicast::allows6(&s.groups6, options.multicast_all6, (from, to))
            }
            _ => false,
        }
    }
    /// Adds the datagram of `bytes` from `from`, which comes in on `iif` by
    /// `way`, to those `arriving`, or its segments. First the socket's
    /// filter runs on it, which may drop it or keep only its first bytes
    /// (`sk_filter_trim_cap`); it takes as much as it did as it came, however
    /// much the filter kept. It takes nothing yet ([`count`]). One dropped by
    /// the filter, or that finds the receive buffer full, is `lost`, and is
    /// counted once the send is known to go.
    fn take_in<'a>(
        &'a self,
        from: SocketAddr,
        bytes: &'a [u8],
        (iif, way): (u32, arrival::Way),
        sent: &arrival::Sent,
        (arriving, lost): (&mut Vec<Arriving<'a>>, &mut Vec<(&'a Self, Lost)>),
    ) {
        // One sent in segments comes whole only to a socket that takes it
        // so (`UDP_GRO`); to another, each segment comes as a datagram of
        // its own (`udp_unexpected_gso`, `udp_rcv_segment`).
        if sent.segment != 0 && !self.options().udp_gro {
            let mut each = sent.clone();
            each.segment = 0;
            for piece in bytes.chunks(usize::from(sent.segment)) {
                self.take_in(from, piece, (iif, way), &each, (arriving, lost));
            }
            return;
        }
        let options = *self.options();
        // A datagram from an IPv4 address goes as IPv4, to a dual-stack
        // socket too.
        let v4 = plain(from.ip()).is_ipv4();
        let size = arrival_truesize(bytes.len(), v4, sent.paged);
        let buffer = usize::try_from(options.receive_buffer).unwrap_or(0);
        let mut s = self.lock();
        let mut kept = bytes.len();
        if let Some(filter) = s.filtering.filter.clone() {
            drop(s);
            let passed = sent.filter(&filter, bytes, way, &self.host);
            s = self.lock();
            let Some(passed) = passed else {
                lost.push((self, Lost::Filtered));
                return;
            };
            kept = passed;
        }
        // What waits there already is enough to tell, so that a group whose
        // buffers are full costs one look at each.
        if is_full(s.rmem, size, buffer) {
            lost.push((self, Lost::Full));
            return;
        }
        drop(s);
        let answering = match (plain(from.ip()), sent.to.ip()) {
            (IpAddr::V4(source), IpAddr::V4(to)) if options.pktinfo || options.receive_pktinfo => {
                let came = (iif, sent.local);
                Some(self.network.answering(source, to, came, self.now()))
            }
            _ => None,
        };
        arriving.push(Arriving {
            receiver: self,
            from,
            bytes,
            kept,
            segment: sent.segment,
            marks: sent.marks(way),
            arrival: Arrival {
                to: sent.to,
                device: iif,
                answering,
            },
            size,
            buffer,
            placed: Cell::new(false),
        });
    }
    /// Counts a datagram, of IPv6 if `v6`, dropped as it came.
    fn lose(&self, v6: bool, how: Lost) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        // `__udp_queue_rcv_skb`: `ENOMEM` counts twice.
        if matches!(how, Lost::Full) {
            self.network.mib.udp(v6, crate::snmp::Udp::RcvbufErrors);
        }
        self.network.mib.udp(v6, crate::snmp::Udp::InErrors);
    }
    /// Queues `one`, which is on its way in here ([`Self::take_in`]) and
    /// counts as `held`, and wakes who waits. One the receive buffer had no
    /// room for is dropped, with nothing `held`.
    fn put(
        &self,
        one: Arriving<'_>,
        held: Option<HeldBytes>,
        (sent, page): (&arrival::Sent, Option<&Arc<PageHold>>),
    ) {
        let v6 = plain(one.from.ip()).is_ipv6();
        let Some(held) = held else {
            self.lose(v6, Lost::Full);
            return;
        };
        let mut s = self.lock();
        let seq = s.came.received;
        s.came.received += 1;
        s.inbox.push_back(Datagram {
            from: one.from,
            seq,
            ttl: sent.ttl,
            tos: if v6 { sent.tclass } else { sent.tos },
            marks: one.marks,
            arrival: one.arrival,
            came: self.host.clock(paludarium_host::ClockId::Realtime).ok(),
            bytes: one.bytes[..one.kept].to_vec(),
            size: one.size,
            segment: one.segment,
            // A filter that keeps none of its bytes frees their pages
            // (`pskb_trim`).
            peeked: false,
            _page: page.filter(|_| one.kept > 0).cloned(),
            _held: held,
        });
        drop(s);
        self.signals.waking(Reason::In);
        self.hub.changed();
    }
    /// What a datagram from `from` to `to` that this socket sends now out
    /// through the device `out`, by a route of the hoplimit metric
    /// `metric`, is made with (`ip_make_skb`, `ip6_make_skb`), for its
    /// receivers: a connected socket's next IPv4 ID, its flow hash, and
    /// its TTL ([`Self::unicast_ttl`]).
    fn sent(
        &self,
        s: &mut State,
        (from, to): (SocketAddr, SocketAddr),
        (options, control): (&Options, &DatagramControl),
        ids: (u32, u32),
        (out, metric): (i32, u32),
    ) -> arrival::Sent {
        let (from, to) = (
            SocketAddr::new(plain(from.ip()), from.port()),
            SocketAddr::new(plain(to.ip()), to.port()),
        );
        let id = (s.peer.is_some() && to.is_ipv4()).then(|| {
            s.ip_id = s.ip_id.wrapping_add(1);
            s.ip_id
        });
        let hash = match s.txhash {
            0 if to.is_ipv6() => arrival::flow_hash(from, to, &self.host),
            hash => hash,
        };
        let mut sent = arrival::Sent::new(
            from,
            to,
            options.type_of_service as u8,
            id,
            hash,
            options.marks(),
            ids,
        );
        sent.discover = options.mtu_discover;
        sent.labelled = self.network.labels(options.auto_label);
        sent.ttl = self.unicast_ttl(options, to.is_ipv6(), out, metric);
        // sendmsg's control messages over the socket's own.
        let v6 = to.is_ipv6();
        if let Some(ttl) = control.ttl(v6) {
            sent.ttl = ttl;
        }
        if v6 {
            sent.tclass = control.tclass.unwrap_or(options.traffic_class);
        } else if let Some(tos) = control.tos {
            sent.tos = tos;
        }
        sent.priority = control.priority.unwrap_or(sent.priority);
        sent.mark = control.mark.unwrap_or(sent.mark);
        sent
    }
    /// The TTL of what this socket sends to one address out through the
    /// device `out` by a route of the hoplimit metric `metric`: its own
    /// `IP_TTL` or `IPV6_UNICAST_HOPS`, else the metric, unless 0, else the
    /// namespace's `ip_default_ttl` (`ip_select_ttl`, `ip4_dst_hoplimit`),
    /// or the device's `hop_limit` (`ip6_sk_dst_hoplimit`,
    /// `ip6_dst_hoplimit`), or `all`'s for no device.
    fn unicast_ttl(&self, options: &Options, v6: bool, out: i32, metric: u32) -> u8 {
        let own = if v6 {
            options.unicast_hops
        } else {
            options.unicast_ttl
        };
        if let Ok(ttl) = u8::try_from(own) {
            return ttl;
        }
        self.network.stack_ttl(v6, out, metric)
    }
    /// The first datagram that has come, a guest socket's or the stub's
    /// ready answer, in the order they came, and whether it is the answer
    /// (which has no time it came: it comes as it is read).
    fn first_datagram(&self, s: &State) -> Option<(Datagram, bool)> {
        self.datagram_past(s, 0, 0)
    }
    /// [`Self::first_datagram`] past the first `queries` answers and the
    /// first `inbox` datagrams.
    fn datagram_past(&self, s: &State, queries: usize, inbox: usize) -> Option<(Datagram, bool)> {
        let answer = s
            .queries
            .get(queries)
            .and_then(|query| Some((query.seq, query.from, self.answer(query)?)));
        match (answer, s.inbox.get(inbox)) {
            (Some((seq, from, answer)), datagram)
                if datagram.is_none_or(|datagram| seq < datagram.seq) =>
            {
                // The stub's answer comes as from a server one hop away, to
                // the socket's own address, or the loopback's.
                let own = s.bound.map_or(0, |bound| bound.port());
                let ip = match s.bound.map(|bound| plain(bound.ip())) {
                    Some(ip) if !ip.is_unspecified() => ip,
                    _ if plain(from.ip()).is_ipv4() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    _ => IpAddr::V6(Ipv6Addr::LOCALHOST),
                };
                let answering = match ip {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                };
                let answer = Datagram {
                    from,
                    seq,
                    came: None,
                    ttl: arrival::HOPS,
                    tos: 0,
                    marks: (0, 0),
                    arrival: Arrival {
                        to: SocketAddr::new(ip, own),
                        device: crate::netdev::LOOPBACK_OIF,
                        answering,
                    },
                    size: answer.len(),
                    segment: 0,
                    peeked: false,
                    _page: None,
                    _held: HeldBytes::default(),
                    bytes: answer,
                };
                Some((answer, true))
            }
            (_, Some(datagram)) => Some((datagram.clone(), false)),
            _ => None,
        }
    }
    /// Takes the first datagram that has come, cut to `buf`; a pending
    /// error first, as Linux's `__skb_try_recv_datagram`. With none, a call
    /// that `waits` on a socket shut down for reading ends at once with 0,
    /// as `__skb_wait_for_more_packets` does; another is `EAGAIN`. One whose
    /// copy would fault, having only `room` bytes to go to, is taken but
    /// counts as a drop. A peek from `SO_PEEK_OFF` passes over whole
    /// datagrams, and an empty one already peeked at.
    fn receive_datagram(
        &self,
        buf: &mut Target<'_>,
        (how, whole): (Take, bool),
        waits: bool,
        room: usize,
    ) -> Result<Received, Errno> {
        // The options' lock comes before the state's.
        let (stamped, receive_buffer) = {
            let options = self.options();
            (options.timestamps.wanted(), options.receive_buffer)
        };
        let mut s = self.lock();
        if let Some(error) = s.error.take() {
            return Err(error);
        }
        refill(&mut s);
        let peek = how.leaves();
        let at = self.peek_offset.load(Ordering::SeqCst);
        let offset = Self::starts(at, how);
        let mut skip = offset.unwrap_or(0);
        let (mut queries, mut inbox) = (0, 0);
        let found = loop {
            let found = self.datagram_past(&s, queries, inbox);
            let Some((datagram, answer)) = &found else {
                break found;
            };
            let past =
                offset.is_some() && skip >= datagram.bytes.len() && (skip != 0 || datagram.peeked);
            if !past {
                break found;
            }
            skip -= datagram.bytes.len();
            if *answer {
                queries += 1;
            } else {
                inbox += 1;
                // The reader's queue passed, those that came join it.
                if inbox == s.reader {
                    s.reader = s.inbox.len();
                }
            }
        };
        let Some((
            Datagram {
                from,
                bytes,
                came,
                ttl,
                tos,
                marks,
                arrival,
                segment,
                ..
            },
            answer,
        )) = found
        else {
            return if s.read_shut && waits {
                Ok(Received::bytes(0))
            } else {
                Err(Errno::EAGAIN)
            };
        };
        // `udp_recvmsg` marks as cut one whose rest from `SO_PEEK_OFF` just
        // fills the buffer too.
        let truncated = buf.len() <= bytes.len() - skip && buf.len() < bytes.len();
        let buf = buf.sized(bytes.len() - skip)?;
        let n = buf.len().min(bytes.len() - skip);
        if peek {
            if bytes.is_empty()
                && !answer
                && let Some(datagram) = s.inbox.get_mut(inbox)
            {
                datagram.peeked = true;
            }
        } else {
            if answer {
                s.queries.pop_front();
                s.came.received += 1;
                paludarium_host::net::fit(&mut s.queries);
            } else {
                take(&mut s, receive_buffer);
            }
            // `udp_recvmsg` and `udpv6_recvmsg` count it once copied:
            // `InDatagrams`, or `InErrors` and a drop where the copy
            // faults, in the counters of the datagram's IP version.
            let v6 = plain(from.ip()).is_ipv6();
            let item = if n > room {
                self.drops.fetch_add(1, Ordering::SeqCst);
                crate::snmp::Udp::InErrors
            } else {
                crate::snmp::Udp::InDatagrams
            };
            self.network.mib.udp(v6, item);
        }
        buf[..n].copy_from_slice(&bytes[skip..skip + n]);
        // What the call returns, unless its copy faults.
        if n <= room {
            self.move_peek(at, if whole { bytes.len() } else { n }, how);
        }
        let came = if answer && stamped {
            self.host.clock(paludarium_host::ClockId::Realtime).ok()
        } else {
            came
        };
        Ok(Received {
            length: bytes.len(),
            truncated,
            from: Some(from),
            came,
            ttl,
            tos,
            marks,
            arrival: Some(arrival),
            segment,
            ..Received::bytes(n)
        })
    }
    /// The answer to `query` in a datagram, once it can be given.
    fn answer(&self, query: &Query) -> Option<Vec<u8>> {
        answer(&self.network, self.host.as_ref(), query, UDP_ANSWER)
    }
    /// The first datagram's length, for `FIONREAD` (`first_packet_length`),
    /// which moves those that have come to the reader's queue when it is
    /// empty.
    fn next_datagram(&self) -> usize {
        let mut s = self.lock();
        refill(&mut s);
        self.first_datagram(&s)
            .map_or(0, |(datagram, _)| datagram.bytes.len())
    }
    /// The bytes waiting to be read, and to be sent, for `FIONREAD` and
    /// `SIOCOUTQ`; a listener has neither (EINVAL, as Linux's `tcp_ioctl`).
    pub(crate) fn queued(&self, outgoing: bool) -> Result<usize, Errno> {
        if self.datagram {
            return Ok(if outgoing { 0 } else { self.next_datagram() });
        }
        self.settle();
        let inline = self.options().out_of_band_inline;
        let s = self.lock();
        if s.listen.is_some() {
            return Err(Errno::EINVAL);
        }
        if outgoing && let Some((link, side)) = Self::joined(&s) {
            let queued = link.segments(side).queued;
            return Ok(usize::try_from(queued).unwrap_or(usize::MAX));
        }
        // Not inline, the urgent byte and what follows it wait past the
        // mark (`tcp_inq`).
        let before_mark = Self::joined(&s)
            .and_then(|(link, side)| link.urgent_state(side).2)
            .filter(|_| !inline);
        Ok(s.stream.as_ref().map_or(0, |stream| {
            let (received, sending) = stream.queued();
            if outgoing {
                sending
            } else {
                before_mark.unwrap_or(received)
            }
        }))
    }

    // The guest's loopback.

    fn binding(&self, address: SocketAddr, options: &Options) -> Binding {
        Binding {
            address,
            v6: self.family == Family::V6,
            v6_only: options.v6_only,
            reuse_address: options.reuse_address,
            reuse_port: options.reuse_port,
            locked: false,
            link: None,
            pooled: self.datagram && options.reuse_port,
            listening: false,
            peer: None,
            old_peer: None,
            device: options.device,
            range: options.port_range,
            owner: Weak::clone(&self.this),
            time_wait: None,
        }
    }
    /// Makes `device` (0 for none) the socket's device, as a scope ID of a
    /// bind or connect does.
    fn put_device(&self, device: u32) {
        let mut options = self.options();
        options.device = device;
        self.ports().set_device(&self.this, device);
    }
    /// What Landlock has to say to this socket's use of the address `raw`.
    /// A UDP socket that connects to one takes a port too.
    fn landlock(
        &self,
        c: &Context<'_>,
        raw: &[u8],
        what: crate::landlock::Names,
    ) -> Result<(), Errno> {
        let kind = (self.datagram, self.family == Family::V6);
        crate::landlock::socket(c, kind, raw, what)?;
        if what == crate::landlock::Names::Connect && !raw.starts_with(&[0, 0]) {
            self.landlock_port(c)?;
        }
        Ok(())
    }
    /// The same of the port a UDP socket without one takes as it connects or
    /// sends.
    fn landlock_port(&self, c: &Context<'_>) -> Result<(), Errno> {
        if self.datagram && self.lock().bound.is_none() {
            crate::landlock::any_udp_port(c)?;
        }
        Ok(())
    }
    /// The same of a send to the address `to`, if any, with `flags`: a TCP
    /// socket's is a connect with `MSG_FASTOPEN`, and else nothing to it.
    pub(crate) fn landlock_send(
        &self,
        c: &Context<'_>,
        to: Option<&[u8]>,
        flags: u64,
    ) -> Result<(), Errno> {
        match to {
            Some(to) if self.datagram => self.landlock(c, to, crate::landlock::Names::Send)?,
            Some(to) if flags & MSG_FASTOPEN != 0 => {
                self.landlock(c, to, crate::landlock::Names::Connect)?;
            }
            _ => {}
        }
        self.landlock_port(c)
    }
    /// A send with `MSG_FASTOPEN` to the address `raw` connects first, as
    /// it would with no cookie (`tcp_sendmsg_fastopen`): no data goes with
    /// the SYN. `AF_UNSPEC`, which would disconnect, is `EOPNOTSUPP`.
    fn fast_open(
        &self,
        c: &mut Context<'_>,
        raw: Option<&[u8]>,
        nowait: bool,
    ) -> Result<(), Errno> {
        if raw.and_then(family_of) == Some(AF_UNSPEC) {
            return Err(EOPNOTSUPP);
        }
        let raw = raw.unwrap_or_default();
        let address = parse_address(self.family, raw)
            .map_err(|error| if self.taken() { EISCONN } else { error })?;
        let nowait = nowait || self.nonblocking();
        self.options().kept.no_cookie = true;
        self.connect(c, address, nowait).map(|_| ())
    }
    /// Whether a socket of `options` may bind an address its namespace does
    /// not have (`inet_can_nonlocal_bind`, `ipv6_can_nonlocal_bind`): with
    /// `IP_FREEBIND`, `IP_TRANSPARENT` or `ip_nonlocal_bind`, of IPv6 for an
    /// address that is not IPv4-mapped.
    fn binds_any(&self, options: &Options, v6: bool) -> bool {
        options.freebind
            || options.transparent
            || self.network.addresses().nonlocal_bind[usize::from(v6)] != 0
    }
    /// Whether `s` is bound to an address its namespace did not have as
    /// `bind` took it ([`State::taken_absent`]) and does not have now: what
    /// answers it goes elsewhere.
    fn bound_elsewhere(&self, s: &State) -> bool {
        self.elsewhere(s.taken_absent())
    }
    /// [`Self::bound_elsewhere`] of the address [`State::taken_absent`]
    /// gave: none costs no look at the namespace's addresses, nor at the
    /// clock.
    fn elsewhere(&self, absent: Option<IpAddr>) -> bool {
        absent.is_some_and(|ip| match ip {
            // One that has become a subnet's broadcast address since is
            // the namespace's too.
            IpAddr::V4(ip) => {
                let now = self.now();
                let here = self.network.addresses_at(now).is_local4(ip);
                !here && !self.network.broadcast4(ip, now)
            }
            IpAddr::V6(ip) => {
                let now = self.now();
                let addresses = self.network.addresses_at(now);
                !addresses.takes6(ip) && !ip.is_multicast()
            }
        })
    }
    /// Whether `s` sends from an address its namespace does not have that
    /// `bind` took so ([`Self::bound_elsewhere`]), whatever the socket's
    /// options are now: such a socket sends nothing out through a veth end
    /// (`ENETUNREACH`), where its neighbours would hear of the address.
    fn leaves_from_elsewhere(&self, s: &State, index: i32) -> bool {
        index != crate::netdev::LOOPBACK_INDEX && self.bound_elsewhere(s)
    }
    /// `bind` of a TCP or UDP socket, with Linux's checks in its order
    /// (`__inet_bind`, `__inet6_bind`). The guest's own addresses are the
    /// loopback's and the unspecified one, and the IPv4 multicast and
    /// broadcast ones Linux takes too; any other is `EADDRNOTAVAIL`, unless
    /// the socket may bind any ([`Self::binds_any`]). Port 0 takes an
    /// ephemeral port, and one below [`FIRST_OPEN_PORT`] needs
    /// `CAP_NET_BIND_SERVICE` in the network namespace's user namespace
    /// (`may_serve`), or is `EACCES`.
    fn bind(&self, raw: &[u8], may_serve: bool) -> Result<u64, Errno> {
        let barred = |port: u16| port != 0 && port < FIRST_OPEN_PORT && !may_serve;
        let mut options = *self.options();
        let mut s = self.lock();
        let taken = |s: &State| s.bound.is_some() || s.stream.is_some();
        // Asked only of an address the namespace does not have, which is
        // noted as the socket's when it may take it.
        let absent = std::cell::Cell::new(None);
        let any = |ip: IpAddr| {
            let may = self.binds_any(&options, ip.is_ipv6());
            absent.set(may.then_some(ip));
            may
        };
        // The addresses the loopback's routes have, which IPv4's local
        // routes keep while it is down.
        let own =
            |ip: Ipv4Addr| self.network.bindable(IpAddr::V4(ip), self.now()) || any(IpAddr::V4(ip));
        let address = match self.family {
            Family::V4 => {
                if raw.len() < 16 {
                    return Err(Errno::EINVAL);
                }
                let family = u16::from_le_bytes([raw[0], raw[1]]);
                let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
                // AF_UNSPEC passes with the unspecified address, for old
                // programs.
                if family != AF_INET && !(family == AF_UNSPEC && ip.is_unspecified()) {
                    return Err(EAFNOSUPPORT);
                }
                if !own(ip) {
                    return Err(EADDRNOTAVAIL);
                }
                let port = u16::from_be_bytes([raw[2], raw[3]]);
                if barred(port) {
                    return Err(EACCES);
                }
                if taken(&s) {
                    return Err(Errno::EINVAL);
                }
                SocketAddr::from((ip, port))
            }
            Family::V6 => {
                if raw.len() < 24 {
                    return Err(Errno::EINVAL);
                }
                if u16::from_le_bytes([raw[0], raw[1]]) != AF_INET6 {
                    return Err(EAFNOSUPPORT);
                }
                let mut octets = [0; 16];
                octets.copy_from_slice(&raw[8..24]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([raw[2], raw[3]]);
                let scope = raw
                    .get(24..28)
                    .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                if ip.is_multicast() && !self.datagram {
                    return Err(Errno::EINVAL);
                }
                if barred(port) {
                    return Err(EACCES);
                }
                if taken(&s) {
                    return Err(Errno::EINVAL);
                }
                let device = options.device;
                if let Some(v4) = ip.to_ipv4_mapped() {
                    if options.v6_only {
                        return Err(Errno::EINVAL);
                    }
                    if device != 0 && !self.network.has_device(device) {
                        return Err(ENODEV);
                    }
                    if !own(v4) {
                        return Err(EADDRNOTAVAIL);
                    }
                    SocketAddr::from((v4, port))
                } else if ip.is_unspecified() {
                    SocketAddr::from((ip, port))
                } else {
                    // A link-local address, or a group of the node or the
                    // link, takes its scope ID as the socket's device, which
                    // stays though the bind fails, and needs one.
                    let device = if needs_scope_id(ip) && scope != 0 {
                        scope
                    } else {
                        device
                    };
                    let chosen = if needs_scope_id(ip) && device == 0 {
                        Err(Errno::EINVAL)
                    } else if device != 0 && !self.network.has_device(device) {
                        Err(ENODEV)
                    } else if ip.is_multicast()
                        || self.network.bindable6_on(ip, device, self.now())
                        || any(IpAddr::V6(ip))
                    {
                        Ok(SocketAddr::from((ip, port)))
                    } else {
                        Err(EADDRNOTAVAIL)
                    };
                    if device != options.device {
                        // The options' lock comes before the state's.
                        drop(s);
                        self.put_device(device);
                        options.device = device;
                        s = self.lock();
                    }
                    chosen?
                }
            }
        };
        // An IPv6 address that is neither the unspecified one nor an IPv4
        // one makes the socket IPv6-only (`__inet6_bind`), unless the bind
        // fails.
        let only = matches!(address, SocketAddr::V6(a) if !a.ip().is_unspecified());
        options.v6_only |= only;
        if address.port() == 0 && options.port_later {
            // Its address alone, as a disconnect may keep it.
            s.address = Some(address.ip()).filter(|ip| !ip.is_unspecified());
            s.last_port = 0;
        } else {
            s.address = None;
            s.bound = Some(self.ports().bind(Binding {
                locked: address.port() != 0,
                old_peer: s.old_peer,
                ..self.binding(address, &options)
            })?);
        }
        s.port_locked = address.port() != 0;
        s.address_locked = !address.ip().is_unspecified();
        s.device_source = match address.ip() {
            IpAddr::V4(ip) if self.family == Family::V4 => self.network.broadcast4(ip, self.now()),
            _ => false,
        };
        s.absent = absent.get();
        drop(s);
        if only {
            self.options().v6_only = true;
        }
        Ok(0)
    }
    /// `listen(backlog)`, as Linux's `inet_listen`: `EOPNOTSUPP` for UDP,
    /// `EINVAL` for a socket that has ever connected ([`Role`]); an unbound socket takes an
    /// ephemeral port on every address. A listener only takes the new
    /// backlog.
    fn listen(&self, backlog: u64) -> Result<u64, Errno> {
        if self.datagram {
            return Err(EOPNOTSUPP);
        }
        // Linux takes the int as unsigned, so a negative one is the most.
        let backlog = (backlog as u32).min(SOMAXCONN) as usize;
        let options = *self.options();
        // Tries due before this listener began meet what was there.
        self.settle();
        let mut s = self.lock();
        if s.stream.is_some() || s.role == Role::Connector {
            return Err(Errno::EINVAL);
        }
        // A dropped handshake still waits for its next try.
        if let Some(listen) = s.listen.as_mut() {
            listen.room.backlog.store(backlog, Ordering::SeqCst);
            return Ok(0);
        }
        {
            let mut ports = self.ports();
            if s.bound.is_none() {
                let ip = s.address.take().unwrap_or(self.unspecified());
                s.bound = Some(ports.bind(self.binding(SocketAddr::new(ip, 0), &options))?);
            }
            ports.listen(&self.this, options.reuse_address, options.reuse_port)?;
        }
        let listen = Listen::new(backlog);
        listen
            .room
            .defer
            .store(options.defer_accept, Ordering::SeqCst);
        s.listen = Some(listen);
        s.role = Role::Listener;
        Ok(0)
    }
    /// Takes back the first connection waiting, for a test to give again.
    #[cfg(test)]
    pub(crate) fn hold_back(&self) -> Box<dyn FnOnce() + Send> {
        let child = self.lock().listen.as_mut().unwrap().ready.pop_front();
        let listener = self.this.upgrade().unwrap();
        Box::new(move || {
            let mut s = listener.lock();
            s.listen.as_mut().unwrap().ready.extend(child);
            drop(s);
            listener.hub.changed();
        })
    }
    /// The first connection waiting on this listener, as Linux's
    /// `inet_csk_accept`: `EINVAL` unless listening (`EOPNOTSUPP` for UDP),
    /// `EAGAIN` when none waits and the socket is nonblocking or `nowait`
    /// (as `connect`), or once `SO_RCVTIMEO` has passed. With the
    /// connection, whether more still wait (`arg->is_empty`).
    fn accept(&self, c: &mut Context<'_>, nowait: bool) -> Result<(Arc<InetSocket>, bool), Errno> {
        if self.datagram {
            return Err(EOPNOTSUPP);
        }
        let wait = crate::sockets::wait_for(c, self.timeout(true))?;
        let mut slept = crate::waits::Slept::default()
            .looks_again(true)
            .timed(!wait.forever());
        loop {
            let ticket = c.files.readiness.token.value();
            self.settle();
            let child = {
                let mut s = self.lock();
                let Some(listen) = s.listen.as_mut() else {
                    return Err(Errno::EINVAL);
                };
                listen.settle();
                let child = listen.ready.pop_front();
                if child.is_some() {
                    listen.room.waiting.fetch_sub(1, Ordering::SeqCst);
                }
                child.map(|child| (child, !listen.ready.is_empty()))
            };
            if let Some(accepted) = child {
                return Ok(accepted);
            }
            slept.nothing(c)?;
            if nowait || self.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            let Some(deadline) = wait.deadline(c)? else {
                return Err(Errno::EAGAIN);
            };
            slept.wait(c, ticket, deadline)?;
        }
    }
    /// Sends again the dropped handshakes whose time has come, in the
    /// order of their tries: each reaches the listener at its address then,
    /// is dropped again while its queue is full, and is refused where none
    /// listens; after the last try the client gives up with `ETIMEDOUT`.
    /// Run at their times ([`Due`]), with no socket's state locked.
    fn retry_syns(&self) {
        let Some(now) = self.now() else { return };
        let failing: Vec<Fail> = self
            .network
            .fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extract_if(.., |fail| fail.due() <= now || fail.waiting().is_none())
            .collect();
        for mut fail in failing {
            // A client that closed while its tries were out of the list is
            // forgotten as its drop forgets them: Linux stops a closed
            // socket's timers (`tcp_close`), which then count nothing.
            let Some(client) = fail.client.upgrade() else {
                continue;
            };
            let Some(stream) = fail.waiting() else {
                continue;
            };
            // Its SYNs sent again before it fails, each of which may find
            // an answer by its route then. What comes after the one that
            // goes next is that one's to count.
            let mut answered = false;
            let passes = |fail: &mut Fail, until: u64| {
                while fail.next_timeout().is_some_and(|at| at <= until) {
                    fail.timeouts += 1;
                    self.network.mib.tcp_ext(TcpExt::Timeouts, 1);
                }
            };
            // Whether its neighbour resolved before it fails, and the thread
            // that found it has yet to tell ([`Network::send_waiting`]): its
            // SYN went then, before any later timeout.
            let resolved = |fail: &mut Fail| {
                let hop = fail.hop.filter(|_| fail.asks.is_none());
                let at = hop.and_then(|(index, hop)| {
                    let addresses = self.network.addresses();
                    addresses.neigh_resolved(index, hop, fail.at)
                });
                if let Some(at) = at {
                    fail.asks = Some(Asks { at, again: false });
                }
                at.is_some()
            };
            loop {
                resolved(&mut fail);
                loop {
                    let until = fail.asks.as_ref().map_or(now, |asks| asks.at.min(now));
                    let timeout = fail.next_timeout().filter(|&at| at <= until);
                    let try_at = fail.next_try().filter(|&at| at <= now);
                    // A try comes with the timeout of its time.
                    if timeout.is_some_and(|at| try_at.is_none_or(|t| at <= t)) {
                        fail.timeouts += 1;
                        self.network.mib.tcp_ext(TcpExt::Timeouts, 1);
                    }
                    if try_at.is_none() {
                        if timeout.is_none() {
                            break;
                        }
                        continue;
                    }
                    fail.tries += 1;
                    let sent = match client.repath(&mut fail, &stream) {
                        Tried::Answered => {
                            answered = true;
                            true
                        }
                        Tried::Lost | Tried::Unheard => true,
                        Tried::Unsent => false,
                    };
                    self.network.mib.syn_sent_again(sent);
                    if answered {
                        break;
                    }
                    if let Some((index, frame)) = fail.sends.filter(|_| sent) {
                        self.network.send_out(index, &[frame]);
                    }
                }
                while !answered {
                    if let Some(asks) = fail.asks.take_if(|asks| asks.at <= now) {
                        passes(&mut fail, asks.at);
                        answered = client.asks_again(&mut fail, &stream, &asks);
                        continue;
                    }
                    if fail.at > now {
                        break;
                    }
                    if resolved(&mut fail) {
                        continue;
                    }
                    if fail.error != EHOSTUNREACH {
                        break;
                    }
                    let gives_up = fail.at;
                    passes(&mut fail, gives_up);
                    let v6 = plain(fail.from).is_ipv6();
                    // For the one SYN that waited. It comes back by the loopback.
                    let mib = &self.network.mib;
                    mib.icmp_out(v6, dest_unreach(v6), 1);
                    if self.network.is_up() {
                        mib.icmp_in(v6, dest_unreach(v6), 1);
                        if client.hears_unreachable(fail.from) {
                            break;
                        }
                    }
                    fail.goes_on();
                }
                // Those due since the one that waited went are still to go.
                if answered || fail.next_try().is_none_or(|at| at > now) {
                    break;
                }
            }
            if answered {
                continue;
            }
            if fail.at <= now {
                if fail.error == ETIMEDOUT {
                    self.network.mib.tcp_ext(TcpExt::Timeouts, 1);
                }
                self.gives_up(&stream, fail.error);
                continue;
            }
            self.network.keep_failing(&client, fail);
        }
        let due = |syn: &Syn| syn.next() <= now;
        let mut syns: Vec<Syn> = {
            let mut syns = self
                .network
                .syns
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Those whose client has gone or stopped connecting are forgotten.
            syns.retain(|syn| syn.waiting().is_some());
            syns.extract_if(.., |syn| due(syn)).collect()
        };
        while !syns.is_empty() {
            let next = syns
                .iter()
                .enumerate()
                .filter(|(_, syn)| due(syn))
                .min_by_key(|(_, syn)| syn.next())
                .map(|(i, _)| i);
            let Some(i) = next else { break };
            let syn = &mut syns[i];
            let Some(stream) = syn.waiting() else {
                syns.swap_remove(i);
                continue;
            };
            if syn.tries >= syn.most.count() {
                self.network.mib.tcp_ext(TcpExt::Timeouts, 1);
                self.gives_up(&stream, ETIMEDOUT);
                syns.swap_remove(i);
                continue;
            }
            syn.tries += 1;
            self.network.mib.tcp_ext(TcpExt::Timeouts, 1);
            self.network.mib.syn_sent_again(true);
            // Its namespace gone, the veth end it went through has gone
            // too: nothing answers again.
            let Some(there) = syn.there.upgrade() else {
                self.gives_up(&stream, ETIMEDOUT);
                syns.swap_remove(i);
                continue;
            };
            let ends = (syn.from, syn.to, syn.veth);
            let client = syn.client.upgrade();
            match self.knock(
                client.as_deref(),
                &there,
                &stream,
                (&syn.link, &syn.notify),
                ends,
                syn.dif,
            ) {
                Knock::Full => {}
                Knock::Taken => {
                    syns.swap_remove(i);
                }
                Knock::Refused => {
                    there.mib.refuses(&self.network.mib);
                    stream.fail(ECONNREFUSED);
                    syns.swap_remove(i);
                }
            }
        }
        if !syns.is_empty() {
            let clients: Vec<_> = syns
                .iter()
                .filter_map(|syn| Some((syn.client.upgrade()?, syn.next())))
                .collect();
            let mut kept = self
                .network
                .syns
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            kept.extend(syns);
            for (client, at) in &clients {
                client.try_at(*at);
            }
            drop(kept);
        }
    }
    /// Whether this connecting socket from `from` takes an ICMP error that
    /// its SYN brought back, as ICMP's host unreachable or ICMPv6's no
    /// route: that goes to its address through the loopback with the
    /// default TTL or hop limit, which must not be less than it takes
    /// (`tcp_v6_err`, and `tcp_v4_err` as in Linux master since
    /// 9fdd3fac63fb).
    fn hears_unreachable(&self, from: IpAddr) -> bool {
        let options = *self.options();
        let own = plain(from);
        let least = if own.is_ipv4() {
            options.min_ttl
        } else {
            options.min_hopcount
        };
        self.default_ttl(&options, own, SocketAddr::new(own, 0)) >= least
    }
    /// Whether this connecting socket of `options` takes the reset that
    /// answers its SYN from `from` to `to`, sent in the namespace `there` as
    /// `answer` goes: with the default TTL or hop limit, which must not be
    /// less than it takes (`tcp_v4_rcv`, `tcp_v6_rcv`).
    fn hears_reset(
        &self,
        there: &Network,
        answer: &Back,
        (from, to): (SocketAddr, SocketAddr),
        options: &Options,
    ) -> bool {
        let (from, to) = (
            SocketAddr::new(plain(from.ip()), from.port()),
            plain(to.ip()),
        );
        let (v6, least) = if to.is_ipv4() {
            (false, options.min_ttl)
        } else {
            (true, options.min_hopcount)
        };
        let keys = crate::multipath::Flow::default();
        let metric = there.hop_metric(from, Some(to), (answer.oif, false), keys, self.now());
        there.stack_ttl(v6, answer.index, metric) >= least
    }
    /// Its connection's next try, or failure, is at `at`. Called with the
    /// lock held of where that is kept.
    fn try_at(&self, at: u64) {
        let this = Weak::clone(&self.this) as Weak<dyn Due>;
        let id = core::ptr::from_ref(self).addr();
        self.hub.deadlines.set(id, (NEVER, at), &this);
    }
    /// A handshake from `stream` at `from` to `to` on the loopback, or out
    /// through a veth end to the namespace `there`: the listener there
    /// takes it into its queue when it has room.
    fn knock(
        &self,
        client: Option<&InetSocket>,
        there: &Network,
        stream: &Arc<Stream>,
        link: (&OnceLock<Arc<Link>>, &crate::loopback::Notify),
        (from, to, veth): (SocketAddr, SocketAddr, Option<i32>),
        dif: u32,
    ) -> Knock {
        let Some(listener) = there.ports(false).listener(from, to, dif) else {
            return Knock::Refused;
        };
        // The SYN sent again is the client's, with a new flow hash, as
        // `tcp_write_timeout` takes one for each retransmission
        // (`sk_rethink_txhash`).
        let mut theirs = *listener.options();
        let ttls = client.map(|client| {
            let options = *client.options();
            (
                options,
                Self::shake_ttls(client, &listener, (from, to), (&options, &theirs)),
            )
        });
        let kept = client
            .zip(ttls)
            .is_none_or(|(client, (options, (ttl, _, least)))| {
                let sent = {
                    let mut s = client.lock();
                    s.txhash = u32::from_le_bytes(client.random()).max(1);
                    let filtered = s.filtering.filter.is_some();
                    (
                        s.txhash,
                        client.names(&mut s, &listener, filtered),
                        s.buffer,
                    )
                };
                ttl >= least[1]
                    && client.syn_kept(&listener, there, (from, to, veth), &options, sent)
            });
        // The client's filter may drop the answer, which then comes again
        // with its next try.
        let (answered, names) =
            client
                .zip(ttls)
                .map_or((true, None), |(client, (_, (_, ttl, least)))| {
                    let s = client.lock();
                    let answered =
                        ttl >= least[0] && client.answer_kept(&s, (from, to), (&theirs, ttl));
                    (answered, s.names)
                });
        let mut state = listener.lock();
        let locked = state.port_locked;
        let filtering = state.filtering.clone();
        let Some(listen) = state.listen.as_mut() else {
            return Knock::Refused;
        };
        let taken = kept && listen.has_room();
        if taken {
            theirs.defer_accept = listen.defers(theirs.defer_accept, &there.mib);
        }
        there.mib.shakes(&self.network.mib, taken);
        if kept && !taken {
            there.mib.listen_overflow();
        }
        // The filter drops it as a full queue does, and either counts in
        // the listener's `sk_drops`.
        if !taken {
            listen.room.dropped();
            return Knock::Full;
        }
        if !answered {
            return Knock::Full;
        }
        let (link, notify) = link;
        let (child, open) = listener.child(
            &listen.room,
            (theirs, locked, filtering),
            stream,
            (
                link,
                notify,
                client.zip(ttls).map(|(client, (options, _))| {
                    let sender = client.sender(&options, Some((from.ip(), to)));
                    let mtus = client.shake_mtus((from, to), veth);
                    (&*client.network, sender, (client.lock().buffer, mtus))
                }),
            ),
            (
                from,
                to,
                dif,
                names,
                client.map_or_else(Default::default, |client| {
                    client.network.ways(there, veth, dif, from)
                }),
            ),
        );
        if let Some(client) = client {
            let hash = client.lock().txhash;
            let own = *client.options();
            let bound = (own.device, own.route_scope(false));
            Self::watch_crossing((client, hash, bound), &child, link, (from, to, veth, dif));
        }
        if open {
            listen.push(child);
        } else {
            listen.requests.push(child);
        }
        drop(state);
        if let Some(client) = client {
            client.opened();
        }
        if open {
            listener.arrived();
        }
        Knock::Taken
    }
    /// A connection came to this listener: `POLL_IN` and a wake, as
    /// Linux's `sk_data_ready` of a listener.
    fn arrived(&self) {
        self.signals.waking(Reason::In);
        self.hub.changed();
    }
    /// The accepted side of a connection from `stream` at `from` to this
    /// listener at `to`, which came in on the device `dif`, joined to it
    /// through `link`. It takes this socket's options and whether the guest
    /// bound its port (`locked`), as Linux's `sk_clone_lock` copies them
    /// with `sk_userlocks`, and holds the listener's port on `to`. From a
    /// link-local address, `dif` is its device where the listener has none
    /// (`tcp_v6_init_req`); an IPv6 one's `IPV6_MULTICAST_IF` is `dif`, not
    /// the listener's (`tcp_v6_syn_recv_sock`, `tcp_v6_mapped_child_init`).
    /// Each side keeps what it ends with in its own network's metrics, and
    /// counts in that network, the client's being `client`, with what its
    /// segments go with.
    fn child(
        &self,
        room: &Arc<Room>,
        (mut options, locked, filtering): (Options, bool, crate::sockets::FilterSlot),
        stream: &Arc<Stream>,
        (link, notify, client): (
            &OnceLock<Arc<Link>>,
            &crate::loopback::Notify,
            Option<Client<'_>>,
        ),
        (from, to, dif, names, ways): (
            SocketAddr,
            SocketAddr,
            u32,
            Option<crate::loopback::Names>,
            [Option<crate::loopback::Way>; 2],
        ),
    ) -> (Arc<InetSocket>, bool) {
        // `tcp_v4_syn_recv_sock`: the hops the handshake's last segment had.
        if plain(from.ip()).is_ipv4() {
            options.multicast4 = (dif, Ipv4Addr::UNSPECIFIED);
            options.multicast_ttl = arrival::HOPS;
        }
        if self.family == Family::V6 {
            // The hops of the handshake's last segment.
            options.multicast_hops = arrival::HOPS;
            options.multicast_device = dif;
            if options.device == 0
                && matches!(from.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
            {
                options.device = dif;
            }
        }
        let child = InetSocket::new(self.family, false, &self.network, &self.host, &self.hub, 0);
        let deferred = std::mem::take(&mut options.defer_accept) != 0;
        options.kept.accepted();
        *child.options() = options;
        // `sk_clone_lock` copies the listener's `sk_uid` and mark.
        child.signals.own_lowat.store(
            self.signals.own_lowat.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        child
            .peek_offset
            .store(self.peek_offset.load(Ordering::SeqCst), Ordering::SeqCst);
        child
            .uid
            .store(self.uid.load(Ordering::SeqCst), Ordering::SeqCst);
        child.embryo.store(true, Ordering::SeqCst);
        let own = Stream::new(from);
        let back = SocketAddr::new(plain(from.ip()), from.port());
        let mtu = self
            .network
            .out_mtu(dif.cast_signed(), plain(to.ip()), back, self.now());
        // A client gone since has none that matters.
        let (buffer, mtus) = client.map_or(((0, false), [mtu; 2]), |(_, _, shake)| shake);
        let buffers = [buffer, options.receive_space()];
        let (client, sender) = client.map(|(client, sender, _)| (client, sender)).unzip();
        own.set_waker(stream_waker(&child.signals, &child.hub, &own));
        own.set_clock(realtime(&child.host));
        child.hub.limit(&own);
        size_buffers(&own, &options);
        let v4 = plain(to.ip()).is_ipv4();
        let offers =
            [0, 1].map(|side| arrival::syn_window(buffers[side], mtus[side], v4, side == 1));
        for (stream, offer) in [stream, &own].into_iter().zip(offers) {
            stream.set_window_scale(offer.2);
        }
        own.set_shrink(Arc::clone(&self.network.addresses().shrink_window));
        let joined = Link::join(
            stream,
            &own,
            (from, to),
            (&self.host, &self.hub.deadlines),
            [Arc::clone(notify), child.urgent_notify()],
            // No longer than either end's MTU lets one be: a side's own, and
            // the MSS the other offers it.
            (mtu.min(mtus[0]), names),
            (
                ways,
                [
                    client.map(|client| Arc::clone(&client.mib)),
                    Some(Arc::clone(&self.network.mib)),
                ],
            ),
        );
        joined.set_offers(offers);
        let _ = link.set(Arc::clone(&joined));
        if let Some(client) = client {
            joined.remember(0, &client.tcp_metrics, (from.ip(), to.ip()));
        }
        joined.remember(1, &self.network.tcp_metrics, (to.ip(), from.ip()));
        if options.user_timeout > 0 {
            joined.set_user_timeout(1, options.user_timeout as u32);
        }
        // Known before the handshake's last acknowledgement comes.
        if let Some(sender) = sender {
            joined.set_sender(0, sender);
        }
        joined.set_sender(1, child.sender(&options, Some((to.ip(), from))));
        let own_link = Arc::new(OnceLock::new());
        let _ = own_link.set(Arc::clone(&joined));
        self.ports().hold(Binding {
            locked,
            link: Some((Arc::clone(&own_link), 1)),
            ..child.binding(to, &options)
        });
        let mut s = child.lock();
        s.stream = Some(own);
        s.connection = Connection::Connected;
        s.role = Role::Connector;
        *child
            .signals
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((Arc::clone(&own_link), 1));
        s.link = Some((own_link, 1));
        s.bound = Some(to);
        s.port_locked = locked;
        s.counts = Counts::new(child.now());
        // `sk_clone_lock` copies the listener's filter, which it charges
        // again (`sk_filter_charge`), and its lock (`SOCK_FILTER_LOCKED`).
        s.filtering = crate::sockets::FilterSlot {
            filter: filtering.filter.map(|f| child.own_filter(f)),
            locked: filtering.locked,
        };
        // The listener's filter sees the handshake's last acknowledgement,
        // which a listener that waits for data drops.
        let filtered = s.filtering.filter.is_some();
        if filtered {
            child.tapped(&options, &s, Some(self));
        }
        drop(s);
        let open = !filtered && !deferred || {
            let (room, defer) = (Arc::clone(room), Arc::clone(&room.defer));
            joined.handshake(self.request_notify(), Arc::new(move || room.take()), defer)
        };
        if open {
            self.network.mib.tcp(Tcp::PassiveOpens, 1);
        }
        (child, open)
    }
    /// What tells this listener that a request of its has opened.
    fn request_notify(&self) -> crate::loopback::Notify {
        let this = Weak::clone(&self.this);
        Arc::new(move || {
            if let Some(listener) = this.upgrade() {
                listener.arrived();
            }
        })
    }
    /// Whether this accepted socket's connection is a request yet, and
    /// opened its place among them ([`Link::requested`]).
    fn requested(&self) -> (bool, Option<u64>) {
        Self::joined(&self.lock()).map_or((false, None), |(link, _)| link.requested())
    }
    /// Its listener closed with it a request.
    fn forget(&self) {
        if let Some((link, _)) = Self::joined(&self.lock()) {
            link.forget();
        }
    }
    /// Has the segments that come to this connected socket, whose state is
    /// `s`, pass its filter from now on (`tcp_filter`); for a request, as
    /// its `listener`'s until it opens.
    fn tapped(&self, options: &Options, s: &State, listener: Option<&InetSocket>) {
        let Some((link, side)) = Self::joined(s) else {
            return;
        };
        let (Some(filter), Some(stream), Some(bound)) =
            (s.filtering.filter.clone(), s.stream.as_ref(), s.bound)
        else {
            link.set_tap(
                side,
                None::<
                    fn(
                        Weak<Stream>,
                        Weak<Link>,
                        crate::loopback::Names,
                    ) -> Arc<dyn crate::loopback::segments::Tap>,
                >,
            );
            return;
        };
        let (peer, own) = (stream.peer(), bound);
        let (peer, own) = (
            SocketAddr::new(plain(peer.ip()), peer.port()),
            SocketAddr::new(plain(own.ip()), own.port()),
        );
        let way = self.network.way(own.ip(), peer, self.now());
        let ids = (
            self.uid.load(Ordering::SeqCst),
            self.gid.load(Ordering::SeqCst),
        );
        let hash = u32::from_le_bytes(self.random()).max(1);
        let mut sent = arrival::Sent::new(
            peer,
            own,
            options.type_of_service as u8,
            None,
            hash,
            options.marks(),
            ids,
        );
        let theirs = link.sender(1 - side);
        sent.labelled = self.network.labelled_from(way, theirs.auto_label);
        sent.tclass = theirs.tclass;
        let offer = link.offer(1 - side);
        let id = std::sync::atomic::AtomicU16::new(u16::from_le_bytes(self.random()));
        let host = Arc::clone(&self.host);
        let network = Arc::downgrade(&self.network);
        let listener = listener.map(|l| crate::bpf_prog::FilterSocket::Inet(Weak::clone(&l.this)));
        link.set_tap(
            side,
            Some(move |stream, link, names| {
                Arc::new(arrival::Listening {
                    filter,
                    listener,
                    sent,
                    network,
                    way,
                    from: 1 - side,
                    stream,
                    link,
                    wscale: offer.2,
                    syn: offer,
                    names,
                    id,
                    host,
                }) as Arc<dyn crate::loopback::segments::Tap>
            }),
        );
    }
    /// Its connection has opened, or its filter changed, which a listener's
    /// requests have too.
    fn opened(&self) {
        let options = *self.options();
        let s = self.lock();
        if let Some(listen) = &s.listen {
            for child in &listen.requests {
                let options = *child.options();
                let mut of = child.lock();
                if Self::joined(&of).is_some_and(|(link, _)| link.requested().0) {
                    of.filtering.filter = s.filtering.filter.clone().map(|f| child.own_filter(f));
                    child.tapped(&options, &of, Some(self));
                }
            }
        }
        self.joins(&options, &s);
        self.tapped(&options, &s, None);
    }
    /// A filter of its listener's, as its own.
    fn own_filter(&self, filter: crate::sockets::Filter) -> crate::sockets::Filter {
        crate::sockets::Filter {
            socket: crate::bpf_prog::FilterSocket::Inet(Weak::clone(&self.this)),
            ..filter
        }
    }
    /// The TTL, or hop limit, of the SYN `client` of `options` sends from
    /// `from` to `listener` at `to`, of options `theirs`, and of its answer;
    /// and the least each side takes, the client's first (`IP_MINTTL`,
    /// `IPV6_MINHOPCOUNT`): each drops what comes with less, before its
    /// filter looks (`tcp_v4_rcv`, `tcp_v6_rcv`).
    fn shake_ttls(
        client: &InetSocket,
        listener: &InetSocket,
        (from, to): (SocketAddr, SocketAddr),
        (options, theirs): (&Options, &Options),
    ) -> (u8, u8, [u8; 2]) {
        let (from, to) = (
            SocketAddr::new(plain(from.ip()), from.port()),
            SocketAddr::new(plain(to.ip()), to.port()),
        );
        let least = |options: &Options| {
            if to.is_ipv4() {
                options.min_ttl
            } else {
                options.min_hopcount
            }
        };
        (
            client.segment_ttl(options, from.ip(), to),
            listener.segment_ttl(theirs, to.ip(), from),
            [least(options), least(theirs)],
        )
    }
    /// The MTUs that the SYN of this socket's connection from `from` to
    /// `to`, out through the veth end `veth` or on the loopback, and the
    /// SYN-ACK to it go with: those of the packets [`Self::syn_kept`] and
    /// [`Self::answer_kept`] show, which what the connection keeps of its
    /// handshake is worked out from too.
    fn shake_mtus(&self, (from, to): (SocketAddr, SocketAddr), veth: Option<i32>) -> [usize; 2] {
        let to = SocketAddr::new(plain(to.ip()), to.port());
        let out = veth.unwrap_or(crate::netdev::LOOPBACK_INDEX);
        let syn = self.network.out_mtu(out, plain(from.ip()), to, self.now());
        let answer = self.network.way(plain(from.ip()), to, self.now()).mtu();
        [syn, answer]
    }
    /// Whether this connecting socket's filter keeps the SYN-ACK that comes
    /// from `to` to it at `from`, from a listener of options `theirs`, with
    /// the TTL `ttl`; `s` is its state.
    fn answer_kept(
        &self,
        s: &State,
        (from, to): (SocketAddr, SocketAddr),
        (theirs, ttl): (&Options, u8),
    ) -> bool {
        let (Some(filter), Some(names)) = (&s.filtering.filter, s.names) else {
            return true;
        };
        let (from, to) = (
            SocketAddr::new(plain(from.ip()), from.port()),
            SocketAddr::new(plain(to.ip()), to.port()),
        );
        let way = self.network.way(from.ip(), to, self.now());
        let hash = u32::from_le_bytes(self.random()).max(1);
        // The listener answers in the softirq that the SYN raised, which
        // the connecting task runs as it sends (`__local_bh_enable_ip`).
        let ids = crate::proc::caller_ids().unwrap_or((
            self.uid.load(Ordering::SeqCst),
            self.gid.load(Ordering::SeqCst),
        ));
        // The listener's `IP_TOS`, traffic class and `SO_PRIORITY`
        // (`tcp_v4_send_synack`, `tcp_v6_send_synack`).
        let mut sent = arrival::Sent::new(
            to,
            from,
            theirs.type_of_service as u8,
            None,
            hash,
            theirs.marks(),
            ids,
        );
        sent.discover = DO;
        sent.labelled = self.network.labelled_from(way, theirs.auto_label);
        sent.ttl = ttl;
        sent.tclass = theirs.traffic_class;
        let window = arrival::syn_window(theirs.receive_space(), way.mtu(), from.is_ipv4(), true);
        let now = self.now().unwrap_or(0) / 1000;
        let shake = arrival::Shake::answer(&names, now, now);
        sent.syn_kept(filter, way, window, shake, &self.host)
    }
    /// Watches the connection `link` from `client` (with its flow hash, and
    /// the device it is bound to and its routes' scope) at `from` to
    /// `child` at `to`, if it goes out through the veth end `veth` and
    /// comes in on `dif` there ([`crossing::watch`]).
    fn watch_crossing(
        (client, hash, (bound, scope)): (&InetSocket, u32, (u32, u8)),
        child: &InetSocket,
        link: &OnceLock<Arc<Link>>,
        (from, to, veth, dif): (SocketAddr, SocketAddr, Option<i32>, u32),
    ) {
        let Some(joined) = link.get() else {
            return;
        };
        let Some(out) = veth else {
            // On the loopback each side keeps the loopback's route.
            joined.look_routes([Some(LO_HOP); 2], true);
            return;
        };
        let theirs = *child.options();
        crossing::watch(
            joined,
            [
                crossing::End {
                    network: Arc::downgrade(&client.network),
                    own: from,
                    peer: to,
                    bound,
                    out,
                    hash,
                    scope,
                },
                crossing::End {
                    network: Arc::downgrade(&child.network),
                    own: to,
                    peer: from,
                    bound: theirs.device,
                    out: dif.cast_signed(),
                    hash: 0,
                    scope: theirs.route_scope(false),
                },
            ],
        );
    }
    /// Tells its connection, if its state `s` has one, of its `options`;
    /// and a listener's requests the least TTL or hop limit it takes, which
    /// is theirs.
    fn joins(&self, options: &Options, s: &State) {
        for child in s.listen.iter().flat_map(|listen| &listen.requests) {
            let mut theirs = child.options();
            let of = child.lock();
            if Self::joined(&of).is_some_and(|(link, _)| link.requested().0) {
                theirs.min_ttl = options.min_ttl;
                theirs.min_hopcount = options.min_hopcount;
                child.joins(&theirs, &of);
            }
        }
        if let Some((link, side)) = Self::joined(s) {
            link.set_user_timeout(side, options.user_timeout as u32);
            link.set_sender(side, self.sender(options, Self::ends(s)));
        }
    }
    /// What its segments go with, from `own` to `peer` where it knows
    /// them.
    fn sender(
        &self,
        options: &Options,
        ends: Option<(IpAddr, SocketAddr)>,
    ) -> crate::loopback::Sender {
        let hops = arrival::HOPS;
        let (ttl, answer_ttl, least) = ends.map_or((hops, hops, 0), |(own, peer)| {
            let peer = SocketAddr::new(plain(peer.ip()), peer.port());
            let least = if peer.is_ipv4() {
                options.min_ttl
            } else {
                options.min_hopcount
            };
            (
                self.segment_ttl(options, plain(own), peer),
                self.default_ttl(options, plain(own), peer),
                least,
            )
        });
        crate::loopback::Sender {
            priority: options.priority as u32,
            mark: options.mark as u32,
            tos: options.type_of_service as u8,
            tclass: options.traffic_class,
            ids: (
                self.uid.load(Ordering::SeqCst),
                self.gid.load(Ordering::SeqCst),
            ),
            auto_label: options.auto_label,
            discover: options.mtu_discover,
            ttl,
            answer_ttl,
            least,
        }
    }
    /// The TTL, or hop limit, of the segments this socket of `options`
    /// sends from `own` to `peer` (`ip_queue_xmit`, `ip6_xmit`), as
    /// [`Self::unicast_ttl`] has it of the route there.
    fn segment_ttl(&self, options: &Options, own: IpAddr, peer: SocketAddr) -> u8 {
        let now = self.now();
        let (out, metric) = match self.network.way(own, peer, now) {
            arrival::Way::Loopback | arrival::Way::Looped { .. } => {
                (crate::netdev::LOOPBACK_INDEX, 0)
            }
            arrival::Way::Veth { .. } => {
                let out = self.network.arrival_device(SocketAddr::new(own, 0), now);
                let metric = self.network.hop_metric(
                    peer,
                    Some(own),
                    (options.device, false),
                    crate::multipath::Flow::default(),
                    now,
                );
                (out.cast_signed(), metric)
            }
        };
        self.unicast_ttl(options, peer.is_ipv6(), out, metric)
    }
    /// [`Self::segment_ttl`] of what no socket sends.
    fn default_ttl(&self, options: &Options, own: IpAddr, peer: SocketAddr) -> u8 {
        let none = Options {
            unicast_ttl: -1,
            unicast_hops: -1,
            ..*options
        };
        self.segment_ttl(&none, own, peer)
    }
    /// The MTU of the route it keeps (`IP_MTU`, `IPV6_MTU`), which is the
    /// route's metric or else its device's now: `ENOTCONN` for none. To the
    /// host's network it is not known here (`ENOPROTOOPT`).
    fn kept_mtu(&self) -> Result<u32, Errno> {
        let options = *self.options();
        let s = self.lock();
        let (own, peer) = if self.datagram {
            (s.bound.map(|bound| bound.ip()), s.peer)
        } else {
            let ends = Self::ends(&s);
            (ends.map(|(own, _)| own), ends.map(|(_, peer)| peer))
        };
        let peer = peer.ok_or(ENOTCONN)?;
        let peer = SocketAddr::new(plain(peer.ip()), peer.port());
        let joined = Self::joined(&s);
        let kept = match (s.kept4, s.kept6) {
            (Some(kept), _) => Some(kept),
            (None, Some(kept)) => {
                let index = match kept.dest {
                    Dest::Veth(index, _) => index,
                    _ => crate::netdev::LOOPBACK_INDEX,
                };
                Some(hop(index, self.network.addresses().metrics6(&kept.route)))
            }
            (None, None) => joined
                .as_ref()
                .and_then(|(link, side)| link.kept_route(*side)),
        };
        drop(s);
        let kept = match kept {
            Some(kept) => kept,
            None if joined.is_some() => return Err(ENOTCONN),
            // A connection to a guest's network before its answer, or what
            // the host carries.
            None => {
                let proto = if self.datagram { FLOW_UDP } else { FLOW_TCP };
                let keys = crate::multipath::Flow::socket(proto, 0, peer.port());
                let through = (options.device, options.device != 0);
                let now = self.now();
                match self.network.route(peer, own, through, keys, now) {
                    Ok(Dest::Away) => return Err(ENOPROTOOPT),
                    Ok(Dest::Veth(index, _)) if !self.datagram => hop(
                        index,
                        self.network.hop_metrics(peer, own, through, keys, now),
                    ),
                    Ok(Dest::Here(_)) if !self.datagram => LO_HOP,
                    _ => return Err(ENOTCONN),
                }
            }
        };
        // What is kept of a local route has no metrics: they are looked for
        // as they are asked for.
        let lo = kept.device == crate::netdev::LOOPBACK_INDEX;
        let mtu = if lo && kept.mtu == 0 {
            let through = (options.device, options.device != 0);
            let keys = crate::multipath::Flow::default();
            self.network
                .hop_metrics(peer, own, through, keys, self.now())[MTU_METRIC]
        } else {
            kept.mtu
        };
        let kept = Hop { mtu, ..kept };
        Ok(self.network.hop_mtu(kept, peer.is_ipv6()))
    }
    /// Its own address and its peer's, where its state `s` has both.
    fn ends(s: &State) -> Option<(IpAddr, SocketAddr)> {
        Some((s.bound?.ip(), s.stream.as_ref()?.peer()))
    }
    /// Whether the listener's filter keeps the SYN of a connection from
    /// this socket at `from` to it at `to`, in the namespace `there`, out
    /// through the veth end `veth` or on the loopback, with this socket's
    /// `options` and flow hash `hash` (`tcp_filter` in `tcp_v4_rcv` and
    /// `tcp_v6_rcv`); one with no filter keeps it. It runs as this socket's
    /// owner, as the softirq that sends it runs in its context.
    fn syn_kept(
        &self,
        listener: &InetSocket,
        there: &Network,
        (from, to, veth): (SocketAddr, SocketAddr, Option<i32>),
        options: &Options,
        (hash, names, buffer): (u32, Option<crate::loopback::Names>, (i32, bool)),
    ) -> bool {
        let (Some(filter), Some(names)) = (listener.lock().filtering.filter.clone(), names) else {
            return true;
        };
        let way = match veth {
            None => arrival::Way::Loopback,
            Some(index) => {
                let (src, _) = self.network.veth_link(index);
                let peer = self.network.peer_index(index);
                let to = SocketAddr::new(plain(to.ip()), to.port());
                let mtu = self
                    .network
                    .out_mtu(index, plain(from.ip()), to, self.now());
                arrival::Way::Veth {
                    index: peer,
                    src,
                    dst: there.veth_link(peer as i32).0,
                    mtu,
                    crosses: !core::ptr::eq(there, &*self.network),
                }
            }
        };
        let (from, to) = (
            SocketAddr::new(plain(from.ip()), from.port()),
            SocketAddr::new(plain(to.ip()), to.port()),
        );
        // The SYN comes to the listener in the softirq that the connecting
        // task runs as it sends.
        let ids = crate::proc::caller_ids().unwrap_or((
            self.uid.load(Ordering::SeqCst),
            self.gid.load(Ordering::SeqCst),
        ));
        let mut sent = arrival::Sent::new(
            from,
            to,
            options.type_of_service as u8,
            None,
            hash,
            options.marks(),
            ids,
        );
        sent.discover = options.mtu_discover;
        sent.labelled = self.network.labels(options.auto_label);
        sent.ttl = self.segment_ttl(options, from.ip(), to);
        sent.tclass = options.traffic_class;
        let window = arrival::syn_window(buffer, way.mtu(), to.is_ipv4(), false);
        let now = self.now().unwrap_or(0) / 1000;
        let shake = arrival::Shake::syn(&names, now);
        sent.syn_kept(&filter, way, window, shake, &self.host)
    }
    /// The names of the connection this socket, whose state is `s`, makes to
    /// `listener`, for the filters that look: none where there is none.
    fn names(
        &self,
        s: &mut State,
        listener: &InetSocket,
        filtered: bool,
    ) -> Option<crate::loopback::Names> {
        if s.names.is_none() && (filtered || listener.lock().filtering.filter.is_some()) {
            s.names = Some(crate::loopback::Names::new(&self.host));
        }
        s.names
    }
    /// What chooses the hop of a connection to `to` of the socket whose
    /// state is `s`: its ports and its flow hash.
    fn connecting(s: &State, to: SocketAddr, options: &Options) -> crate::multipath::Flow {
        crate::multipath::Flow {
            socket_hash: s.txhash,
            scope: options.route_scope(false),
            ..crate::multipath::Flow::socket(FLOW_TCP, s.route_sport, to.port())
        }
    }
    /// A connection to `to` on the guest's loopback, when a guest socket
    /// listens there: in its listener's queue, or, when that is full, to be
    /// tried again ([`InetSocket::retry_syns`]).
    /// `None` when none listens there.
    fn open_loopback(
        &self,
        s: &mut State,
        to: SocketAddr,
        options: &Options,
    ) -> Result<Option<Arc<Stream>>, Errno> {
        // An IPv6-only socket reaches no IPv4 address (`tcp_v6_connect`).
        if self.family == Family::V6 && options.v6_only && to.is_ipv4() {
            return Err(ENETUNREACH);
        }
        // To an anycast address, which takes it in by an anycast route,
        // TCP takes no connection and answers no reset: it asks for a
        // local route (`tcp_v6_conn_request`, `tcp_v6_send_reset`), so the
        // handshake times out. So does one from an address this namespace
        // does not have, whose answers go elsewhere.
        if self.network.anycast6(to.ip(), self.now()) || self.bound_elsewhere(s) {
            let bound = s.bound;
            let from = self.loopback_source(s, to, options)?;
            return Ok(Some(self.unanswered(
                Ends { to, from, bound },
                options,
                (options.syn_tries().over(), ETIMEDOUT),
                (None, false, None),
            )));
        }
        let dif = self.network.arrival_device(to, self.now());
        if !self.ports().listens(to, dif) {
            return Ok(None);
        }
        // Which of the sockets sharing the port takes it hangs on the port
        // the connection leaves from.
        let bound = s.bound;
        let from = self.loopback_source(s, to, options)?;
        Ok(self.join(&self.network, s, (bound, from), to, options, (None, None)))
    }
    /// A connection to `to` into a rejecting route ([`Dest::Rejected`]),
    /// from the address its route leaves from on a port bound now, as on
    /// the loopback ([`Self::loopback_source`]), `EADDRNOTAVAIL` for none:
    /// its SYN is dropped, and ICMPv6's no route comes back while
    /// `connect` holds the socket, which keeps it as its soft error
    /// (`tcp_v6_err`). The SYN sent again at the first timeout meets the
    /// same, which then ends it with `ENETUNREACH`. While the socket's
    /// `IPV6_MINHOPCOUNT`, as it is when each comes, refuses those errors,
    /// it goes on trying until the handshake times out.
    fn open_rejected(
        &self,
        s: &mut State,
        to: SocketAddr,
        options: &Options,
    ) -> Result<Arc<Stream>, Errno> {
        let bound = s.bound;
        let from = self.loopback_source(s, to, options)?;
        if from.ip().is_unspecified() {
            self.give_back(s, bound);
            return Err(EADDRNOTAVAIL);
        }
        self.network.rejected(from.ip(), frames::SYN, self.now());
        if self.hears_unreachable(from.ip()) {
            s.soft_error = Some(ENETUNREACH);
        }
        Ok(self.unanswered(
            Ends { to, from, bound },
            options,
            (options.syn_tries().over(), ETIMEDOUT),
            (None, true, None),
        ))
    }
    /// A connection to `to` out through the veth end `index`, or `lo`,
    /// from the address its route leaves from on a port bound now, as on
    /// the loopback ([`Self::loopback_source`]); `EINVAL` from a loopback
    /// address through a veth end, as Linux's `__mkroute_output` sends one
    /// out through `lo` alone. Where it comes and its answers come back,
    /// it is the listener's there, as on the loopback, or `None` when
    /// nothing listens there, which answers with a reset. Else it fails in
    /// time: unanswered, with `EHOSTUNREACH` once ARP gives up, as ICMP's
    /// host unreachable tells it over the loopback, or with `ETIMEDOUT`
    /// once the handshake's tries are over where that loopback is down;
    /// one whose answers go nowhere with `ETIMEDOUT` too, as does each
    /// through `lo`, whose SYN no answer comes back to ([`Self::reach`]).
    fn open_veth(
        &self,
        s: &mut State,
        index: i32,
        to: SocketAddr,
        options: &Options,
    ) -> Result<Option<Arc<Stream>>, Errno> {
        if self.family == Family::V6 && options.v6_only && to.is_ipv4() {
            return Err(ENETUNREACH);
        }
        let bound = s.bound;
        let from = self.loopback_source(s, to, options)?;
        // IPv6's source may be none (`EADDRNOTAVAIL`); one of a loopback
        // address goes out, and is dropped where it comes.
        if to.is_ipv6() && from.ip().is_unspecified() {
            self.give_back(s, bound);
            return Err(EADDRNOTAVAIL);
        }
        if to.is_ipv4() && plain(from.ip()).is_loopback() && index != crate::netdev::LOOPBACK_INDEX
        {
            self.give_back(s, bound);
            return Err(Errno::EINVAL);
        }
        // `ip_route_connect` looks an IPv4 route up again from the source
        // its first lookup gave, which may take another hop of a
        // multipath one.
        let keys = Self::connecting(s, to, options);
        let index = match self.network.route(
            to,
            Some(from.ip()),
            (options.device, options.device != 0),
            keys,
            self.now(),
        ) {
            Ok(Dest::Veth(index, _)) if to.is_ipv4() => index,
            _ => index,
        };
        let ends = Ends { to, from, bound };
        let flow = self.syn_flow(s, &ends, options);
        let failing = match self
            .network
            .reach(index, from.ip(), to.ip(), &flow, self.now())
        {
            Reach::Answered(there, answer) => {
                // Its SYN-ACK, or its reset, comes back.
                // `inet_csk_route_req`, `ip_send_unicast_reply`: its ports.
                let keys = crate::multipath::Flow {
                    socket_hash: answer.hash,
                    ..crate::multipath::Flow::socket(FLOW_TCP, to.port(), from.port())
                };
                there.reply(&answer, from.ip(), to.ip(), keys, self.now());
                let joined = self.join(&there, s, (bound, from), to, options, (Some(index), None));
                if joined.is_none() {
                    // The SYN, and the reset that answers it
                    // (`tcp_v4_send_reset`, of no options).
                    let ip = if plain(to.ip()).is_ipv4() { 20 } else { 40 };
                    let link = frames::ETHERNET + ip;
                    self.network.count(index, &[link + frames::SYN]);
                    there.count(
                        self.network.peer_index(index).cast_signed(),
                        &[link + frames::RESET],
                    );
                    there.mib.refuses(&self.network.mib);
                }
                return Ok(joined);
            }
            Reach::OneWay(_) | Reach::Dropped => {
                (options.syn_tries().over(), ETIMEDOUT, true, None)
            }
            Reach::Unanswered(waits) if waits.is_some() || self.network.is_up() => {
                (ARP_TIMEOUT, EHOSTUNREACH, false, waits)
            }
            Reach::Unanswered(_) => (options.syn_tries().over(), ETIMEDOUT, false, None),
        };
        // A SYN that leaves through a veth end goes out, and is lost
        // there or past its peer; one waiting for its neighbour does not.
        let sends = (failing.2 && index != crate::netdev::LOOPBACK_INDEX)
            .then(|| (index, Self::syn_frame(to)));
        if let Some((index, frame)) = sends {
            self.network.send_out(index, &[frame]);
        }
        Ok(Some(self.unanswered(
            ends,
            options,
            (failing.0, failing.1),
            (sends, true, failing.3.map(|(at, hop)| (at, (index, hop)))),
        )))
    }
    /// What the routes of a connection's SYNs, between `ends`, are looked
    /// up by.
    fn syn_flow(&self, s: &State, ends: &Ends, options: &Options) -> Flow {
        let Ends { to, from, bound } = *ends;
        Flow {
            src: if to.is_ipv4() {
                Some(from.ip())
            } else {
                bound.map(|b| b.ip())
            },
            oif: options.device,
            proto: FLOW_TCP,
            sport: s.route_sport,
            dport: to.port(),
            own_port: from.port(),
            bound: options.device,
            port: Some(to.port()),
            packet: false,
            socket_hash: s.txhash,
            answer_hash: u32::from_le_bytes(self.random()).max(1),
            label: 0,
            scope: options.route_scope(false),
        }
    }
    /// The length of the frame of a SYN to `to`.
    fn syn_frame(to: SocketAddr) -> usize {
        let ip = if plain(to.ip()).is_ipv4() { 20 } else { 40 };
        frames::ETHERNET + ip + frames::SYN
    }
    /// A connection between `ends` whose handshake nothing answers:
    /// it fails with `failing`'s error once `failing`'s seconds are over,
    /// its SYNs sent again if `repath` says so
    /// ([`Fail`]); at once without the host's clock. One that
    /// waits for a neighbour, `waits`, fails when that gives up.
    fn unanswered(
        &self,
        ends: Ends,
        options: &Options,
        failing: (u64, Errno),
        (sends, repath, waits): FirstSyn,
    ) -> Arc<Stream> {
        let stream = Stream::new(ends.to);
        stream.set_waker(stream_waker(&self.signals, &self.hub, &stream));
        stream.set_clock(realtime(&self.host));
        self.hub.limit(&stream);
        size_buffers(&stream, options);
        stream.set_shrink(Arc::clone(&self.network.addresses().shrink_window));
        match self.now() {
            Some(now) => {
                // The neighbour gives up for all that wait for it at once,
                // 3 seconds after the first of them asked for it.
                let at = waits.map_or_else(
                    || now.saturating_add(failing.0 * 1_000_000_000),
                    |(at, _)| at,
                );
                let mut fails = self
                    .network
                    .fails
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                fails.retain(|fail| fail.waiting().is_some());
                drop(fails);
                let fail = Fail {
                    stream: Arc::downgrade(&stream),
                    client: Weak::clone(&self.this),
                    from: ends.from.ip(),
                    start: now,
                    at,
                    error: failing.1,
                    tries: 0,
                    most: options.syn_tries(),
                    timeouts: 0,
                    sends,
                    ends,
                    repath,
                    hop: waits.map(|(_, hop)| hop),
                    asks: None,
                };
                self.network.keep_failing(self, fail);
            }
            // Without the host's clock no time passes: it fails at once.
            None => self.gives_up(&stream, failing.1),
        }
        stream
    }
    /// Gives back the port a connection bound for itself, keeping the
    /// binding `bound` it had before, as Linux's `tcp_done` does
    /// (`inet_put_port`).
    fn give_back(&self, s: &mut State, bound: Option<SocketAddr>) {
        match bound {
            None => self.ports().unbind(&self.this),
            Some(bound) => self.ports().rebind(&self.this, bound),
        }
        if bound.is_none()
            && let Some(given) = s.bound
        {
            s.last_port = given.port();
            s.address = s.address_locked.then_some(given.ip());
        }
        s.bound = bound;
    }
    /// A connection from `from` to `to`, at the listener there in
    /// `there`'s namespace: in its queue, or, when that is full, to be
    /// tried again ([`InetSocket::retry_syns`]). `None`, with the port
    /// given back to the binding `bound` had, when none listens there.
    /// On the `loopback`, the answer goes out through it. A SYN sent again
    /// ([`Self::repath`]) is that of the connecting stream `retrying` names,
    /// with when its first went and how many tries it has made.
    fn join(
        &self,
        there: &Arc<Network>,
        s: &mut State,
        (bound, from): (Option<SocketAddr>, SocketAddr),
        to: SocketAddr,
        options: &Options,
        (veth, retrying): (Option<i32>, Option<Retrying<'_>>),
    ) -> Option<Arc<Stream>> {
        let loopback = veth.is_none();
        // The device it comes in on there: the peer of the end it goes out
        // through, or on the loopback its address's.
        let dif = match veth {
            Some(index) => self.network.peer_index(index),
            None => self.network.arrival_device(to, self.now()),
        };
        let Some(listener) = there.ports(false).listener(from, to, dif) else {
            // The listener closed meanwhile, or none was there: the
            // refused connect gives back the port it took.
            self.give_back(s, bound);
            return None;
        };
        s.names = None;
        let filtered = s.filtering.filter.is_some();
        let names = self.names(s, &listener, filtered);
        let mut theirs = *listener.options();
        // Each side drops what comes with less TTL than it takes, before its
        // filter looks ([`Self::knock`]).
        let (ttl, answer_ttl, least) =
            Self::shake_ttls(self, &listener, (from, to), (options, &theirs));
        let kept = ttl >= least[1]
            && self.syn_kept(
                &listener,
                there,
                (from, to, veth),
                options,
                (s.txhash, names, s.buffer),
            );
        let mut state = listener.lock();
        let locked = state.port_locked;
        let filtering = state.filtering.clone();
        let listen = state.listen.as_mut()?;
        let stream = match retrying {
            Some((stream, ..)) => Arc::clone(stream),
            None => {
                let stream = Stream::new(to);
                stream.set_waker(stream_waker(&self.signals, &self.hub, &stream));
                stream.set_clock(realtime(&self.host));
                self.hub.limit(&stream);
                size_buffers(&stream, options);
                stream.set_shrink(Arc::clone(&self.network.addresses().shrink_window));
                stream
            }
        };
        let link = Arc::new(OnceLock::new());
        *self
            .signals
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((Arc::clone(&link), 0));
        s.link = Some((Arc::clone(&link), 0));
        self.ports().attach(&self.this, (&link, 0));
        // The listener's filter runs before its queue is checked, and a
        // SYN it drops is tried again as one a full queue dropped; so is one
        // whose answer the client's filter drops.
        let taken = kept && listen.has_room();
        if taken {
            theirs.defer_accept = listen.defers(theirs.defer_accept, &there.mib);
        }
        if kept && !taken {
            there.mib.listen_overflow();
        }
        let arrived = taken
            && answer_ttl >= least[0]
            && self.answer_kept(s, (from, to), (&theirs, answer_ttl));
        there.mib.shakes(&self.network.mib, taken);
        let mut open = false;
        if arrived {
            // The listener's answer goes back out through the loopback.
            if loopback {
                self.network.output(from.ip(), self.now());
            }
            let notify = self.urgent_notify();
            let child;
            (child, open) = listener.child(
                &listen.room,
                (theirs, locked, filtering),
                &stream,
                (
                    &link,
                    &notify,
                    Some((
                        &self.network,
                        self.sender(options, Some((from.ip(), to))),
                        (s.buffer, self.shake_mtus((from, to), veth)),
                    )),
                ),
                (
                    from,
                    to,
                    dif,
                    names,
                    self.network.ways(there, veth, dif, from),
                ),
            );
            Self::watch_crossing(
                (self, s.txhash, (options.device, options.route_scope(false))),
                &child,
                &link,
                (from, to, veth, dif),
            );
            if open {
                listen.push(child);
            } else {
                listen.requests.push(child);
            }
        } else if !taken {
            listen.room.dropped();
        }
        drop(state);
        if open {
            listener.arrived();
        }
        let first = retrying.map(|(_, start, tries)| (start, tries));
        if arrived {
            // Its client's side goes on from here.
        } else if let Some((start, tries)) = first.or_else(|| Some((self.now()?, 0))) {
            let mut syns = self
                .network
                .syns
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let syn = Syn {
                stream: Arc::downgrade(&stream),
                there: Arc::downgrade(there),
                link,
                notify: self.urgent_notify(),
                from,
                to,
                dif,
                veth,
                client: Weak::clone(&self.this),
                start,
                tries,
                most: options.syn_tries(),
            };
            // Those whose client has gone or stopped connecting are forgotten.
            syns.retain(|syn| syn.waiting().is_some());
            self.try_at(syn.next());
            syns.push(syn);
        } else {
            // Without the host's clock no try can come: the client gives up
            // at once, rather than wait for ever.
            self.gives_up(&stream, ETIMEDOUT);
        }
        Some(stream)
    }
    /// The address a connection to `to` on the loopback leaves from: the
    /// one this socket is bound to, its port with the loopback's source
    /// address when bound to every address, else an ephemeral port.
    fn loopback_source(
        &self,
        s: &mut State,
        to: SocketAddr,
        options: &Options,
    ) -> Result<SocketAddr, Errno> {
        let keys = Self::connecting(s, to, options);
        let source = self
            .network
            .source_through(to, options.device, keys, self.now());
        let mut ports = self.ports();
        // One bound to a broadcast or multicast address takes its route's
        // source as its name too (`tcp_v4_connect`:
        // `inet_bhash2_update_saddr`).
        let from = match s.bound {
            Some(bound) if !bound.ip().is_unspecified() && !s.device_source => bound,
            Some(bound) => {
                let from = SocketAddr::new(source, bound.port());
                ports.rebind(&self.this, from);
                from
            }
            // Linux's connect finds no free port with EADDRNOTAVAIL.
            None => {
                let ip = s.address.take().unwrap_or(source);
                ports
                    .bind(self.binding(SocketAddr::new(ip, 0), options))
                    .map_err(|_| EADDRNOTAVAIL)?
            }
        };
        s.bound = Some(from);
        Ok(from)
    }
    /// Counts the first SYN of a connection (`tcp_connect`).
    fn counts_syn(&self) {
        self.network.mib.tcp(Tcp::ActiveOpens, 1);
        self.network.mib.tcp(Tcp::OutSegs, 1);
    }
    /// The connecting `stream`, of this socket's network, fails with
    /// `error`: `tcp_done` in `TCP_SYN_SENT`.
    fn gives_up(&self, stream: &Stream, error: Errno) {
        self.network.mib.tcp(Tcp::AttemptFails, 1);
        stream.fail(error);
    }
    /// The veth end a SYN between `ends` sent again at `now` takes, as its
    /// route is looked up anew: IPv6's with a new flow hash
    /// (`tcp_write_timeout`: `__sk_rethink_txhash_reset_dst`), so that a
    /// multipath route may take another hop. None where it finds none, or
    /// one that leads neither out through a veth end nor into a rejecting
    /// route, where it is not sent.
    fn goes_again(
        &self,
        s: &mut State,
        ends: &Ends,
        options: &Options,
        now: Option<u64>,
    ) -> Option<Dest> {
        let Ends { to, from, .. } = *ends;
        let v6 = to.is_ipv6();
        if v6 {
            s.txhash = u32::from_le_bytes(self.random()).max(1);
        }
        let keys = Self::connecting(s, to, options);
        let device = (options.device, options.device != 0);
        let route = self.network.route(to, Some(from.ip()), device, keys, now);
        // IPv6's that is not found counts (`inet6_sk_rebuild_header`).
        let route = if v6 { self.routed(to, route) } else { route };
        route
            .ok()
            .filter(|dest| matches!(dest, Dest::Veth(..) | Dest::Rejected))
    }
    /// The SYN of `fail`'s connection sent again meets a rejecting route,
    /// and ICMPv6's no route comes back (`tcp_v6_err`), which ends the
    /// connection as it is due next, unless the socket takes no notice.
    /// Called with neither its state nor its options locked.
    fn goes_nowhere(&self, fail: &mut Fail, now: Option<u64>) -> Tried {
        fail.sends = None;
        fail.waits_for_none();
        self.network.rejected(fail.from, frames::SYN, now);
        if self.hears_unreachable(fail.from) {
            // At once.
            (fail.at, fail.error) = (0, ENETUNREACH);
        }
        Tried::Lost
    }
    /// The SYN of `fail`'s connection, from this socket, sent again after a
    /// timeout by its route then ([`Self::goes_again`]). An answer to it
    /// goes on as one to the first ([`Self::join`]): a listener's opens the
    /// connection, or queues it, a reset refuses it. With no route it sends
    /// nothing: the connection keeps its error and time, which its next try
    /// may still change.
    fn repath(&self, fail: &mut Fail, stream: &Arc<Stream>) -> Tried {
        let options = *self.options();
        let mut s = self.lock();
        let now = self.now();
        let index = match self.goes_again(&mut s, &fail.ends, &options, now) {
            Some(Dest::Veth(index, _)) => index,
            Some(_) => {
                drop(s);
                return self.goes_nowhere(fail, now);
            }
            None => return Tried::Unsent,
        };
        let flow = self.syn_flow(&s, &fail.ends, &options);
        self.syn_goes(fail, stream, (&mut *s, &options, &flow), (index, None, now))
    }
    /// The SYN `asks` of `fail`'s connection, from this socket, goes: out
    /// where its neighbour is valid now, else it waits for that, begun by
    /// it or by another since. One that waited goes by the neighbour it
    /// waited for; one sent again by its route now, and with none the next
    /// looks again. Whether an answer comes to it.
    fn asks_again(&self, fail: &mut Fail, stream: &Arc<Stream>, asks: &Asks) -> bool {
        let options = *self.options();
        let mut s = self.lock();
        let at = Some(asks.at);
        let hop = if asks.again {
            // With no route there it is not sent.
            match self.goes_again(&mut s, &fail.ends, &options, at) {
                Some(Dest::Veth(index, _)) => Some((index, None)),
                Some(_) => {
                    drop(s);
                    fail.tried_until(asks.at);
                    self.goes_nowhere(fail, at);
                    self.network.mib.syn_sent_again(true);
                    return false;
                }
                None => None,
            }
        } else {
            fail.hop.map(|(index, hop)| (index, Some(hop)))
        };
        fail.waits_for_none();
        fail.tried_until(asks.at);
        let Some((index, via)) = hop else {
            fail.asks_next();
            return false;
        };
        let flow = self.syn_flow(&s, &fail.ends, &options);
        let tried = self.syn_goes(fail, stream, (&mut *s, &options, &flow), (index, via, at));
        if asks.again {
            self.network.mib.syn_sent_again(true);
        }
        if let Some((index, frame)) = fail.sends {
            self.network.send_out(index, &[frame]);
        }
        matches!(tried, Tried::Answered)
    }
    /// A SYN of `fail`'s connection goes out through the veth end `index`
    /// at `now`, as [`Self::repath`] says, to the neighbour `via`, if one is
    /// given, else by its route. No other of its SYNs waits then
    /// ([`Fail::next_try`]), so that what becomes of this one decides when
    /// the connection fails.
    fn syn_goes(
        &self,
        fail: &mut Fail,
        stream: &Arc<Stream>,
        (s, options, flow): (&mut State, &Options, &Flow),
        (index, via, now): (i32, Option<IpAddr>, Option<u64>),
    ) -> Tried {
        let Ends { to, from, bound } = fail.ends;
        // One lost goes out through the hop's veth end; one that waits for
        // a neighbour nobody answers stays in its queue, as later tries
        // then do (`skb_still_in_host_queue`).
        let (there, answer) =
            match self
                .network
                .reach_by((index, via), from.ip(), to.ip(), flow, now)
            {
                Reach::Answered(there, answer) => (there, answer),
                Reach::OneWay(_) | Reach::Dropped => {
                    fail.sends = (index != crate::netdev::LOOPBACK_INDEX)
                        .then(|| (index, Self::syn_frame(to)));
                    fail.waits_for_none();
                    return Tried::Lost;
                }
                Reach::Unanswered(waits) => {
                    fail.sends = None;
                    fail.waits_for(index, waits);
                    return Tried::Lost;
                }
            };
        let keys = crate::multipath::Flow {
            socket_hash: answer.hash,
            ..crate::multipath::Flow::socket(FLOW_TCP, to.port(), from.port())
        };
        there.reply(&answer, from.ip(), to.ip(), keys, self.now());
        let peer = self.network.peer_index(index);
        // Its reset (`tcp_v4_send_reset`, `tcp_v6_send_reset`).
        let reset = || {
            let syn = Self::syn_frame(to);
            self.network.count(index, &[syn]);
            there.count(peer.cast_signed(), &[syn - frames::SYN + frames::RESET]);
        };
        if there.ports(false).listener(from, to, peer).is_none()
            && !self.hears_reset(&there, &answer, (from, to), options)
        {
            reset();
            there.mib.resets(&self.network.mib);
            fail.sends = None;
            fail.waits_for_none();
            fail.asks_next();
            return Tried::Unheard;
        }
        let retrying = Some((stream, fail.start, fail.tries));
        if self
            .join(
                &there,
                s,
                (bound, from),
                to,
                options,
                (Some(index), retrying),
            )
            .is_none()
        {
            reset();
            there.mib.refuses(&self.network.mib);
            stream.fail(ECONNREFUSED);
        }
        Tried::Answered
    }
    /// A connection the loopback refuses: `ECONNREFUSED`, or for a
    /// nonblocking socket in progress with the error waiting, as Linux's
    /// reset comes once connect has returned.
    fn refused(&self, s: &mut State, address: SocketAddr) -> Result<u64, Errno> {
        s.role = Role::Connector;
        if s.bound.is_none() {
            // It took a port, and gave it back.
            let options = *self.options();
            let ip = s.address.unwrap_or(self.unspecified());
            let port = self.binding(SocketAddr::new(ip, 0), &options);
            let taken = self.ports().bind(port).map_err(|_| EADDRNOTAVAIL)?;
            self.ports().unbind(&self.this);
            s.last_port = taken.port();
        }
        if !self.nonblocking() {
            return Err(ECONNREFUSED);
        }
        let stream = Stream::new(address);
        stream.fail(ECONNREFUSED);
        s.stream = Some(stream);
        s.noted = false;
        s.error = None;
        s.read_shut = false;
        s.connection = Connection::Connecting;
        Err(EINPROGRESS)
    }
    /// Makes the socket as new, as Linux's `tcp_disconnect`: a loopback
    /// connection is reset, a listener stops, and only a port the guest
    /// bound itself is kept, and the soft error. One that was connecting, or
    /// connected and not closed on both sides, has `ECONNRESET` pending.
    fn renew(&self, s: &mut State) {
        if !self.datagram {
            // The caller holds the state's lock.
            self.peek_offset.store(-1, Ordering::SeqCst);
        }
        let counted = Self::changes(s);
        let mut old = std::mem::take(s);
        s.came.others = counted.0.max(counted.1) + 1;
        s.role = old.role;
        #[cfg(test)]
        if let Some(fail) = BEFORE_PHASE.take() {
            fail();
        }
        let ends = old
            .stream
            .as_ref()
            .is_some_and(|stream| match stream.phase() {
                Phase::Connecting => true,
                Phase::Open => !closed(stream),
                Phase::Failed(_) => false,
            });
        // An error nobody has read stays: noted after the look above, one that
        // comes meanwhile is found by the look or by the note.
        old.note();
        s.soft_error = old.soft_error;
        s.error = if ends { Some(ECONNRESET) } else { old.error };
        if old.listen.is_some() {
            self.ports().stop_listening(&self.this);
        }
        self.keep_locked(s, &old);
        s.last_port = old.bound.map_or(old.last_port, |bound| bound.port());
        if let Some(listen) = old.listen.take() {
            listen.stop();
            self.hub.changed();
        }
        finish(&mut old, true);
    }
    /// What a disconnect leaves `s` of the binding `old` had, as Linux's
    /// `tcp_disconnect` and `__udp_disconnect` do: its port only if the guest
    /// bound that itself, and its address only if the guest named one.
    fn keep_locked(&self, s: &mut State, old: &State) {
        // Carried as it is: it says nothing of another address.
        s.absent = old.absent;
        s.hosts = None;
        let Some(bound) = old.bound else {
            s.address = old.address;
            s.device_source = old.device_source;
            return;
        };
        let ip = if old.address_locked {
            bound.ip()
        } else {
            self.unspecified()
        };
        let mut ports = self.ports();
        if old.port_locked {
            let kept = SocketAddr::new(ip, bound.port());
            ports.connect(&self.this, kept, None);
            s.bound = Some(kept);
        } else {
            ports.unbind(&self.this);
            s.address = old.address_locked.then_some(ip);
        }
        s.port_locked = old.port_locked;
        s.address_locked = old.address_locked;
        s.device_source = old.address_locked && old.device_source;
    }
    /// Resets this socket's connection, as a listener that stops does to
    /// those it has not handed out.
    fn abort(&self) {
        finish(&mut std::mem::take(&mut *self.lock()), true);
    }
    /// The peer's address, whatever the connection's state, as `accept`
    /// gives it (Linux's `inet_getname` with `peer` 2).
    fn remote(&self) -> Option<SocketAddr> {
        self.lock().stream.as_ref().map(|stream| stream.peer())
    }
}

/// Whether an open connection has ended both ways: the peer's end has come
/// and this side's has gone, so that Linux has moved it to `TCP_CLOSE`.
fn closed(stream: &Stream) -> bool {
    let ready = stream.readiness();
    ready.read_closed && stream.finished().0
}

/// Ends the guest's use of the connection `s` has, if any, which its socket
/// lets go, with all it holds, as Linux's `tcp_close`: on the
/// loopback a connection with unread input, or closed with `abort` (a zero
/// linger time, a disconnect), is reset; any other ends after what it sent.
/// Returns the loopback connection and this side when it ends the connection
/// first and was not reset, so that the socket holds its port in
/// `TIME_WAIT`.
fn finish(s: &mut State, abort: bool) -> Option<(Arc<Link>, usize)> {
    // First, so that nothing the end below sends makes a stamp or tells of
    // one.
    s.transmitted = None;
    s.errors.clear();
    let stream = s.stream.as_ref()?;
    let joined = s.link.as_ref();
    let joined = joined.and_then(|(slot, side)| Some((slot.get()?, *side)));
    if let Some((link, side)) = joined
        && (abort || stream.queued().0 > 0)
    {
        link.reset(side);
    }
    stream.close();
    joined
        .filter(|(link, side)| link.closes_first(*side))
        .map(|(link, side)| (Arc::clone(link), side))
}

impl Drop for InetSocket {
    fn drop(&mut self) {
        let options = *self.options();
        let mut s = std::mem::take(&mut *self.lock());
        // `__tcp_close`: in `FIN_WAIT2` it waits no longer, if it is told
        // not to.
        let orphaned = options.kept.orphaned();
        let ended = orphaned.is_none() && Self::half_closed(&s);
        if ended {
            self.network.mib.tcp_ext(TcpExt::AbortOnLinger, 1);
        }
        if let Some((link, side)) = Self::joined(&s) {
            link.orphan(side, orphaned.unwrap_or(0));
        }
        let abort = options.linger == Some(0) || ended;
        self.network
            .drop4(&s.groups4, self.now().unwrap_or_default());
        self.network.drop6(&s.groups6);
        self.network.settle_later(
            &self
                .network
                .unreached
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        crate::netlink::tell_groups(&self.network);
        self.network
            .drop_anycast6(&s.anycast6, self.now().unwrap_or_default());
        // Its connection's tries go with it.
        if let Some(stream) = &s.stream
            && stream.phase() == Phase::Connecting
        {
            let network = &self.network;
            let syns = network.syns.lock();
            let mut syns = syns.unwrap_or_else(PoisonError::into_inner);
            syns.retain(|syn| !core::ptr::eq(syn.stream.as_ptr(), Arc::as_ptr(stream)));
            drop(syns);
            let fails = network.fails.lock();
            let mut fails = fails.unwrap_or_else(PoisonError::into_inner);
            fails.retain(|fail| !core::ptr::eq(fail.stream.as_ptr(), Arc::as_ptr(stream)));
        }
        if let Some(listen) = s.listen.take() {
            listen.stop();
        }
        // The side that ends the connection first keeps its port in
        // `TIME_WAIT`.
        if let Some((link, side)) = finish(&mut s, abort)
            && let Some(stream) = &s.stream
            && let Some(now) = self.now()
        {
            let cookie = self.cookie();
            self.ports()
                .linger(&self.this, (&link, side, stream.peer()), now, cookie);
        }
    }
}

/// What a receive took: the bytes copied, the whole datagram's length, and
/// where it came from.
struct Received {
    count: usize,
    length: usize,
    /// A datagram was cut (`MSG_TRUNC`).
    truncated: bool,
    from: Option<SocketAddr>,
    /// A stream's read stopped at its urgent mark.
    at_mark: bool,
    /// It was the urgent byte, for `MSG_OOB`.
    urgent: bool,
    /// When a datagram came, which a timestamp gives.
    came: Option<u64>,
    /// A datagram's TTL, or hop limit.
    ttl: u8,
    /// A datagram's type of service, or traffic class.
    tos: u8,
    /// A datagram's mark and priority.
    marks: (u32, u32),
    /// Where a datagram came.
    arrival: Option<Arrival>,
    /// The size of the segments a datagram taken whole was sent in, else 0.
    segment: u16,
    /// Of a stream's receive, how far into the bytes that waited it went,
    /// an urgent byte it passed over too, and how many had been read by
    /// then: where a peek goes on.
    peeked: (usize, u64),
}
impl Received {
    fn bytes(count: usize) -> Self {
        Self {
            count,
            length: count,
            truncated: false,
            from: None,
            at_mark: false,
            urgent: false,
            came: None,
            ttl: 0,
            tos: 0,
            marks: (0, 0),
            arrival: None,
            segment: 0,
            peeked: (0, 0),
        }
    }
}

impl FileHandle for InetSocket {
    /// Its wake-ups, which its connection's events, the datagrams and
    /// connections that come, and its errors give ([`Signals`]).
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        self.signals.wakes.add(waiter);
        self.signals.watched.store(true, Ordering::SeqCst);
        self.signals.time_host_wakes();
        true
    }
    /// What comes to it wakes. What its own calls change is a look
    /// ([`Looks`]), and so is room that wakes no writer. What is due by now,
    /// a wait runs before it looks ([`crate::epoll`]).
    fn tells_every_change(&self) -> bool {
        true
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.xattrs.with(f)
    }
    /// As Linux's `tcp_poll`: a socket never connected, or whose connection
    /// ended, is hung up and writable; one connecting is neither readable
    /// nor writable; an open one is readable with bytes or at the end of
    /// input (`POLLRDHUP` too), writable while its buffer has room, and hung
    /// up once both directions are shut. `POLLERR` shows a pending error.
    /// A UDP socket is writable, and readable once an answer is ready.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        if self.datagram {
            let nonblocking = self.nonblocking();
            let mut s = self.lock();
            // Before what they count, which a lookup's answer may change
            // meanwhile: too low, they report a wake-up, and too high lose one.
            let (input, output) = Self::datagram_changes(&s);
            let output = output + self.signals.departures.load(Ordering::SeqCst);
            // `udp_poll` of a blocking socket not shut for reading looks at
            // the first datagram (`first_packet_length`), which moves those
            // that have come to an empty reader's queue.
            if !nonblocking && !s.read_shut {
                refill(&mut s);
            }
            // `datagram_poll`: shut for reading is readable and read-hung-up,
            // and hung up once shut both ways.
            let ready = self.first_datagram(&s).is_some() || s.read_shut;
            let error = u32::from(s.error.is_some() || !s.errors.is_empty()) * POLLERR;
            let ends = (u32::from(s.read_shut) * POLLRDHUP)
                | (u32::from(s.read_shut && s.write_shut) * POLLHUP);
            let ready = u32::from(ready) * INPUT;
            return Ok((ROOM_BAND | ready | error | ends, input, output));
        }
        self.settle();
        let options = *self.options();
        let inline = options.out_of_band_inline;
        let mut s = self.lock();
        // A listener is readable while a connection waits, and no more
        // (`inet_csk_listen_poll`).
        if let Some(listen) = &s.listen {
            let (input, output) = Self::changes(&s);
            return Ok((u32::from(listen.waiting() > 0) * INPUT, input, output));
        }
        // The stream's readiness, its phase and what it counts are of one
        // moment, as a host connection moves on from connecting to open to
        // failed at any time: a failure is not shown with the counts from
        // before it, which would report it again as it wakes. It never moves
        // back, so `note`'s own later reading is failed too, and a failed
        // connection is never shown without its error, as Linux's
        // `tcp_done_with_error` writes `sk_err` before the state; a change
        // after them wakes the wait again.
        let read = s.stream.as_ref().map(|stream| stream.look());
        if matches!(read, Some((_, Phase::Failed(_)))) {
            s.note();
        }
        // `tcp_poll`: a pending error, or one queued.
        Self::collect_stamps(&mut s);
        let error = u32::from(s.error.is_some() || !s.errors.is_empty()) * POLLERR;
        let (Some(stream), Some((ready, phase))) = (s.stream.clone(), read) else {
            let read_end = u32::from(s.read_shut) * (INPUT | POLLRDHUP);
            let mask = ROOM | POLLHUP | read_end | error;
            return Ok((mask, s.came.others, s.came.others));
        };
        // An urgent byte waiting is `POLLPRI`; not inline, a read at its mark
        // needs a byte past it (`tcp_poll`).
        let (urgent, at_mark, urgent_bytes) =
            Self::joined(&s).map_or((false, false, 0), |(link, side)| {
                let (urgent, at_mark, _, came) = link.urgent_state(side);
                (urgent, at_mark && !inline, came)
            });
        let mut readable = ready.readable;
        if at_mark && !ready.read_closed {
            readable = stream.holds_past(1);
        }
        let mask = match phase {
            Phase::Connecting => 0,
            Phase::Failed(_) => INPUT | ROOM | POLLHUP | POLLRDHUP,
            Phase::Open => {
                // What is written and not sent must be less than half the
                // low-water mark too (`tcp_stream_memory_free`, woken).
                let write_end = ready.write_closed || s.write_shut;
                let writable = s.write_shut
                    || ready.writable && (ready.write_closed || self.memory_free(&s, 1));
                if !writable {
                    self.signals.full();
                }
                let read_end = ready.read_closed || s.read_shut;
                (u32::from(urgent) * crate::events::PRI)
                    | (u32::from(readable || s.read_shut) * INPUT)
                    | (u32::from(writable) * ROOM)
                    | (u32::from(read_end) * POLLRDHUP)
                    | (u32::from(read_end && write_end) * POLLHUP)
            }
        };
        Ok((
            mask | error,
            s.came.others + ready.arrivals + urgent_bytes,
            s.came.others + ready.departures,
        ))
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.receive(
            &mut Target::Slice(buf),
            (Take::Away, false),
            !self.nonblocking(),
            usize::MAX,
        )
        .map(|received| received.count)
    }
    /// A write with no task to name, as a splice's: as the socket's
    /// owner. `write` itself sends through [`Self::write_as`].
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        let ids = (
            self.uid.load(Ordering::SeqCst),
            self.gid.load(Ordering::SeqCst),
        );
        self.send(buf, None, (Push::default(), None), ids)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(FileStat {
            inode: self.inode,
            mode: self.mode.load(Ordering::SeqCst),
            uid: self.uid.load(Ordering::SeqCst),
            gid: self.gid.load(Ordering::SeqCst),
            mtime_ns: *self.mtime.lock().unwrap_or_else(PoisonError::into_inner),
            links: 1,
            ..FileStat::default()
        })
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.mode
            .store(0o140000 | (mode & 0o7777), Ordering::SeqCst);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        if let Some(uid) = uid {
            self.uid.store(uid, Ordering::SeqCst);
        }
        if let Some(gid) = gid {
            self.gid.store(gid, Ordering::SeqCst);
        }
        Ok(())
    }
    /// `sockfs_setattr` keeps the modification time; the access time is
    /// not kept, as no file's is here.
    fn set_times(&self, _: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        if let Some(mtime) = mtime {
            *self.mtime.lock().unwrap_or_else(PoisonError::into_inner) = mtime;
        }
        Ok(())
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
        crate::files::keep_setfl(&self.flags, flags);
        Ok(())
    }
}

/// `address` with the scope ID it has as a name (`ipv6_iface_scope_id`): the
/// device `device` where its address needs one, else none.
fn scoped(address: SocketAddr, device: u32) -> SocketAddr {
    match address {
        SocketAddr::V6(mut v6) => {
            v6.set_scope_id(if needs_scope_id(*v6.ip()) { device } else { 0 });
            SocketAddr::V6(v6)
        }
        address => address,
    }
}
/// The device a connect to `address` from a socket bound to `device` goes
/// out through, which the socket keeps though the connect then fails
/// (`__ip6_datagram_connect`, `tcp_v6_connect`): a link-local address, or a
/// group of the node or the link, takes its scope ID's, which must be the
/// socket's device where it has one (`sk_dev_equal_l3scope`), and needs one
/// (`EINVAL` for both), a group `multicast` (`IPV6_MULTICAST_IF`'s) where
/// there is no other; any other address the socket's.
fn connect_device(address: SocketAddr, device: u32, multicast: u32) -> Result<u32, Errno> {
    let SocketAddr::V6(v6) = address else {
        return Ok(device);
    };
    if !needs_scope_id(*v6.ip()) {
        return Ok(device);
    }
    let device = match v6.scope_id() {
        0 => device,
        scope if device != 0 && device != scope => return Err(Errno::EINVAL),
        scope => scope,
    };
    let device = if device == 0 && v6.ip().is_multicast() {
        multicast
    } else {
        device
    };
    if device == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(device)
}
/// Whether a peer of `ip` needs an interface (`__ipv6_addr_needs_scope_id`):
/// a link-local unicast address, or a group of the node or the link scope
/// (`ipv6_addr_scope2type`).
fn needs_scope_id(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    if ip.is_multicast() {
        matches!(first & 0xf, 1 | 2)
    } else {
        first & 0xffc0 == 0xfe80
    }
}
/// The inet socket of `file`, if it is one.
pub(crate) fn of(file: &Arc<dyn FileHandle>) -> Option<&InetSocket> {
    file.as_any()?.downcast_ref::<InetSocket>()
}

/// Where `sock_diag` finds a TCP socket, as Linux's tables hold it: a
/// listener's, a bound socket's that is closed (`TCP_BOUND_INACTIVE`), or
/// the connections' (`ehash`), which also holds those in `TIME_WAIT`. A UDP
/// socket is in its one table once it has a port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Table {
    Listening,
    Bound,
    Connected,
}
/// What `sock_diag` tells of a TCP or UDP socket of the guest, or of a TCP
/// connection's hold in `TIME_WAIT` after its socket (Linux's
/// `inet_timewait_sock`).
pub(crate) struct Entry {
    pub(crate) v6: bool,
    pub(crate) udp: bool,
    /// `sk_state`, or a hold's `tw_substate`.
    pub(crate) state: u8,
    pub(crate) table: Table,
    /// Its own address, IPv4 as such even on an IPv6 socket, and its peer's.
    pub(crate) local: SocketAddr,
    /// The peer, or with port 0 the address an IPv6 UDP socket keeps of one
    /// it had.
    pub(crate) peer: Option<SocketAddr>,
    /// The device it is bound to (`sk_bound_dev_if`), 0 for none.
    pub(crate) device: u32,
    pub(crate) cookie: u64,
    /// `idiag_timer`, `idiag_retrans` and when the timer ends, on the
    /// host's monotonic clock.
    pub(crate) timer: (u8, u8, Option<u64>),
    /// `idiag_rqueue` and `idiag_wqueue`.
    pub(crate) queues: (u32, u32),
    /// What a socket tells and a hold in `TIME_WAIT` does not.
    pub(crate) full: Option<Full>,
}
/// What `sock_diag` tells of a socket ([`Entry::full`]).
pub(crate) struct Full {
    pub(crate) uid: u32,
    pub(crate) inode: u64,
    pub(crate) shutdown: u8,
    pub(crate) type_of_service: u8,
    /// `IPV6_TCLASS`.
    pub(crate) traffic_class: u8,
    pub(crate) v6_only: bool,
    /// `IP_MULTICAST_LOOP` and `IP_MULTICAST_ALL`.
    pub(crate) multicast_loop: bool,
    pub(crate) multicast_all: bool,
    pub(crate) priority: u32,
    /// The guest bound its port (`SOCK_BINDPORT_LOCK`).
    pub(crate) port_locked: bool,
    /// The memory its unread datagrams and queued errors take
    /// (`sk_rmem_alloc`).
    pub(crate) received: u32,
    /// What it dropped (`sk_drops`): a listener's dropped handshakes.
    pub(crate) drops: u32,
    /// A TCP socket's `tcp_info`.
    pub(crate) tcp: Option<TcpInfo>,
    pub(crate) receive_buffer: u32,
    pub(crate) send_buffer: u32,
}
const TCP_ESTABLISHED: u8 = 1;
const TCP_SYN_SENT: u8 = 2;
const TCP_SYN_RECV: u8 = 3;
const TCP_FIN_WAIT1: u8 = 4;
const TCP_FIN_WAIT2: u8 = 5;
const TCP_TIME_WAIT: u8 = 6;
const TCP_CLOSE: u8 = 7;
const TCP_CLOSE_WAIT: u8 = 8;
const TCP_LAST_ACK: u8 = 9;
const TCP_LISTEN: u8 = 10;
const IDIAG_TIMER_ON: u8 = 1;
const IDIAG_TIMER_KEEPALIVE: u8 = 2;
const IDIAG_TIMER_TIMEWAIT: u8 = 3;
pub(crate) const IDIAG_TIMER_PROBE0: u8 = 4;
/// Of Linux master, which v7.0 shows as no timer, as `/proc/net/tcp` does.
pub(crate) const IDIAG_TIMER_DELACK: u8 = 5;
impl Network {
    /// What `sock_diag` tells of its TCP and UDP sockets, oldest first, and
    /// then of the holds in `TIME_WAIT` whose sockets have gone, at `now`
    /// on the host's monotonic clock.
    pub(crate) fn diag(&self, now: Option<u64>) -> Vec<Entry> {
        let sockets: Vec<Arc<InetSocket>> = self
            .sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        // The handshakes whose time has come have been sent again, as
        // Linux's retransmission timer does on its own.
        if let Some(socket) = sockets.first() {
            socket.settle();
        }
        let mut entries: Vec<Entry> = sockets.iter().flat_map(|socket| socket.diag(now)).collect();
        let mut ports = self.ports(false);
        if let Some(now) = now {
            ports.expire(now);
        }
        entries.extend(ports.waiting().into_iter().map(|wait| Entry {
            v6: wait.v6,
            udp: false,
            state: wait.state,
            table: Table::Connected,
            local: wait.local,
            peer: Some(wait.peer),
            device: wait.device,
            cookie: wait.cookie,
            timer: (IDIAG_TIMER_TIMEWAIT, 0, wait.until),
            queues: (0, 0),
            full: None,
        }));
        entries
    }
    /// Counts `socket`, a netlink or MCTP socket made in this namespace,
    /// among its sockets ([`Self::live_sockets`]), as long as it is open.
    /// Those closed are let go of here.
    pub(crate) fn made(&self, socket: &Arc<dyn FileHandle>) {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        made.retain(|socket| socket.strong_count() > 0);
        made.push(Arc::downgrade(socket));
    }
    /// How many of its TCP connections are open at `now`, in
    /// `TCP_ESTABLISHED` or `TCP_CLOSE_WAIT` (`TCP_MIB_CURRESTAB`), one not
    /// yet accepted too.
    pub(crate) fn established(&self, now: Option<u64>) -> usize {
        let open = |e: &&Entry| !e.udp && matches!(e.state, TCP_ESTABLISHED | TCP_CLOSE_WAIT);
        self.diag(now).iter().filter(open).count()
    }
    /// How many of its sockets are open, of every family but AF_UNIX, and
    /// how many of them are TCP's, of IPv4 and IPv6 (`sockets_allocated`).
    /// Those closed are let go of here.
    pub(crate) fn live_sockets(&self) -> (usize, usize) {
        // Taken out before they are counted: the last of a socket let go
        // of while the list is held would take it again as it closes.
        let sockets: Vec<Arc<InetSocket>> = {
            let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
            sockets.retain(|socket| socket.strong_count() > 0);
            sockets.iter().filter_map(Weak::upgrade).collect()
        };
        let tcp = sockets.iter().filter(|socket| !socket.datagram).count();
        let made: Vec<Arc<dyn FileHandle>> = {
            let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
            made.retain(|socket| socket.strong_count() > 0);
            made.iter().filter_map(Weak::upgrade).collect()
        };
        (sockets.len() + made.len(), tcp)
    }
    /// How many of its netlink sockets are open, as `netlink_create` counts
    /// them (`sock_prot_inuse_add`), the kernel's own not among them.
    pub(crate) fn netlink_sockets(&self) -> usize {
        let made: Vec<Arc<dyn FileHandle>> = {
            let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
            made.retain(|socket| socket.strong_count() > 0);
            made.iter().filter_map(Weak::upgrade).collect()
        };
        made.iter()
            .filter(|socket| crate::netlink::of(socket).is_some())
            .count()
    }
}
impl InetSocket {
    /// What `sock_diag` tells of this socket: nothing while Linux's tables
    /// would not hold it, as a socket with no port; for one whose
    /// connection on the loopback has ended both ways, which it ended
    /// first, a hold in `TIME_WAIT` too, as Linux's `tcp_time_wait` makes
    /// one while the socket stays, closed.
    fn diag(&self, now: Option<u64>) -> Vec<Entry> {
        let options = *self.options();
        let s = self.lock();
        let held = self.ports().holds(&self.this);
        let full = |shutdown: u8, received: usize| Full {
            uid: self.uid.load(Ordering::SeqCst),
            inode: if self.embryo.load(Ordering::SeqCst) {
                0
            } else {
                self.inode
            },
            shutdown,
            type_of_service: options.type_of_service as u8,
            traffic_class: options.traffic_class,
            v6_only: options.v6_only,
            multicast_loop: options.multicast_loop,
            multicast_all: options.multicast_all,
            priority: options.priority as u32,
            port_locked: s.port_locked,
            received: received as u32,
            drops: s
                .listen
                .as_ref()
                .map_or(&self.drops, |listen| &listen.room.drops)
                .load(Ordering::SeqCst),
            tcp: (!self.datagram).then(|| self.tcp_info(&s, &options, now)),
            receive_buffer: options.receive_buffer as u32,
            send_buffer: options.send_buffer as u32,
        };
        let shutdown = |read: bool, write: bool| u8::from(read) | u8::from(write) << 1;
        let v6 = self.family == Family::V6;
        if self.datagram {
            let Some(local) = s.bound.filter(|_| held) else {
                return Vec::new();
            };
            return vec![Entry {
                v6,
                udp: true,
                state: if s.peer.is_some() {
                    TCP_ESTABLISHED
                } else {
                    TCP_CLOSE
                },
                table: Table::Connected,
                local,
                peer: s.peer.or(s.old_peer.map(|ip| SocketAddr::new(ip, 0))),
                device: options.device,
                cookie: self.cookie(),
                timer: (0, 0, None),
                // Less what reads hold back (`udp_rqueue_get`).
                queues: ((s.rmem - s.deficit) as u32, 0),
                full: Some(full(shutdown(s.read_shut, s.write_shut), s.rmem)),
            }];
        }
        let unbound = || SocketAddr::new(self.unspecified(), 0);
        let local = s
            .stream
            .as_ref()
            .and_then(|stream| stream.local())
            .or(s.bound);
        let entry = |state: u8, table: Table, shut: u8| Entry {
            v6,
            udp: false,
            state,
            table,
            local: local.unwrap_or_else(unbound),
            peer: None,
            device: options.device,
            cookie: self.cookie(),
            timer: (0, 0, None),
            queues: (0, 0),
            full: Some(full(shut, 0)),
        };
        if let Some(listen) = &s.listen {
            return vec![Entry {
                queues: (listen.waiting() as u32, listen.room.backlog() as u32),
                ..entry(TCP_LISTEN, Table::Listening, 0)
            }];
        }
        let Some(stream) = &s.stream else {
            // Bound, never connected or disconnected.
            return if held && local.is_some() {
                vec![entry(
                    TCP_CLOSE,
                    Table::Bound,
                    shutdown(s.read_shut, s.write_shut),
                )]
            } else {
                Vec::new()
            };
        };
        // `rcv_nxt - copied_seq` and `write_seq - snd_una`: the peer's
        // FIN counts until a read meets it, and this side's SYN or FIN
        // until its peer has it.
        let (unread, unsent) = stream.queued();
        let joined = Self::joined(&s);
        let request = joined.as_ref().filter(|(_, side)| *side == 1);
        let request = request.and_then(|(link, _)| link.waits());
        let segments = joined.map(|(link, side)| link.segments(side));
        let unacked = segments.as_ref().map(|segments| segments.queued);
        let peer_ended = stream.readiness().read_closed && stream.phase() == Phase::Open;
        let unread = unread + usize::from(peer_ended && !s.eof_read);
        let queues = (unread as u32, unsent as u32);
        // A closed socket stays in its bind bucket only with the port the
        // guest bound (`tcp_set_state`'s `inet_put_port`); `tcp_done` has
        // shut it down both ways.
        let closed = |entries: &mut Vec<Entry>| {
            if held && s.port_locked {
                entries.push(Entry {
                    queues,
                    ..entry(TCP_CLOSE, Table::Bound, 3)
                });
            }
        };
        let mut entries = Vec::new();
        let state = match stream.phase() {
            Phase::Connecting => TCP_SYN_SENT,
            Phase::Failed(_) => {
                closed(&mut entries);
                return entries;
            }
            Phase::Open if let Some((at, tries)) = request => {
                return vec![Entry {
                    peer: Some(stream.peer()),
                    timer: (IDIAG_TIMER_ON, tries as u8, Some(at)),
                    full: None,
                    ..entry(TCP_SYN_RECV, Table::Connected, 0)
                }];
            }
            Phase::Open => {
                let ready = stream.readiness();
                match (ready.write_closed, ready.read_closed) {
                    (false, false) => TCP_ESTABLISHED,
                    (false, true) => TCP_CLOSE_WAIT,
                    (true, false) if unsent > 0 || Self::end_waits(&s) => TCP_FIN_WAIT1,
                    (true, false) => TCP_FIN_WAIT2,
                    (true, true) if unsent > 0 || Self::end_waits(&s) => TCP_LAST_ACK,
                    (true, true) => {
                        closed(&mut entries);
                        let released =
                            Self::joined(&s).and_then(|(link, side)| link.released(side));
                        if let Some(until) = released
                            && now.is_none_or(|now| until > now)
                        {
                            entries.push(Entry {
                                state: TCP_TIME_WAIT,
                                peer: Some(stream.peer()),
                                timer: (IDIAG_TIMER_TIMEWAIT, 0, Some(until)),
                                full: None,
                                ..entry(TCP_TIME_WAIT, Table::Connected, 0)
                            });
                        }
                        return entries;
                    }
                }
            }
        };
        // `sk_shutdown`: what the guest shut down, and the peer's end
        // (`tcp_fin`).
        let ready = stream.readiness();
        let shut = shutdown(
            s.read_shut || ready.read_closed,
            s.write_shut || ready.write_closed,
        );
        let timer = if state == TCP_SYN_SENT {
            self.syn_of(stream)
                .map_or((IDIAG_TIMER_ON, 0, None), |(tries, next)| {
                    (IDIAG_TIMER_ON, tries, Some(next))
                })
        } else if let Some((kind, at)) = segments.as_ref().and_then(|of| of.timer) {
            // The sender's timer comes before the keepalive one, and the
            // acknowledgement held back after it.
            let (retransmits, probes) = segments
                .as_ref()
                .map_or((0, 0), |of| (of.retransmits, of.probes));
            match kind {
                SenderTimer::Resend => (IDIAG_TIMER_ON, retransmits, Some(at * 1000)),
                // The probes out (`icsk_probes_out`), as
                // `inet_sk_diag_fill` tells for `ICSK_TIME_PROBE0`.
                SenderTimer::Probe => (IDIAG_TIMER_PROBE0, probes, Some(at * 1000)),
            }
        } else if options.keep_alive {
            let idle = u64::try_from(options.keep_idle).unwrap_or(0) * 1_000_000_000;
            (IDIAG_TIMER_KEEPALIVE, 0, now.map(|now| now + idle))
        } else if let Some(at) = segments.as_ref().and_then(|of| of.ack_timer) {
            (IDIAG_TIMER_DELACK, 0, Some(at * 1000))
        } else {
            (0, 0, None)
        };
        let sending = u32::from(matches!(state, TCP_SYN_SENT | TCP_FIN_WAIT1 | TCP_LAST_ACK));
        entries.push(Entry {
            peer: Some(stream.peer()),
            timer,
            queues: (
                queues.0,
                unacked.map_or(queues.1 + sending, |unacked| unacked as u32),
            ),
            ..entry(state, Table::Connected, shut)
        });
        entries
    }
}

#[cfg(test)]
impl Network {
    /// Runs `f` with the connections' tries out of their list, as
    /// [`InetSocket::retry_syns`] holds them while it sends.
    pub(crate) fn with_tries_out(&self, f: impl FnOnce()) {
        let out = std::mem::take(&mut *self.fails.lock().unwrap_or_else(PoisonError::into_inner));
        f();
        self.fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(out);
    }
}

impl Due for Network {
    /// The datagrams of closed sockets whose neighbour gives up now are
    /// settled ([`Self::settle_unreached`]), and the others later.
    fn run(&self) {
        let host = self
            .unreached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|u| u.socket.strong_count() == 0)
            .map(|u| Arc::clone(&u.host));
        let now = host.and_then(|host| host.clock(paludarium_host::ClockId::Monotonic).ok());
        let Some(now) = now else { return };
        self.settle_unreached(now);
        self.settle_later(
            &self
                .unreached
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}
impl Due for InetSocket {
    /// The tries that are due, after which its own goes at its next time:
    /// this may have come early, for one that had gone.
    fn run(&self) {
        self.retry_syns();
        self.deliver_unreached();
        if let Some(at) = self.next_unreached() {
            self.try_at(at);
        }
        let syns = self
            .network
            .syns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let own = syns
            .iter()
            .find(|syn| core::ptr::eq(syn.client.as_ptr(), self));
        if let Some(syn) = own {
            self.try_at(syn.next());
        }
    }
}
impl InetSocket {
    /// How many times the dropped handshake of `stream` has been sent
    /// again, and when it goes next.
    fn syn_of(&self, stream: &Arc<Stream>) -> Option<(u8, u64)> {
        let syns = self
            .network
            .syns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        syns.iter()
            .find(|syn| {
                syn.stream
                    .upgrade()
                    .is_some_and(|own| Arc::ptr_eq(&own, stream))
            })
            .map(|syn| (syn.tries as u8, syn.next()))
    }
    /// Whether this side's end has gone and waits for its acknowledgement.
    fn end_waits(s: &State) -> bool {
        Self::joined(s).is_some_and(|(link, side)| link.segments(side).end_waits)
    }
    /// Whether this side of a connection of the loopback has ended and that
    /// was acknowledged, and the other has not (`FIN_WAIT2`).
    fn half_closed(s: &State) -> bool {
        Self::joined(s).is_some()
            && !Self::end_waits(s)
            && s.stream.as_ref().is_some_and(|stream| {
                let ready = stream.readiness();
                let open = stream.phase() == Phase::Open && stream.queued().1 == 0;
                open && ready.write_closed && !ready.read_closed
            })
    }
    /// What `tcp_get_info` tells of this socket at `now`, on the host's
    /// monotonic clock: a listener's queue, a handshake's tries, or what
    /// its connection has carried (see [`tcp_info`]).
    fn tcp_info(&self, s: &State, options: &Options, now: Option<u64>) -> TcpInfo {
        let info = self
            .unpaced_info(s, now)
            .paced(options.kept.pacing, s.stream.is_some());
        TcpInfo {
            no_cookie: options.kept.no_cookie,
            ..info
        }
    }
    fn unpaced_info(&self, s: &State, now: Option<u64>) -> TcpInfo {
        let uptime = now.unwrap_or(0) / 1_000_000;
        let since = |at: Option<u64>| match (now, at) {
            (Some(now), Some(at)) => {
                u32::try_from(now.saturating_sub(at) / 1_000_000).unwrap_or(u32::MAX)
            }
            _ => 0,
        };
        if let Some(listen) = &s.listen {
            return TcpInfo::listening(listen.waiting() as u32, listen.room.backlog() as u32);
        }
        let Some(stream) = &s.stream else {
            return TcpInfo::unconnected(TCP_CLOSE, uptime);
        };
        let counts = s.counts;
        let ready = stream.readiness();
        let (unread, unsent) = stream.queued();
        let state = match stream.phase() {
            Phase::Connecting => {
                let tries = self.syn_of(stream).map_or(0, |(tries, _)| tries);
                return TcpInfo::connecting(tries, uptime, since(counts.opened));
            }
            Phase::Failed(_)
                if s.connection != Connection::Connected
                    && counts.written == 0
                    && counts.read == 0 =>
            {
                return TcpInfo::unconnected(TCP_CLOSE, uptime);
            }
            Phase::Failed(_) => TCP_CLOSE,
            Phase::Open => match (ready.write_closed, ready.read_closed) {
                (false, false) => TCP_ESTABLISHED,
                (false, true) => TCP_CLOSE_WAIT,
                (true, false) if unsent > 0 || Self::end_waits(s) => TCP_FIN_WAIT1,
                (true, false) => TCP_FIN_WAIT2,
                (true, true) if unsent > 0 || Self::end_waits(s) => TCP_LAST_ACK,
                (true, true) => TCP_CLOSE,
            },
        };
        let open = stream.phase() == Phase::Open;
        let unsent = unsent as u64;
        let segments = Self::joined(s).map(|(link, side)| link.segments(side));
        // A loopback connection's times are its segments'.
        let at = |micros: Option<u64>| micros.map(|at| at.saturating_mul(1000)).or(counts.opened);
        let (went, came, acked) = match &segments {
            Some(of) => (at(of.data_went), at(of.data_came), at(of.ack_came)),
            None => {
                let (went, came) = (counts.wrote, counts.came);
                (
                    went.or(counts.opened),
                    came.or(counts.opened),
                    went.max(came).or(counts.opened),
                )
            }
        };
        let carried = tcp_info::Carried {
            accepted: Self::joined(s).is_some_and(|(_, side)| side == 1),
            sent: counts.written.saturating_sub(unsent),
            fin_sent: open && ready.write_closed && unsent == 0,
            received: counts.read + unread as u64,
            fin_received: open && ready.read_closed,
            unsent,
            since_sent: since(went),
            since_received: since(came),
            since_ack: since(acked),
            // A connection the host carries takes Linux's default for its
            // peer's.
            wscale: Self::joined(s).map_or_else(
                || {
                    let (buffer, set) = s.buffer;
                    let own = tcp_info::receive_wscale(set.then_some(buffer as u32));
                    (tcp_info::receive_wscale(None), own)
                },
                |(link, side)| (link.offer(1 - side).2, link.offer(side).2),
            ),
            segments,
        };
        let in_flight = u32::from(matches!(state, TCP_FIN_WAIT1 | TCP_LAST_ACK));
        TcpInfo::connected(state, &carried, in_flight)
    }
    /// Whether closing this socket now waits: a connection on the loopback
    /// with a nonzero linger time, whose bytes still wait for room in the
    /// peer. Unread input, which resets it, does not wait.
    fn lingers(&self) -> Option<u32> {
        let seconds = self.options().linger.filter(|&seconds| seconds != 0)?;
        let s = self.lock();
        let stream = s.stream.as_ref()?;
        Self::joined(&s)?;
        let (unread, unsent) = stream.queued();
        (unread == 0 && unsent > 0).then_some(seconds as u32)
    }
}

/// Holds the close of `file`'s last descriptor, as Linux's `tcp_close` holds
/// a socket with a nonzero linger time in `sk_stream_wait_close`: on the
/// loopback, until the bytes it sent have all reached the peer and its end
/// has gone, the time is up, or a signal comes. It closes all the same, so
/// nothing here fails the close: a clock that fails ends the wait.
pub(crate) fn linger(c: &mut Context<'_>, file: &Arc<dyn FileHandle>) {
    if Arc::strong_count(file) != 1 {
        return;
    }
    let Some(socket) = of(file) else { return };
    let Some(seconds) = socket.lingers() else {
        return;
    };
    // Linux's `sock_setsockopt` takes the time as unsigned seconds.
    let ticks = Timeout::Ticks(u64::from(seconds) * crate::sockets::HZ);
    let Ok(wait) = crate::sockets::wait_for(c, ticks) else {
        return;
    };
    // One call may close several.
    let _apart = crate::waits::Apart::new();
    loop {
        let ticket = c.files.readiness.token.value();
        if socket.lingers().is_none() {
            return;
        }
        let Ok(Some(deadline)) = wait.deadline(c) else {
            return;
        };
        // Only a signal ends the wait early; any other error is the
        // clock's, which would fail again.
        match crate::events::wait(c, ticket, deadline) {
            Err(e) if e != Errno(4) || crate::events::signalled(c) => return,
            _ => {}
        }
    }
}

/// The `len` bytes of a socket address at `at`, as `move_addr_to_kernel`.
pub(crate) fn read_raw(c: &Context<'_>, at: u64, len: u64) -> Result<Vec<u8>, Errno> {
    let len = usize::try_from(len as u32 as i32)
        .ok()
        .filter(|&len| len <= 128)
        .ok_or(Errno::EINVAL)?;
    let mut raw = vec![0; len];
    c.mem
        .read(GuestAddr(at), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    Ok(raw)
}
/// The family a socket address starts with, if it holds one.
pub(crate) fn family_of(raw: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes([*raw.first()?, *raw.get(1)?]))
}
/// The address and port of a `sockaddr_in`, whatever its family says:
/// EINVAL when too short.
fn ipv4_of(raw: &[u8]) -> Result<SocketAddrV4, Errno> {
    if raw.len() < 16 {
        return Err(Errno::EINVAL);
    }
    let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
    Ok(SocketAddrV4::new(ip, u16::from_be_bytes([raw[2], raw[3]])))
}
/// The address, port, flow label and scope ID of a `sockaddr_in6`, whatever
/// its family says: EINVAL when too short, and no scope ID from the old,
/// shorter one.
fn ipv6_of(raw: &[u8]) -> Result<SocketAddrV6, Errno> {
    if raw.len() < 24 {
        return Err(Errno::EINVAL);
    }
    let mut octets = [0; 16];
    octets.copy_from_slice(&raw[8..24]);
    let scope = raw
        .get(24..28)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    Ok(SocketAddrV6::new(
        Ipv6Addr::from(octets),
        u16::from_be_bytes([raw[2], raw[3]]),
        u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
        scope,
    ))
}
/// An IPv4 address as an IPv6 socket has it.
fn mapped(address: SocketAddrV4) -> SocketAddr {
    SocketAddr::from((address.ip().to_ipv6_mapped(), address.port()))
}
/// The address `raw` that a socket of `family` connects to: `None` for
/// `AF_UNSPEC`, EINVAL when too short, then EAFNOSUPPORT for another family.
/// An IPv6 socket takes IPv4-mapped addresses.
fn parse_address(family: Family, raw: &[u8]) -> Result<Option<SocketAddr>, Errno> {
    let named = family_of(raw).ok_or(Errno::EINVAL)?;
    if named == AF_UNSPEC {
        return Ok(None);
    }
    let (address, own) = match family {
        Family::V4 => (SocketAddr::V4(ipv4_of(raw)?), AF_INET),
        Family::V6 => (SocketAddr::V6(ipv6_of(raw)?), AF_INET6),
    };
    if named != own {
        return Err(EAFNOSUPPORT);
    }
    Ok(Some(address))
}
/// The address `raw` that a send of `len` bytes names, if any, as the
/// protocol checks it: TCP connects to it with `MSG_FASTOPEN` and else
/// passes over it, and UDP sends to no port 0. UDP
/// binds a port first, which stays though the send then fails
/// (`inet_send_prepare`), once Landlock allows the send. An IPv4 socket
/// takes `AF_UNSPEC` as its own family, for old programs. An IPv6 one takes
/// an IPv4 address, unless `IPV6_V6ONLY`, and `AF_UNSPEC` as no address.
fn destination(
    c: &mut Context<'_>,
    socket: &InetSocket,
    raw: Option<&[u8]>,
    (len, flags): (usize, u64),
) -> Result<Option<SocketAddr>, Errno> {
    socket.landlock_send(c, raw, flags)?;
    if !socket.datagram {
        if flags & MSG_FASTOPEN != 0 {
            socket.fast_open(c, raw, flags & MSG_DONTWAIT != 0)?;
        }
        return Ok(None);
    }
    socket.take_port()?;
    // What `udp_sendmsg` checks before the address.
    let over_ipv4 = || {
        if len > 65_535 {
            return Err(EMSGSIZE);
        }
        if flags & MSG_OOB != 0 {
            return Err(EOPNOTSUPP);
        }
        Ok(())
    };
    let Some(raw) = raw else {
        if socket.family == Family::V4 {
            over_ipv4()?;
        }
        return Ok(None);
    };
    let named = family_of(raw);
    let to = match (socket.family, named) {
        (Family::V4, _) => {
            over_ipv4()?;
            let to = ipv4_of(raw)?;
            if named != Some(AF_INET) && named != Some(AF_UNSPEC) {
                return Err(EAFNOSUPPORT);
            }
            SocketAddr::V4(to)
        }
        (Family::V6, Some(AF_UNSPEC)) => return Ok(None),
        (Family::V6, Some(family @ (AF_INET | AF_INET6))) => {
            let six = if family == AF_INET6 {
                match socket.meant(SocketAddr::V6(ipv6_of(raw)?)) {
                    SocketAddr::V6(to) => Some(to),
                    SocketAddr::V4(_) => None,
                }
            } else {
                None
            };
            // One to an IPv4 address goes as an IPv4 socket's, after
            // IPV6_V6ONLY's check.
            if six.is_none_or(|to| to.ip().to_ipv4_mapped().is_some()) {
                if socket.options().v6_only {
                    return Err(ENETUNREACH);
                }
                over_ipv4()?;
            }
            match six {
                Some(to) => SocketAddr::V6(to),
                None => mapped(ipv4_of(raw)?),
            }
        }
        (Family::V6, _) => return Err(Errno::EINVAL),
    };
    if to.port() == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Some(to))
}
/// `address` as a `sockaddr_in` or `sockaddr_in6` of `family`: an IPv6
/// socket names an IPv4 address IPv4-mapped.
fn encode_address(family: Family, address: SocketAddr) -> Vec<u8> {
    let port = address.port().to_be_bytes();
    match (family, address) {
        (Family::V4, SocketAddr::V4(v4)) => {
            let mut raw = vec![0; 16];
            raw[..2].copy_from_slice(&AF_INET.to_le_bytes());
            raw[2..4].copy_from_slice(&port);
            raw[4..8].copy_from_slice(&v4.ip().octets());
            raw
        }
        (Family::V4, SocketAddr::V6(v6)) => encode_address(
            family,
            SocketAddr::from((
                v6.ip().to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
                v6.port(),
            )),
        ),
        (Family::V6, address) => {
            let (ip, flow, scope) = match address {
                SocketAddr::V4(v4) => (v4.ip().to_ipv6_mapped(), 0, 0),
                SocketAddr::V6(v6) => (*v6.ip(), v6.flowinfo(), v6.scope_id()),
            };
            let mut raw = vec![0; 28];
            raw[..2].copy_from_slice(&AF_INET6.to_le_bytes());
            raw[2..4].copy_from_slice(&port);
            raw[4..8].copy_from_slice(&flow.to_be_bytes());
            raw[8..24].copy_from_slice(&ip.octets());
            raw[24..28].copy_from_slice(&scope.to_le_bytes());
            raw
        }
    }
}
/// The `in_pktinfo` of an IPv4 datagram that came as `arrival`: its
/// device and the address that answers it, both 0 had the socket asked for
/// neither as it came, then its destination.
fn pktinfo4(arrival: &Arrival) -> [u8; 12] {
    let mut raw = [0; 12];
    if let Some(answering) = arrival.answering {
        raw[..4].copy_from_slice(&arrival.device.to_le_bytes());
        raw[4..8].copy_from_slice(&answering.octets());
    }
    if let IpAddr::V4(to) = arrival.to.ip() {
        raw[8..].copy_from_slice(&to.octets());
    }
    raw
}
/// The `in6_pktinfo` of a datagram that came as `arrival`: its
/// destination, IPv4-mapped for an IPv4 one, then its device, which for an
/// IPv4 one is `in_pktinfo`'s.
fn pktinfo6(arrival: &Arrival) -> [u8; 20] {
    let (ip, device) = match arrival.to.ip() {
        IpAddr::V4(to) => (
            to.to_ipv6_mapped(),
            arrival.answering.map_or(0, |_| arrival.device),
        ),
        IpAddr::V6(to) => (to, arrival.device),
    };
    let mut raw = [0; 20];
    raw[..16].copy_from_slice(&ip.octets());
    raw[16..].copy_from_slice(&device.to_le_bytes());
    raw
}
/// Writes `address` to `at` with its length at `len_at`, as
/// `move_addr_to_user`: the length read there first (EFAULT) bounds the
/// bytes written. Unless it is negative (EINVAL, nothing written), the full
/// length goes back before the address, which is then written up to the
/// page that faults (EFAULT).
pub(crate) fn write_address(
    c: &Context<'_>,
    address: &[u8],
    at: u64,
    len_at: u64,
) -> Result<(), Errno> {
    let mut raw = [0; 4];
    c.mem
        .read(GuestAddr(len_at), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    let given = i32::from_le_bytes(raw);
    if given >= 0 {
        c.mem
            .write(GuestAddr(len_at), &(address.len() as u32).to_le_bytes())
            .map_err(|_| Errno::EFAULT)?;
    }
    let room = usize::try_from(given).map_err(|_| Errno::EINVAL)?;
    let n = room.min(address.len());
    if c.copy_out(at, &address[..n]) != n {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// The system calls of an inet socket, `file` of descriptor `a[0]`.
pub(crate) fn dispatch(
    c: &mut Context<'_>,
    number: u64,
    a: [u64; 6],
    file: &Arc<dyn FileHandle>,
) -> Result<u64, Errno> {
    let socket = of(file).ok_or(ENOTSOCK)?;
    match number {
        // connect
        42 => {
            let raw = read_raw(c, a[1], a[2])?;
            connect_raw(c, socket, &raw, false)
        }
        // bind, to the guest's own addresses
        49 => {
            let raw = read_raw(c, a[1], a[2])?;
            socket.landlock(c, &raw, crate::landlock::Names::Bind)?;
            let may_serve = c
                .process
                .credentials
                .capable_in(CAP_NET_BIND_SERVICE, socket.network.owner());
            socket.bind(&raw, may_serve)
        }
        // listen
        50 => socket.listen(a[1]),
        // getsockname and getpeername
        51 | 52 => {
            let address = if number == 51 {
                socket.local()
            } else {
                socket.peer()?
            };
            let address = scoped(address, socket.options().device);
            write_address(c, &encode_address(socket.family, address), a[1], a[2])?;
            Ok(0)
        }
        48 => socket.shutdown(a[1]),
        54 => set_option(c, socket, a),
        55 => get_option(c, socket, a),
        44 => {
            let len = crate::sockets::user_buffer(a[1], a[2])?;
            let name = if a[4] != 0 {
                Some(read_raw(c, a[4], a[5])?)
            } else {
                None
            };
            let to = destination(c, socket, name.as_deref(), (len, a[3]))?;
            if socket.datagram {
                let send = |c: &mut Context<'_>, bytes: (&[u8], Option<Fault>)| {
                    send(c, file, socket, bytes, a[3], to)
                };
                let (bytes, fault) = datagram_sendable(c, &[(a[1], len)], len, send)?;
                return send(c, (&bytes, fault));
            }
            let take = stream_sendable(c, file, socket, &[(a[1], len)], (len, a[3]))?;
            let mut bytes = vec![0; take];
            c.mem
                .read(GuestAddr(a[1]), &mut bytes)
                .map_err(|_| Errno::EFAULT)?;
            send(
                c,
                file,
                socket,
                (&bytes, None),
                cut_short(a[3], take, len),
                to,
            )
        }
        45 => {
            let len = crate::sockets::user_buffer(a[1], a[2])?;
            let segments = [(a[1], len)];
            if a[3] & MSG_ERRQUEUE != 0 {
                let (count, _, name) =
                    receive_error(c, socket, crate::files::Memory::Guest(&segments))?;
                if a[4] != 0 {
                    write_address(c, &name, a[4], a[5])?;
                }
                return Ok(count as u64);
            }
            let room = crate::sockets::room_of(c, &segments);
            let mut bytes = Vec::new();
            let (received, faulted) =
                receive_in_part(c, file, socket, (&mut bytes, len), a[3], room)?;
            if a[3] & MSG_TRUNC == 0 || socket.datagram {
                let memory = crate::files::Memory::Guest(&segments);
                let found = (&received, room, faulted);
                peek_copied(c, socket, memory, &bytes, found, a[3])?;
            }
            if a[4] != 0 {
                let address = received
                    .from
                    .map(|from| encode_address(socket.family, from))
                    .unwrap_or_default();
                write_address(c, &address, a[4], a[5])?;
            }
            Ok(returned(&received, a[3], socket.datagram) as u64)
        }
        46 => {
            let header = crate::sockets::message_header(c, a[1], false)?;
            let name = match header.name {
                Some((at, len)) => Some(read_raw(c, at, len as u64)?),
                None => None,
            };
            // ____sys_sendmsg: a control buffer past INT_MAX, or one that
            // sock_kmalloc refuses, is ENOBUFS; it is copied before the data.
            if header.control_len >= crate::sockets::MAX_CONTROL {
                return Err(Errno(105));
            }
            let mut control = vec![0; header.control_len as usize];
            c.mem
                .read(GuestAddr(header.control), &mut control)
                .map_err(|_| Errno::EFAULT)?;
            let len = header.iov.iter().map(|&(_, len)| len).sum();
            let to = destination(c, socket, name.as_deref(), (len, a[2]))?;
            let mut flags = a[2];
            if !socket.datagram {
                check_stream_control(c, file, socket, &control, flags)?;
            }
            let (bytes, fault) = match header.memory() {
                crate::files::Memory::Guest(segments) if socket.datagram => {
                    datagram_sendable(c, segments, len, |c, (bytes, fault)| {
                        send_with(c, file, socket, (bytes, false, fault), flags, to, &control)
                    })?
                }
                crate::files::Memory::Guest(segments) => {
                    let take = stream_sendable(c, file, socket, segments, (len, a[2]))?;
                    flags = cut_short(flags, take, len);
                    (stream_bytes(c, segments, take)?, None)
                }
                memory => {
                    let mut bytes = Vec::new();
                    memory.gather(c, &mut bytes)?;
                    (bytes, None)
                }
            };
            // One that more may be added to is copied, as `__ip_append_data`
            // leaves its checksum to no device.
            let past_packet = header.past_packet && a[2] & MSG_MORE == 0;
            send_with(
                c,
                file,
                socket,
                (&bytes, past_packet, fault),
                flags,
                to,
                &control,
            )
        }
        47 => {
            let header = crate::sockets::received_header(c, a[1])?;
            if a[2] & MSG_ERRQUEUE != 0 {
                let (count, error, name) = receive_error(c, socket, header.memory())?;
                if header.has_name {
                    let at = header.name.map_or(0, |(at, _)| at);
                    write_address(c, &name, at, a[1] + 8)?;
                }
                let mut flags = MSG_ERRQUEUE as u32;
                if error.bytes.len() > count {
                    flags |= MSG_TRUNC as u32;
                }
                let mut room = (header.control, header.control_len);
                let (level, kind) = match socket.family {
                    Family::V4 => (0, 11),
                    Family::V6 => (41, 25),
                };
                // A stamp's time comes first (`sock_recv_timestamp`); any
                // other error's is the time its ICMP packet came, or, made
                // here, the time it is read, as for a datagram.
                let options = *socket.options();
                if let Some(at) = error.stamped
                    && header.control != 0
                    && options.timestamps.put_error(c, &mut room, at)
                {
                    flags |= MSG_CTRUNC;
                }
                if error.origin != ErrorOrigin::Timestamping && options.timestamps.wanted() {
                    let came = error.packet.and_then(|packet| packet.came);
                    let realtime = paludarium_host::ClockId::Realtime;
                    if let Some(at) = came.or_else(|| socket.host.clock(realtime).ok())
                        && (header.control == 0 || options.timestamps.put(c, &mut room, at))
                    {
                        flags |= MSG_CTRUNC;
                    }
                }
                if let Some(packet) = error.packet
                    && packet_controls(c, (socket.family, &options), &error, packet, &mut room)
                {
                    flags |= MSG_CTRUNC;
                }
                if header.control == 0
                    || crate::sockets::put_control_at(
                        c,
                        &mut room,
                        level,
                        kind,
                        &error.control(socket.family),
                    )
                {
                    flags |= MSG_CTRUNC;
                }
                let used = header.control_len - room.1;
                crate::sockets::header_write(c, a[1] + 48, &flags.to_le_bytes())?;
                crate::sockets::header_write(c, a[1] + 40, &used.to_le_bytes())?;
                return Ok(count as u64);
            }
            let total = header.iov.iter().map(|(_, len)| len).sum::<usize>();
            let room = header.memory().room(c);
            let mut bytes = Vec::new();
            let (received, faulted) =
                receive_in_part(c, file, socket, (&mut bytes, total), a[2], room)?;
            if a[2] & MSG_TRUNC == 0 || socket.datagram {
                let found = (&received, room, faulted);
                peek_copied(c, socket, header.memory(), &bytes, found, a[2])?;
            }
            let mut flags = 0u32;
            if received.truncated {
                flags |= MSG_TRUNC as u32;
            }
            // `tcp_recv_urg` marks the urgent byte, cut when no room took it.
            if received.urgent {
                flags |= MSG_OOB as u32;
                if total == 0 {
                    flags |= MSG_TRUNC as u32;
                }
            }
            if header.has_name {
                let address = received
                    .from
                    .map(|from| encode_address(socket.family, from))
                    .unwrap_or_default();
                let at = header.name.map_or(0, |(at, _)| at);
                write_address(c, &address, at, a[1] + 8)?;
            }
            // A datagram's timestamps, as `udp_recvmsg` gives them
            // (`sock_recv_timestamp`); with no control buffer, only
            // MSG_CTRUNC tells of them.
            let options = *socket.options();
            let timestamps = options.timestamps;
            let mut room = (header.control, header.control_len);
            if let Some(came) = received.came.filter(|_| timestamps.wanted())
                && (header.control == 0 || timestamps.put(c, &mut room, came))
            {
                flags |= MSG_CTRUNC;
            }
            // `TCP_INQ`: what is left to read, a peek's bytes too, and one
            // more for the other side's end (`tcp_inq_hint`).
            if options.kept.tell_left && !socket.datagram {
                let s = socket.lock();
                let left = s.stream.as_ref().map_or(0, |stream| {
                    let ended = stream.readiness().read_closed;
                    (stream.queued().0 + usize::from(ended)) as i32
                });
                drop(s);
                if header.control == 0
                    || crate::sockets::put_control_at(c, &mut room, 6, 36, &left.to_le_bytes())
                {
                    flags |= MSG_CTRUNC;
                }
            }
            // Then an IPv6 socket's `IPV6_RECVPKTINFO`, of an IPv4 datagram
            // too (`ip6_datagram_recv_common_ctl`); then `IP_PKTINFO` of an
            // IPv4 one, to an IPv6 socket too, and `IP_RECVTTL`'s TTL, or
            // `IPV6_RECVHOPLIMIT`'s hop limit of an IPv6 one, as an `int`
            // (`ip_cmsg_recv_offset`, `ip6_datagram_recv_specific_ctl`).
            if socket.datagram
                && let Some(from) = received.from
            {
                let v4 = plain(from.ip()).is_ipv4();
                let mut put = |level: u32, kind: u32, value: &[u8]| {
                    if header.control == 0
                        || crate::sockets::put_control_at(c, &mut room, level, kind, value)
                    {
                        flags |= MSG_CTRUNC;
                    }
                };
                // `sock_recv_mark` and `sock_recv_priority`.
                let (mark, priority) = received.marks;
                if options.receive_mark {
                    put(1, 36, &mark.to_le_bytes());
                }
                if options.receive_priority {
                    put(1, 12, &priority.to_le_bytes());
                }
                // A datagram taken whole says the size of its segments, an
                // `int`, while the socket has `UDP_GRO` (`udp_cmsg_recv`).
                if received.segment != 0 && options.udp_gro {
                    put(17, 104, &i32::from(received.segment).to_le_bytes());
                }
                let arrival = received.arrival;
                if let Some(arrival) = arrival.filter(|_| options.receive_pktinfo)
                    && socket.family == Family::V6
                {
                    put(41, 50, &pktinfo6(&arrival));
                }
                if let Some(arrival) = arrival.filter(|_| options.pktinfo && v4) {
                    put(0, 8, &pktinfo4(&arrival));
                }
                let (wanted, level, kind) = if v4 {
                    (options.receive_ttl, 0, 2)
                } else {
                    (options.receive_hops, 41, 52)
                };
                if wanted {
                    put(level, kind, &i32::from(received.ttl).to_le_bytes());
                }
                // Then `IP_RECVTOS`'s type of service, a byte, or
                // `IPV6_RECVTCLASS`'s traffic class, an `int`.
                let (wanted, kind) = if v4 {
                    (options.receive_tos, 1)
                } else {
                    (options.receive_tclass, 67)
                };
                let tclass = i32::from(received.tos).to_le_bytes();
                let value = if v4 { &[received.tos][..] } else { &tclass[..] };
                if wanted {
                    put(level, kind, value);
                }
                // Last, `IP_RECVORIGDSTADDR`'s destination of an IPv4 one, or
                // `IPV6_RECVORIGDSTADDR`'s of an IPv6 one.
                let wanted = if v4 {
                    options.receive_destination
                } else {
                    options.receive_destination6
                };
                if let Some(arrival) = arrival.filter(|_| wanted) {
                    let to = scoped(arrival.to, arrival.device);
                    let kind = if v4 { 20 } else { 74 };
                    let family = if v4 { Family::V4 } else { Family::V6 };
                    put(level, kind, &encode_address(family, to));
                }
            }
            let used = header.control_len - room.1;
            // `____sys_recvmsg` puts msg_flags back before msg_controllen.
            crate::sockets::header_write(c, a[1] + 48, &flags.to_le_bytes())?;
            crate::sockets::header_write(c, a[1] + 40, &used.to_le_bytes())?;
            Ok(returned(&received, a[2], socket.datagram) as u64)
        }
        _ => Err(Errno::ENOSYS),
    }
}
/// The connection `accept` takes on `socket`, made the caller's, with
/// `SOCK_NONBLOCK` of `flags` and its peer's address written to `at` (none
/// when 0) within the room `len` gives; with whether more wait. `nowait` is
/// as for [`InetSocket::accept`].
fn accepted(
    c: &mut Context<'_>,
    socket: &InetSocket,
    at: u64,
    len: u64,
    flags: u64,
    nowait: bool,
) -> Result<(Arc<InetSocket>, bool), Errno> {
    let (child, more) = socket.accept(c, nowait)?;
    child.own(c);
    child.embryo.store(false, Ordering::SeqCst);
    if flags & u64::from(NONBLOCK) != 0 {
        child.flags.store(2 | NONBLOCK, Ordering::SeqCst);
    }
    if at != 0 {
        let peer = child.remote().unwrap_or(match socket.family {
            Family::V4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            Family::V6 => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        });
        let peer = scoped(peer, child.options().device);
        write_address(c, &encode_address(socket.family, peer), at, len)?;
    }
    Ok((child, more))
}
/// An io_uring accept on `file` (`crate::sockets::accept_file`).
pub(crate) fn accept_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    at: u64,
    len: u64,
    flags: u64,
    nowait: bool,
) -> Result<(Arc<dyn FileHandle>, bool), Errno> {
    let socket = of(file).ok_or(ENOTSOCK)?;
    let (child, more) = accepted(c, socket, at, len, flags, nowait)?;
    Ok((child, more))
}
/// `connect` of `socket` to the address `raw`, as Landlock allows it;
/// `nowait` is as for [`InetSocket::connect`].
pub(crate) fn connect_raw(
    c: &mut Context<'_>,
    socket: &InetSocket,
    raw: &[u8],
    nowait: bool,
) -> Result<u64, Errno> {
    socket.landlock(c, raw, crate::landlock::Names::Connect)?;
    if !socket.datagram {
        let address = parse_address(socket.family, raw).map_err(|error| {
            // `__inet_stream_connect` looks at the state first.
            if socket.taken() { EISCONN } else { error }
        })?;
        return socket.connect(c, address, nowait);
    }
    // An IPv6 one takes an IPv4 address too (`__ip6_datagram_connect`).
    let address = if socket.family == Family::V6 && family_of(raw) == Some(AF_INET) {
        if socket.options().v6_only {
            Err(EAFNOSUPPORT)
        } else {
            ipv4_of(raw).map(|address| Some(mapped(address)))
        }
    } else {
        parse_address(socket.family, raw)
    };
    if address.is_err() && family_of(raw).is_some() {
        // `inet_dgram_connect` binds a port before the protocol looks at
        // the address.
        socket.take_port()?;
    }
    socket.connect(c, address?, nowait)
}
/// What fits of a packet in ICMP's error: 576 bytes of IPv4 less its
/// header and ICMP's (`icmp_send`), or IPv6's minimum MTU less its header
/// and ICMPv6's (`icmp6_send`); less the packet's own headers and UDP's.
const fn icmp_room(v4: bool) -> usize {
    if v4 { 576 - 28 - 28 } else { 1280 - 48 - 48 }
}
/// What the ICMP error that holds `kept` bytes of a UDP datagram's payload
/// takes of the receive buffer it is queued on, as x86-64 Linux 7.0 counts
/// its `truesize`: that of the packet `icmp_send` (or `icmp6_send`) made,
/// which quotes the datagram's IP and UDP headers before the bytes, and
/// whose own ICMP header is as long as a UDP one ([`truesize`]).
fn icmp_truesize(kept: usize, v4: bool) -> usize {
    truesize(if v4 { 28 } else { 48 } + kept, v4)
}
/// Moves the datagrams that have come to the reader's queue once it is
/// empty, as a read, `FIONREAD` or a blocking socket's poll does in Linux
/// (`skb_queue_splice_tail_init`).
fn refill(s: &mut State) {
    if s.reader == 0 {
        s.reader = s.inbox.len();
    }
}
/// Gives back what a datagram taken from the reader's queue took of the
/// receive buffer, as Linux's `udp_rmem_release`: it is held back while
/// all that is held stays under a quarter of `SO_RCVBUF` (the
/// `forward_threshold` that setting it gives) and another datagram waits
/// in that queue; otherwise all of it goes back at once, and the
/// datagrams that came meanwhile join the queue. What is held still
/// counts against the buffer for the datagrams and errors that come.
fn release(s: &mut State, size: usize, receive_buffer: i32) {
    s.deficit += size;
    let threshold = usize::try_from(receive_buffer >> 2).unwrap_or(0);
    if s.deficit < threshold && s.reader > 0 {
        return;
    }
    s.rmem -= s.deficit;
    s.deficit = 0;
    s.reader = s.inbox.len();
}
/// Takes the first datagram from the reader's queue, giving back what it
/// took of the receive buffer as Linux does ([`release`]).
fn take(s: &mut State, receive_buffer: i32) -> Option<Datagram> {
    refill(s);
    let datagram = s.inbox.pop_front()?;
    paludarium_host::net::fit(&mut s.inbox);
    s.reader -= 1;
    release(s, datagram.size, receive_buffer);
    Some(datagram)
}
/// Queues `error` on the socket's error queue where the receive buffer has
/// room for it, which it then takes (`sock_queue_err_skb`): not where it
/// would fill `SO_RCVBUF`, nor reach it, however empty the buffer is, nor
/// where the memory limit has none. Whether it was queued; one that was not
/// is dropped, and counted nowhere.
fn queue_error(
    hub: &ReadinessHub,
    s: &mut State,
    options: &Options,
    mut error: QueuedError,
) -> bool {
    // The buffer first, so that one it has no room for takes none of the
    // memory limit from others even for a moment.
    if !error_fits(s, options, error.size) {
        return false;
    }
    let Some(held) = hub.hold(error.size) else {
        return false;
    };
    error._held = held;
    queue_held_error(s, options, error)
}
/// Whether the receive buffer has room for an error that takes `size`.
fn error_fits(s: &State, options: &Options, size: usize) -> bool {
    s.rmem + size < usize::try_from(options.receive_buffer).unwrap_or(0)
}
/// [`queue_error`] of one that counts against the memory limit already.
fn queue_held_error(s: &mut State, options: &Options, error: QueuedError) -> bool {
    if !error_fits(s, options, error.size) {
        return false;
    }
    s.rmem += error.size;
    s.came.others += 1;
    s.errors.push_back(error);
    true
}
/// The transmit stamps a datagram of the `socket` asks for, whose `SO_RCVBUF`
/// is `buffer`: those `made`, and how many of them then `queued` ([`count`])
/// that it is not told of yet.
struct Stamps<'a> {
    socket: &'a InetSocket,
    buffer: usize,
    made: Vec<QueuedError>,
    queued: usize,
}
/// A datagram on its way out of its socket's send buffer, and the stamps it
/// asks for.
struct Leaving<'a> {
    buffer: Option<InBuffer>,
    stamps: Option<Stamps<'a>>,
}
impl Leaving<'_> {
    /// Queues the stamps of one that comes to no socket, as far as there is
    /// room for them, and tells of it.
    fn show(mut self) {
        // Nothing here ends a process.
        let _ = count(&[], self.stamps.as_mut());
        self.tell();
    }
    /// Tells the socket of the stamps queued ([`count`]), and that the
    /// datagram has left, before that comes anywhere: `sock_wfree` wakes for
    /// output as the device takes it.
    fn tell(self) {
        if let Some(stamps) = self.stamps {
            for _ in 0..stamps.queued {
                stamps.socket.report_error();
            }
        }
        drop(self.buffer);
    }
}
/// Why a socket drops a datagram as it comes.
#[derive(Clone, Copy)]
enum Lost {
    /// Its filter keeps none of it.
    Filtered,
    /// Its receive buffer has no room for it.
    Full,
}
/// A datagram, or a segment of one, on its way into `receiver`.
struct Arriving<'a> {
    receiver: &'a InetSocket,
    from: SocketAddr,
    bytes: &'a [u8],
    /// How many of its bytes the receiver's filter keeps.
    kept: usize,
    segment: u16,
    /// Its mark and priority.
    marks: (u32, u32),
    arrival: Arrival,
    /// What it takes of the receive buffer, and of the memory limit.
    size: usize,
    /// The receiver's `SO_RCVBUF`.
    buffer: usize,
    /// The receive buffer has room for it ([`count`]).
    placed: Cell<bool>,
}
/// Whether a receive buffer of `buffer` bytes (`SO_RCVBUF`), `taken` of them,
/// has no room for a datagram that takes `size`: where it would go past them
/// while something waits, as Linux's `__udp_enqueue_schedule_skb` drops it. An
/// empty buffer takes one of any size, unless `SO_RCVBUF` is over half of
/// `INT_MAX`, which `SO_RCVBUFFORCE`, or `net.core.rmem_default` or
/// `rmem_max` near `INT_MAX`, gives. No datagram is that large, so only the
/// first clause drops.
fn is_full(taken: usize, size: usize, buffer: usize) -> bool {
    taken + size > buffer && (taken > 0 || buffer > (i32::MAX >> 1) as usize)
}
/// Counts what is `arriving`, and the `stamps` of what sent it, against the
/// receive buffers and the memory limit, and queues the stamps. Gives what the
/// datagrams take of the limit; `ENOMEM` where they do not fit, and the
/// process that sends them ends, with nothing counted and no stamp queued.
///
/// It is all decided before any of it counts, with every socket it is about
/// locked, so nothing that then does not fit takes room from what others send
/// even for a moment. No other call locks the state of two UDP sockets at once;
/// this one locks them in the order of their addresses, so that two of it do
/// not wait for each other.
///
/// The stamps find their places in the receive buffer first, as they are made
/// before the datagram comes to any socket, which so finds the place of each
/// taken, also of one then lost. The memory limit has room for the
/// datagrams first: a stamp it has none left for is lost, as one the buffer
/// has none for is, and ends nobody.
fn count(arriving: &[Arriving<'_>], stamps: Option<&mut Stamps<'_>>) -> Result<HeldBytes, Errno> {
    let own = stamps.as_ref().map(|stamps| stamps.socket);
    let mut sockets: Vec<&InetSocket> = arriving.iter().map(|one| one.receiver).collect();
    sockets.extend(own);
    let address = |socket: &InetSocket| std::ptr::from_ref(socket);
    sockets.sort_unstable_by_key(|socket| address(socket));
    sockets.dedup_by_key(|socket| address(socket));
    // Each with how much of its buffer is taken once all this is.
    let mut locked: Vec<_> = sockets
        .iter()
        .map(|socket| {
            let s = socket.lock();
            let taken = s.rmem;
            (s, taken)
        })
        .collect();
    // Where a socket is, which is among them.
    let place = |socket: &InetSocket| sockets.partition_point(|one| address(one) < address(socket));
    let mut wanted = Vec::new();
    if let Some(stamps) = &stamps {
        let taken = &mut locked[place(stamps.socket)].1;
        for stamp in &stamps.made {
            let fits = *taken + stamp.size < stamps.buffer;
            if fits {
                *taken += stamp.size;
            }
            wanted.push(fits);
        }
    }
    let mut whole = 0;
    for one in arriving {
        let taken = &mut locked[place(one.receiver)].1;
        let full = is_full(*taken, one.size, one.buffer);
        if !full {
            *taken += one.size;
            whole += one.size;
        }
        one.placed.set(!full);
    }
    let held = match arriving.first() {
        Some(first) => first.receiver.hub.hold_sent(whole)?,
        None => HeldBytes::default(),
    };
    for one in arriving.iter().filter(|one| one.placed.get()) {
        locked[place(one.receiver)].0.rmem += one.size;
    }
    if let Some(stamps) = stamps {
        let s = &mut locked[place(stamps.socket)].0;
        let made = stamps.made.drain(..).zip(wanted);
        for mut stamp in made.filter_map(|(stamp, fits)| fits.then_some(stamp)) {
            let Some(held) = stamps.socket.hub.hold(stamp.size) else {
                break;
            };
            stamp._held = held;
            s.rmem += stamp.size;
            s.came.others += 1;
            s.errors.push_back(stamp);
            stamps.queued += 1;
        }
    }
    Ok(held)
}
/// The datagram of `bytes` from `from`, sent as `sent` says, comes to each of
/// `copies`: a socket, the device it comes in on there, which `recvfrom` gives
/// as the scope ID of a sender that needs one (`ipv6_iface_scope_id` of
/// `inet6_iif`), and the way it came.
/// All of it counts first, with the `stamps` ([`count`]), and comes nowhere
/// where the memory limit has no room for it (`ENOMEM`), which no receiver
/// counts as a drop. Then the sockets hear of it, after their sender of its
/// stamps.
fn deliver(
    copies: impl IntoIterator<Item = (Arc<InetSocket>, u32, arrival::Way)>,
    from: SocketAddr,
    bytes: &[u8],
    (sent, page): (&arrival::Sent, Option<&Arc<PageHold>>),
    mut leaving: Leaving<'_>,
) -> Result<(), Errno> {
    let copies: Vec<_> = copies.into_iter().collect();
    let (mut arriving, mut lost) = (Vec::new(), Vec::new());
    for (receiver, iif, way) in &copies {
        let into = (&mut arriving, &mut lost);
        receiver.take_in(scoped(from, *iif), bytes, (*iif, *way), sent, into);
    }
    let mut held = count(&arriving, leaving.stamps.as_mut())?;
    for (receiver, how) in lost {
        receiver.lose(plain(from.ip()).is_ipv6(), how);
    }
    leaving.tell();
    for one in arriving {
        let held = one.placed.get().then(|| held.split(one.size));
        one.receiver.put(one, held, (sent, page));
    }
    Ok(())
}
/// Empties the socket's error queue, giving back what its errors took of
/// the receive buffer (`skb_errqueue_purge`).
fn clear_errors(s: &mut State) {
    InetSocket::collect_stamps(s);
    for error in core::mem::take(&mut s.errors) {
        s.give_room(error.size);
    }
}
/// The control messages of the ICMP packet `packet` that brought `error`
/// that a socket of `family` with `options` asks for, put in `room`, as of
/// a datagram: an IPv6 socket's `IPV6_RECVPKTINFO`, then of an IPv6 packet
/// its `IPV6_RECVHOPLIMIT` and `IPV6_RECVTCLASS` (`ip6_datagram_recv_ctl`),
/// of an IPv4 one `IP_PKTINFO`, `IP_RECVTTL` and `IP_RECVTOS`
/// (`ip_cmsg_recv`), then either's original destination. Its packet
/// information has the device it came in on,
/// and an answering address of 0 (`inet_skb_parm`'s, as nothing set it).
/// Whether any was cut (`MSG_CTRUNC`), as all are with no control buffer.
fn packet_controls(
    c: &mut Context<'_>,
    (family, options): (Family, &Options),
    error: &QueuedError,
    packet: IcmpPacket,
    room: &mut (u64, u64),
) -> bool {
    let mut cut = false;
    let none = room.0 == 0;
    let mut put = |level: u32, kind: u32, value: &[u8]| {
        cut |= none || crate::sockets::put_control_at(c, room, level, kind, value);
    };
    let v4 = packet.to.is_ipv4();
    let arrival = Arrival {
        to: SocketAddr::new(packet.to, 0),
        device: error.device,
        answering: Some(Ipv4Addr::UNSPECIFIED),
    };
    if family == Family::V6 && options.receive_pktinfo {
        put(41, 50, &pktinfo6(&arrival));
    }
    if v4 {
        if options.pktinfo {
            put(0, 8, &pktinfo4(&arrival));
        }
        if options.receive_ttl {
            put(0, 2, &i32::from(packet.ttl).to_le_bytes());
        }
        if options.receive_tos {
            put(0, 1, &[packet.tos]);
        }
    } else {
        if options.receive_hops {
            put(41, 52, &i32::from(packet.ttl).to_le_bytes());
        }
        if options.receive_tclass {
            put(41, 67, &i32::from(packet.tos).to_le_bytes());
        }
    }
    // Last, `IP_RECVORIGDSTADDR`'s or `IPV6_RECVORIGDSTADDR`'s message: the
    // packet's destination, and as its port the second two bytes of its
    // transport header, which the error has set at the payload it holds,
    // none where that has fewer than four (`ip_cmsg_recv_dstaddr`,
    // `ip6_datagram_recv_specific_ctl`).
    let wanted = if v4 {
        options.receive_destination
    } else {
        options.receive_destination6
    };
    if wanted && let [_, _, high, low, ..] = error.bytes[..] {
        let to = scoped(
            SocketAddr::new(packet.to, u16::from_be_bytes([high, low])),
            error.device,
        );
        let (level, kind, family) = if v4 {
            (0, 20, Family::V4)
        } else {
            (41, 74, Family::V6)
        };
        put(level, kind, &encode_address(family, to));
    }
    cut
}
/// A receive of `MSG_ERRQUEUE` into `segments` (`ip_recv_error`,
/// `ipv6_recv_error`), of a socket of either protocol: the first queued
/// error, or `EAGAIN` at once for none, whose payload it copies as far as
/// the segments go. A fault is `EFAULT`, the error gone. With the count
/// copied, it gives the error and the name of the packet's destination.
///
/// A stamp has no name, as it has no port
/// (`ipv4_datagram_support_addr`, `ipv6_datagram_support_addr`), and
/// names the packet's source as the offender only where it came from a
/// device: of an IPv4 socket, only with `SOF_TIMESTAMPING_OPT_CMSG`
/// (`ipv4_datagram_support_cmsg`, `ip6_datagram_support_cmsg`).
fn receive_error(
    c: &mut Context<'_>,
    socket: &InetSocket,
    memory: crate::files::Memory<'_>,
) -> Result<(usize, QueuedError, Vec<u8>), Errno> {
    let mut error = socket.take_queued_error().ok_or(Errno::EAGAIN)?;
    let count = memory.total().min(error.bytes.len());
    let room = memory.room(c);
    fault_copied(c, memory, &error.bytes, (count, room, room < count))?;
    if error.origin == ErrorOrigin::Timestamping {
        let named = error.device != 0
            && (socket.family == Family::V6 || socket.options().timestamps.packet_messages());
        if !named {
            error.offender = None;
        }
        return Ok((count, error, Vec::new()));
    }
    // Every other origin here is named, of a port of 0 too.
    let name = encode_address(socket.family, scoped(error.to, error.device));
    Ok((count, error, name))
}
/// What a receive returns: with `MSG_TRUNC`, a datagram's whole length.
fn returned(received: &Received, flags: u64, datagram: bool) -> usize {
    if datagram && flags & MSG_TRUNC != 0 {
        received.length
    } else {
        received.count
    }
}
fn send(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    (bytes, fault): (&[u8], Option<Fault>),
    flags: u64,
    to: Option<SocketAddr>,
) -> Result<u64, Errno> {
    send_with(c, file, socket, (bytes, false, fault), flags, to, &[])
}
/// The bytes of a TCP send of `len` that go when only its first `readable`
/// can be read. `tcp_sendmsg_locked` copies a piece at a time, each whole
/// or not at all (`copy_from_iter_full`), and returns the pieces before the
/// one that faults. A piece ends where its buffer (`skb`) holds `goal`
/// bytes, counting the `tail` bytes of an unsent one the send goes on in,
/// or where the 32 KiB page fragment it is copied into ends, which the send
/// finds at `page`; a new page comes when fewer than 32 bytes are left of
/// one (`skb_page_frag_refill`).
pub(crate) fn sent_before_fault(
    goal: u32,
    tail: u64,
    page: u64,
    readable: usize,
    len: usize,
) -> usize {
    pieces(goal, tail, page, readable as u64, len as u64).0 as usize
}
/// The size of a page fragment: an order-3 page (`SKB_FRAG_PAGE_ORDER`).
const FRAGMENT: u64 = 32 * 1024;
/// The pieces of [`sent_before_fault`]: the bytes that go, where in its
/// page the fragment is after them, and whether it took a new page.
fn pieces(goal: u32, tail: u64, mut page: u64, readable: u64, len: u64) -> (u64, u64, bool) {
    let goal = u64::from(goal.max(1));
    let mut buffer = tail % goal;
    let (mut copied, mut new) = (0, false);
    while copied < len {
        if buffer == goal {
            buffer = 0;
        }
        if page + 32 > FRAGMENT {
            page = 0;
            new = true;
        }
        let piece = (goal - buffer).min(len - copied).min(FRAGMENT - page);
        if copied + piece > readable {
            break;
        }
        copied += piece;
        buffer += piece;
        page += piece;
    }
    (copied, page, new)
}
/// An IPv4 connect to `to` makes it where a corked IPv4 datagram goes, as
/// both use the socket's `inet->cork.fl` (`ip4_datagram_connect`).
fn corked_to(s: &mut State, to: SocketAddr) {
    if let Some(cork) = s.cork.as_mut()
        && cork.v4
        && plain(to.ip()).is_ipv4()
    {
        cork.to = to;
    }
}
/// The most bytes any datagram holds, of IPv6 if `v6`: 65535 less the UDP
/// header, and IPv4's.
fn datagram_most(v6: bool) -> usize {
    if v6 { 65_527 } else { 65_507 }
}
/// The size of the segments a datagram of `len` bytes, of IPv6 if `v6`,
/// sent with segments of `segment` bytes (0 for none) through a route of
/// MTU `mtu`, goes in, as `udp_send_skb` (or `udp_v6_send_skb`) checks it
/// once it is made: none where it takes no more than one, `EMSGSIZE` where
/// a segment and its headers are more than the route takes, and `EINVAL`
/// for more than [`UDP_MAX_SEGMENTS`] segments.
fn segments(segment: u16, len: usize, v6: bool, mtu: usize) -> Result<u16, Errno> {
    if segment == 0 {
        return Ok(0);
    }
    let size = usize::from(segment);
    let headers = if v6 { 48 } else { 28 };
    if headers + len.min(size) > mtu {
        return Err(EMSGSIZE);
    }
    if len > size * UDP_MAX_SEGMENTS {
        return Err(Errno::EINVAL);
    }
    Ok(if len > size { segment } else { 0 })
}
/// The most segments a datagram sent in them goes in (`UDP_MAX_SEGMENTS`).
const UDP_MAX_SEGMENTS: usize = 128;
/// What a UDP datagram's packet takes beside its bytes, of IPv6 if `v6`:
/// its IP header, the UDP header, and the room for the link header (and an
/// IPv6 fragment header) ([`datagram_parts`]).
fn datagram_overhead(v6: bool) -> (usize, usize, usize) {
    if v6 { (40, 8, 24) } else { (20, 8, 31) }
}
/// Whether any packet of a UDP datagram of `len` bytes, of IPv6 if `v6`,
/// carries its bytes in page fragments ([`datagram_parts`]): none can when
/// the whole datagram's head would take less than
/// [`crate::skb::MAX_ALLOC`], as no packet carries more than all of it.
fn datagram_paged(len: usize, v6: bool) -> bool {
    let (ip, udp, room) = datagram_overhead(v6);
    ip + udp + len + room >= crate::skb::MAX_ALLOC
}
/// The packets of a UDP datagram of `len` bytes, of IPv6 if `v6`, out
/// through a device of MTU `mtu`, in order: how many of its bytes each
/// carries, and whether it carries them in page fragments, as
/// `__ip_append_data` (or `__ip6_append_data`) puts them where a packet's
/// head would take [`crate::skb::MAX_ALLOC`] or more: its IP header, its
/// part of the UDP header and bytes, and the room for the link header (and
/// an IPv6 fragment header), as [`packet_truesizes`] counts them.
/// One sent in segments (`segmented`) goes in one packet whose head has
/// only its headers, all its bytes in page fragments (`__ip_append_data`'s
/// `paged`).
fn datagram_parts(len: usize, v6: bool, mtu: usize, segmented: bool) -> Vec<(usize, bool)> {
    let (ip, udp, room) = datagram_overhead(v6);
    let paged = |part: usize| ip + part + room >= crate::skb::MAX_ALLOC;
    if segmented {
        return vec![(len, len > 0)];
    }
    if ip + udp + len <= mtu {
        return vec![(len, paged(udp + len))];
    }
    let most = if v6 {
        ((mtu - ip) & !7) - 8
    } else {
        (mtu - ip) & !7
    };
    let mut left = udp + len;
    let mut parts = Vec::new();
    while left > 0 {
        let part = left.min(most);
        let header = if parts.is_empty() { udp } else { 0 };
        parts.push((part - header, paged(part)));
        left -= part;
    }
    parts
}
/// How a datagram of `parts` ([`datagram_parts`]) whose first `readable`
/// bytes can be read is copied into a thread's page fragment, found at
/// `page`: `None` when it has no part in page fragments, else whether all
/// of it was copied, where in its page the fragment is after the pieces
/// that were, and whether it took a new page. Each piece of a part in page
/// fragments ends where its part or the page does, and is copied whole or
/// not at all, as is a part in the packet's head; the copy stops at the
/// first that faults.
fn datagram_pieces(
    parts: &[(usize, bool)],
    mut page: u64,
    readable: usize,
) -> Option<(bool, u64, bool)> {
    if !parts.iter().any(|&(_, paged)| paged) {
        return None;
    }
    let (mut at, mut new) = (0, false);
    for &(len, paged) in parts {
        if !paged {
            if at + len > readable {
                return Some((false, page, new));
            }
            at += len;
            continue;
        }
        let mut left = len as u64;
        while left > 0 {
            if page + 32 > FRAGMENT {
                page = 0;
                new = true;
            }
            let piece = left.min(FRAGMENT - page);
            if at + piece as usize > readable {
                return Some((false, page, new));
            }
            at += piece as usize;
            left -= piece;
            page += piece;
        }
    }
    Some((true, page, new))
}
/// What a datagram's buffers hold while they wait to be read: the page
/// fragment its bytes were copied into ([`PageFragment`]).
#[derive(Debug)]
pub(crate) struct PageHold;
/// What holds a thread's page fragment: the bytes of a connection's side
/// up to an end in its stream, or a datagram's buffers.
/// A connection's, with its bytes there from the first up to the end,
/// holds it too while a transmit stamp of any of them waits.
enum Holder {
    Stream(std::sync::Weak<Link>, usize, (u64, u64)),
    Datagram(std::sync::Weak<PageHold>),
}
#[cfg(test)]
thread_local! {
    /// How many holders this thread's fragments looked at.
    pub(crate) static HOLDERS_LOOKED_AT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}
impl Holder {
    fn holds(&self) -> bool {
        #[cfg(test)]
        HOLDERS_LOOKED_AT.with(|n| n.set(n.get() + 1));
        match self {
            Self::Stream(link, side, (first, end)) => link.upgrade().is_some_and(|link| {
                link.holds(*side, *end) || link.stamps_hold(*side, (*first, *end))
            }),
            Self::Datagram(hold) => hold.strong_count() > 0,
        }
    }
}
/// The page a thread copies its TCP sends and its long UDP datagrams into
/// (`current->task_frag`), shared by every socket it sends on: where the
/// next copy goes in it, and what of those is not yet done with: the
/// connections whose bytes there are not yet acknowledged or not yet read,
/// each with its side and the end of its last bytes in the page in that
/// side's stream, and the datagrams not yet read. Their buffers hold the
/// page, so a send goes on in it after them; once none holds it, a send
/// starts it again (`skb_page_frag_refill`). Linux frees a received buffer
/// only once it is read whole, which is taken here as its last byte being
/// read.
///
/// A holder that no longer holds the page never holds it again (what was
/// read and acknowledged stays so, and a dropped buffer stays dropped), so
/// such holders are dropped only once the list has doubled, not on every
/// copy, and each connection side's holder is found through `streams`: a
/// thread that sends on many connections does not look at all of them on
/// every send.
#[derive(Default)]
pub(crate) struct PageFragment {
    offset: Option<u64>,
    holders: Vec<Holder>,
    /// Where each connection side's holder is in `holders`, by its link's
    /// address and the side.
    streams: std::collections::HashMap<(usize, usize), usize>,
    /// How long `holders` may grow before those that no longer hold the
    /// page are dropped.
    prune_at: usize,
}
/// The fewest holders kept before any that no longer hold the page are
/// dropped.
const PRUNE_FROM: usize = 16;
/// A new task starts with no page (`copy_process`).
impl Clone for PageFragment {
    fn clone(&self) -> Self {
        Self::default()
    }
}
/// Fragments do not tell threads apart.
impl PartialEq for PageFragment {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for PageFragment {}
impl std::fmt::Debug for PageFragment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageFragment")
            .field("offset", &self.offset)
            .field("holders", &self.holders.len())
            .finish()
    }
}
impl PageFragment {
    /// Where the next copy goes in the page: after the bytes copied there
    /// while a buffer holds it, else at its start.
    pub(crate) fn start(&self) -> u64 {
        // The newest holders are the likeliest to hold it still.
        let held = self.holders.iter().rev().any(Holder::holds);
        self.offset.filter(|_| held).unwrap_or(0)
    }
    /// A send from `page` copied pieces that leave the fragment at
    /// `after`, in a `new` page, into `side` of `link` up to `end`.
    fn copied(
        &mut self,
        page: u64,
        (after, new): (u64, bool),
        (link, side, end): (&Arc<Link>, usize, u64),
    ) {
        self.moved(page, (after, new));
        // Its bytes in this page: those after where the send began in it,
        // and with them those of its holder there that still holds it.
        let mut first = end - (after - if new { 0 } else { page });
        let key = (Arc::as_ptr(link) as usize, side);
        let holder = |first| Holder::Stream(Arc::downgrade(link), side, (first, end));
        match self.streams.get(&key) {
            Some(&at) => {
                if let Holder::Stream(_, _, (held_first, _)) = &self.holders[at]
                    && self.holders[at].holds()
                {
                    first = *held_first;
                }
                self.holders[at] = holder(first);
            }
            None => {
                self.streams.insert(key, self.holders.len());
                self.holders.push(holder(first));
            }
        }
    }
    /// A datagram's copy from `page` left the fragment at `after`, in a
    /// `new` page ([`datagram_pieces`]); `hold`, when it was copied whole,
    /// is what its buffers hold the page with.
    fn copied_datagram(
        &mut self,
        page: u64,
        (after, new): (u64, bool),
        hold: Option<&Arc<PageHold>>,
    ) {
        self.moved(page, (after, new));
        if let Some(hold) = hold {
            self.holders.push(Holder::Datagram(Arc::downgrade(hold)));
        }
    }
    /// A copy from `page` left the fragment at `after`, in a `new` page:
    /// what held the page it left no longer counts, nor does what no longer
    /// holds the page.
    fn moved(&mut self, page: u64, (after, new): (u64, bool)) {
        if new || page == 0 {
            self.holders.clear();
            self.streams.clear();
            self.prune_at = PRUNE_FROM;
        } else if self.holders.len() >= self.prune_at.max(PRUNE_FROM) {
            self.holders.retain(Holder::holds);
            self.streams.clear();
            for (at, holder) in self.holders.iter().enumerate() {
                if let Holder::Stream(link, side, _) = holder {
                    self.streams.insert((link.as_ptr() as usize, *side), at);
                }
            }
            self.prune_at = (2 * self.holders.len()).max(PRUNE_FROM);
        }
        self.offset = Some(after);
    }
}
/// Refuses a TCP send with `flags` for its `control`, as
/// `tcp_sendmsg_locked`: once the connection is open, for sending too, which
/// it waits for, and before it looks for room or at the memory.
fn check_stream_control(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    control: &[u8],
    flags: u64,
) -> Result<(), Errno> {
    let Err(error) = stream_control(control, may_mark(c, socket)) else {
        return Ok(());
    };
    let (nosignal, dontwait) = (flags & MSG_NOSIGNAL != 0, flags & MSG_DONTWAIT != 0);
    crate::files::write_total(c, file, 0, nosignal, dontwait, |_, _| {
        socket.check_stream_send(false).map(|()| 0)
    })?;
    Err(error)
}
/// How many bytes of `segments`, `len` in all, a TCP send with `flags`
/// takes: all of them when they can all be read, else the pieces before the
/// fault ([`InetSocket::sent_before_fault`]), and with none of those the
/// copy's `EFAULT`, which counts the fault as the copy takes it. What comes
/// before the memory is done first ([`crate::sockets::before_memory`]).
fn stream_sendable(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    segments: &[(u64, usize)],
    (len, flags): (usize, u64),
) -> Result<usize, Errno> {
    if segments
        .iter()
        .all(|&(base, length)| c.mem.readable_now(GuestAddr(base), length))
    {
        return Ok(len);
    }
    let (nosignal, dontwait) = (flags & MSG_NOSIGNAL != 0, flags & MSG_DONTWAIT != 0);
    crate::sockets::before_memory(c, file, len, nosignal, dontwait)?;
    if segments
        .iter()
        .all(|&(base, length)| c.mem.check_read(GuestAddr(base), length).is_ok())
    {
        return Ok(len);
    }
    let mut readable = 0;
    for &(base, length) in segments {
        let here = crate::inotify::readable(c, base, length);
        readable += here;
        if here < length || readable >= len {
            break;
        }
    }
    let take = socket.sent_before_fault(&c.process.fragment, readable.min(len), len);
    let error = segments
        .iter()
        .find_map(|&(base, length)| c.copy_checked(base, length, false).err())
        .unwrap_or(Errno::EFAULT);
    match take {
        0 => Err(error),
        take => Ok(take),
    }
}
/// The first `take` bytes of `segments`.
fn stream_bytes(c: &Context<'_>, segments: &[(u64, usize)], take: usize) -> Result<Vec<u8>, Errno> {
    let mut bytes = Vec::with_capacity(take);
    for &(base, length) in segments {
        let n = length.min(take - bytes.len());
        if n == 0 {
            break;
        }
        let start = bytes.len();
        bytes.resize(start + n, 0);
        c.mem
            .read(GuestAddr(base), &mut bytes[start..])
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(bytes)
}
/// A send's `flags` for the `take` of its `len` bytes that go: one cut
/// short by a fault does not end a record, as `MSG_EOR` marks the buffer
/// only once the whole message is copied.
fn cut_short(flags: u64, take: usize, len: usize) -> u64 {
    if take < len { flags & !MSG_EOR } else { flags }
}
/// The bytes of a datagram send from `segments`, `len` in all: at most one
/// past the 65,535 any datagram may hold, which is enough for its length to
/// be refused, and, where a byte of those could not be read, how many could
/// before it: that is `EFAULT` only where the datagram is copied
/// ([`InetSocket::send_datagram`]).
/// Linux checks its length, and for IPv6 its route, before it copies a byte
/// (`udp_sendmsg`, `__ip6_append_data`), so bytes it never reaches are
/// neither read nor reserved.
fn datagram_bytes(
    c: &Context<'_>,
    segments: &[(u64, usize)],
    len: usize,
) -> (Vec<u8>, Option<Fault>) {
    let mut bytes = vec![0; len.min(65_536)];
    let mut done = 0;
    for &(base, length) in segments {
        if done == bytes.len() {
            break;
        }
        let want = length.min(bytes.len() - done);
        let readable = crate::inotify::readable(c, base, want);
        if readable > 0
            && c.mem
                .read(GuestAddr(base), &mut bytes[done..done + readable])
                .is_err()
        {
            return (bytes, Some(Fault::At(done)));
        }
        done += readable;
        if readable < want {
            return (bytes, Some(Fault::At(done)));
        }
    }
    (bytes, None)
}
/// Why a datagram has not all its bytes.
#[derive(Clone, Copy)]
enum Fault {
    /// The bytes from here on cannot be read.
    At(usize),
    /// They are not read yet: the send only looks at what comes before them,
    /// and is `EFAULT` once nothing else refuses it. It changes nothing of a
    /// corked datagram, which it would add to.
    Look,
}
/// [`datagram_bytes`] of a UDP send, whose `look` at its route and socket
/// ([`Fault::Look`]) comes before its memory where that is not all there.
fn datagram_sendable(
    c: &mut Context<'_>,
    segments: &[(u64, usize)],
    len: usize,
    look: impl FnOnce(&mut Context<'_>, (&[u8], Option<Fault>)) -> Result<u64, Errno>,
) -> Result<(Vec<u8>, Option<Fault>), Errno> {
    let ready = paludarium_mmu::faults::unresolved(|| datagram_bytes(c, segments, len));
    if ready.1.is_none() {
        return Ok(ready);
    }
    if let Err(error) = look(c, (&ready.0, Some(Fault::Look)))
        && error != Errno::EFAULT
    {
        return Err(error);
    }
    Ok(datagram_bytes(c, segments, len))
}
/// A `write` or `writev` of a UDP socket from `segments`, `len` in all
/// ([`datagram_bytes`]): its datagram filters run as the writer.
pub(crate) fn write_guest(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    len: usize,
    nosignal: bool,
    dontwait: bool,
) -> Result<u64, Errno> {
    let socket = of(file).ok_or(ENOTSOCK)?;
    socket.landlock_send(c, None, 0)?;
    let ids = (c.process.credentials.uid, c.process.credentials.gid);
    let send = |c: &mut Context<'_>, (bytes, fault): (&[u8], Option<Fault>)| {
        crate::files::write_total(c, file, bytes.len(), nosignal, dontwait, |c, done| {
            let fragment = Some(&mut c.process.fragment);
            socket.send_datagram(
                (&bytes[done..], false, fault),
                (None, fragment),
                (ids, 0, false),
                &[],
            )
        })
    };
    let (bytes, fault) = datagram_sendable(c, segments, len, send)?;
    send(c, (&bytes, fault))
}
/// [`send`] with sendmsg's control buffer `control`, which a datagram's
/// [`DatagramControl`] reads and TCP passes over. With the bytes, whether
/// they are [`MessageHeader::past_packet`](crate::sockets::MessageHeader),
/// and, for a datagram's that could not all be read, how many could before
/// the first that could not ([`datagram_bytes`]).
fn send_with(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    (bytes, past_packet, fault): (&[u8], bool, Option<Fault>),
    flags: u64,
    to: Option<SocketAddr>,
    control: &[u8],
) -> Result<u64, Errno> {
    // UDP has no urgent data: over IPv4 a send of it is refused, also one
    // with no peer, and over IPv6 it goes as any other.
    if flags & MSG_OOB != 0
        && socket.datagram
        && to
            .or_else(|| socket.lock().peer)
            .map_or(socket.family == Family::V4, |to| plain(to.ip()).is_ipv4())
    {
        return Err(EOPNOTSUPP);
    }
    // TCP ignores the address of a connected socket's send.
    let to = if socket.datagram { to } else { None };
    let may_mark = may_mark(c, socket);
    let record = if socket.datagram {
        None
    } else {
        stream_control(control, may_mark)?
    };
    let ids = (c.process.credentials.uid, c.process.credentials.gid);
    crate::files::write_total(
        c,
        file,
        bytes.len(),
        flags & MSG_NOSIGNAL != 0,
        flags & MSG_DONTWAIT != 0,
        |c, done| {
            let part = &bytes[done..];
            if socket.datagram {
                let fragment = Some(&mut c.process.fragment);
                return socket.send_datagram(
                    (part, past_packet, fault),
                    (to, fragment),
                    (ids, flags, may_mark),
                    control,
                );
            }
            let push = Push {
                more: flags & MSG_MORE != 0,
                urgent: flags & MSG_OOB != 0,
                end_of_record: flags & MSG_EOR != 0,
                ..Push::default()
            };
            socket.sent_through(&mut c.process.fragment, part, |part| {
                socket.send_ended(part, to, (push, record), ids)
            })
        },
    )
}
/// Puts `rest`, the bytes of a further turn of a `MSG_WAITALL` receive,
/// after the `count` bytes the turns before took: `buf` is first made that
/// long, as `MSG_TRUNC` counts bytes it does not copy.
pub(crate) fn join_rest(buf: &mut Vec<u8>, count: usize, rest: &[u8]) {
    buf.resize(count, 0);
    buf.extend_from_slice(rest);
}
#[cfg(test)]
thread_local! {
    /// How long the last [`Target::Grow`] buffer grew.
    pub(crate) static GROWN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// Where a receive puts its bytes: the caller's buffer, or one that grows,
/// under the socket's lock, to what there is to take and at most its cap,
/// as Linux copies from what is queued: a receive into a long buffer needs
/// no memory of that length.
pub(crate) enum Target<'a> {
    Slice(&'a mut [u8]),
    Grow(&'a mut Vec<u8>, usize),
}
impl Target<'_> {
    /// The most bytes it takes.
    pub(crate) fn len(&self) -> usize {
        match self {
            Target::Slice(buf) => buf.len(),
            Target::Grow(_, cap) => *cap,
        }
    }
    /// This one with room for `count` bytes at most.
    fn first(&mut self, count: usize) -> Target<'_> {
        match self {
            Target::Slice(buf) => {
                let count = count.min(buf.len());
                Target::Slice(&mut buf[..count])
            }
            Target::Grow(buf, cap) => Target::Grow(buf, count.min(*cap)),
        }
    }
    /// The buffer for a receive of `available` bytes at most: all of the
    /// caller's, or a grown one of that many, within the cap; `ENOMEM` when
    /// there is no memory for that.
    pub(crate) fn sized(&mut self, available: usize) -> Result<&mut [u8], Errno> {
        match self {
            Target::Slice(buf) => Ok(buf),
            Target::Grow(buf, cap) => {
                let len = available.min(*cap);
                buf.clear();
                buf.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
                buf.resize(len, 0);
                #[cfg(test)]
                GROWN.set(buf.len());
                Ok(buf)
            }
        }
    }
}
/// What a receive does with what it finds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    /// Takes it, and `SO_PEEK_OFF` moves back.
    Away,
    /// Takes it for a read that has some bytes: nothing where it ends with
    /// those ([`InetSocket::spent`]), nor what it cannot copy out whole.
    More,
    /// Takes it as a splice does.
    Spliced,
    /// Leaves it, starting from `SO_PEEK_OFF`, which moves on: `MSG_PEEK`.
    Look,
    /// Leaves it, as a `MSG_PEEK` for all does that goes on from
    /// [`Received::peeked`] of its turn before; `SO_PEEK_OFF` moves on.
    On((usize, u64)),
    /// Leaves it from the first byte, to tell what [`Take::Away`] would
    /// take.
    Ahead,
}
impl Take {
    /// Whether what it finds stays.
    fn leaves(self) -> bool {
        matches!(self, Self::Look | Self::On(_) | Self::Ahead)
    }
}
/// A splice from an inet socket into `buf`, without waiting if `nowait`.
/// It leaves a connection's `SO_PEEK_OFF`; a datagram socket's moves back.
pub(crate) fn splice(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    buf: &mut [u8],
    nowait: bool,
) -> Result<usize, Errno> {
    let take = if socket.datagram {
        Take::Away
    } else {
        Take::Spliced
    };
    crate::files::wait_for_read(c, file, nowait, || {
        let mut target = Target::Slice(buf);
        socket
            .receive(
                &mut target,
                (take, false),
                !socket.nonblocking(),
                usize::MAX,
            )
            .map(|received| received.count)
    })
}
/// [`receive`] into a buffer of which only the first `room` bytes can be
/// copied out, as `skb_copy_datagram_msg` copies up to the page that
/// faults: a datagram longer than that is taken all the same, with its
/// bytes up to the fault written, and counted as a drop and in `InErrors`
/// ([`InetSocket::receive_datagram`]), but a peek leaves it. Stream data
/// that runs past it stays, as `tcp_recvmsg_locked` takes an skb only once
/// it is copied; the received data counts here as one skb, as loopback's
/// small segments coalesce. A stream read takes at most `room` bytes; one
/// that goes on for more ends with what it has where the rest runs past it.
/// Gives
/// whether the copy faults, when the call gives `EFAULT` after the bytes up
/// to the fault ([`fault_copied`]).
/// It takes at most `len` bytes, into `buf` grown to what it takes
/// ([`Target::Grow`]).
fn receive_in_part(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    (buf, len): (&mut Vec<u8>, usize),
    flags: u64,
    room: usize,
) -> Result<(Received, bool), Errno> {
    // A stream's MSG_TRUNC copies nothing, and its urgent byte goes as it is.
    let copies = socket.datagram || flags & (MSG_TRUNC | MSG_OOB) == 0;
    let peek = flags & MSG_PEEK != 0;
    let take = if peek { Take::Look } else { Take::Away };
    if !copies || room >= len {
        let mut target = Target::Grow(buf, len);
        let how = (take, usize::MAX);
        return Ok((receive(c, file, socket, &mut target, flags, how)?, false));
    }
    let mut target = Target::Grow(buf, len);
    let look = if socket.datagram || peek {
        take
    } else {
        Take::Ahead
    };
    let received = receive(c, file, socket, &mut target, flags, (look, room))?;
    if received.count > room {
        return Ok((received, true));
    }
    if socket.datagram || peek {
        return Ok((received, false));
    }
    let mut target = Target::Grow(buf, len);
    let how = (take, room);
    Ok((receive(c, file, socket, &mut target, flags, how)?, false))
}
/// A `read` or `readv` of an inet socket into `segments`, not every page
/// of which can be written: its `recvmsg`, as `sock_read_iter` makes it
/// ([`receive_in_part`]), without waiting if `nowait` (`RWF_NOWAIT`). One
/// byte past the room tells a copy that faults, so that no more is
/// reserved however long the buffers are.
pub(crate) fn read_in_part(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    segments: &[(u64, usize)],
    nowait: bool,
) -> Result<u64, Errno> {
    let room = crate::sockets::room_of(c, segments);
    let total = segments.iter().map(|&(_, len)| len).sum::<usize>();
    let mut bytes = Vec::new();
    let len = total.min(room + 1);
    let flags = if nowait { MSG_DONTWAIT } else { 0 };
    let (received, faulted) = receive_in_part(c, file, socket, (&mut bytes, len), flags, room)?;
    fault_copied(
        c,
        crate::files::Memory::Guest(segments),
        &bytes,
        (received.count, room, faulted),
    )?;
    Ok(received.count as u64)
}
/// Copies out what a read put in `bytes` to `memory`: with `faulted`
/// ([`receive_in_part`]), the `room` bytes before the fault and then
/// `EFAULT`; else the `count` bytes it took, `EFAULT` should a page have
/// gone since.
fn fault_copied(
    c: &Context<'_>,
    memory: crate::files::Memory<'_>,
    bytes: &[u8],
    (count, room, faulted): (usize, usize, bool),
) -> Result<(), Errno> {
    let n = if faulted { room } else { count };
    if memory.scatter_in_part(c, &bytes[..n]) < n || faulted {
        return Err(Errno::EFAULT);
    }
    Ok(())
}
/// [`fault_copied`] for recvfrom and recvmsg. A peek had moved
/// `SO_PEEK_OFF` on if there was room for what it found; should a page
/// have gone since, it goes back.
fn peek_copied(
    c: &Context<'_>,
    socket: &InetSocket,
    memory: crate::files::Memory<'_>,
    bytes: &[u8],
    (received, room, faulted): (&Received, usize, bool),
    flags: u64,
) -> Result<(), Errno> {
    let copied = fault_copied(c, memory, bytes, (received.count, room, faulted));
    let peeked = flags & MSG_PEEK != 0 && (socket.datagram || flags & MSG_OOB == 0);
    if copied.is_err() && peeked && !faulted {
        socket.unpeek(returned(received, flags, socket.datagram));
    }
    copied
}
/// A `read` of an inet socket whose connection has `SO_RCVLOWAT` above 1:
/// its recvmsg, as `sock_read_iter` makes it, without waiting if `nowait`
/// (`RWF_NOWAIT`). Every other socket reads as a file does.
pub(crate) fn read(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    buf: &mut [u8],
    nowait: bool,
) -> Option<Result<usize, Errno>> {
    let socket = of(file).filter(|socket| !socket.datagram && socket.low_water() > 1)?;
    let flags = if nowait { MSG_DONTWAIT } else { 0 };
    let how = (Take::Away, usize::MAX);
    Some(receive(c, file, socket, &mut Target::Slice(buf), flags, how).map(|got| got.count))
}
/// Waits for a connection's input with `read` under `SO_RCVLOWAT` above 1,
/// or for a peek for all that goes on past the bytes it has: of neither
/// does a look at the socket tell whether it is ready. As `tcp_data_ready`
/// wakes a sleeping read only once that many bytes wait, a read that has
/// slept takes nothing until then ([`InetSocket::heard`]); as its time is up
/// it takes what there is.
fn wait_marked<T>(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    (dontwait, wait): (bool, crate::sockets::Wait),
    mut read: impl FnMut() -> Result<T, Errno>,
) -> Result<T, Errno> {
    let mut slept = false;
    // Bytes may wait that this read has not looked at.
    let mut held = false;
    let look = || crate::waits::Found::Other;
    let result = crate::files::wait_for_read_looking(c, file, (dontwait, wait), look, || {
        held = std::mem::replace(&mut slept, true) && !socket.heard();
        if held {
            return Err(Errno::EAGAIN);
        }
        read()
    });
    match result {
        Err(e) if held => match read() {
            Err(none) if none == Errno::EAGAIN => Err(e),
            found => found,
        },
        result => result,
    }
}
/// [`receive`] that takes the bytes of a connection with `SO_RCVLOWAT`
/// above 1, as `tcp_recvmsg` does: it goes on until it has `target` bytes,
/// the mark or the buffer's length, or with `MSG_WAITALL` the buffer's
/// length, unless the input ends, it reaches the urgent mark, an error
/// waits, what comes runs past `room`, its time is up or it does not wait.
/// An error that comes once it has bytes stays for the next call.
fn receive_marked(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    buf: &mut Target<'_>,
    (target, room): (usize, usize),
    (dontwait, wait): (bool, crate::sockets::Wait),
) -> Result<Received, Errno> {
    let waits = !dontwait && !socket.nonblocking();
    let wait = (dontwait, wait);
    let mut received = wait_marked(c, file, socket, wait, || {
        socket.receive(&mut buf.first(room), (Take::Away, false), waits, room)
    })?;
    // One buffer for the rest, grown again on each turn.
    let mut more_bytes = Vec::new();
    while (1..target).contains(&received.count) && !received.at_mark {
        let mut rest = match buf {
            Target::Slice(buf) => Target::Slice(&mut buf[received.count..]),
            Target::Grow(_, cap) => Target::Grow(&mut more_bytes, *cap - received.count),
        };
        let room = room.saturating_sub(received.count);
        let more = wait_marked(c, file, socket, wait, || {
            socket.receive(&mut rest, (Take::More, false), waits, room)
        });
        match more {
            Ok(more) if more.count > 0 => {
                if let Target::Grow(buf, _) = buf {
                    join_rest(
                        buf,
                        received.count,
                        &more_bytes[..more.count.min(more_bytes.len())],
                    );
                }
                received.count += more.count;
                received.at_mark = more.at_mark;
                received.came = more.came.or(received.came);
            }
            _ => break,
        }
    }
    received.length = received.count;
    Ok(received)
}
/// Receives for recvfrom or recvmsg, as `take` says: `MSG_PEEK` keeps the
/// bytes, and on TCP `MSG_WAITALL` waits until the buffer is full, the
/// input ends or the read reaches the urgent mark, a peek too
/// ([`InetSocket::peeked_all`]), and `MSG_OOB` takes the urgent byte (UDP
/// ignores it, as Linux's `udp_recvmsg`). `room` is
/// [`InetSocket::receive`]'s. A receive for all whose further bytes run past
/// it ends with those before them.
fn receive(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &InetSocket,
    buf: &mut Target<'_>,
    flags: u64,
    (take, room): (Take, usize),
) -> Result<Received, Errno> {
    if flags & MSG_OOB != 0 && !socket.datagram {
        return socket.receive_urgent(buf, flags & MSG_PEEK != 0);
    }
    let dontwait = flags & MSG_DONTWAIT != 0;
    let waits = !dontwait && !socket.nonblocking();
    // With `MSG_TRUNC` a datagram's whole length is what the call returns.
    let how = (take, flags & MSG_TRUNC != 0);
    let wait = crate::sockets::wait_for(c, socket.timeout(true))?;
    if take == Take::Away && !socket.datagram {
        let low = socket.low_water();
        if low > 1 {
            let target = if flags & MSG_WAITALL != 0 {
                buf.len()
            } else {
                low.min(buf.len())
            };
            return receive_marked(c, file, socket, buf, (target, room), (dontwait, wait));
        }
    }
    let mut received = crate::files::wait_for_read_until(c, file, dontwait, wait, || {
        if take == Take::Away && !socket.datagram {
            socket.receive(&mut buf.first(room), how, waits, room)
        } else {
            socket.receive(buf, how, waits, room)
        }
    })?;
    if socket.datagram || flags & MSG_WAITALL == 0 || take == Take::Ahead {
        return Ok(received);
    }
    // One buffer for the rest, grown again on each turn.
    let mut more_bytes = Vec::new();
    while received.count > 0 && received.count < buf.len() && !received.at_mark {
        // What its copy has room for; the first turn's may fault.
        let Some(room) = room.checked_sub(received.count) else {
            break;
        };
        let mut rest = match buf {
            Target::Slice(buf) => Target::Slice(&mut buf[received.count..]),
            Target::Grow(_, cap) => Target::Grow(&mut more_bytes, *cap - received.count),
        };
        let more = if take == Take::Look {
            let how = (Take::On(received.peeked), false);
            wait_marked(c, file, socket, (dontwait, wait), || {
                socket.receive(&mut rest, how, waits, room)
            })
        } else {
            crate::files::wait_for_read_until(c, file, dontwait, wait, || {
                socket.receive(&mut rest, (Take::More, false), waits, room)
            })
        };
        match more {
            Ok(more) if (1..=room).contains(&more.count) => {
                if let Target::Grow(buf, _) = buf {
                    join_rest(
                        buf,
                        received.count,
                        &more_bytes[..more.count.min(more_bytes.len())],
                    );
                }
                received.count += more.count;
                received.at_mark = more.at_mark;
                received.came = more.came.or(received.came);
                received.peeked = more.peeked;
            }
            _ => break,
        }
    }
    received.length = received.count;
    Ok(received)
}

/// The transmit stamps a TCP socket's connection has made, as its packets
/// went and were acknowledged, which wait for the socket's error queue.
///
/// Each takes its place as it is made, as the socket's options are then, with
/// the socket itself locked or not.
pub(super) struct Transmitted {
    state: Mutex<Transmits>,
    hub: Arc<ReadinessHub>,
}
#[cfg(test)]
thread_local! {
    /// How many stamps the connections this thread moved on have queued.
    pub(crate) static STAMPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[derive(Default)]
struct Transmits {
    /// Those the error queue has not got yet, each with what it takes of the
    /// receive buffer and of the memory limit.
    made: VecDeque<(Made, usize, HeldBytes)>,
    /// What they and those in the error queue take of the receive buffer, and
    /// how large that is.
    taken: usize,
    buffer: usize,
    /// Whether they are of the stamp alone (`SOF_TIMESTAMPING_OPT_TSONLY`),
    /// which hold none of the bytes, and whether they are numbered
    /// (`SOF_TIMESTAMPING_OPT_ID`), from which byte.
    alone: bool,
    numbered: bool,
    first: u32,
}
impl Transmitted {
    fn new(hub: &Arc<ReadinessHub>) -> Self {
        Self {
            state: Mutex::default(),
            hub: Arc::clone(hub),
        }
    }
    fn lock(&self) -> MutexGuard<'_, Transmits> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Those made from now on follow `options`, numbered from `first`.
    fn follow(&self, options: &Options, first: u32) {
        let mut s = self.lock();
        s.buffer = usize::try_from(options.receive_buffer).unwrap_or(0);
        s.alone = options.timestamps.stamps_only();
        s.numbered = options.timestamps.numbered();
        s.first = first;
    }
    /// Queues `made` (`__skb_complete_tx_timestamp`, `sock_queue_err_skb`),
    /// whose key is the byte it is of until then; one that the receive
    /// buffer has no room for, or the memory limit, is dropped: its bytes
    /// have gone, sent by whoever moved the connection on. Whether it was
    /// queued.
    pub(super) fn push(&self, mut made: Made) -> bool {
        let mut s = self.lock();
        if s.alone {
            made.bytes = Vec::new();
            made.device = 0;
            made.page = None;
        }
        made.key = if s.numbered {
            u64::from((made.key as u32).wrapping_sub(s.first))
        } else {
            0
        };
        let size = crate::skb::truesize(made.bytes.len());
        if s.taken + size >= s.buffer {
            return false;
        }
        let Some(held) = self.hub.hold(size) else {
            return false;
        };
        s.taken += size;
        s.made.push_back((made, size, held));
        #[cfg(test)]
        STAMPS.set(STAMPS.get() + 1);
        true
    }
    fn take(&self) -> VecDeque<(Made, usize, HeldBytes)> {
        core::mem::take(&mut self.lock().made)
    }
}
/// A transmit stamp made: its kind (`ee_info`), the byte it keys, the
/// bytes it holds, the device it came from (0 for none), the packet's
/// addresses, and when it was made, in nanoseconds since the epoch.
pub(super) struct Made {
    pub(super) kind: u32,
    pub(super) key: u64,
    pub(super) bytes: Vec<u8>,
    pub(super) device: u32,
    pub(super) from: IpAddr,
    pub(super) to: SocketAddr,
    pub(super) at: Option<u64>,
    /// What it holds the page its bytes were copied into with, unless it
    /// is a stamp alone ([`Link::stamped`]).
    pub(super) page: Option<Arc<PageHold>>,
}

/// The stamps a datagram asks for (`__sock_tx_timestamp`): as it goes to
/// its device's queue (`SCM_TSTAMP_SCHED`) and as the device sends it
/// (`SCM_TSTAMP_SND`), and their key.
#[derive(Clone, Copy, Debug)]
struct Marks {
    scheduled: bool,
    sent: bool,
    key: u32,
}
/// What sendmsg's control messages set for a datagram, read as
/// `udp_sendmsg` and `udpv6_sendmsg` read them: first `udp_cmsg_send`, which
/// checks each message's length as `CMSG_OK` does and `SOL_UDP`'s (only
/// `UDP_SEGMENT`), then, by the destination's family, `ip_cmsg_send` or
/// `ip6_datagram_send_ctl`, which check `SOL_SOCKET`'s
/// (`__sock_cmsg_send`) and their own level's and pass over others'.
/// `IP_TTL`, `IP_TOS`, `IPV6_HOPLIMIT` (and RFC 2292's) and `IPV6_TCLASS`
/// are taken: a hop limit of -1 is the socket's, but a traffic class of -1
/// goes as 0xff, and with no `IPV6_TCLASS` a datagram goes with its
/// socket's (`ipcm6_init_sk`). `SO_TIMESTAMPING` sets which stamps the
/// datagram asks for, and `SCM_TS_OPT_ID` its key, of a socket that
/// numbers its stamps (`numbered`). The
/// other types Linux knows are checked as Linux checks their lengths and do
/// nothing more here, and one it knows not is `EINVAL`.
#[derive(Clone, Default)]
struct DatagramControl {
    ttl: Option<u8>,
    tos: Option<u8>,
    hops: Option<u8>,
    tclass: Option<u8>,
    /// `SO_MARK`, and `SO_PRIORITY` or the priority of `IP_TOS`, the last
    /// of the two, in place of the socket's.
    mark: Option<u32>,
    priority: Option<u32>,
    /// `SOF_TIMESTAMPING_TX_RECORD_MASK`'s flags of the datagram, in place
    /// of its socket's.
    record: Option<u32>,
    /// Its stamps' key, in place of the socket's next.
    key: Option<u32>,
    /// `UDP_SEGMENT`'s size, in place of the socket's.
    segment: Option<u16>,
    /// `IPV6_DONTFRAG`, in place of the socket's.
    dont_fragment: Option<bool>,
    /// The device (0 for none) and the source that `IP_PKTINFO`, or an IPv6
    /// socket's `IPV6_PKTINFO` to an IPv4 address, names: in place of the
    /// address the socket is bound to, where it is 0.0.0.0 too.
    source4: Option<(i32, Ipv4Addr)>,
    /// Those of each `IPV6_PKTINFO` to an IPv6 address, which are looked at
    /// one by one (`ip6_datagram_send_ctl`).
    sources6: Vec<(i32, Ipv6Addr)>,
    /// It has a message of another level than UDP's, so that it goes as one
    /// of a socket not connected (`udp_cmsg_send`'s 1), which keeps no route.
    of_ip: bool,
}
impl DatagramControl {
    /// The control buffer `control` of a datagram to an IPv4 address (`v4`)
    /// or an IPv6 one, from an IPv6 socket (`v6_socket`) or not, which
    /// numbers its stamps or not (`numbered`), from a sender that may set a
    /// mark (`may_mark`, [`sock_control`]) or not.
    fn read(
        control: &[u8],
        v4: bool,
        v6_socket: bool,
        (numbered, may_mark): (bool, bool),
    ) -> Result<Self, Errno> {
        const CMSG_HEADER: usize = 16;
        let len = |n: usize| CMSG_HEADER + n;
        // `for_each_cmsghdr` with `CMSG_OK`: each header whole in the
        // buffer, its length at least its header's and not past the buffer.
        let mut messages = Vec::new();
        let mut segment = None;
        let mut at = 0;
        while control.len() - at >= CMSG_HEADER {
            let word = |i: usize| -> [u8; 4] {
                control[at + i..at + i + 4].try_into().unwrap_or_default()
            };
            let cmsg_len = u64::from_le_bytes(control[at..at + 8].try_into().unwrap_or_default());
            let (level, kind) = (i32::from_le_bytes(word(8)), i32::from_le_bytes(word(12)));
            let Ok(size) = usize::try_from(cmsg_len) else {
                return Err(Errno::EINVAL);
            };
            if size < CMSG_HEADER || size > control.len() - at {
                return Err(Errno::EINVAL);
            }
            // `__udp_cmsg_send`: `UDP_SEGMENT`, a `u16`.
            if level == 17 {
                if !(kind == 103 && size == len(2)) {
                    return Err(Errno::EINVAL);
                }
                let value = &control[at + CMSG_HEADER..at + size];
                segment = Some(u16::from_le_bytes([value[0], value[1]]));
            }
            messages.push((level, kind, &control[at + CMSG_HEADER..at + size]));
            at += size.next_multiple_of(8);
            if at > control.len() {
                break;
            }
        }
        let int = |data: &[u8]| -> Option<i32> { Some(i32::from_le_bytes(data.try_into().ok()?)) };
        let mut read = Self {
            segment,
            of_ip: messages.iter().any(|(level, ..)| *level != 17),
            ..Self::default()
        };
        for (level, kind, data) in messages {
            let size = len(data.len());
            if level == 1 {
                let value = int(data).map(i32::cast_unsigned);
                sock_control(kind, size, value, may_mark)?;
                match (kind, value) {
                    (36, mark) => read.mark = mark,
                    (12, priority) => read.priority = priority,
                    // `SO_TIMESTAMPING`, either form: only the flags that
                    // ask for stamps of what is sent.
                    (37 | 65, Some(flags)) => {
                        if flags & !crate::sockets::SOF_TX_RECORD != 0 {
                            return Err(Errno::EINVAL);
                        }
                        read.record = Some(flags);
                    }
                    // `SCM_TS_OPT_ID`, of a socket that numbers its stamps.
                    (81, Some(key)) => {
                        if !numbered {
                            return Err(Errno::EINVAL);
                        }
                        read.key = Some(key);
                    }
                    _ => {}
                }
                continue;
            }
            if v4 {
                // `IP_PKTINFO`'s device is kept from a message before it
                // where it gives none (`ip_cmsg_send`).
                let before = read.source4.map_or(0, |(device, _)| device);
                let word = |i: usize| [data[i], data[i + 1], data[i + 2], data[i + 3]];
                let device = |i: usize| match i32::from_le_bytes(word(i)) {
                    0 => before,
                    device => device,
                };
                // An IPv6 socket's `IPV6_PKTINFO` names an IPv4-mapped
                // source.
                if v6_socket && level == 41 && kind == 50 {
                    if size < len(20) || data[..12] != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                        return Err(Errno::EINVAL);
                    }
                    read.source4 = Some((device(16), Ipv4Addr::from(word(12))));
                    continue;
                }
                if level != 0 {
                    continue;
                }
                match kind {
                    // `IP_TTL`: an `int`, 1 to 255.
                    2 => {
                        let ttl = int(data).filter(|_| size == len(4)).ok_or(Errno::EINVAL)?;
                        read.ttl = Some(
                            u8::try_from(ttl)
                                .ok()
                                .filter(|t| *t >= 1)
                                .ok_or(Errno::EINVAL)?,
                        );
                    }
                    // `IP_TOS`: an `int` or a byte, 0 to 255.
                    1 => {
                        let tos = match data.len() {
                            4 => int(data).unwrap_or(-1),
                            1 => i32::from(data[0]),
                            _ => return Err(Errno::EINVAL),
                        };
                        read.tos = Some(u8::try_from(tos).map_err(|_| Errno::EINVAL)?);
                        read.priority = Some(tos_priority(tos) as u32);
                    }
                    // `IP_PKTINFO`, an `in_pktinfo`; `IP_RETOPTS`, options;
                    // `IP_PROTOCOL`, 1 to 255.
                    8 if size != len(12) => return Err(Errno::EINVAL),
                    8 => read.source4 = Some((device(0), Ipv4Addr::from(word(4)))),
                    7 => {}
                    52 if !int(data)
                        .filter(|_| size == len(4))
                        .is_some_and(|p| (1..=255).contains(&p)) =>
                    {
                        return Err(Errno::EINVAL);
                    }
                    52 => {}
                    _ => return Err(Errno::EINVAL),
                }
                continue;
            }
            if level != 41 {
                continue;
            }
            match kind {
                // `IPV6_HOPLIMIT` and RFC 2292's, and `IPV6_TCLASS`: an
                // `int`, -1 to 255. A hop limit of -1 is the socket's
                // (`udpv6_sendmsg`), but a traffic class of -1 goes into
                // the `u8` of the cork as it is (`ip6_setup_cork`): 0xff.
                52 | 8 | 67 => {
                    let value = int(data).filter(|_| size == len(4)).ok_or(Errno::EINVAL)?;
                    if !(-1..=255).contains(&value) {
                        return Err(Errno::EINVAL);
                    }
                    if kind == 67 {
                        read.tclass = Some(value as u8);
                    } else {
                        read.hops = u8::try_from(value).ok();
                    }
                }
                // `IPV6_PKTINFO` (and RFC 2292's), an `in6_pktinfo`;
                // `IPV6_FLOWINFO`, at least its 4 bytes; the extension
                // headers, at least theirs; `IPV6_DONTFRAG`, 0 or 1.
                50 | 2 => {
                    let (Some(ip), Some(device)) = (
                        data.first_chunk::<16>(),
                        data.get(16..).and_then(<[u8]>::first_chunk),
                    ) else {
                        return Err(Errno::EINVAL);
                    };
                    let source = (i32::from_le_bytes(*device), Ipv6Addr::from(*ip));
                    read.sources6.push(source);
                }
                11 if size < len(4) => return Err(Errno::EINVAL),
                54 | 3 | 4 | 59 | 55 | 57 | 5 if size < len(2) => return Err(Errno::EINVAL),
                62 => match int(data).filter(|_| size == len(4)) {
                    Some(value @ (0 | 1)) => read.dont_fragment = Some(value == 1),
                    _ => return Err(Errno::EINVAL),
                },
                11 | 54 | 3 | 4 | 59 | 55 | 57 | 5 => {}
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(read)
    }
    /// The TTL, or hop limit, a message set for a datagram of IPv6 (`v6`)
    /// or IPv4.
    fn ttl(&self, v6: bool) -> Option<u8> {
        if v6 { self.hops } else { self.ttl }
    }
}
/// The control buffer of a TCP socket's sendmsg (`sock_cmsg_send`): each
/// message whole in it (`CMSG_OK`), and of `SOL_SOCKET`'s, each as
/// [`sock_control`] checks it, `SCM_TS_OPT_ID` refused (`EINVAL`, as
/// `tcp_sendmsg_locked` makes any error), `SO_MARK` as `may_mark` allows.
/// Gives the flags of an `SO_TIMESTAMPING` among them, the last one's.
fn stream_control(control: &[u8], may_mark: bool) -> Result<Option<u32>, Errno> {
    const CMSG_HEADER: usize = 16;
    let mut record = None;
    let mut at = 0;
    while control.len() - at >= CMSG_HEADER {
        let word =
            |i: usize| -> [u8; 4] { control[at + i..at + i + 4].try_into().unwrap_or_default() };
        let cmsg_len = u64::from_le_bytes(control[at..at + 8].try_into().unwrap_or_default());
        let (level, kind) = (i32::from_le_bytes(word(8)), i32::from_le_bytes(word(12)));
        let size = usize::try_from(cmsg_len).map_err(|_| Errno::EINVAL)?;
        if size < CMSG_HEADER || size > control.len() - at {
            return Err(Errno::EINVAL);
        }
        if level == 1 {
            let data = &control[at + CMSG_HEADER..at + size];
            let value = data.try_into().ok().map(u32::from_le_bytes);
            sock_control(kind, size, value, may_mark)?;
            match kind {
                // `SO_TIMESTAMPING`, either form: only the flags that ask
                // for stamps of what is sent.
                37 | 65 => {
                    let flags = u32::from_le_bytes(data.try_into().unwrap_or_default());
                    if flags & !crate::sockets::SOF_TX_RECORD != 0 {
                        return Err(Errno::EINVAL);
                    }
                    record = Some(flags);
                }
                // `SCM_TS_OPT_ID`: a TCP socket's keys are its bytes.
                81 => return Err(Errno::EINVAL),
                _ => {}
            }
        }
        at += size.next_multiple_of(8);
        if at > control.len() {
            break;
        }
    }
    Ok(record)
}
/// A `SOL_SOCKET` message of a datagram's sendmsg, as `__sock_cmsg_send`
/// checks it, of `size` bytes: `SO_MARK`, which first needs `CAP_NET_RAW`
/// or `CAP_NET_ADMIN` over the socket's network (`may_mark`, else
/// `EPERM`), `SO_TIMESTAMPING` (either),
/// `SCM_TS_OPT_ID`, `SO_PRIORITY` and `SCM_DEVMEM_DMABUF` of a `u32`, and
/// `SCM_RIGHTS` and `SCM_CREDENTIALS`, which it passes over; `SCM_TXTIME`
/// needs `SO_TXTIME`, which no socket has here, and another type is
/// `EINVAL`. A `SO_PRIORITY` whose `value` is not 0 to 6 needs what a mark
/// does (`sk_set_prio_allowed`).
fn sock_control(kind: i32, size: usize, value: Option<u32>, may_mark: bool) -> Result<(), Errno> {
    match kind {
        36 if !may_mark => Err(Errno::EPERM),
        12 if value.is_some_and(|value| value > 6) && !may_mark => Err(Errno::EPERM),
        36 | 37 | 65 | 81 | 12 | 79 if size == 16 + 4 => Ok(()),
        1 | 2 => Ok(()),
        _ => Err(Errno::EINVAL),
    }
}
/// Whether the caller may set `socket`'s mark (`SO_MARK`): with
/// `CAP_NET_RAW` or `CAP_NET_ADMIN` in the user namespace that owns its
/// network namespace.
fn may_mark(c: &Context<'_>, socket: &InetSocket) -> bool {
    let owner = socket.network.owner();
    let credentials = &c.process.credentials;
    credentials.capable_in(CAP_NET_RAW, owner) || credentials.capable_in(CAP_NET_ADMIN, owner)
}
/// The priority a type of service gives (`rt_tos2priority`, `ip_tos2prio`):
/// best effort, bulk, interactive or interactive bulk, by its TOS bits.
fn tos_priority(tos: i32) -> i32 {
    const PRIORITIES: [i32; 8] = [0, 0, 2, 2, 6, 6, 4, 4];
    PRIORITIES[((tos & 0x1e) >> 2) as usize]
}
/// Reads the `int` of a setsockopt (EINVAL for fewer than 4 bytes).
fn option_int(c: &Context<'_>, at: u64, len: u64) -> Result<i32, Errno> {
    if (len as u32 as i32) < 4 {
        return Err(Errno::EINVAL);
    }
    let mut raw = [0; 4];
    c.mem
        .read(GuestAddr(at), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    Ok(i32::from_le_bytes(raw))
}
/// The name a TCP option gives, of `len` bytes, 15 at most, or up to its
/// NUL (`strncpy_from_sockptr`).
fn option_name(c: &Context<'_>, at: u64, len: u64) -> Result<Vec<u8>, Errno> {
    if (len as u32 as i32) < 1 {
        return Err(Errno::EINVAL);
    }
    let mut name = Vec::new();
    for at in (at..).take((len as u32).min(15) as usize) {
        let mut byte = [0];
        c.mem
            .read(GuestAddr(at), &mut byte)
            .map_err(|_| Errno::EFAULT)?;
        if byte == [0] {
            break;
        }
        name.extend(byte);
    }
    Ok(name)
}
/// The `int` `do_ipv6_setsockopt` reads before it looks at the option: 0 for
/// no pointer or fewer than 4 bytes.
fn option6_int(c: &Context<'_>, at: u64, len: u64) -> Result<i32, Errno> {
    match len as u32 as i32 {
        ..0 => Err(Errno::EINVAL),
        4.. if at != 0 => option_int(c, at, len),
        _ => Ok(0),
    }
}
/// The traffic class `IPV6_TCLASS` sets, of the `value` of `len` bytes, on a
/// socket of class `own`, TCP or not: -1 is 0, and TCP keeps its own two
/// bits of ECN; `EINVAL` for fewer bytes than an `int` or a value out of
/// -1 to 0xff.
fn traffic_class(value: i32, len: u64, tcp: bool, own: u8) -> Result<u8, Errno> {
    if (len as u32 as i32) < 4 || !(-1..=0xff).contains(&value) {
        return Err(Errno::EINVAL);
    }
    let value = value.max(0) as u8;
    Ok(if tcp { (value & !3) | (own & 3) } else { value })
}
/// The `int` `do_ip_setsockopt` reads before it looks at the option: of one
/// byte, of fewer than 4, and 0 for none.
fn option4_int(c: &Context<'_>, at: u64, len: u64) -> Result<i32, Errno> {
    match len as u32 as i32 {
        ..0 => Err(Errno::EINVAL),
        0 => Ok(0),
        1..4 => Ok(i32::from(read_raw(c, at, 1)?[0])),
        4.. => option_int(c, at, len),
    }
}
/// Sets `IP_MULTICAST_IF`, `IP_MULTICAST_TTL`, `IP_MULTICAST_LOOP`,
/// `IP_ADD_MEMBERSHIP`, `IP_DROP_MEMBERSHIP` or `IP_MULTICAST_ALL`, the
/// option `name`, as `do_ip_setsockopt` does.
fn set_multicast4(
    c: &Context<'_>,
    socket: &InetSocket,
    name: u64,
    (at, len): (u64, u64),
) -> Result<(), Errno> {
    let tcp = !socket.datagram;
    let size = usize::try_from(len as u32 as i32).map_err(|_| Errno::EINVAL)?;
    // An `ip_mreqn`, an `ip_mreq`, or an address alone.
    let request = |least: usize| -> Result<Membership, Errno> {
        if size < least {
            return Err(Errno::EINVAL);
        }
        let read = match size {
            12.. => 12,
            8.. => 8,
            _ => 4,
        };
        let raw = read_raw(c, at, read)?;
        if read == 4 {
            return Ok(Membership::read(&[&[0; 4], raw.as_slice()].concat()));
        }
        Ok(Membership::read(&raw))
    };
    match name {
        // Not for TCP (`EINVAL`); -1 is 1.
        33 => {
            let value = option4_int(c, at, len)?;
            if tcp || size < 1 {
                return Err(Errno::EINVAL);
            }
            let value = if value == -1 { 1 } else { value };
            let value = u8::try_from(value).map_err(|_| Errno::EINVAL)?;
            socket.options().multicast_ttl = value;
        }
        34 | 49 => {
            let value = option4_int(c, at, len)?;
            if size < 1 || name == 49 && !matches!(value, 0 | 1) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            if name == 34 {
                options.multicast_loop = value != 0;
            } else {
                options.multicast_all = value != 0;
            }
        }
        // Not for TCP (`EINVAL`): a device by its index, else by an address
        // of it, or none for 0.0.0.0; `EADDRNOTAVAIL` for one there is not,
        // `EINVAL` for one other than the socket's own.
        32 => {
            if tcp {
                return Err(Errno::EINVAL);
            }
            let asked = request(4)?;
            if asked.index == 0 && asked.address.is_unspecified() {
                socket.options().multicast4 = (0, Ipv4Addr::UNSPECIFIED);
                return Ok(());
            }
            let index = if asked.index != 0 {
                socket
                    .network
                    .has_device(asked.index)
                    .then_some(asked.index)
            } else {
                socket.network.device_with4(asked.address, socket.now())
            };
            let index = index.ok_or(EADDRNOTAVAIL)?.unsigned_abs();
            let mut options = socket.options();
            if options.device != 0 && options.device != index {
                return Err(Errno::EINVAL);
            }
            options.multicast4 = (index, asked.address);
        }
        _ => {
            // TCP's are `EPROTO`, before anything is read.
            if tcp {
                return Err(EPROTO);
            }
            let asked = request(8)?;
            let mut s = socket.lock();
            let now = socket.now();
            if name == 35 {
                socket
                    .network
                    .join4(&mut s.groups4, asked, Mode::Exclude, now)?;
            } else {
                socket.network.leave4(&mut s.groups4, asked, now)?;
            }
        }
    }
    Ok(())
}
/// `setsockopt` of an inet socket: the `SOL_SOCKET` options a client sets,
/// `IPPROTO_TCP`'s `TCP_NODELAY`, keepalive timing (1 to 32767 seconds, at
/// most 127 probes), `TCP_CORK`, `TCP_QUICKACK`, `TCP_USER_TIMEOUT` and
/// `TCP_NOTSENT_LOWAT` ([`InetSocket::lowat_takes`]), `TCP_DEFER_ACCEPT`,
/// `IP_TOS` and `IPV6_V6ONLY`, and the filter options (`SO_ATTACH_FILTER`,
/// `SO_DETACH_FILTER`, `SO_LOCK_FILTER` and `SO_ATTACH_BPF`, as
/// [`crate::sockets::set_filter`] takes them), and the device the socket
/// is bound to (`SO_BINDTODEVICE`, `SO_BINDTOIFINDEX`, [`bind_to_device`]),
/// and those a datagram goes out through (`IPV6_MULTICAST_IF`,
/// `IPV6_UNICAST_IF`, the sticky `IPV6_PKTINFO`), and IPv6's multicast
/// options and IPv4's ([`set_multicast4`]), with both families' source
/// filters ([`sources`]), and those kept that change nothing ([`kept`]).
/// `SO_PASSCRED`, `SO_PASSSEC`, `SO_PASSPIDFD`, `SO_PASSPIDFD_THREAD`
/// and `SO_PASSRIGHTS` are EOPNOTSUPP, as Linux takes them
/// only on AF_UNIX (`sk_may_scm_recv` adds netlink and Bluetooth for the
/// first two). Any other option is ENOPROTOOPT. Only
/// `TCP_NODELAY` reaches the host; the rest are kept for getsockopt.
/// The options are locked once the value is read: the copy may wait for a
/// `userfaultfd`, and a TCP socket's readiness takes them.
fn set_option(c: &mut Context<'_>, socket: &InetSocket, a: [u64; 6]) -> Result<u64, Errno> {
    let (level, name, at, len) = (a[1], a[2], a[3], a[4]);
    let tcp = !socket.datagram;
    let _looks = Looks(&socket.signals);
    // No level takes a negative length, and `SOL_SOCKET` reads its `int`
    // before it looks at the name, but for `SO_BINDTODEVICE`'s.
    if (len as u32 as i32) < 0 {
        return Err(Errno::EINVAL);
    }
    if level == 1 && name != 25 {
        option_int(c, at, len)?;
    }
    match (level, name) {
        (1, _) if Timestamps::is_option(name as u32) => {
            let value = option_int(c, at, len)?;
            if len == 8 && Timestamps::is_struct(name as u32) {
                read_raw(c, at, 8)?;
            }
            // `SOF_TIMESTAMPING_OPT_ID` needs a TCP socket's connection.
            let unconnected = tcp && {
                let s = socket.lock();
                s.listen.is_some() || matches!(s.connection, Connection::Unconnected)
            };
            let numbered = socket.options().timestamps.numbered();
            socket
                .options()
                .timestamps
                .set(name as u32, value, unconnected)?;
            // `SOF_TIMESTAMPING_OPT_ID` newly set numbers a datagram
            // socket's stamps from 0, and a TCP socket's from `snd_una`, or
            // with `SOF_TIMESTAMPING_OPT_ID_TCP` from `write_seq`
            // (`sock_set_timestamping`).
            let (options, mut s) = socket.options_then_state();
            if !numbered && options.timestamps.numbered() {
                s.tskey = match InetSocket::joined(&s) {
                    Some((link, side)) if tcp => {
                        let (una, written) = link.edges(side);
                        let from_written =
                            value.cast_unsigned() & crate::sockets::SOF_OPT_ID_TCP != 0;
                        (if from_written { written } else { una }) as u32
                    }
                    _ => 0,
                };
            }
            s.stamps_follow(&options);
        }
        (1, 16 | 34 | 76 | 83 | 86) => {
            option_int(c, at, len)?;
            return Err(EOPNOTSUPP);
        }
        // `TCP_FASTOPEN` and `TCP_FASTOPEN_CONNECT` are of a socket with no
        // connection, the second of no listener either.
        (6, 23 | 30)
            if tcp && {
                let s = socket.lock();
                s.stream.is_some() || name == 30 && s.listen.is_some()
            } =>
        {
            option_int(c, at, len)?;
            return Err(Errno::EINVAL);
        }
        _ if kept::is_kept(level, name, tcp) => {
            let value = if level == 0 {
                option4_int(c, at, len)?
            } else {
                option_int(c, at, len)?
            };
            // Over the machine, not the socket's network (`sockopt_capable`).
            let admin = c.process.credentials.capable(CAP_NET_ADMIN);
            socket
                .options()
                .kept
                .set((level, name), value, tcp, admin)?;
        }
        // `SO_ATTACH_FILTER`, `SO_DETACH_FILTER`, `SO_LOCK_FILTER` and
        // `SO_ATTACH_BPF`, as a socket pair takes them; the socket's lock,
        // not its options', holds the filter. A classic filter on a TCP
        // socket needs `CAP_NET_ADMIN` over its network, before the program
        // is read, as `sk_setsockopt` asks: it would see sequence numbers.
        (1, 26 | 27 | 44 | 50) => {
            let value = option_int(c, at, len)?;
            if name == 26
                && tcp
                && !c
                    .process
                    .credentials
                    .capable_in(CAP_NET_ADMIN, socket.network.owner())
            {
                return Err(Errno::EPERM);
            }
            let set =
                crate::sockets::set_filter(c, socket, name as u32, at, len as u32 as i32, value)
                    .unwrap_or(Err(ENOPROTOOPT));
            if set.is_ok() && matches!(name, 26 | 27 | 50) {
                socket.opened();
            }
            return set;
        }
        // `SO_BINDTODEVICE` (`sock_setbindtodevice`): a device's name, not
        // an `int`, of at most 15 bytes, none or empty for no device;
        // `ENODEV` for a name the namespace has no device of.
        (1, 25) => {
            let Ok(len) = usize::try_from(len as u32 as i32) else {
                return Err(Errno::EINVAL);
            };
            let mut name = vec![0; len.min(15)];
            c.mem
                .read(GuestAddr(at), &mut name)
                .map_err(|_| Errno::EFAULT)?;
            let index = if name.first().is_none_or(|&b| b == 0) {
                0
            } else {
                socket
                    .network
                    .devices()
                    .by_name(&name)
                    .map(|d| d.index.unsigned_abs())
                    .ok_or(ENODEV)?
            };
            bind_to_device(c, socket, &mut socket.options(), index.cast_signed())?;
        }
        // `SO_MAX_PACING_RATE`, of 8 bytes where there are as many; all
        // ones of either length are no rate.
        (1, 47) => {
            let rate = option_int(c, at, len)?.cast_unsigned();
            let mut rate = if rate == u32::MAX {
                u64::MAX
            } else {
                rate.into()
            };
            if (len as u32 as i32) >= 8 {
                let mut raw = [0; 8];
                c.mem
                    .read(GuestAddr(at), &mut raw)
                    .map_err(|_| Errno::EFAULT)?;
                rate = u64::from_le_bytes(raw);
            }
            socket.options().kept.pace(rate);
        }
        // `SO_BUF_LOCK`: whether each buffer keeps its size
        // (`SOCK_SNDBUF_LOCK`, `SOCK_RCVBUF_LOCK`).
        (1, 72) => {
            let value = option_int(c, at, len)?;
            if !(0..=3).contains(&value) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            options.send_buffer_set = value & 1 != 0;
            options.receive_buffer_set = value & 2 != 0;
        }
        // `TCP_CONGESTION`, of those built into Linux, and `TCP_ULP`, of
        // which there is none.
        (6, 13) if tcp => {
            let name = option_name(c, at, len)?;
            let known = crate::netlink::CONGESTION_CONTROLS
                .iter()
                .position(|(_, known)| *known == name);
            socket.options().kept.congestion = known.ok_or(Errno::ENOENT)? as u8;
        }
        (6, 31) if tcp => {
            option_name(c, at, len)?;
            return Err(Errno::ENOENT);
        }
        // `IP_TTL`: -1 or 1 to 255, of one byte too, but not of none
        // (`do_ip_setsockopt`).
        (0, 2) => {
            let value = option4_int(c, at, len)?;
            if (len as u32 as i32) < 1 || value != -1 && !(1..=255).contains(&value) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            options.unicast_ttl = value;
            socket.joins(&options, &socket.lock());
        }
        // `IP_MINTTL`: 0 to 255, of one byte too, but not of none; a TCP
        // socket drops the segments of less TTL that come to it.
        (0, 21) => {
            let value = option4_int(c, at, len)?;
            if (len as u32 as i32) < 1 || !(0..=255).contains(&value) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            options.min_ttl = value as u8;
            socket.joins(&options, &socket.lock());
        }
        // `IP_MTU_DISCOVER`, of one byte too, or of none, which is 0; and
        // `IPV6_MTU_DISCOVER`, of an `int`: what its packets do from now on.
        (0, 10) => {
            let value = option4_int(c, at, len)?;
            if !(0..=5).contains(&value) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            options.mtu_discover = value as u8;
            socket.joins(&options, &socket.lock());
        }
        (41, 23) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 || !(0..=5).contains(&value) {
                return Err(Errno::EINVAL);
            }
            socket.options().mtu_discover6 = value as u8;
        }
        // `IPV6_DONTFRAG`, which TCP takes and never uses.
        (41, 62) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            socket.options().dont_fragment = value != 0;
        }
        // `IP_RECVTTL`, which TCP takes and never uses.
        (0, 12) => {
            let value = option4_int(c, at, len)?;
            socket.options().receive_ttl = value != 0;
        }
        // `IPV6_UNICAST_HOPS`: -1 to 255, of an `int`; 0 too.
        (41, 16) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 || !(-1..=255).contains(&value) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            options.unicast_hops = value;
            socket.joins(&options, &socket.lock());
        }
        // `IPV6_MINHOPCOUNT`: 0 to 255, of an `int`; as `IP_MINTTL`, of the
        // hop limit.
        (41, 73) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 || !(0..=255).contains(&value) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            options.min_hopcount = value as u8;
            socket.joins(&options, &socket.lock());
        }
        // `IP_RECVTOS`.
        (0, 13) => {
            let value = option4_int(c, at, len)?;
            socket.options().receive_tos = value != 0;
        }
        // `IP_RECVOPTS`.
        (0, 6) => {
            let value = option4_int(c, at, len)?;
            socket.options().receive_options = value != 0;
        }
        // `IPV6_RECVTCLASS`, of an `int`.
        (41, 66) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 {
                return Err(Errno::EINVAL);
            }
            socket.options().receive_tclass = value != 0;
        }
        // `IP_RECVERR`, and `IPV6_RECVERR` of an `int`: turned off, either
        // empties the queue, of both families' errors.
        (0, 11) => {
            let value = option4_int(c, at, len)?;
            socket.options().receive_errors = value != 0;
            if value == 0 {
                clear_errors(&mut socket.lock());
            }
        }
        (41, 25) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 {
                return Err(Errno::EINVAL);
            }
            socket.options().receive_errors6 = value != 0;
            if value == 0 {
                clear_errors(&mut socket.lock());
            }
        }
        // `IP_RECVERR_RFC4884`, of one byte too, and `IPV6_RECVERR_RFC4884`
        // of an `int`: 0 or 1.
        (0, 26) => {
            let value = option4_int(c, at, len)?;
            if !(0..=1).contains(&value) {
                return Err(Errno::EINVAL);
            }
            socket.options().rfc4884 = value != 0;
        }
        (41, 31) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 || !(0..=1).contains(&value) {
                return Err(Errno::EINVAL);
            }
            socket.options().rfc4884_6 = value != 0;
        }
        // `IP_PKTINFO` and `IP_RECVORIGDSTADDR`.
        (0, 8) => {
            let value = option4_int(c, at, len)?;
            socket.options().pktinfo = value != 0;
        }
        (0, 20) => {
            let value = option4_int(c, at, len)?;
            socket.options().receive_destination = value != 0;
        }
        // `IPV6_RECVPKTINFO` and `IPV6_RECVORIGDSTADDR`, of an `int`.
        (41, 49 | 74) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            if name == 49 {
                options.receive_pktinfo = value != 0;
            } else {
                options.receive_destination6 = value != 0;
            }
        }
        // `IPV6_RECVHOPLIMIT`, of an `int`.
        (41, 51) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 {
                return Err(Errno::EINVAL);
            }
            socket.options().receive_hops = value != 0;
        }
        // `IPV6_MULTICAST_HOPS`, not of TCP (`ENOPROTOOPT`): -1 is 1.
        (41, 18) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if tcp {
                return Err(ENOPROTOOPT);
            }
            if (len as u32 as i32) < 4 {
                return Err(Errno::EINVAL);
            }
            let value = if value == -1 { 1 } else { value };
            let value = u8::try_from(value).map_err(|_| Errno::EINVAL)?;
            socket.options().multicast_hops = value;
        }
        // `IPV6_MULTICAST_LOOP`, 0 or 1, and `IPV6_MULTICAST_ALL`.
        (41, 19 | 29) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if (len as u32 as i32) < 4 || name == 19 && !matches!(value, 0 | 1) {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            if name == 19 {
                options.multicast_loop6 = value != 0;
            } else {
                options.multicast_all6 = value != 0;
            }
        }
        // `IPV6_AUTOFLOWLABEL`, of any length: of fewer bytes than an
        // `int`, or of none, it is 0.
        // A connection's segments take it from then on.
        (41, 70) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            let mut options = socket.options();
            options.auto_label = Some(value != 0);
            socket.joins(&options, &socket.lock());
        }
        // `IPV6_TCLASS`: an `int` from -1, which is 0, to 0xff; TCP keeps
        // its own two bits of ECN. A connection's segments take it from
        // then on.
        (41, 67) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            let mut options = socket.options();
            let value = traffic_class(value, len, !socket.datagram, options.traffic_class)?;
            if options.traffic_class != value {
                options.traffic_class = value;
                let mut s = socket.lock();
                socket.drop_route(&mut s);
                socket.joins(&options, &s);
            }
        }
        // `IPV6_ADD_MEMBERSHIP` and `IPV6_DROP_MEMBERSHIP`: an `ipv6_mreq`
        // (`EINVAL` for less), not of TCP (`EPROTO`).
        (41, 20 | 21) if socket.family == Family::V6 => {
            option6_int(c, at, len)?;
            if (len as u32 as i32) < 20 {
                return Err(Errno::EINVAL);
            }
            if tcp {
                return Err(EPROTO);
            }
            let mut raw = [0; 20];
            c.mem
                .read(GuestAddr(at), &mut raw)
                .map_err(|_| Errno::EFAULT)?;
            let asked = Membership6::read(&raw);
            let now = socket.now();
            let result = {
                let mut s = socket.lock();
                if name == 20 {
                    socket
                        .network
                        .join6(&mut s.groups6, asked, Mode::Exclude, now)
                } else {
                    socket.network.leave6(&mut s.groups6, asked)
                }
            };
            crate::netlink::tell_groups(&socket.network);
            result?;
        }
        // `IPV6_JOIN_ANYCAST` and `IPV6_LEAVE_ANYCAST`, of any IPv6 socket:
        // an `ipv6_mreq` (`EINVAL` for less).
        (41, 27 | 28) if socket.family == Family::V6 => {
            option6_int(c, at, len)?;
            if (len as u32 as i32) < 20 {
                return Err(Errno::EINVAL);
            }
            let mut raw = [0; 20];
            c.mem
                .read(GuestAddr(at), &mut raw)
                .map_err(|_| Errno::EFAULT)?;
            let asked = Membership6::read(&raw);
            let member = (asked.index, asked.group);
            let now = socket.now().unwrap_or_default();
            let events = {
                let mut s = socket.lock();
                if name == 27 {
                    let admin = c
                        .process
                        .credentials
                        .capable_in(CAP_NET_ADMIN, socket.network.owner());
                    let all = socket.network.devices().all6.forwarding != 0;
                    socket
                        .network
                        .join_anycast6(&mut s.anycast6, member, (admin, all), now)?
                } else {
                    socket
                        .network
                        .leave_anycast6(&mut s.anycast6, member, now)?
                }
            };
            // Told of once the socket is let go, as its groups are.
            socket.network.tell_anycast(events, now);
        }
        // A device that joins a group anew or leaves it for good is told
        // of as it does (`inet_ifmcaddr_notify`), whatever the option
        // returns.
        (0, 32..=36 | 49) => {
            let result = set_multicast4(c, socket, name, (at, len));
            crate::netlink::tell_groups(&socket.network);
            result?;
        }
        (0, 37..=48) => {
            let result = sources::set4(c, socket, name, (at, len));
            crate::netlink::tell_groups(&socket.network);
            result?;
        }
        (41, 42..=48) if socket.family == Family::V6 => {
            option6_int(c, at, len)?;
            let result = sources::set6(c, socket, name, (at, len));
            crate::netlink::tell_groups(&socket.network);
            result?;
        }
        // `IPV6_MULTICAST_IF` (`do_ipv6_setsockopt`, before the socket's
        // lock): not for TCP (`ENOPROTOOPT`); a device of the namespace
        // (`ENODEV`), the socket's own where it has one (`EINVAL`), or 0.
        (41, 17) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if tcp {
                return Err(ENOPROTOOPT);
            }
            if (len as u32 as i32) < 4 {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            if value != 0 {
                if !socket.network.has_device(value) {
                    return Err(ENODEV);
                }
                if options.device != 0 && options.device != value.cast_unsigned() {
                    return Err(Errno::EINVAL);
                }
            }
            options.multicast_device = value.cast_unsigned();
        }
        // `IPV6_UNICAST_IF`: an `int` exactly (`EINVAL` for another
        // length), an index in network byte order; 0 for none, else a
        // device of the namespace (`EADDRNOTAVAIL`), and not on a socket
        // bound to a device (`EINVAL`).
        (41, 76) if socket.family == Family::V6 => {
            let value = option6_int(c, at, len)?;
            if len as u32 != 4 {
                return Err(Errno::EINVAL);
            }
            let index = u32::from_be_bytes(value.to_le_bytes());
            let mut options = socket.options();
            if index != 0 {
                if !socket.network.has_device(index) {
                    return Err(EADDRNOTAVAIL);
                }
                if options.device != 0 {
                    return Err(Errno::EINVAL);
                }
            }
            options.unicast_device = index;
        }
        // `IP_FREEBIND`, `IP_TRANSPARENT` and IPv6's of the same: any value
        // but 0 sets it, for `IP_TRANSPARENT` with `CAP_NET_RAW` or
        // `CAP_NET_ADMIN` (`EPERM`); then `EINVAL` for no bytes, or fewer
        // than an `int`'s of IPv6's.
        (0, 15 | 19) | (41, 75 | 78) if level == 0 || socket.family == Family::V6 => {
            let (value, least) = if level == 0 {
                (option4_int(c, at, len)?, 1)
            } else {
                (option6_int(c, at, len)?, 4)
            };
            let transparent = matches!(name, 19 | 75);
            if transparent && value != 0 && !may_mark(c, socket) {
                return Err(Errno::EPERM);
            }
            if (len as u32 as i32) < least {
                return Err(Errno::EINVAL);
            }
            let mut options = socket.options();
            if transparent {
                options.transparent = value != 0;
            } else {
                options.freebind = value != 0;
            }
        }
        // `IP_UNICAST_IF` (`do_ip_setsockopt`), of both families and TCP's
        // too: an `int` exactly (`EINVAL` for another length), an index in
        // network byte order; 0 for none, else a device of the namespace
        // (`EADDRNOTAVAIL`), and not on a socket bound to a device
        // (`EINVAL`, as its device is no VRF's).
        (0, 50) => {
            let value = option4_int(c, at, len)?;
            if len as u32 != 4 {
                return Err(Errno::EINVAL);
            }
            let index = u32::from_be_bytes(value.to_le_bytes());
            let mut options = socket.options();
            if index != 0 {
                if !socket.network.has_device(index) {
                    return Err(EADDRNOTAVAIL);
                }
                if options.device != 0 {
                    return Err(Errno::EINVAL);
                }
            }
            options.unicast4 = index;
        }
        // The sticky `IPV6_PKTINFO`: a whole `in6_pktinfo` (`EINVAL` for
        // less), whose device must be the socket's where it has one
        // (`sk_dev_equal_l3scope`); neither the device nor the address is
        // looked for.
        (41, 50) if socket.family == Family::V6 => {
            option6_int(c, at, len)?;
            if (len as u32 as i32) < 20 || at == 0 {
                return Err(Errno::EINVAL);
            }
            let mut raw = [0; 20];
            c.mem
                .read(GuestAddr(at), &mut raw)
                .map_err(|_| Errno::EFAULT)?;
            let index = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
            let mut options = socket.options();
            if options.device != 0 && options.device != index {
                return Err(Errno::EINVAL);
            }
            options.pktinfo_device = index;
        }
        (1, 20 | 21 | 66 | 67) => {
            if (len as u32 as i32) < 16 {
                return Err(Errno::EINVAL);
            }
            let mut raw = [0; 16];
            c.mem
                .read(GuestAddr(at), &mut raw)
                .map_err(|_| Errno::EFAULT)?;
            let word = |i: usize| i64::from_le_bytes(raw[i..i + 8].try_into().unwrap_or_default());
            let timeout = Timeout::from_timeval(word(0), word(8))?;
            let mut options = socket.options();
            if matches!(name, 20 | 66) {
                options.receive_timeout = timeout;
            } else {
                options.send_timeout = timeout;
            }
        }
        (1, 13) => {
            if (len as u32 as i32) < 8 {
                return Err(Errno::EINVAL);
            }
            let mut raw = [0; 8];
            c.mem
                .read(GuestAddr(at), &mut raw)
                .map_err(|_| Errno::EFAULT)?;
            let on = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let seconds = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            socket.options().linger = (on != 0).then_some(seconds);
        }
        // `SO_RCVLOWAT` is of a connection of the loopback alone.
        (1, 18) if socket.marked().is_none() => return Err(ENOPROTOOPT),
        (1, 2 | 5 | 6 | 7 | 8 | 9 | 10 | 12 | 15 | 18 | 32 | 33 | 36 | 42 | 62 | 75 | 82)
        | (6, 1 | 3 | 4 | 5 | 6 | 7 | 9 | 12 | 18 | 25)
        | (17, 1 | 103 | 104)
        | (0, 1 | 5 | 24 | 51)
        | (41, 26) => {
            let value = match level {
                0 => option4_int(c, at, len)?,
                // Of no pointer, 0.
                41 if socket.family == Family::V6 => {
                    let value = option6_int(c, at, len)?;
                    if (len as u32 as i32) < 4 {
                        return Err(Errno::EINVAL);
                    }
                    value
                }
                41 => return Err(ENOPROTOOPT),
                _ => option_int(c, at, len)?,
            };
            // `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE`.
            let forced = level == 1 && matches!(name, 32 | 33);
            if forced {
                crate::net_core::may_force(&c.process.credentials)?;
            }
            let mut options = socket.options();
            match (level, name) {
                (1, 2 | 15) => {
                    if name == 2 {
                        options.reuse_address = value != 0;
                    } else {
                        options.reuse_port = value != 0;
                    }
                    socket.ports().set_reuse(
                        &socket.this,
                        options.reuse_address,
                        options.reuse_port,
                    );
                }
                (1, 6) => options.broadcast = value != 0,
                // At most `wmem_max` and `rmem_max` unless forced, doubled
                // for Linux's bookkeeping (`sk_setsockopt`).
                (1, 7 | 32) => {
                    options.send_buffer = c.files.readiness.buffers.send(value, forced);
                    options.send_buffer_set = true;
                }
                (1, 8 | 33) => {
                    options.receive_buffer = c.files.readiness.buffers.receive(value, forced);
                    options.receive_buffer_set = true;
                    socket.lock().stamps_follow(&options);
                }
                (1, 9) => options.keep_alive = value != 0,
                (1, 18) => {
                    if let Some(stream) = socket.marked() {
                        socket.set_low_water(&stream, &mut options, value);
                    }
                }
                (1, 42) => socket.set_peek(value),
                (1, 10) => options.out_of_band_inline = value != 0,
                // `SO_PRIORITY`: 0 to 6 of anyone.
                (1, 12) => {
                    if !(0..=6).contains(&value) && !may_mark(c, socket) {
                        return Err(Errno::EPERM);
                    }
                    options.priority = value;
                    socket.joins(&options, &socket.lock());
                }
                // `SO_MARK`, which lets the route kept go when it changes
                // (`__sock_set_mark`).
                (1, 36) => {
                    if !may_mark(c, socket) {
                        return Err(Errno::EPERM);
                    }
                    if options.mark != value {
                        options.mark = value;
                        socket.drop_route(&mut socket.lock());
                        socket.joins(&options, &socket.lock());
                    }
                }
                (1, 75) => options.receive_mark = value != 0,
                (1, 82) => options.receive_priority = value != 0,
                // `SO_DONTROUTE`, which lets the route kept go whatever it
                // was (`sk_setsockopt`'s `sk_dst_reset`).
                (1, 5) => {
                    options.dont_route = value != 0;
                    socket.drop_route(&mut socket.lock());
                }
                // `SO_BINDTOIFINDEX`, of any index not negative.
                (1, 62) => bind_to_device(c, socket, &mut options, value)?,
                (6, _) if !tcp => return Err(ENOPROTOOPT),
                (17, _) if tcp => return Err(ENOPROTOOPT),
                // Clearing it sends what waits (`udp_push_pending_frames`),
                // whatever that gives.
                // `UDP_SEGMENT`: a size `gso_size` holds.
                (17, 103) => {
                    options.udp_segment = u16::try_from(value).map_err(|_| Errno::EINVAL)?;
                }
                (17, 104) => options.udp_gro = value != 0,
                (17, 1) => {
                    options.udp_cork = value != 0;
                    if value == 0 {
                        drop(options);
                        let _ = socket.push_cork();
                        return Ok(0);
                    }
                }
                (6, 1) => {
                    options.no_delay = value != 0;
                    let s = socket.lock();
                    if let Some(stream) = &s.stream {
                        stream.set_nodelay(value != 0);
                    }
                    if let Some((link, side)) = InetSocket::joined(&s) {
                        link.set_no_delay(side, value != 0);
                    }
                }
                (6, 3) => {
                    options.cork = value != 0;
                    let s = socket.lock();
                    if let Some((link, side)) = InetSocket::joined(&s) {
                        link.set_cork(side, value != 0);
                    }
                }
                (6, 4 | 5) if !(1..=32767).contains(&value) => return Err(Errno::EINVAL),
                (6, 4) => options.keep_idle = value,
                (6, 5) => options.keep_interval = value,
                (6, 6) if !(1..=127).contains(&value) => return Err(Errno::EINVAL),
                (6, 6) => options.keep_count = value,
                (6, 12) => {
                    options.quick_ack = value != 0;
                    if let Some((link, side)) = InetSocket::joined(&socket.lock()) {
                        link.set_quick(side, value);
                    }
                }
                (6, 7) if !(1..=127).contains(&value) => return Err(Errno::EINVAL),
                (6, 7) => options.syn_count = value as u8,
                // A listener's requests go by it at once, those that wait
                // too.
                (6, 9) => {
                    options.defer_accept = timeouts_of(value);
                    if let Some(listen) = &socket.lock().listen {
                        let defer = &listen.room.defer;
                        defer.store(options.defer_accept, Ordering::SeqCst);
                    }
                }
                (6, 18) if value < 0 => return Err(Errno::EINVAL),
                (6, 18) => {
                    options.user_timeout = value;
                    socket.joins(&options, &socket.lock());
                }
                // Any value, kept as unsigned; a writer it lets go is woken
                // (`sk_write_space`).
                (6, 25) => {
                    socket
                        .signals
                        .own_lowat
                        .store(value.cast_unsigned(), Ordering::SeqCst);
                    let s = socket.lock();
                    let writable = s.stream.as_ref().is_some_and(|stream| {
                        stream.readiness().writable && socket.memory_free(&s, 1)
                    });
                    drop(s);
                    if writable {
                        socket.signals.space();
                    }
                    socket.hub.changed();
                }
                // `IP_ROUTER_ALERT` is a raw socket's.
                (0, 5) => return Err(Errno::EINVAL),
                (0, 24) => options.port_later = value != 0,
                // The first port in the lower half, the last in the upper.
                (0, 51) if len as u32 != 4 => return Err(Errno::EINVAL),
                (0, 51) => {
                    let range = (value as u16, (value.cast_unsigned() >> 16) as u16);
                    if range.0 != 0 && range.1 != 0 && range.0 > range.1 {
                        return Err(Errno::EINVAL);
                    }
                    options.port_range = range;
                }
                // A new type of service sets the priority too
                // (`__ip_sock_set_tos`, `rt_tos2priority`); TCP keeps its own
                // two bits of ECN.
                (0, 1) => {
                    let value = if tcp {
                        (value & !3) | (options.type_of_service & 3)
                    } else {
                        value
                    };
                    if options.type_of_service != value {
                        options.type_of_service = value & 0xff;
                        options.priority = tos_priority(value);
                        socket.drop_route(&mut socket.lock());
                        socket.joins(&options, &socket.lock());
                    }
                }
                (41, 26) if socket.family == Family::V6 => {
                    // Linux refuses it once the socket has a local port.
                    let s = socket.lock();
                    if s.stream.is_some() || s.bound.is_some() {
                        return Err(Errno::EINVAL);
                    }
                    options.v6_only = value != 0;
                }
                _ => return Err(ENOPROTOOPT),
            }
        }
        _ => return Err(ENOPROTOOPT),
    }
    if tcp && level == 1 && matches!(name, 7 | 8 | 18 | 32 | 33) {
        let now = *socket.options();
        let stream = {
            let s = socket.lock();
            s.link.as_ref().and(s.stream.clone())
        };
        if let Some(stream) = stream {
            size_buffers(&stream, &now);
            socket.hub.changed();
        }
    }
    Ok(0)
}
/// Binds `socket` to the device of `index` (0 for none), as
/// `sock_bindtoindex_locked`: `EPERM` for one bound to a device already,
/// without `CAP_NET_RAW` in the user namespace that owns its network
/// namespace; `EINVAL` for a negative index, whatever there is of it.
fn bind_to_device(
    c: &Context<'_>,
    socket: &InetSocket,
    options: &mut Options,
    index: i32,
) -> Result<(), Errno> {
    if options.device != 0
        && !c
            .process
            .credentials
            .capable_in(CAP_NET_RAW, socket.network.owner())
    {
        return Err(Errno::EPERM);
    }
    let index = u32::try_from(index).map_err(|_| Errno::EINVAL)?;
    options.device = index;
    socket.drop_route(&mut socket.lock());
    socket.ports().set_device(&socket.this, index);
    Ok(())
}
/// Sizes a loopback connection's buffers by the `SO_SNDBUF` and `SO_RCVBUF`
/// the guest set, roughly as Linux bounds them: what waits to be sent by
/// the doubled `SO_SNDBUF` (`sk_wmem_queued`), and what has arrived by half
/// of the doubled `SO_RCVBUF` (the window `tcp_adv_win_scale` 1 leaves).
/// One the guest did not set stays [`paludarium_host::net::BUFFER`], where
/// Linux grows it as it tunes the connection, or holds the `SO_RCVLOWAT`
/// of the stream if that is more.
fn size_buffers(stream: &Stream, options: &Options) {
    let set = |set: bool, bytes: i32| {
        if set {
            usize::try_from(bytes).unwrap_or(0)
        } else {
            paludarium_host::net::BUFFER
        }
    };
    let receive = set(options.receive_buffer_set, options.receive_buffer / 2);
    let receive = if options.receive_buffer_set {
        receive
    } else {
        receive.max(stream.low())
    };
    stream.set_limits(set(options.send_buffer_set, options.send_buffer), receive);
}
/// `getsockopt` of an inet socket: the options [`set_option`] keeps (the
/// device as `SO_BINDTODEVICE`'s name and `SO_BINDTOIFINDEX`'s index), and
/// `SO_TYPE`, `SO_ERROR` (which takes the pending error, else a TCP
/// connection's soft error), `SO_ACCEPTCONN`,
/// `SO_PROTOCOL`, `SO_DOMAIN`, `SO_GET_FILTER` (the classic filter, as
/// [`crate::sockets::get_filter`] gives it) and `SO_BPF_EXTENSIONS`. A
/// level the socket does not have is
/// EOPNOTSUPP on an IPv4 socket and ENOPROTOOPT on an IPv6 one
/// (setsockopt's is ENOPROTOOPT on both); EOPNOTSUPP too are `SO_PASSCRED`,
/// `SO_PASSSEC`, `SO_PASSPIDFD`, `SO_PASSPIDFD_THREAD`, `SO_PASSRIGHTS`
/// and `SO_PEERPIDFD_THREAD`, which only an AF_UNIX socket records (Linux
/// master). `SO_PEERPIDFD` finds no peer process
/// ([`crate::sockets::no_peer_pidfd`]), nor `SO_PEERCRED`
/// ([`crate::sockets::NO_PEER_CREDENTIALS`]) and `SO_PEERGROUPS`
/// (ENODATA); an unknown name is ENOPROTOOPT.
fn get_option(c: &mut Context<'_>, socket: &InetSocket, a: [u64; 6]) -> Result<u64, Errno> {
    let (level, name, at, len_at) = (a[1], a[2], a[3], a[4]);
    let room =
        usize::try_from(crate::sockets::option_length(c, len_at)?).map_err(|_| Errno::EINVAL)?;
    let options = *socket.options();
    let tcp = !socket.datagram;
    // A level the protocol does not have goes on to IPv4's, which refuses it
    // (`do_ip_getsockopt`); an IPv6 socket takes IPv4's own options too.
    let known = match level {
        0 | 1 => true,
        6 => tcp,
        17 => !tcp,
        41 => socket.family == Family::V6,
        _ => false,
    };
    if !known {
        return Err(match socket.family {
            Family::V4 => EOPNOTSUPP,
            Family::V6 => ENOPROTOOPT,
        });
    }
    let value: Vec<u8> = match (level, name) {
        (1, 16 | 34 | 76 | 83 | 86 | 87) => return Err(EOPNOTSUPP),
        (1, 77) => return Err(crate::sockets::no_peer_pidfd(room)),
        (1, 17) => crate::sockets::NO_PEER_CREDENTIALS.to_vec(),
        // `SO_PEERGROUPS`: no peer's credentials (`ENODATA`).
        (1, 59) => return Err(crate::sockets::ENODATA),
        // `IP_MSFILTER` and `MCAST_MSFILTER`.
        (0, 41 | 48) => return sources::get4(c, socket, name, (at, len_at, room)),
        (41, 48) if socket.family == Family::V6 => {
            return sources::get6(c, socket, (at, len_at, room));
        }
        // `SO_GET_FILTER`.
        (1, 26) => return crate::sockets::get_filter(c, socket, at, len_at, room as i32),
        (1, 57 | 71) => crate::sockets::cookie_option(
            name as u32,
            room,
            || socket.cookie(),
            socket.network().cookie(),
        )?,
        (1, _) if Timestamps::is_option(name as u32) => options.timestamps.get(name as u32),
        (1, 20 | 21 | 66 | 67) => {
            let timeout = if matches!(name, 20 | 66) {
                options.receive_timeout
            } else {
                options.send_timeout
            };
            timeout.timeval().to_vec()
        }
        (6, 11) => {
            socket.settle();
            let s = socket.lock();
            socket.tcp_info(&s, &options, socket.now()).bytes().to_vec()
        }
        // `SO_BINDTODEVICE` (`sock_getbindtodevice`): nothing for no device,
        // else its name and NUL, in room for a whole name (`EINVAL` for
        // less), and `ENODEV` for an index the namespace has no device of.
        (1, 25) if options.device == 0 => Vec::new(),
        (1, 25) => {
            if room < 16 {
                return Err(Errno::EINVAL);
            }
            let mut name = socket
                .network
                .devices()
                .by_index(options.device.cast_signed())
                .map(|d| d.name.clone())
                .ok_or(ENODEV)?;
            name.push(0);
            name
        }
        // `IPV6_PATHMTU`: an `ip6_mtuinfo` of no address.
        (41, 61) if socket.family == Family::V6 => {
            if room < 32 {
                return Err(Errno::EINVAL);
            }
            let mut info = vec![0; 28];
            info.extend(socket.kept_mtu()?.to_le_bytes());
            info
        }
        // `SO_MAX_PACING_RATE`, in 4 bytes the most they hold.
        (1, 47) if room >= 8 => options.kept.pacing.0.to_le_bytes().to_vec(),
        (1, 47) => u32::try_from(options.kept.pacing.0)
            .unwrap_or(u32::MAX)
            .to_le_bytes()
            .to_vec(),
        // `TCP_CONGESTION`, in the 16 bytes of `TCP_CA_NAME_MAX`. Neither
        // of them tells of itself (`TCP_CC_INFO`), and there is no
        // `TCP_ULP`.
        (6, 13) => {
            let (_, name) =
                crate::netlink::CONGESTION_CONTROLS[usize::from(options.kept.congestion)];
            let mut name = name.to_vec();
            name.resize(16, 0);
            name
        }
        (6, 26 | 31) => Vec::new(),
        // `IP_MULTICAST_IF`: the address, whatever the device.
        (0, 32) => options.multicast4.1.octets().to_vec(),
        (1, 13) => {
            let mut linger = [0; 8];
            linger[..4].copy_from_slice(&i32::from(options.linger.is_some()).to_le_bytes());
            linger[4..].copy_from_slice(&options.linger.unwrap_or(0).to_le_bytes());
            linger.to_vec()
        }
        _ => {
            let int = match (level, name) {
                _ if kept::is_kept(level, name, tcp) => options.kept.get((level, name), tcp)?,
                (1, 2) => i32::from(options.reuse_address),
                (1, 3) => {
                    if tcp {
                        1
                    } else {
                        2
                    }
                }
                (1, 4) => socket.take_reported_error().map_or(0, |e| e.0),
                (1, 5) => i32::from(options.dont_route),
                (1, 6) => i32::from(options.broadcast),
                (1, 7) => options.send_buffer,
                (1, 8) => options.receive_buffer,
                (1, 9) => i32::from(options.keep_alive),
                (1, 18) if socket.marked().is_some() => socket.low_water() as i32,
                (1, 42) => socket.peek(),
                (1, 10) => i32::from(options.out_of_band_inline),
                (1, 12) => options.priority,
                (1, 72) => {
                    i32::from(options.send_buffer_set) | i32::from(options.receive_buffer_set) << 1
                }
                (1, 15) => i32::from(options.reuse_port),
                (1, 36) => options.mark,
                (1, 75) => i32::from(options.receive_mark),
                (1, 82) => i32::from(options.receive_priority),
                (1, 62) => options.device.cast_signed(),
                (1, 30) => i32::from(socket.lock().listen.is_some()),
                (1, 44) => i32::from(socket.with_filter(|slot| slot.locked)),
                // `SO_BPF_EXTENSIONS`: `SKF_AD_MAX` (`bpf_tell_extensions`).
                (1, 48) => 64,
                (1, 38) => {
                    if tcp {
                        6
                    } else {
                        17
                    }
                }
                (1, 39) => i32::from(match socket.family {
                    Family::V4 => AF_INET,
                    Family::V6 => AF_INET6,
                }),
                (6, 1) => i32::from(options.no_delay),
                (6, 3) => i32::from(options.cork),
                (17, 1) => i32::from(options.udp_cork),
                (17, 103) => i32::from(options.udp_segment),
                (17, 104) => i32::from(options.udp_gro),
                (6, 4) => options.keep_idle,
                (6, 5) => options.keep_interval,
                (6, 6) => options.keep_count,
                (6, 12) => i32::from(options.quick_ack),
                (6, 18) => options.user_timeout,
                (6, 7) => options.syn_tries().0.into(),
                (6, 9) => seconds_of(options.defer_accept),
                (6, 25) => socket
                    .signals
                    .own_lowat
                    .load(Ordering::SeqCst)
                    .cast_signed(),
                (0, 1) => options.type_of_service,
                // `IP_TTL`: the namespace's `ip_default_ttl` while none.
                (0, 2) if options.unicast_ttl < 0 => {
                    i32::from(socket.network.addresses().default_ttl4)
                }
                (0, 2) => options.unicast_ttl,
                (0, 21) => i32::from(options.min_ttl),
                (41, 73) if socket.family == Family::V6 => i32::from(options.min_hopcount),
                (0, 10) => i32::from(options.mtu_discover),
                (0, 14) => socket.kept_mtu()?.cast_signed(),
                (41, 24) if socket.family == Family::V6 => socket.kept_mtu()?.cast_signed(),
                (41, 23) if socket.family == Family::V6 => i32::from(options.mtu_discover6),
                (41, 62) if socket.family == Family::V6 => i32::from(options.dont_fragment),
                (0, 12) => i32::from(options.receive_ttl),
                // `IPV6_UNICAST_HOPS`: while none, the `hop_limit` of the
                // device of the route a connected socket keeps, else
                // `all`'s (`do_ipv6_getsockopt`). A TCP connection to an
                // IPv6 address keeps the route its segments take
                // (`ip6_dst_store`): on the guest's own networks, the one
                // its last segment looked up, whatever has changed since,
                // or none once the socket let it go
                // ([`crate::loopback::Link::kept_route`]).
                (41, 16) if socket.family == Family::V6 => {
                    let (ends, joined) = if socket.datagram {
                        (None, None)
                    } else {
                        let s = socket.lock();
                        (InetSocket::ends(&s), InetSocket::joined(&s))
                    };
                    let ends = ends.filter(|(_, peer)| plain(peer.ip()).is_ipv6());
                    if options.unicast_hops >= 0 {
                        options.unicast_hops
                    } else if let (Some((own, peer)), None) = (ends, &joined) {
                        i32::from(socket.default_ttl(&options, own, peer))
                    } else {
                        let kept = match (ends, joined) {
                            (Some(_), Some((link, side))) => link.kept_route(side),
                            _ => socket.lock().kept6.map(|kept| {
                                let index = match kept.dest {
                                    Dest::Veth(index, _) => index,
                                    _ => crate::netdev::LOOPBACK_INDEX,
                                };
                                hop(index, kept.route.metrics)
                            }),
                        };
                        let devices = socket.network.devices();
                        match kept {
                            // The route's hoplimit metric first.
                            Some(hop) if hop.hoplimit != 0 => hop.hoplimit.cast_signed(),
                            Some(hop) => devices
                                .by_index(hop.device)
                                .map_or(devices.all6.hop_limit, |d| d.conf6.hop_limit),
                            None => devices.all6.hop_limit,
                        }
                    }
                }
                (41, 51) if socket.family == Family::V6 => i32::from(options.receive_hops),
                (0, 13) => i32::from(options.receive_tos),
                (0, 6) => i32::from(options.receive_options),
                (41, 66) if socket.family == Family::V6 => i32::from(options.receive_tclass),
                (0, 8) => i32::from(options.pktinfo),
                (0, 11) => i32::from(options.receive_errors),
                (41, 25) if socket.family == Family::V6 => i32::from(options.receive_errors6),
                (0, 26) => i32::from(options.rfc4884),
                (41, 31) if socket.family == Family::V6 => i32::from(options.rfc4884_6),
                (0, 20) => i32::from(options.receive_destination),
                (41, 49) if socket.family == Family::V6 => i32::from(options.receive_pktinfo),
                (41, 74) if socket.family == Family::V6 => i32::from(options.receive_destination6),
                // `IP_MULTICAST_TTL`, `IP_MULTICAST_LOOP` and
                // `IP_MULTICAST_ALL`.
                (0, 33) => i32::from(options.multicast_ttl),
                (0, 34) => i32::from(options.multicast_loop),
                (0, 49) => i32::from(options.multicast_all),
                // `IP_UNICAST_IF`, in network byte order.
                (0, 50) => i32::from_le_bytes(options.unicast4.to_be_bytes()),
                // `IP_ROUTER_ALERT` and `IP_NODEFRAG` are a raw socket's.
                (0, 5 | 22) => 0,
                (0, 24) => i32::from(options.port_later),
                (0, 51) => {
                    let (first, last) = options.port_range;
                    (u32::from(last) << 16 | u32::from(first)).cast_signed()
                }
                // `IP_PROTOCOL` gives what a raw socket has for its port.
                (0, 52) => i32::from(socket.held_port()),
                (0, 15) => i32::from(options.freebind),
                (0, 19) => i32::from(options.transparent),
                (41, 78) if socket.family == Family::V6 => i32::from(options.freebind),
                (41, 75) if socket.family == Family::V6 => i32::from(options.transparent),
                (41, 26) if socket.family == Family::V6 => i32::from(options.v6_only),
                // `IPV6_MULTICAST_IF`, and `IPV6_UNICAST_IF` in network byte
                // order; `IPV6_PKTINFO` has no getsockopt (`ENOPROTOOPT`).
                (41, 17) if socket.family == Family::V6 => options.multicast_device.cast_signed(),
                // `IPV6_MULTICAST_HOPS`, `IPV6_MULTICAST_LOOP` and
                // `IPV6_MULTICAST_ALL`.
                (41, 18) if socket.family == Family::V6 => i32::from(options.multicast_hops),
                (41, 19) if socket.family == Family::V6 => i32::from(options.multicast_loop6),
                (41, 29) if socket.family == Family::V6 => i32::from(options.multicast_all6),
                (41, 67) if socket.family == Family::V6 => i32::from(options.traffic_class),
                // `IPV6_AUTOFLOWLABEL`: while unset, as `auto_flowlabels`.
                (41, 70) if socket.family == Family::V6 => {
                    i32::from(socket.network.auto_label(options.auto_label))
                }
                (41, 76) if socket.family == Family::V6 => {
                    i32::from_le_bytes(options.unicast_device.to_be_bytes())
                }
                _ => return Err(ENOPROTOOPT),
            };
            // `do_ip_getsockopt`'s `copyval`: one byte in room for less than
            // an `int`, where one holds it.
            match u8::try_from(int) {
                Ok(byte) if level == 0 && room < 4 => vec![byte],
                _ => int.to_le_bytes().to_vec(),
            }
        }
    };
    // The value is copied up to the page that faults (EFAULT). The socket
    // level's `sk_getsockopt` writes the length after it; IP's, IPv6's and
    // TCP's getsockopt write it first, so one that cannot be written leaves
    // the value unwritten.
    let n = room.min(value.len());
    let put_length = |c: &Context<'_>| crate::sockets::put_length(c, len_at, n as u32);
    if level != 1 {
        put_length(c)?;
    }
    if c.copy_out(at, &value[..n]) != n {
        return Err(Errno::EFAULT);
    }
    if level == 1 {
        put_length(c)?;
    }
    Ok(0)
}

/// Reads a DNS query: one question with an uncompressed name. A query the
/// stub cannot read is answered `FORMERR`, one of another opcode `NOTIMP`,
/// one of another class with no records; a datagram too short for a header
/// gets no answer. Any other is `NXDOMAIN` until the send finds its name
/// allowed and starts its lookup.
fn parse_query(bytes: &[u8], from: SocketAddr) -> Option<Query> {
    if bytes.len() < 12 || bytes[2] & 0x80 != 0 {
        return None;
    }
    let id = [bytes[0], bytes[1]];
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    let mut query = Query {
        from,
        seq: 0,
        id,
        flags,
        question: Vec::new(),
        name: String::new(),
        kind: 0,
        answer: Answer::Now(1),
        held: HeldBytes::default(),
    };
    if (flags >> 11) & 0xf != 0 {
        query.answer = Answer::Now(4);
        return Some(query);
    }
    if u16::from_be_bytes([bytes[4], bytes[5]]) != 1 {
        return Some(query);
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*bytes.get(at)?);
        if len == 0 {
            at += 1;
            break;
        }
        if len > 63 || at + 1 + len > bytes.len() {
            return Some(query);
        }
        labels.push(String::from_utf8_lossy(&bytes[at + 1..at + 1 + len]).into_owned());
        at += 1 + len;
    }
    if at + 4 > bytes.len() {
        return Some(query);
    }
    query.question = bytes[12..at + 4].to_vec();
    query.kind = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let class = u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]);
    query.name = labels.join(".").to_ascii_lowercase();
    query.answer = Answer::Now(match normal(&query.name) {
        Some(_) if class != 1 => 0,
        Some(_) => 3,
        None => 3,
    });
    Some(query)
}
/// Starts the host's lookup of an allowed name the stub cannot answer
/// at once.
fn start_lookup(network: &Network, host: &dyn paludarium_host::Host, query: &mut Query) {
    if matches!(query.answer, Answer::Now(3))
        && !query.question.is_empty()
        && network.policy.allows_name(&query.name)
    {
        query.answer = match network.lookup(host, &query.name) {
            Ok(lookup) => Answer::Lookup(lookup),
            Err(_) => Answer::Now(2),
        };
    }
}

/// The stub over TCP, as a resolver asks it when a datagram answer was
/// truncated: a connection to port 53, at any address, is the stub's own
/// stream, which takes queries with their two-byte lengths, as RFC 1035
/// frames them, and gives each answer, in order, framed the same way. Once
/// the guest has shut its sending down and every answer has gone, the
/// stream ends.
struct DnsOverTcp {
    /// Itself, for the wakers of the lookups it waits for.
    me: Weak<DnsOverTcp>,
    stream: Weak<Stream>,
    peer: SocketAddr,
    network: Arc<Network>,
    host: Arc<dyn paludarium_host::Host>,
    state: Mutex<DnsState>,
    /// It was kicked since it last looked: whoever has `state` looks again.
    /// Its own changes to the stream may kick it, in the same thread.
    kicked: AtomicBool,
}
/// The most bytes of queries the TCP stub takes at a time.
const TCP_STUB_BYTES: usize = 64 * 1024;
/// The most queries the TCP stub works on at a time.
const TCP_STUB_QUERIES: usize = 64;
#[derive(Default)]
struct DnsState {
    /// What the guest sent that is not yet a query.
    incoming: VecDeque<u8>,
    /// The guest has shut its sending down, and all it sent is there: whole
    /// queries alone.
    whole: bool,
    queries: VecDeque<Query>,
    /// The rest of an answer, which the stream had no room for yet.
    outgoing: VecDeque<u8>,
    ended: bool,
}
impl DnsState {
    /// The length of the query that starts `at` a byte of what came, once it
    /// is whole.
    fn next(&self, at: usize) -> Option<usize> {
        let byte = |at| self.incoming.get(at).copied();
        let len = usize::from(u16::from_be_bytes([byte(at)?, byte(at + 1)?]));
        (self.incoming.len() - at >= 2 + len).then_some(len)
    }
    /// Nothing more comes: drops the query that is not whole.
    fn cut(&mut self) {
        let mut end = 0;
        while let Some(len) = self.next(end) {
            end += 2 + len;
        }
        self.incoming.truncate(end);
        self.whole = true;
    }
    /// Whether the guest has every answer and asks no more: its input ends
    /// only then. A query that waits for memory is still in `incoming`.
    fn done(&self) -> bool {
        self.whole
            && self.incoming.is_empty()
            && self.queries.is_empty()
            && self.outgoing.is_empty()
    }
    /// What its queries take, whole or not.
    fn asked(&self) -> usize {
        let queries = self.queries.iter();
        self.incoming.len()
            + queries
                .map(|query| size_of::<Query>() + query.question.len() + query.name.len())
                .sum::<usize>()
    }
}
impl DnsOverTcp {
    fn open(
        peer: SocketAddr,
        network: &Arc<Network>,
        host: &Arc<dyn paludarium_host::Host>,
    ) -> Arc<Stream> {
        Self::driving(peer, network, host).0
    }
    fn driving(
        peer: SocketAddr,
        network: &Arc<Network>,
        host: &Arc<dyn paludarium_host::Host>,
    ) -> (Arc<Stream>, Arc<Self>) {
        let stream = Stream::new(peer);
        let driver = Arc::new_cyclic(|me| Self {
            me: Weak::clone(me),
            stream: Arc::downgrade(&stream),
            peer,
            network: Arc::clone(network),
            host: Arc::clone(host),
            state: Mutex::default(),
            kicked: AtomicBool::new(false),
        });
        stream.set_driver(Arc::clone(&driver) as Arc<dyn Driver>);
        (stream, driver)
    }
    /// Reads the guest's queries, starts their lookups, and gives the
    /// answers that are ready. It works on so many queries at a time, while
    /// lookups go on or the guest leaves its answers unread: the rest wait in
    /// the stream. What it took in and has not answered counts with the
    /// stream's bytes ([`Stream::driver_holds`]).
    fn pump(&self) {
        let Some(stream) = self.stream.upgrade() else {
            return;
        };
        self.kicked.store(true, Ordering::SeqCst);
        while self.kicked.load(Ordering::SeqCst) {
            let state = match self.state.try_lock() {
                Ok(state) => state,
                Err(TryLockError::Poisoned(state)) => state.into_inner(),
                // It looks at `kicked` once it has let go.
                Err(TryLockError::WouldBlock) => return,
            };
            self.kicked.store(false, Ordering::SeqCst);
            self.pump_once(&stream, state);
        }
    }
    fn pump_once(&self, stream: &Stream, mut s: MutexGuard<'_, DnsState>) {
        let shut = stream.readiness().write_closed;
        loop {
            let bytes = if shut {
                stream.take_held(usize::MAX)
            } else if s.next(0).is_some() {
                Vec::new()
            } else {
                stream.take_held(TCP_STUB_BYTES)
            };
            let more = !bytes.is_empty();
            if s.incoming.is_empty() {
                s.incoming = bytes.into();
            } else {
                s.incoming.extend(bytes);
            }
            if shut && !s.whole {
                s.cut();
            }
            // Until nothing more comes, or there are as many queries as it
            // works on, and no answer goes.
            if !self.answer_all(stream, &mut s) && !more {
                break;
            }
        }
        s.incoming.shrink_to_fit();
        s.outgoing.shrink_to_fit();
        if s.queries.is_empty() {
            s.queries = VecDeque::new();
        }
        stream.driver_holds(s.asked() + s.outgoing.len());
        if s.done() && !s.ended {
            s.ended = true;
            drop(s);
            stream.end();
        }
    }
    /// Takes whole queries of `s`'s incoming bytes, and gives `stream` the
    /// answers that are ready, in their order, as many of both as it works
    /// on at a time: a query takes more than its bytes did, and waits while
    /// there is no memory for that, unless there is no other to answer.
    /// Whether it took or answered any.
    fn answer_all(&self, stream: &Stream, s: &mut DnsState) -> bool {
        let mut did = false;
        while s.queries.len() < TCP_STUB_QUERIES
            && let Some(len) = s.next(0)
        {
            // Its question is no longer than it, and its name three times as
            // long at most, where none of it is UTF-8.
            let more = size_of::<Query>() + 4 * len;
            let only = s.queries.is_empty() && s.outgoing.is_empty();
            if !only && !stream.driver_takes(s.asked() + s.outgoing.len() + more) {
                break;
            }
            did = true;
            let message: Vec<u8> = s.incoming.drain(..2 + len).skip(2).collect();
            let Some(mut query) = parse_query(&message, self.peer) else {
                continue;
            };
            start_lookup(&self.network, self.host.as_ref(), &mut query);
            if let Answer::Lookup(lookup) = &query.answer {
                let me = Weak::clone(&self.me);
                lookup.add_waker(Arc::new(move || {
                    if let Some(driver) = me.upgrade() {
                        driver.pump();
                    }
                }));
            }
            s.queries.push_back(query);
        }
        loop {
            // As much as the stream takes, where it counts from then on; a
            // read that frees a full stream kicks for the rest.
            if !s.outgoing.is_empty() {
                stream.driver_holds(s.asked());
                let given = stream.receive(s.outgoing.make_contiguous());
                s.outgoing.drain(..given);
            }
            if !s.outgoing.is_empty() {
                return did;
            }
            let Some(answer) = s
                .queries
                .front()
                .and_then(|query| answer(&self.network, self.host.as_ref(), query, TCP_ANSWER))
            else {
                return did;
            };
            did = true;
            s.queries.pop_front();
            s.outgoing.extend((answer.len() as u16).to_be_bytes());
            s.outgoing.extend(answer);
        }
    }
}
impl Driver for DnsOverTcp {
    /// The guest wrote, read or shut down: the stub answers at once, in the
    /// caller's thread, as the stream is unlocked then.
    fn kick(&self) {
        self.pump();
    }
}

/// The answer to `query`, once it can be given, in at most `limit` bytes:
/// only the addresses a name rule may reach, and NXDOMAIN when none is
/// left.
fn answer(
    network: &Network,
    host: &dyn paludarium_host::Host,
    query: &Query,
    limit: usize,
) -> Option<Vec<u8>> {
    let (code, addresses) = match &query.answer {
        Answer::Now(code) => (*code, Vec::new()),
        // Only the addresses a name rule may reach; none is NXDOMAIN.
        Answer::Lookup(lookup) => match lookup.result()? {
            Ok(found) => {
                let found: Vec<IpAddr> = found
                    .into_iter()
                    .filter(|ip| reachable(&query.name, *ip))
                    .collect();
                if found.is_empty() {
                    (3, found)
                } else {
                    let now = host.clock(paludarium_host::ClockId::Monotonic).unwrap_or(0);
                    network.note(&query.name, &found, now);
                    (0, found)
                }
            }
            Err(_) => (2, Vec::new()),
        },
    };
    Some(build_answer(query, code, &addresses, limit))
}

/// The most a datagram answer holds, without EDNS.
const UDP_ANSWER: usize = 512;
/// The most a TCP answer holds, as its two-byte length allows.
const TCP_ANSWER: usize = 65535;
/// The answer to `query` with response code `code` and, for an `A` or
/// `AAAA` question, the addresses of that family, each for 60 seconds, as
/// many as fit in `limit` bytes: when some do not, the answer is marked
/// truncated (TC), so that the resolver asks again over TCP.
fn build_answer(query: &Query, code: u8, addresses: &[IpAddr], limit: usize) -> Vec<u8> {
    let mut answer = Vec::with_capacity(limit.min(4096));
    answer.extend_from_slice(&query.id);
    // QR, the opcode and RD as asked, RA, and the code.
    let flags = 0x8080 | (query.flags & 0x7900) | u16::from(code);
    answer.extend_from_slice(&flags.to_be_bytes());
    let questions = u16::from(!query.question.is_empty());
    answer.extend_from_slice(&questions.to_be_bytes());
    answer.extend_from_slice(&[0; 6]);
    answer.extend_from_slice(&query.question);
    let mut count = 0u16;
    for ip in addresses {
        let data: Vec<u8> = match (query.kind, ip) {
            (1, IpAddr::V4(v4)) => v4.octets().to_vec(),
            (28, IpAddr::V6(v6)) => v6.octets().to_vec(),
            _ => continue,
        };
        if answer.len() + 12 + data.len() > limit {
            answer[2] |= 0x02;
            break;
        }
        answer.extend_from_slice(&[0xc0, 0x0c]);
        answer.extend_from_slice(&query.kind.to_be_bytes());
        answer.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        answer.extend_from_slice(&(data.len() as u16).to_be_bytes());
        answer.extend_from_slice(&data);
        count += 1;
    }
    answer[6..8].copy_from_slice(&count.to_be_bytes());
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A control message of `level` and `kind` holding `data`, of length
    /// `len` (its own for 0), padded to 8 bytes.
    fn cmsg(level: i32, kind: i32, data: &[u8], len: usize) -> Vec<u8> {
        let size = if len == 0 { 16 + data.len() } else { len };
        let mut m = (size as u64).to_le_bytes().to_vec();
        m.extend(level.to_le_bytes());
        m.extend(kind.to_le_bytes());
        m.extend(data);
        m.resize((16 + data.len()).next_multiple_of(8), 0);
        m
    }
    /// A file that stands for a netlink or MCTP socket in [`Network::made`].
    fn some_file() -> Arc<dyn FileHandle> {
        let lines = crate::seq::Lines(Vec::new);
        Arc::new(crate::seq::SeqFile::open(Box::new(lines), 0))
    }
    /// A connection that fails after a call noted its state, and before the
    /// call reads or writes, tells its error to that call, once.
    #[test]
    fn a_failure_in_the_midst_of_a_call_is_its_error() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        let mut s = State {
            stream: Some(Arc::clone(&stream)),
            ..State::default()
        };
        s.note();
        stream.fail(Errno(104));
        assert_eq!(s.take_error(), Some(Errno(104)));
        assert_eq!(s.take_error(), None);
    }
    /// An idle connection to the DNS stub keeps no storage of what it had.
    #[test]
    fn the_tcp_dns_stub_keeps_nothing_once_all_is_answered() {
        let network = Arc::new(Network::new(NetworkPolicy::default()));
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let (stream, stub) = DnsOverTcp::driving("10.0.0.1:53".parse().unwrap(), &network, &host);
        stream.connected(None);
        // "a", type A, class IN: NXDOMAIN at once.
        let query = b"\0\x13\xab\xcd\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
        let queries = query.repeat(100);
        assert_eq!(stream.write(&queries), Ok(queries.len()));
        let mut answers = vec![0; 1 << 16];
        assert_eq!(stream.read(&mut answers, false), Ok(queries.len()));
        let s = stub.state.lock().unwrap();
        let kept = [
            s.incoming.capacity(),
            s.queries.capacity(),
            s.outgoing.capacity(),
        ];
        assert_eq!(kept, [0; 3]);
    }
    #[test]
    fn the_tcp_dns_stub_takes_a_kick_while_it_is_at_work() {
        let network = Arc::new(Network::new(NetworkPolicy::default()));
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let stream = DnsOverTcp::open("10.0.0.1:53".parse().unwrap(), &network, &host);
        stream.connected(None);
        // As memory that comes back kicks it.
        let own = Arc::downgrade(&stream);
        stream.set_waker(Arc::new(move |_| {
            if let Some(stream) = own.upgrade() {
                stream.relieve();
            }
        }));
        // "a", type A, class IN: NXDOMAIN at once.
        let query = b"\0\x13\xab\xcd\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
        let (tell, told) = std::sync::mpsc::channel();
        let writer = Arc::clone(&stream);
        std::thread::spawn(move || tell.send(writer.write(query)));
        let wrote = told.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(wrote, Ok(Ok(query.len())));
        assert!(stream.readiness().readable);
    }
    #[test]
    fn a_namespace_counts_its_open_sockets_and_lets_the_closed_go() {
        let network = Network::isolated(crate::users::first());
        let kept = some_file();
        network.made(&kept);
        assert_eq!(network.live_sockets(), (1, 0));
        // Many made and closed one after the other leave no more behind
        // than the one open and the last.
        for _ in 0..1000 {
            network.made(&some_file());
        }
        assert_eq!(network.made.lock().unwrap().len(), 2);
        assert_eq!(network.live_sockets(), (1, 0));
        assert_eq!(network.made.lock().unwrap().len(), 1);
        drop(kept);
        assert_eq!(network.live_sockets(), (0, 0));
        assert!(network.made.lock().unwrap().is_empty());
    }
    /// A packet's neighbour is the gateway of the hop its route took, of
    /// two through one device: by its hash, or with the device named, the
    /// first.
    #[test]
    fn a_packet_goes_to_the_neighbour_of_the_hop_its_route_took() {
        use crate::interface::{Ask6, Lifetimes, NO_METRICS, TABLE_MAIN, V6};
        let ip6 = |ip: &str| ip.parse::<Ipv6Addr>().unwrap();
        let network = Network::isolated(crate::users::first());
        let mut end = V6::new(ip6("2001:db8::1"), 64);
        end.index = 1000;
        let hops = ["2001:db8::2", "2001:db8::3"].map(|via| {
            let ask = Ask6 {
                table: TABLE_MAIN,
                dst: ip6("2001:db8:2::"),
                len: 64,
                kind: 1,
                proto: 3,
                metric: 0,
                prefsrc: None,
                oif: 0,
                gateway: Some(ip6(via)),
                onlink: false,
                device: false,
                ipv6_off: None,
                request: 0x400,
                metrics: Ok(NO_METRICS),
            };
            (ask, true, 1)
        });
        {
            let mut addresses = network.addresses();
            addresses
                .add_v6(end, Lifetimes::FOREVER, false, true, None, 0)
                .unwrap();
            assert_eq!(addresses.add_multipath6(&hops).1, Ok(()));
        }
        let to = ip6("2001:db8:2::9");
        let mut second = [0; 2];
        for n in 0..100u16 {
            let from = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n));
            for (named, second) in [0, 1000].into_iter().zip(&mut second) {
                let flow = Flow {
                    src: Some(from),
                    oif: named,
                    proto: FLOW_UDP,
                    sport: 7000,
                    dport: 7000,
                    own_port: 7000,
                    bound: 0,
                    port: None,
                    packet: false,
                    socket_hash: 0,
                    answer_hash: 0,
                    label: 0,
                    scope: 0,
                };
                let (route, _) = network
                    .route6(to, flow.src, (named, false), flow.keys(), None)
                    .unwrap();
                let hop = network.next_hop6(1000, to, &flow, None);
                assert_eq!(route.gateway, Some(hop));
                *second += u32::from(hop == ip6("2001:db8::3"));
            }
        }
        assert!(second[0] > 20 && second[0] < 80, "{second:?}");
        assert_eq!(second[1], 0);
    }
    #[test]
    fn a_closed_socket_s_host_unreachable_takes_credits_when_its_neighbour_gave_up() {
        const MS: u64 = 1_000_000;
        let network = Network::isolated(crate::users::first());
        network
            .icmp_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .burst = 2;
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let from: SocketAddr = "10.0.0.1:7000".parse().unwrap();
        let to: SocketAddr = "10.0.0.2:7000".parse().unwrap();
        network.unreached.lock().unwrap().push(Unreached {
            socket: Weak::new(),
            host,
            hub: Arc::default(),
            network: Weak::new(),
            at: 5000 * MS,
            neighbour: (2, to.ip()),
            out: Out {
                index: 2,
                from,
                to,
                bytes: vec![0; 10],
                len: 10,
                flow: Flow {
                    src: None,
                    oif: 0,
                    proto: FLOW_UDP,
                    sport: 7000,
                    dport: 7000,
                    own_port: 7000,
                    bound: 0,
                    port: None,
                    packet: false,
                    socket_hash: 0,
                    answer_hash: 0,
                    label: 0,
                    scope: 0,
                },
                sent: arrival::Sent::new(from, to, 0, None, 0, (0, 0), (0, 0)),
                own_mac: [0; 6],
                mtu: 1500,
                v6: false,
                lost: 0,
                marks: None,
                page: None,
                buffer: None,
            },
            sizes: vec![768],
            held: HeldBytes::default(),
        });
        // Before its neighbour gives up, it waits and takes nothing.
        network.settle_unreached_drawing(4999 * MS, |_| 2);
        assert_eq!(network.unreached.lock().unwrap().len(), 1);
        // Found later, its error took both credits when it gave up.
        network.settle_unreached_drawing(6000 * MS, |_| 2);
        assert!(network.unreached.lock().unwrap().is_empty());
        let error = icmp_limit::Error {
            v6: false,
            kind: 3,
            code: 3,
            peer: None,
        };
        assert!(!network.icmp_allow(error, 5019 * MS, 0));
        assert!(network.icmp_allow(error, 5020 * MS, 0));
    }
    #[test]
    fn a_queued_error_is_given_as_linux_gives_it() {
        let refused = QueuedError {
            origin: ErrorOrigin::Icmp,
            errno: ECONNREFUSED,
            kind: 3,
            code: 3,
            info: 0,
            data: 0,
            stamped: None,
            to: "127.0.0.5:9".parse().unwrap(),
            offender: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 5))),
            device: 1,
            bytes: Vec::new(),
            packet: None,
            size: 960,
            _page: None,
            _held: HeldBytes::default(),
        };
        let mut expected = vec![111, 0, 0, 0, 2, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([2, 0, 0, 0, 127, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(refused.control(Family::V4), expected);
        // An IPv6 socket's has the offender mapped.
        let six = refused.control(Family::V6);
        assert_eq!(six.len(), 44);
        assert_eq!(six[16..18], [10, 0]);
        assert_eq!(
            six[24..40],
            Ipv4Addr::new(127, 0, 0, 5).to_ipv6_mapped().octets()
        );
        // A local one has no offender, and the MTU as its information.
        let local = QueuedError {
            origin: ErrorOrigin::Local,
            errno: EMSGSIZE,
            kind: 0,
            code: 0,
            info: 65_536,
            data: 0,
            stamped: None,
            offender: None,
            ..refused
        };
        let mut expected = vec![90, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        expected.resize(44, 0);
        assert_eq!(local.control(Family::V6), expected);
        assert!(!local.icmp());
    }
    #[test]
    fn where_a_datagram_came_is_given_as_linux_gives_it() {
        let to: SocketAddr = "10.0.0.255:5000".parse().unwrap();
        let prepared = Arrival {
            to,
            device: 3,
            answering: Some(Ipv4Addr::new(10, 0, 0, 2)),
        };
        assert_eq!(
            pktinfo4(&prepared),
            [3, 0, 0, 0, 10, 0, 0, 2, 10, 0, 0, 255]
        );
        let mut mapped = [0; 20];
        mapped[10..16].copy_from_slice(&[0xff, 0xff, 10, 0, 0, 255]);
        mapped[16] = 3;
        assert_eq!(pktinfo6(&prepared), mapped);
        // Neither option as it came: no device, no answering address.
        let unprepared = Arrival {
            answering: None,
            ..prepared
        };
        assert_eq!(
            pktinfo4(&unprepared),
            [0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 255]
        );
        mapped[16] = 0;
        assert_eq!(pktinfo6(&unprepared), mapped);
        // An IPv6 one's device is always its own.
        let six = Arrival {
            to: "[::1]:5000".parse().unwrap(),
            device: 1,
            answering: None,
        };
        let mut raw = [0; 20];
        raw[15] = 1;
        raw[16] = 1;
        assert_eq!(pktinfo6(&six), raw);
    }
    #[test]
    fn a_datagram_s_control_messages_are_read_as_linux_reads_them() {
        let int = |v: i32| v.to_le_bytes();
        let read = |m: &[u8], v4| DatagramControl::read(m, v4, true, (false, true));
        // IPv4's: IP_TTL of an int, IP_TOS of an int or a byte.
        let both = [cmsg(0, 2, &int(9), 0), cmsg(0, 1, &[0x20], 0)].concat();
        let got = read(&both, true).unwrap();
        assert_eq!(
            (got.ttl, got.tos, got.ttl(false)),
            (Some(9), Some(0x20), Some(9))
        );
        for bad in [
            cmsg(0, 2, &int(0), 0),
            cmsg(0, 2, &int(256), 0),
            cmsg(0, 2, &[9], 0),
            cmsg(0, 1, &int(256), 0),
            cmsg(0, 1, &[1, 2], 0),
            cmsg(0, 99, &int(1), 0),
            cmsg(0, 8, &int(0), 0),
            cmsg(0, 52, &int(0), 0),
            cmsg(1, 999, &int(1), 0),
            cmsg(1, 61, &int(1), 0),
            cmsg(17, 1, &int(1), 0),
            cmsg(0, 2, &int(9), 15),
            cmsg(0, 2, &int(9), 64),
        ] {
            assert_eq!(read(&bad, true).err(), Some(Errno::EINVAL), "{bad:?}");
        }
        // Another level is passed over; known ones are taken as they are.
        let passed = [
            cmsg(41, 52, &int(3), 0),
            cmsg(1234, 1, &int(1), 0),
            cmsg(1, 1, &int(0), 0),
            cmsg(1, 36, &int(1), 0),
            cmsg(17, 103, &[0, 4], 0),
            cmsg(0, 8, &[0; 12], 0),
            cmsg(0, 52, &int(17), 0),
            cmsg(0, 7, &[], 0),
        ]
        .concat();
        let got = read(&passed, true).unwrap();
        assert_eq!((got.ttl, got.hops), (None, None));
        assert_eq!(got.segment, Some(1024));
        // An IPv6 socket's IPV6_PKTINFO to an IPv4 address: IPv4-mapped.
        let mut mapped = [0u8; 20];
        mapped[10..12].copy_from_slice(&[0xff, 0xff]);
        assert!(read(&cmsg(41, 50, &mapped, 0), true).is_ok());
        assert_eq!(
            read(&cmsg(41, 50, &[0; 20], 0), true).err(),
            Some(Errno::EINVAL)
        );
        // IPv6's: -1 to 255, -1 the socket's.
        let six = [cmsg(41, 52, &int(9), 0), cmsg(41, 67, &int(0x28), 0)].concat();
        let got = read(&six, false).unwrap();
        assert_eq!(
            (got.hops, got.tclass, got.ttl(true)),
            (Some(9), Some(0x28), Some(9))
        );
        // A hop limit of -1 is the socket's; a traffic class of -1 is 0xff.
        let minus = [cmsg(41, 8, &int(-1), 0), cmsg(41, 67, &int(-1), 0)].concat();
        let got = read(&minus, false).unwrap();
        assert_eq!((got.hops, got.tclass), (None, Some(0xff)));
        for bad in [
            cmsg(41, 52, &int(256), 0),
            cmsg(41, 52, &int(-2), 0),
            cmsg(41, 67, &[1], 0),
            cmsg(41, 200, &int(1), 0),
            cmsg(41, 62, &int(2), 0),
            cmsg(41, 11, &[0, 0], 0),
            cmsg(41, 54, &[0], 0),
        ] {
            assert_eq!(read(&bad, false).err(), Some(Errno::EINVAL), "{bad:?}");
        }
        let passed = [
            cmsg(0, 2, &int(0), 0),
            cmsg(41, 62, &int(1), 0),
            cmsg(41, 50, &[0; 20], 0),
        ]
        .concat();
        assert!(read(&passed, false).is_ok());
        // Less than a header is no message.
        assert!(read(&[1, 2, 3], true).is_ok());
    }

    #[test]
    fn types_of_service_give_linuxs_priorities() {
        // IPTOS_LOWDELAY, IPTOS_THROUGHPUT, IPTOS_RELIABILITY, IPTOS_MINCOST
        // and both delay and throughput; precedence and ECN bits do not count.
        let priorities: Vec<i32> = [0x10, 0x08, 0x04, 0x02, 0x18, 0xe3, 0xf0]
            .into_iter()
            .map(tos_priority)
            .collect();
        assert_eq!(priorities, [6, 2, 0, 0, 4, 0, 6]);
    }

    #[test]
    fn rules_name_hosts_addresses_and_ports() {
        let policy = NetworkPolicy::new()
            .allow("GitHub.com:443")
            .unwrap()
            .allow("*.example.org")
            .unwrap()
            .allow("127.0.0.1:8080")
            .unwrap()
            .allow("[::1]:9000")
            .unwrap()
            .allow("2001:db8::1")
            .unwrap();
        assert!(policy.allows_name("github.com"));
        assert!(policy.allows_name("a.b.example.org"));
        assert!(!policy.allows_name("example.org"));
        assert!(!policy.allows_name("evilgithub.com"));
        let network = Network::new(policy);
        assert!(network.allows("127.0.0.1:8080".parse().unwrap(), 0));
        assert!(network.allows("[::ffff:127.0.0.1]:8080".parse().unwrap(), 0));
        assert!(!network.allows("127.0.0.1:8081".parse().unwrap(), 0));
        assert!(network.allows("[::1]:9000".parse().unwrap(), 0));
        assert!(network.allows("[2001:db8::1]:1".parse().unwrap(), 0));
        let github: SocketAddr = "192.0.2.7:443".parse().unwrap();
        assert!(!network.allows(github, 0));
        network.note("github.com", &[github.ip()], 5);
        assert!(network.allows(github, 5));
        assert!(!network.allows("192.0.2.7:80".parse().unwrap(), 5));
        // The name's address expires; another answer gives it again.
        assert!(!network.allows(github, 5 + NAME_LIFETIME));
        network.note("github.com", &[github.ip()], 5 + NAME_LIFETIME);
        assert!(network.allows(github, 5 + NAME_LIFETIME));
        for bad in [
            "", "a:b", "a:0", "[::1", "[::1]x", "bad name", "a..b", "a:70000",
        ] {
            assert!(NetworkPolicy::new().allow(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_run_out_as_a_socket_finds_them_and_netlink_hears_of_it_after() {
        use crate::interface::{Event, Lifetimes, V4};
        use core::net::{Ipv4Addr, SocketAddr};
        const SECOND: u64 = 1_000_000_000;
        let network = Network::isolated(crate::users::first());
        network.set_up(true, 0);
        let ip = Ipv4Addr::new(10, 9, 0, 1);
        let life = Lifetimes {
            valid: 2,
            preferred: 1,
        };
        network
            .addresses()
            .add_v4(V4::new(ip, ip, 24, 0), life, false, true, 0)
            .unwrap();
        let at = |now: u64| network.bindable(IpAddr::V4(ip), Some(now));
        // Usable until its valid lifetime ends, without a request.
        assert!(at(SECOND + SECOND / 2));
        assert!(!at(2 * SECOND));
        assert!(
            network
                .route(
                    SocketAddr::new(IpAddr::V4(ip), 9),
                    None,
                    (0, false),
                    crate::multipath::Flow::default(),
                    Some(3 * SECOND)
                )
                .is_err()
        );
        // What the socket found goes to netlink first, in its order: the
        // address deprecated, then gone with its routes.
        let events = network.expire(4 * SECOND);
        assert!(matches!(events.first(), Some(Event::NewAddr4(a)) if a.local == ip));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::DelAddr4(a) if a.local == ip))
        );
        assert!(network.expire(5 * SECOND).is_empty());
    }

    /// An IPv6 lookup that finds no route, with no source yet, is
    /// `EADDRNOTAVAIL` while no device has an address to send from, as
    /// `ip6_dst_lookup_tail` looks for the source first: in a new
    /// namespace whose `lo` is down. Once `lo` is up, `::1` is one, and the
    /// lookup's `ENETUNREACH` comes, as it does from a source of its own.
    #[test]
    fn an_ipv6_route_not_found_needs_a_source_first() {
        use core::net::{Ipv6Addr, SocketAddr};
        let network = Network::isolated(crate::users::first());
        let far = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            9,
        );
        let route = |from: Option<IpAddr>| {
            network.route(
                far,
                from,
                (0, false),
                crate::multipath::Flow::default(),
                Some(0),
            )
        };
        assert_eq!(route(None).err(), Some(EADDRNOTAVAIL));
        assert_eq!(
            route(Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))).err(),
            Some(EADDRNOTAVAIL)
        );
        let own = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert_eq!(route(Some(own)).err(), Some(ENETUNREACH));
        // IPv4's has no such order.
        let far4 = SocketAddr::new(IpAddr::V4(core::net::Ipv4Addr::new(10, 9, 0, 2)), 9);
        assert_eq!(
            network
                .route(
                    far4,
                    None,
                    (0, false),
                    crate::multipath::Flow::default(),
                    Some(0)
                )
                .err(),
            Some(ENETUNREACH)
        );
        network.set_up(true, 0);
        assert_eq!(route(None).err(), Some(ENETUNREACH));
    }

    #[test]
    fn name_rules_reach_only_global_addresses() {
        for (name, ip, ok) in [
            ("github.com", "140.82.112.3", true),
            ("github.com", "2606:50c0:8000::153", true),
            ("evil.example.org", "127.0.0.1", false),
            ("evil.example.org", "10.1.2.3", false),
            ("evil.example.org", "172.16.0.1", false),
            ("evil.example.org", "192.168.1.1", false),
            ("evil.example.org", "169.254.169.254", false),
            ("evil.example.org", "100.64.0.1", false),
            ("evil.example.org", "0.0.0.0", false),
            ("evil.example.org", "::1", false),
            ("evil.example.org", "fd00::1", false),
            ("evil.example.org", "fe80::1", false),
            ("evil.example.org", "::ffff:10.0.0.1", false),
            ("evil.example.org", "64:ff9b::7f00:1", false),
            ("evil.example.org", "64:ff9b::c0a8:101", false),
            ("github.com", "64:ff9b::8c52:7003", true),
            ("evil.example.org", "2002:a00:1::1", false),
            ("github.com", "2002:8c52:7003::1", true),
            ("localhost", "127.0.0.1", true),
            ("localhost", "::1", true),
            ("app.localhost", "127.0.0.2", true),
            ("localhost", "10.0.0.1", false),
        ] {
            assert_eq!(reachable(name, ip.parse().unwrap()), ok, "{name} {ip}");
        }
    }

    #[test]
    fn loopback_ports_are_the_host_loopback_rules_ports() {
        let mut policy = NetworkPolicy::new();
        for rule in [
            "127.0.0.1:40001",
            "127.0.0.2:40002",
            "[::1]:40003",
            "localhost:40004",
            "*.localhost:40005",
            "127.0.0.1",
            "192.0.2.1:40006",
            "example.com:40007",
        ] {
            policy = policy.allow(rule).unwrap();
        }
        assert_eq!(policy.loopback_ports(), [40001, 40002, 40003, 40004, 40005]);
    }

    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes
    }

    #[test]
    fn the_stub_answers_a_and_aaaa_questions() {
        let from: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let q = parse_query(&query("GitHub.com", 1), from).unwrap();
        assert_eq!(q.name, "github.com");
        assert_eq!(q.kind, 1);
        let addresses: Vec<IpAddr> =
            vec!["192.0.2.1".parse().unwrap(), "2001:db8::2".parse().unwrap()];
        let answer = build_answer(&q, 0, &addresses, UDP_ANSWER);
        assert_eq!(&answer[..4], &[0x12, 0x34, 0x81, 0x80]);
        assert_eq!(&answer[4..12], &[0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&answer[answer.len() - 4..], &[192, 0, 2, 1]);
        let q6 = parse_query(&query("github.com", 28), from).unwrap();
        let answer = build_answer(&q6, 0, &addresses, UDP_ANSWER);
        assert_eq!(&answer[6..8], &[0, 1]);
        assert_eq!(answer[answer.len() - 1], 2);
        let missing = build_answer(&q, 3, &[], UDP_ANSWER);
        assert_eq!(missing[3] & 0xf, 3);
        assert_eq!(&missing[6..8], &[0, 0]);
        // Too many to fit are cut at 512 bytes.
        let many: Vec<IpAddr> = (0..100)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)))
            .collect();
        let cut = build_answer(&q, 0, &many, UDP_ANSWER);
        assert!(cut.len() <= 512);
        assert_eq!(cut[2] & 0x02, 0x02, "TC");
        assert_eq!(build_answer(&q, 0, &addresses, UDP_ANSWER)[2] & 0x02, 0);
        // Over TCP they all fit.
        let whole = build_answer(&q, 0, &many, TCP_ANSWER);
        assert_eq!((whole[2] & 0x02, &whole[6..8]), (0, &[0, 100][..]));
        // Another opcode is not implemented; two questions are a format error.
        let mut status = query("a.b", 1);
        status[2] = 0x10;
        assert!(matches!(
            parse_query(&status, from).unwrap().answer,
            Answer::Now(4)
        ));
        let mut two = query("a.b", 1);
        two[5] = 2;
        assert!(matches!(
            parse_query(&two, from).unwrap().answer,
            Answer::Now(1)
        ));
        assert!(parse_query(&[0; 4], from).is_none());
    }

    #[test]
    fn addresses_take_linux_layouts() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let raw = encode_address(Family::V4, v4);
        assert_eq!(raw, [2, 0, 1, 187, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse_address(Family::V4, &raw), Ok(Some(v4)));
        let mapped = encode_address(Family::V6, v4);
        assert_eq!(mapped.len(), 28);
        assert_eq!(
            &mapped[8..24],
            &Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets()
        );
        assert_eq!(parse_address(Family::V4, &mapped), Err(EAFNOSUPPORT));
        assert_eq!(parse_address(Family::V4, &mapped[..15]), Err(Errno::EINVAL));
        assert_eq!(parse_address(Family::V6, &raw), Err(Errno::EINVAL));
        assert_eq!(parse_address(Family::V4, &raw[..8]), Err(Errno::EINVAL));
        assert_eq!(parse_address(Family::V6, &mapped[..20]), Err(Errno::EINVAL));
        assert_eq!(parse_address(Family::V6, &[0, 0]), Ok(None));
        assert_eq!(parse_address(Family::V6, &[0]), Err(Errno::EINVAL));
    }

    #[test]
    fn datagrams_take_what_linux_counts() {
        // What the CI runner's x86-64 Linux 7.0 (`7.0.0-1017-azure`) takes
        // for one datagram of each length. The buckets and their boundaries
        // are those `rx_queue` in /proc/net/udp and udp6 showed under
        // Docker's Linux 7.0; the small head is the runner's 704 bytes, the
        // only size its counts in `udp-rcvbuf` allow. Docker's kernel, whose
        // small head is 640 bytes, gives less for the smallest datagrams.
        let expected: &[(usize, usize, usize)] = &[
            (0, 960, 960),
            (241, 960, 960),
            (312, 960, 960),
            (313, 960, 1280),
            (325, 960, 1280),
            (326, 1280, 1280),
            (645, 1280, 2304),
            (646, 2304, 2304),
            (1500, 2304, 2304),
            (1664, 2304, 4352),
            (1689, 4352, 4352),
            (3712, 4352, 8448),
            (3737, 8448, 8448),
            (7808, 8448, 16640),
            (7833, 16640, 16640),
            (15985, 16640, 16640),
            (16000, 16640, 16960),
            (16004, 16640, 16964),
            (16005, 16965, 16965),
            (32000, 32960, 32960),
            (65488, 66448, 66448),
            (65489, 66449, 67400),
            (65507, 66467, 67400),
        ];
        for &(len, ipv4, ipv6) in expected {
            assert_eq!(truesize(len, true), ipv4, "IPv4, {len} bytes");
            assert_eq!(truesize(len, false), ipv6, "IPv6, {len} bytes");
        }
        assert_eq!(truesize(65527, false), 67400);
    }

    #[test]
    fn an_error_that_would_fill_the_receive_buffer_is_dropped() {
        // ICMP's errors for 3 bytes, and for as many as they hold.
        assert_eq!(icmp_truesize(3, true), 960);
        assert_eq!(icmp_truesize(icmp_room(true), true), 1280);
        assert_eq!(icmp_truesize(3, false), 960);
        assert_eq!(icmp_truesize(icmp_room(false), false), 2304);
        let options = Options {
            receive_buffer: 4608,
            ..Options::default()
        };
        let error = |size| QueuedError {
            origin: ErrorOrigin::Icmp6,
            errno: ECONNREFUSED,
            kind: 1,
            code: 4,
            info: 0,
            data: 0,
            stamped: None,
            to: SocketAddr::from(([0; 16], 9)),
            offender: None,
            device: 0,
            bytes: Vec::new(),
            packet: None,
            size,
            _page: None,
            _held: HeldBytes::default(),
        };
        let mut s = State::default();
        assert!(queue_error(
            &ReadinessHub::default(),
            &mut s,
            &options,
            error(2304)
        ));
        // Reaching `SO_RCVBUF` is no room either.
        assert!(!queue_error(
            &ReadinessHub::default(),
            &mut s,
            &options,
            error(2304)
        ));
        assert!(queue_error(
            &ReadinessHub::default(),
            &mut s,
            &options,
            error(2303)
        ));
        assert_eq!((s.errors.len(), s.rmem), (2, 4607));
        clear_errors(&mut s);
        assert_eq!((s.errors.len(), s.rmem), (0, 0));
        // Nor do they leave their storage.
        assert_eq!(s.errors.capacity(), 0);
        // An empty buffer takes none that fills it.
        assert!(!queue_error(
            &ReadinessHub::default(),
            &mut s,
            &options,
            error(4608)
        ));
    }

    #[test]
    fn a_list_leaves_no_storage_it_has_far_more_of_than_it_needs() {
        let mut list: Vec<[u8; 256]> = vec![[1; 256]; 1000];
        list.truncate(3);
        fit_list(&mut list);
        assert!(list.capacity() < 100, "{}", list.capacity());
        assert_eq!(list, [[1; 256]; 3]);
        list.clear();
        list.reserve(1000);
        fit_list(&mut list);
        assert_eq!(list.capacity(), 0);
    }

    #[test]
    fn a_socket_takes_auto_flow_labels_as_linux_does() {
        let network = Network::new(NetworkPolicy::default());
        // By `auto_flowlabels` 0 to 3: what a socket that has not set
        // `IPV6_AUTOFLOWLABEL` reads of it, and whether its packets, one
        // that set it to 1 and one that set it to 0 carry a label.
        let rows = [
            (0, false, [false, false, false]),
            (1, true, [true, true, false]),
            (2, false, [false, true, false]),
            (3, true, [true, true, true]),
        ];
        for (sysctl, unset, labelled) in rows {
            network.addresses().auto_flowlabels6 = sysctl;
            assert_eq!(network.auto_label(None), unset, "{sysctl}");
            assert!(network.auto_label(Some(true)), "{sysctl}");
            assert!(!network.auto_label(Some(false)), "{sysctl}");
            let got = [None, Some(true), Some(false)].map(|own| network.labels(own));
            assert_eq!(got, labelled, "{sysctl}");
            assert_eq!(
                network.labelled_from(arrival::Way::Loopback, None),
                labelled[0]
            );
        }
    }

    #[test]
    fn ipv6_tclass_takes_what_linux_takes() {
        // -1 is 0; out of -1 to 0xff, or of fewer bytes, it is `EINVAL`.
        for (value, len, got) in [
            (-1, 4, Ok(0)),
            (0x1f, 4, Ok(0x1f)),
            (0xff, 8, Ok(0xff)),
            (-2, 4, Err(Errno::EINVAL)),
            (0x100, 4, Err(Errno::EINVAL)),
            (0, 3, Err(Errno::EINVAL)),
        ] {
            assert_eq!(traffic_class(value, len, false, 0), got, "{value} {len}");
        }
        // TCP keeps its own ECN bits.
        assert_eq!(traffic_class(0xff, 4, true, 0), Ok(0xfc));
        assert_eq!(traffic_class(0x10, 4, true, 2), Ok(0x12));
    }

    #[test]
    fn a_read_holds_back_what_it_took_as_linux_does() {
        // Datagrams of 1000 bytes, which take 2304 bytes each.
        fn arrive(s: &mut State, n: usize) {
            for _ in 0..n {
                s.rmem += 2304;
                s.inbox.push_back(Datagram {
                    from: SocketAddr::from(([127, 0, 0, 1], 9)),
                    seq: 0,
                    came: None,
                    ttl: 64,
                    tos: 0,
                    marks: (0, 0),
                    arrival: Arrival {
                        to: SocketAddr::from(([127, 0, 0, 1], 9)),
                        device: 1,
                        answering: None,
                    },
                    bytes: Vec::new(),
                    size: 2304,
                    segment: 0,
                    peeked: false,
                    _page: None,
                    _held: HeldBytes::default(),
                });
            }
        }
        let held = |s: &State| (s.rmem, s.deficit, s.reader, s.inbox.len());
        // `SO_RCVBUF` 32768 holds back under 8192.
        let mut s = State::default();
        arrive(&mut s, 2);
        assert!(take(&mut s, 32768).is_some());
        assert_eq!(held(&s), (4608, 2304, 1, 1));
        // Those that come now wait outside the reader's queue, so the next
        // read empties it and gives all back, under the threshold.
        arrive(&mut s, 12);
        take(&mut s, 32768);
        assert_eq!(held(&s), (27648, 0, 12, 12));
        for _ in 0..3 {
            take(&mut s, 32768);
        }
        assert_eq!(held(&s), (27648, 6912, 9, 9));
        // Reaching the threshold gives all back.
        take(&mut s, 32768);
        assert_eq!(held(&s), (18432, 0, 8, 8));
        // Held under a quarter of `SO_RCVBUF`, but not at it.
        let mut s = State::default();
        arrive(&mut s, 3);
        take(&mut s, 9220);
        assert_eq!(held(&s), (6912, 2304, 2, 2));
        let mut s = State::default();
        arrive(&mut s, 3);
        take(&mut s, 9216);
        assert_eq!(held(&s), (4608, 0, 2, 2));
        // A refill moves nothing while the reader's queue has some.
        refill(&mut s);
        arrive(&mut s, 1);
        refill(&mut s);
        assert_eq!(s.reader, 2);
        // An empty queue takes nothing and holds nothing.
        let mut s = State::default();
        assert!(take(&mut s, 32768).is_none());
        assert_eq!(held(&s), (0, 0, 0, 0));
    }
}
