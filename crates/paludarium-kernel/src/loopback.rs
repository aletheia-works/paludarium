//! The guest's own loopback: the TCP servers a guest binds, listens and
//! accepts on, the connections its other sockets open to them, which the
//! kernel joins itself, and the UDP datagrams its sockets send each other.
//! Only the guest reaches a guest's socket; neither the host nor another
//! machine does.
//!
//! A connection is two [`Stream`]s, one for each socket, that a [`Link`]
//! moves bytes between in the caller's thread whenever either changes, so
//! that a loopback socket reads, writes and polls as one the host connected.
//! [`Ports`] keeps what each TCP or UDP socket holds a local port with, as
//! Linux's bind buckets and UDP hash do, for `bind`'s conflicts and to find
//! a connection's listener or a datagram's receiver.
use crate::deadlines::{Deadlines, Due, NEVER};
use crate::inet::{InetSocket, PageHold};
use core::hash::{Hash, Hasher};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use paludarium_host::net::{Driver, Phase, Stream};
use paludarium_types::Errno;
use std::hash::DefaultHasher;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

pub(crate) mod segments;
pub(crate) use segments::Room;
use segments::{Counts, Flows, Push, Request, Stamper, Tap, Verdict};
pub(crate) use segments::{Hop, Path};

const EADDRINUSE: Errno = Errno(98);
const ECONNRESET: Errno = Errno(104);
const ETIMEDOUT: Errno = Errno(110);
/// Linux's default `net.ipv4.ip_local_port_range`.
const EPHEMERAL: core::ops::RangeInclusive<u16> = 32768..=60999;
/// How long the side that closed a connection first keeps its port, in
/// nanoseconds: Linux's `TCP_TIMEWAIT_LEN`, and its default
/// `tcp_fin_timeout` for `FIN_WAIT2` too.
pub(crate) const TIME_WAIT: u64 = 60_000_000_000;
/// [`Link::ended`] for a side whose end has not reached the other.
const NOT_ENDED: u64 = u64::MAX;
/// [`Link::first`] before either side has ended, and once one was reset.
const NO_SIDE: u8 = 2;
const RESET: u8 = 3;

/// What tells a socket that an urgent byte has reached it, for `SIGURG`.
pub(crate) type Notify = Arc<dyn Fn() + Send + Sync>;

/// A connection's urgent byte one way, as Linux's `urg_data` and
/// `urg_seq` keep it, by bytes counted from the connection's start.
#[derive(Default)]
struct Urgent {
    /// The bytes the sender has queued, those that have reached the
    /// receiver, and those the receiver has read or passed over.
    written: u64,
    delivered: u64,
    copied: u64,
    /// The last urgent byte sent, and where, until it reaches the receiver.
    sending: Option<(u64, u8)>,
    /// The receiver's mark: where its urgent byte is, and the byte until
    /// `MSG_OOB` takes it (`TCP_URG_VALID`, then `TCP_URG_READ`).
    mark: Option<(u64, Option<u8>)>,
    /// An earlier urgent byte the reader had reached when a new one came,
    /// which it passes over (`tcp_check_urg` moves `copied_seq` past it).
    stale: Option<u64>,
    /// How many urgent bytes came.
    came: u64,
}

/// The two streams of a connection between guest sockets.
pub(crate) struct Link {
    /// `None` once both sides have closed, or one was reset, so that the
    /// streams, which hold the link as their driver, are freed.
    ends: Mutex<Option<Ends>>,
    /// The side whose end reached the other first, kept after `ends` goes;
    /// [`NO_SIDE`] before, [`RESET`] once either side was reset.
    first: AtomicU8,
    /// When each side's end reached the other, on the host's monotonic
    /// clock, or [`NOT_ENDED`].
    ended: [AtomicU64; 2],
    /// Whether each side's socket is shut for reading.
    deaf: [AtomicBool; 2],
    /// How long each side, closed, waits in `FIN_WAIT2` ([`Link::orphan`]).
    orphaned: [AtomicU64; 2],
    /// What each side had written and not sent when its last bytes reached
    /// the other ([`Flows::unsent`]), for its waker, which runs with `flows`
    /// locked.
    unsent: [AtomicU64; 2],
    /// The same as it was when `flows` was last let go, so that each side is
    /// told as it falls ([`Stream::went_out`]).
    waiting: [AtomicU64; 2],
    host: Arc<dyn paludarium_host::Host>,
    /// The urgent byte toward each side, and what tells each of its arrival.
    urgent: Mutex<[Urgent; 2]>,
    notify: [Notify; 2],
    /// The segments the bytes take on Linux, which say when they reach the
    /// peer. Locked after `ends`.
    flows: Mutex<Flows>,
    this: Weak<Link>,
    /// The two streams, for the filters, which see what the other side
    /// sends; and the connection's first sequence numbers and timestamps,
    /// each side's, once a filter looks.
    streams: [Weak<Stream>; 2],
    names: OnceLock<Names>,
    /// Whether it is a request of its listener's ([`Request`]): 0 for never,
    /// else [`REQUEST`], [`DROPPED`] or, opened, its place in the order
    /// requests opened in, from [`FIRST`] on; and what tells the listener.
    request: AtomicU64,
    opens: OnceLock<Notify>,
    senders: [Mutex<Sender>; 2],
    /// What each side's handshake offered, once they have ([`Offer`]).
    offers: OnceLock<[Offer; 2]>,
    /// Where each side's packets go out, for the devices' counters.
    ways: [Option<Way>; 2],
    /// Each side's network's counters of `/proc/net/snmp`, none once the
    /// client's socket has gone before its handshake ended.
    mibs: [Option<Arc<crate::snmp::Mib>>; 2],
    /// When its timers are next to be run, changed with `flows` locked.
    armed: AtomicU64,
    deadlines: Arc<Deadlines>,
    /// The transmit stamps made of each side's bytes, from the first up to
    /// the end of those the stamp's buffer holds, as Linux's clone of it
    /// does (`__skb_tstamp_tx`): what each holds while it waits.
    stamps: Mutex<[Vec<Stamped>; 2]>,
}
/// A transmit stamp's bytes, from the first up to the end, and what it
/// holds while it waits.
type Stamped = (u64, u64, Weak<PageHold>);
/// Where a side of a connection sends its packets, for the devices'
/// counters: the tally of its device, and that of the peer that takes
/// them in, none for the loopback, whose two are one; with the bytes each
/// takes there before its TCP header, the IP header's and the link's.
pub(crate) struct Way {
    pub(crate) tx: Arc<crate::netdev::Tally>,
    pub(crate) rx: Option<Arc<crate::netdev::Tally>>,
    pub(crate) before: usize,
}
impl Way {
    /// A packet of `len` bytes from its TCP header goes.
    fn count(&self, len: usize) {
        self.tx.add(self.before + len);
        if let Some(rx) = &self.rx {
            rx.add(self.before + len);
        }
    }
}
/// [`Link::request`]'s values.
const REQUEST: u64 = 1;
const DROPPED: u64 = 2;
const FIRST: u64 = 3;
/// What a connection's segments count from: each side's initial sequence
/// number and timestamp offset.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Names {
    pub(crate) first: [u32; 2],
    pub(crate) stamps: [u32; 2],
}
/// The window (unscaled), MSS and window scale a SYN or SYN-ACK offers.
pub(crate) type Offer = (u16, u16, u8);
/// What a side's segments go with, which a filter sees: its `SO_PRIORITY`,
/// `IP_TOS` and `IPV6_TCLASS`, the owner and group of the socket (which a
/// segment sent by a timer gives as its IDs; one sent in a call gives its
/// task's), its
/// `IPV6_AUTOFLOWLABEL` once set, and their TTL or hop limit; and the
/// least TTL or hop limit of the segments it takes (`IP_MINTTL`,
/// `IPV6_MINHOPCOUNT`), 0 for any.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sender {
    pub(crate) priority: u32,
    pub(crate) mark: u32,
    pub(crate) tos: u8,
    pub(crate) tclass: u8,
    pub(crate) ids: (u32, u32),
    pub(crate) auto_label: Option<bool>,
    /// `IP_MTU_DISCOVER`.
    pub(crate) discover: u8,
    pub(crate) ttl: u8,
    /// The TTL or hop limit of a reset that answers for it once it is gone,
    /// which is no socket's (`tcp_v4_send_reset`, `tcp_v6_send_reset`).
    pub(crate) answer_ttl: u8,
    pub(crate) least: u8,
}
impl Default for Sender {
    /// Until its socket says, Linux's default TTL, and any taken.
    fn default() -> Self {
        Self {
            priority: 0,
            mark: 0,
            tos: 0,
            tclass: 0,
            ids: (0, 0),
            auto_label: None,
            discover: 1,
            ttl: 64,
            answer_ttl: 64,
            least: 0,
        }
    }
}
impl Names {
    /// Random ones, from `host`.
    pub(crate) fn new(host: &Arc<dyn paludarium_host::Host>) -> Self {
        let mut random = [0; 16];
        let _ = host.random_bytes(&mut random);
        let mut words = [0; 4];
        for (word, bytes) in words.iter_mut().zip(random.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let [a, b, c, d] = words;
        Self {
            first: [a, b],
            stamps: [c, d],
        }
    }
    /// `side`'s timestamp at `micros`: milliseconds, each side's from an
    /// offset of its own.
    pub(crate) fn stamp(&self, side: usize, micros: u64) -> u32 {
        self.stamps[side].wrapping_add((micros / 1000) as u32)
    }
}
struct Ends {
    streams: [Arc<Stream>; 2],
    /// Whether each side's end has reached the other.
    ended: [bool; 2],
}

impl Link {
    /// Joins a connecting `client` stream to a new `server` one and opens
    /// both, the server's first: `client` from `client_local`, `server` from
    /// `server_local`. `host`'s clock times the segments and each side's
    /// end, `deadlines` run the connection's timers, `notify` tells each
    /// side of an urgent byte, `mtu` is the devices' it goes through, `ways`
    /// where each side's packets go ([`Way`]), and `mibs` what each side's
    /// network counts in.
    pub(crate) fn join(
        client: &Arc<Stream>,
        server: &Arc<Stream>,
        (client_local, server_local): (SocketAddr, SocketAddr),
        (host, deadlines): (&Arc<dyn paludarium_host::Host>, &Arc<Deadlines>),
        notify: [Notify; 2],
        (mtu, names): (usize, Option<Names>),
        (ways, mibs): ([Option<Way>; 2], [Option<Arc<crate::snmp::Mib>>; 2]),
    ) -> Arc<Self> {
        let now = host.clock(paludarium_host::ClockId::Monotonic).ok();
        let link = Arc::new_cyclic(|this| Self {
            ends: Mutex::new(Some(Ends {
                streams: [Arc::clone(client), Arc::clone(server)],
                ended: [false; 2],
            })),
            first: AtomicU8::new(NO_SIDE),
            ended: [AtomicU64::new(NOT_ENDED), AtomicU64::new(NOT_ENDED)],
            deaf: Default::default(),
            orphaned: [AtomicU64::new(TIME_WAIT), AtomicU64::new(TIME_WAIT)],
            unsent: [AtomicU64::new(0), AtomicU64::new(0)],
            waiting: [AtomicU64::new(0), AtomicU64::new(0)],
            host: Arc::clone(host),
            urgent: Mutex::default(),
            notify,
            flows: Mutex::new({
                let mut flows = Flows::new(
                    crate::tcp_info::advertised_mss(client_local.is_ipv4(), mtu),
                    now.map(|now| now / 1000),
                );
                // An IPv6 socket's connection to an IPv4-mapped address
                // goes over IPv4.
                if let IpAddr::V6(ip) = client_local.ip()
                    && ip.to_ipv4_mapped().is_none()
                {
                    flows.over_ipv6();
                }
                flows
            }),
            this: Weak::clone(this),
            streams: [Arc::downgrade(client), Arc::downgrade(server)],
            names: names.map_or_else(OnceLock::new, OnceLock::from),
            request: AtomicU64::new(0),
            opens: OnceLock::new(),
            senders: Default::default(),
            offers: OnceLock::new(),
            ways,
            mibs,
            armed: AtomicU64::new(NEVER),
            deadlines: Arc::clone(deadlines),
            stamps: Mutex::default(),
        });
        client.set_driver(Arc::clone(&link) as Arc<dyn Driver>);
        server.set_driver(Arc::clone(&link) as Arc<dyn Driver>);
        server.connected(Some(server_local));
        client.connected(Some(client_local));
        link
    }
    /// `side`'s socket is shut for reading ([`Self::pump`]).
    pub(crate) fn shut_reading(&self, side: usize) {
        self.deaf[side].store(true, Ordering::SeqCst);
    }
    /// Closes `side` with a reset, as Linux's `tcp_close` sends one for
    /// unread data or a zero linger time, and `inet_csk_listen_stop` for a
    /// connection never accepted: the other side fails with `ECONNRESET`, or
    /// `EPIPE` once it has had this side's end and not shut its own
    /// (`tcp_reset` in `TCP_CLOSE_WAIT`), after the bytes it holds. One that
    /// has ended both ways has nothing to reset (`TCP_CLOSE`): the other
    /// side hears nothing, and `TIME_WAIT` goes on.
    pub(crate) fn reset(&self, side: usize) {
        let mut guard = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        if self.flows().finished(side) {
            return;
        }
        self.first.store(RESET, Ordering::SeqCst);
        let Some(ends) = guard.as_ref() else { return };
        if !self.reset_flows(side, self.micros()) {
            // The peer's filter dropped it, so it stays connected.
            let own = Arc::clone(&ends.streams[side]);
            drop(guard);
            own.close();
            return;
        }
        let Some(ends) = guard.take() else { return };
        drop(guard);
        let (own, peer) = (&ends.streams[side], &ends.streams[1 - side]);
        if !gone(peer) {
            let waiting = ends.ended[side] && !peer.readiness().write_closed;
            peer.fail(if waiting { Errno::EPIPE } else { ECONNRESET });
        }
        own.close();
    }
    /// Whether `side` ends the connection first, with neither side reset:
    /// its end reached the other before the other's did, or neither has yet,
    /// as when it closed with bytes still to send (Linux's `FIN_WAIT1` holds
    /// the port too). Linux keeps that side in `TIME_WAIT` once it closes.
    pub(crate) fn closes_first(&self, side: usize) -> bool {
        let first = self.first.load(Ordering::SeqCst);
        usize::from(first) == side || first == NO_SIDE
    }
    /// When the hold of `side`, which ends the connection first and closed
    /// at `closed`, ends: `None` while its bytes still go (`FIN_WAIT1`).
    /// From its end, or its close if later, it waits up to
    /// `tcp_fin_timeout`, or what it set in its place ([`Self::orphan`]), for the other side's end (`FIN_WAIT2`), and is in
    /// `TIME_WAIT` for `TCP_TIMEWAIT_LEN` from that end, as Linux's
    /// `tcp_time_wait` and `tcp_timewait_state_process` move it on.
    fn holds_until(&self, side: usize, closed: u64) -> Option<u64> {
        let own = self.ended[side].load(Ordering::SeqCst);
        if own == NOT_ENDED {
            return None;
        }
        let orphaned = self.orphaned[side].load(Ordering::SeqCst);
        let waits = own.max(closed).saturating_add(orphaned);
        let peer = self.ended[1 - side].load(Ordering::SeqCst);
        Some(if peer < waits {
            peer.saturating_add(TIME_WAIT)
        } else {
            waits
        })
    }
    /// `side`'s socket closes, and waits `seconds` in `FIN_WAIT2`
    /// (`tcp_fin_time`).
    pub(crate) fn orphan(&self, side: usize, seconds: u32) {
        self.orphaned[side].store(u64::from(seconds) * 1_000_000_000, Ordering::SeqCst);
    }
    /// Whether `side`'s socket has closed and its end has reached the other
    /// side: what it still sends is its hold's, which is no socket's
    /// (`tcp_time_wait`).
    pub(crate) fn held(&self, side: usize) -> bool {
        self.ended[side].load(Ordering::SeqCst) != NOT_ENDED
            && self.streams[side].upgrade().is_none_or(|own| gone(&own))
    }
    /// When an open socket on `side`, which ended the connection first,
    /// gives its port up: 60 seconds after the other side's end reached it,
    /// as Linux's `tcp_fin` in `FIN_WAIT2` hands the port to a `TIME_WAIT`
    /// socket and closes the socket's own (`tcp_done`). `None` until then.
    pub(crate) fn released(&self, side: usize) -> Option<u64> {
        if usize::from(self.first.load(Ordering::SeqCst)) != side {
            return None;
        }
        let peer = self.ended[1 - side].load(Ordering::SeqCst);
        (peer != NOT_ENDED).then(|| peer.saturating_add(TIME_WAIT))
    }
    /// Runs the timers that are due, and moves what has gone from each side
    /// to the other, as far as the other's buffer takes it, and each side's
    /// end after its bytes ([`Flows`]). A side that sends to a closed peer
    /// gets a reset, as Linux's peer answers data after its close
    /// (`tcp_rcv_state_process`), and so does one that sends to a peer shut
    /// both ways that has not had its end: that one is reset too.
    fn pump(&self) {
        let mut guard = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ends) = guard.as_mut() else { return };
        let now = self.micros();
        let (arrived, over) = {
            let mut flows = self.flows();
            if flows.lossy() {
                for (side, stream) in ends.streams.iter().enumerate() {
                    if stream.finished().1 {
                        flows.closed(side);
                    }
                }
            }
            flows.advance(now);
            for from in 0..2 {
                let (own, peer) = (&ends.streams[from], &ends.streams[1 - from]);
                if matches!(own.phase(), Phase::Failed(_)) || flows.dead(from) {
                    continue;
                }
                if flows.refused(1 - from) {
                    peer.refuse();
                }
                let unread = peer.queued().0 > 0 || flows.waiting(1 - from);
                let room_end = flows.moved(1 - from) + peer.room_rounded() as u64;
                flows.room(1 - from, room_end, !unread);
                let edge = if gone(peer) {
                    u64::MAX
                } else {
                    flows.moved(1 - from) + peer.advertise(flows.segment(from)) as u64
                };
                flows.window(1 - from, edge, now);
                let ready = own.readiness();
                let queued = flows.moved(1 - from) + own.queued().1 as u64;
                let wrote = queued.saturating_sub(flows.written(from));
                flows.write(from, wrote, !ready.writable, now);
                if ready.write_closed {
                    flows.end(from, now);
                }
            }
            self.arm(&mut flows);
            (flows.arrived(), flows.over())
        };
        for from in 0..2 {
            let (own, peer) = (&ends.streams[from], &ends.streams[1 - from]);
            if !arrived[1 - from] || matches!(own.phase(), Phase::Failed(_)) {
                continue;
            }
            loop {
                let closed = gone(peer);
                let deaf = !closed
                    && !ends.ended[from]
                    && self.deaf[1 - from].load(Ordering::SeqCst)
                    && peer.readiness().write_closed;
                // The bytes leave the sender as they count as moved, which
                // a filter looks at too.
                let (bytes, at) = {
                    let mut flows = self.flows();
                    let Some((len, at)) = flows.arrival(1 - from) else {
                        break;
                    };
                    let bytes = if closed || deaf {
                        Vec::new()
                    } else {
                        // Its waker reads what is left unsent.
                        self.unsent[from].store(flows.unsent(from), Ordering::SeqCst);
                        own.take(len as usize)
                    };
                    flows.gave(1 - from, &bytes);
                    (bytes, at)
                };
                if deaf {
                    peer.fail(ECONNRESET);
                }
                if closed || deaf {
                    // The closed side answers with a reset, which ends its
                    // `TIME_WAIT` too.
                    self.first.store(RESET, Ordering::SeqCst);
                    if self.reset_flows(1 - from, now) {
                        own.take(usize::MAX);
                        own.fail(if ends.ended[1 - from] {
                            Errno::EPIPE
                        } else {
                            ECONNRESET
                        });
                    }
                    break;
                }
                let len = bytes.len();
                self.delivered(1 - from, len);
                peer.receive_all_late(bytes, now.saturating_sub(at) * 1000);
            }
            let ended = self.flows().ended(1 - from);
            if let Some(at) = ended
                && !matches!(own.phase(), Phase::Failed(_))
            {
                // The end still reaches a closed side's hold.
                self.end(&mut ends.ended, from, at);
                if !gone(peer) {
                    peer.end();
                }
            }
        }
        for side in if over { 0..2 } else { 0..0 } {
            let (verdict, dead) = {
                let mut flows = self.flows();
                (flows.verdict(side), flows.dead(side))
            };
            if dead {
                self.first.store(RESET, Ordering::SeqCst);
            }
            if let Some(verdict) = verdict {
                self.over(ends, side, verdict);
            }
        }
        if ends.streams.iter().all(|stream| stream.finished().1) && !self.flows().losing() {
            *guard = None;
        }
    }
    /// The connection is over for `side`: a reset came to it (`tcp_reset`),
    /// or what it sent was never acknowledged (`tcp_write_err`).
    fn over(&self, ends: &Ends, side: usize, verdict: Verdict) {
        self.first.store(RESET, Ordering::SeqCst);
        let own = &ends.streams[side];
        let waiting = ends.ended[1 - side] && !own.readiness().write_closed;
        own.take(usize::MAX);
        if !gone(own) {
            own.fail(match verdict {
                Verdict::TimedOut(soft) => soft.map_or(ETIMEDOUT, Errno),
                Verdict::Reset if waiting => Errno::EPIPE,
                Verdict::Reset => ECONNRESET,
            });
        }
    }
    /// `side` was reset, at `now`; whether the other side hears.
    fn reset_flows(&self, side: usize, now: u64) -> bool {
        let mut flows = self.flows();
        let heard = flows.reset(side, now);
        self.arm(&mut flows);
        heard
    }
    /// Counts what each side has sent on its devices ([`Way`]) and in its
    /// network, sets when the connection's timers are next to be run, and
    /// tells of a request that has opened or been dropped, and each side as
    /// its bytes go out.
    fn arm(&self, flows: &mut Flows) {
        let sent = flows.take_sent();
        for (way, lens) in self.ways.iter().zip(sent) {
            if let Some(way) = way {
                for (len, path) in lens {
                    match path {
                        Path::Open | Path::Discarded => way.count(len as usize),
                        Path::NoCarrier => way.tx.drop_one(),
                        Path::Unrouted(_) => {}
                    }
                }
            }
        }
        for (mib, counted) in self.mibs.iter().zip(flows.take_counted()) {
            if let Some(mib) = mib {
                mib.add_tcp(&counted);
            }
        }
        let v6 = flows.is_ipv6();
        for (mib, count) in self.mibs.iter().zip(flows.take_no_routes()) {
            if let Some(mib) = mib
                && count > 0
            {
                mib.no_route(v6, count);
            }
        }
        for (mib, counted) in self.mibs.iter().zip(flows.take_counted_ext()) {
            if let Some(mib) = mib {
                for (item, count) in counted {
                    mib.tcp_ext(item, count);
                }
            }
        }
        if self.request.load(Ordering::SeqCst) == REQUEST {
            static ORDER: AtomicU64 = AtomicU64::new(FIRST);
            match flows.request() {
                Request::Never | Request::Waits { .. } => {}
                Request::Dropped => self.request.store(DROPPED, Ordering::SeqCst),
                Request::Opened => {
                    let place = ORDER.fetch_add(1, Ordering::SeqCst);
                    self.request.store(place, Ordering::SeqCst);
                    if let Some(opens) = self.opens.get() {
                        opens();
                    }
                }
            }
        }
        for side in 0..2 {
            let waits = flows.unsent(side);
            if waits < self.waiting[side].swap(waits, Ordering::SeqCst)
                && let Some(stream) = self.streams[side].upgrade()
            {
                stream.went_out();
            }
        }
        let at = flows.wake().map_or(NEVER, |at| at.saturating_mul(1000));
        let old = self.armed.swap(at, Ordering::SeqCst);
        if old != at {
            self.deadlines.set(self.id(), (old, at), &self.this());
        }
    }
    fn this(&self) -> Weak<dyn Due> {
        Weak::clone(&self.this) as Weak<dyn Due>
    }
    /// What names the link among the deadlines.
    fn id(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }
    /// Does `f` with the flows, and moves what it let go.
    fn with_flows<R>(&self, f: impl FnOnce(&mut Flows, u64) -> R) -> R {
        let (result, arrived) = {
            let mut flows = self.flows();
            let result = f(&mut flows, self.micros());
            self.arm(&mut flows);
            (result, flows.arrived() != [false; 2])
        };
        if arrived {
            self.pump();
        }
        result
    }
}
impl Due for Link {
    fn run(&self) {
        // Taken out of the table.
        {
            let _flows = self.flows();
            self.armed.store(NEVER, Ordering::SeqCst);
        }
        // A timer runs in no task's call: what it sends goes as its
        // socket's owner.
        let ids = crate::proc::caller_ids();
        crate::proc::enter_ids(None);
        self.pump();
        crate::proc::enter_ids(ids);
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        let armed = self.armed.load(Ordering::SeqCst);
        self.deadlines.set(self.id(), (armed, NEVER), &self.this());
    }
}
impl Link {
    fn flows(&self) -> MutexGuard<'_, Flows> {
        self.flows.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The host's monotonic clock, in microseconds.
    fn micros(&self) -> u64 {
        micros(&self.host)
    }
    /// `side`'s bytes not sent ([`Flows::unsent`]).
    pub(crate) fn unsent(&self, side: usize) -> u64 {
        self.flows().unsent(side)
    }
    /// `side`'s bytes not sent when its last bytes arrived, which needs no
    /// lock of the connection's.
    pub(crate) fn unsent_at_arrival(&self, side: usize) -> u64 {
        self.unsent[side].load(Ordering::SeqCst)
    }
    /// How much of a write of `len` bytes `side` takes below `lowat`
    /// ([`Flows::below_lowat`]).
    pub(crate) fn below_lowat(&self, side: usize, len: u64, lowat: u64) -> u64 {
        self.flows().below_lowat(side, len, lowat)
    }
    /// `side`'s size goal and unsent bytes ([`Flows::send_room`]).
    pub(crate) fn send_room(&self, side: usize) -> (u32, u64) {
        self.flows().send_room(side)
    }
    /// The end of what `side` has written to its stream (`write_seq`).
    pub(crate) fn written(&self, side: usize) -> u64 {
        self.flows().written(side)
    }
    /// A transmit stamp of `side`'s bytes from `start` up to `end` waits
    /// while `hold` lives.
    pub(crate) fn stamped(&self, side: usize, (start, end): (u64, u64), hold: &Arc<PageHold>) {
        let mut stamps = self.stamps.lock().unwrap_or_else(PoisonError::into_inner);
        let waiting = &mut stamps[side];
        waiting.retain(|(_, _, held)| held.strong_count() > 0);
        waiting.push((start, end, Arc::downgrade(hold)));
    }
    /// Whether a transmit stamp of any of `side`'s bytes from `first` up
    /// to `end` waits, which holds the page they were copied into.
    pub(crate) fn stamps_hold(&self, side: usize, (first, end): (u64, u64)) -> bool {
        let stamps = self.stamps.lock().unwrap_or_else(PoisonError::into_inner);
        stamps[side]
            .iter()
            .any(|(start, last, held)| *start < end && first < *last && held.strong_count() > 0)
    }
    /// Whether bytes of `side`'s stream before `end` are still held, as
    /// buffers hold the pages they are in: not yet acknowledged, or not yet
    /// read by the peer; none are once either side was reset.
    pub(crate) fn holds(&self, side: usize, end: u64) -> bool {
        self.first.load(Ordering::SeqCst) != RESET && self.flows().holds(side, end)
    }
    /// What `side`'s writes go with from now on.
    pub(crate) fn sending(&self, side: usize, push: Push) {
        self.flows().sending(side, push);
    }
    /// `side`'s `TCP_NODELAY` was set or cleared.
    pub(crate) fn set_no_delay(&self, side: usize, on: bool) {
        self.with_flows(|flows, now| flows.set_no_delay(side, on, now));
    }
    /// `side`'s `TCP_CORK` was set or cleared.
    pub(crate) fn set_cork(&self, side: usize, on: bool) {
        self.with_flows(|flows, now| flows.set_cork(side, on, now));
    }
    /// `side`'s `TCP_USER_TIMEOUT` was set to `ms` milliseconds.
    pub(crate) fn set_user_timeout(&self, side: usize, ms: u32) {
        self.with_flows(|flows, now| flows.set_user_timeout(side, ms, now));
    }
    /// `side` keeps what it ends with in its network's `metrics`, under its
    /// local and remote `addresses`, and starts from what is kept there.
    pub(crate) fn remember(
        &self,
        side: usize,
        metrics: &Arc<crate::tcp_metrics::Metrics>,
        addresses: (std::net::IpAddr, std::net::IpAddr),
    ) {
        self.with_flows(|flows, now| flows.remember(side, Arc::clone(metrics), addresses, now));
    }
    /// Ends the handshake, with the server's filter its listener's, which
    /// defers it for `defer` timeouts: whether the connection is open at
    /// once. Else it is a request, and `opens` tells when it has opened, in
    /// the place `room` took in the listener's queue.
    pub(crate) fn handshake(&self, opens: Notify, room: Room, defer: Arc<AtomicU8>) -> bool {
        let _ = self.opens.set(opens);
        let mut flows = self.flows();
        flows.set_defer(defer);
        flows.handshake(self.micros(), room);
        let waits = flows.request() != Request::Never;
        if waits {
            self.request.store(REQUEST, Ordering::SeqCst);
        }
        self.arm(&mut flows);
        !waits
    }
    /// Whether it is a request still, and once opened its place among them.
    pub(crate) fn requested(&self) -> (bool, Option<u64>) {
        let request = self.request.load(Ordering::SeqCst);
        (request == REQUEST, (request >= FIRST).then_some(request))
    }
    /// When a request's SYN-ACK next goes again, on the host's monotonic
    /// clock, and how often it has.
    pub(crate) fn waits(&self) -> Option<(u64, u32)> {
        match self.flows().request() {
            Request::Waits { at, tries, .. } => Some((at.saturating_mul(1000), tries)),
            _ => None,
        }
    }
    /// The listener of a request has closed.
    pub(crate) fn forget(&self) {
        let mut flows = self.flows();
        flows.forget(true);
        self.first.store(RESET, Ordering::SeqCst);
        self.arm(&mut flows);
    }
    /// The client's SYN and the server's SYN-ACK offered `offers`, which
    /// stay.
    pub(crate) fn set_offers(&self, offers: [Offer; 2]) {
        let _ = self.offers.set(offers);
    }
    /// What `side`'s handshake offered.
    pub(crate) fn offer(&self, side: usize) -> Offer {
        self.offers.get().map_or((0, 0, 0), |offers| offers[side])
    }
    /// What `side`'s segments go with from now on.
    pub(crate) fn set_sender(&self, side: usize, sender: Sender) {
        *self.senders[side]
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = sender;
        let short = [0, 1].map(|to| self.sender(1 - to).ttl < self.sender(to).least);
        let answers = [0, 1].map(|to| self.sender(1 - to).answer_ttl < self.sender(to).least);
        self.with_flows(|flows, now| flows.set_short(short, answers, now));
    }
    /// The route `side` keeps ([`Flows::kept_route`]).
    pub(crate) fn kept_route(&self, side: usize) -> Option<Hop> {
        self.flows().kept_route(side)
    }
    /// What lookups for each side's packets find now, kept at once with
    /// `keep` ([`Flows::look_route`]).
    pub(crate) fn look_routes(&self, found: [Option<Hop>; 2], keep: bool) {
        let mut flows = self.flows();
        for (side, found) in found.into_iter().enumerate() {
            flows.look_route(side, found, keep);
        }
    }
    /// `side`'s socket lets its route go ([`Flows::drop_route`]).
    pub(crate) fn drop_route(&self, side: usize) {
        self.flows().drop_route(side);
    }
    /// What becomes of each side's segments from now on, by the paths
    /// they take ([`Path`]).
    pub(crate) fn set_paths(&self, paths: [Path; 2]) {
        self.with_flows(|flows, now| flows.set_paths(paths, now));
    }
    /// The host's monotonic clock now, in nanoseconds.
    pub(crate) fn clock(&self) -> Option<u64> {
        self.host.clock(paludarium_host::ClockId::Monotonic).ok()
    }
    /// Whether its sides send through veth ends, so that their paths may
    /// change.
    pub(crate) fn crosses(&self) -> bool {
        self.ways.iter().flatten().any(|way| way.rx.is_some())
    }
    pub(crate) fn sender(&self, side: usize) -> Sender {
        *self.senders[side]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// `side`'s filter is now the one `make` makes of the stream that sends
    /// to it, the connection and its names, or none.
    pub(crate) fn set_tap(
        &self,
        side: usize,
        make: Option<impl FnOnce(Weak<Stream>, Weak<Link>, Names) -> Arc<dyn Tap>>,
    ) {
        let tap = make.map(|make| {
            let names = *self.names.get_or_init(|| Names::new(&self.host));
            let sender = Weak::clone(&self.streams[1 - side]);
            make(sender, Weak::clone(&self.this), names)
        });
        self.with_flows(|flows, now| flows.tap(side, tap, now));
    }
    /// `side`'s transmit stamps are made by what `make` makes of its
    /// stream and the connection's names, once.
    pub(crate) fn set_stamper(
        &self,
        side: usize,
        make: impl FnOnce(Weak<Stream>, Weak<Link>, Names) -> Arc<dyn Stamper>,
    ) {
        if self.flows().stamps(side) {
            return;
        }
        let names = *self.names.get_or_init(|| Names::new(&self.host));
        let stamper = make(
            Weak::clone(&self.streams[side]),
            Weak::clone(&self.this),
            names,
        );
        self.flows().set_stamper(side, stamper);
    }
    /// `snd_una` and `write_seq` of `side`, in bytes from its first.
    pub(crate) fn edges(&self, side: usize) -> (u64, u64) {
        self.flows().edges(side)
    }
    /// `side`'s `TCP_QUICKACK` was set to `value`.
    pub(crate) fn set_quick(&self, side: usize, value: i32) {
        self.with_flows(|flows, now| flows.set_quick(side, value, now));
    }
    /// Takes `side`'s soft error ([`Flows::take_soft`]).
    pub(crate) fn take_soft_error(&self, side: usize) -> Option<Errno> {
        self.with_flows(|flows, _| flows.take_soft(side)).map(Errno)
    }
    /// The segments `side` has sent and received.
    pub(crate) fn segments(&self, side: usize) -> Counts {
        self.with_flows(|flows, now| flows.counts(side, now))
    }
    fn urgent(&self) -> MutexGuard<'_, [Urgent; 2]> {
        self.urgent.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// `side` queued `count` bytes to send, none of which went yet, the last
    /// of them urgent with `MSG_OOB` (`tcp_mark_urg`).
    pub(crate) fn wrote(&self, side: usize, count: usize, urgent: Option<u8>) {
        let mut all = self.urgent();
        let way = &mut all[1 - side];
        way.written += count as u64;
        if let Some(byte) = urgent {
            way.sending = Some((way.written - 1, byte));
        }
    }
    /// `count` more bytes reach `to`, which hears of an urgent one among
    /// them before it has them (`tcp_urg`, then `tcp_data_queue`).
    fn delivered(&self, to: usize, count: usize) {
        let arrived = {
            let mut all = self.urgent();
            all[to].delivered += count as u64;
            all[to].arrive()
        };
        if arrived {
            (self.notify[to])();
        }
    }
    /// Reads what reached `side` from `stream` into `buf`, as Linux's
    /// `tcp_recvmsg` meets an urgent mark: a read stops before it, and one
    /// that starts there passes over the urgent byte unless it is read
    /// `inline` (`SO_OOBINLINE`), losing it if `MSG_OOB` has not taken it.
    /// With `peek` it is a peek, that many bytes in.
    /// Returns the count, how many bytes it passed over before them, whether
    /// the read ends at the mark, and when the stream's last bytes came, the
    /// time all its unread bytes take ([`Stream::read_stamped`]).
    pub(crate) fn read(
        &self,
        side: usize,
        stream: &Stream,
        buf: &mut [u8],
        (peek, inline): (Option<usize>, bool),
    ) -> Result<(usize, usize, bool, Option<u64>), Errno> {
        if buf.is_empty() {
            return match peek {
                Some(from) => stream.peek_from(from, buf),
                None => stream.read_stamped(buf, false),
            }
            .map(|(n, stamp)| (n, 0, false, stamp));
        }
        let (start, mark, stale) = {
            let all = self.urgent();
            let start = all[side].copied + peek.unwrap_or(0) as u64;
            // A peek that starts past the mark does not meet it.
            let mark = all[side].mark.filter(|&(at, _)| at >= start);
            (start, mark, all[side].stale)
        };
        let mut skip = usize::from(!inline && stale == Some(start));
        let mut limit = buf.len();
        if let Some((at, _)) = mark {
            let ahead = ((at - start) as usize).saturating_sub(skip);
            if ahead == 0 {
                skip += usize::from(!inline);
            } else {
                limit = limit.min(ahead);
            }
        }
        let (n, stamp) = if let Some(from) = peek {
            // Where only the urgent byte waits, which a read passes over,
            // there is nothing yet.
            stream.peek_from(from + skip, &mut buf[..limit])?
        } else {
            let mut passed = 0;
            if skip > 0 {
                passed = stream.read(&mut [0; 2][..skip], false)?;
            }
            let result = stream.read_stamped(&mut buf[..limit], false);
            let n = result.as_ref().map_or(0, |&(n, _)| n);
            self.consumed(side, passed + n);
            if passed > 0 && result.is_err() {
                // The urgent byte went; nothing else waits yet.
                return result.map(|(n, stamp)| (n, skip, false, stamp));
            }
            result?
        };
        let at = mark.is_some_and(|(at, _)| at == start + (skip + n) as u64);
        Ok((n, skip, at && n > 0, stamp))
    }
    /// `side` read or passed over `count` more bytes; past its mark the
    /// urgent byte is gone (`urg_data` cleared).
    fn consumed(&self, side: usize, count: usize) {
        let mut all = self.urgent();
        let way = &mut all[side];
        way.copied += count as u64;
        if way.mark.is_some_and(|(at, _)| at < way.copied) {
            way.mark = None;
        }
        if way.stale.is_some_and(|at| at < way.copied) {
            way.stale = None;
        }
        drop(all);
        self.with_flows(|flows, now| flows.read(side, count as u64, now));
    }
    /// The urgent byte waiting for `side`'s `MSG_OOB`, which a read without
    /// `peek` takes (`tcp_recv_urg`).
    pub(crate) fn take_urgent(&self, side: usize, peek: bool) -> Option<u8> {
        let mut all = self.urgent();
        let (_, byte) = all[side].mark.as_mut()?;
        let found = *byte;
        if !peek {
            *byte = None;
        }
        found
    }
    /// What `side`'s urgent byte shows: whether one waits for `MSG_OOB`
    /// (`POLLPRI`), whether the next read is at the mark (`SIOCATMARK`),
    /// and the bytes before the mark, which `FIONREAD` counts when the byte
    /// is not read inline (`tcp_inq`); and how many urgent bytes came.
    pub(crate) fn urgent_state(&self, side: usize) -> (bool, bool, Option<usize>, u64) {
        let all = self.urgent();
        let way = &all[side];
        match way.mark {
            Some((at, byte)) => (
                byte.is_some(),
                at == way.copied,
                Some((at - way.copied) as usize),
                way.came,
            ),
            None => (false, false, None, way.came),
        }
    }
    /// `from`'s end reached the other side at `at`, in microseconds.
    fn end(&self, ended: &mut [bool; 2], from: usize, at: u64) {
        if ended[from] {
            return;
        }
        ended[from] = true;
        // Without the host's clock the end counts as long past, so that no
        // hold waits on it.
        self.ended[from].store(at.saturating_mul(1000), Ordering::SeqCst);
        let _ =
            self.first
                .compare_exchange(NO_SIDE, from as u8, Ordering::SeqCst, Ordering::SeqCst);
    }
}
impl Urgent {
    /// Moves the urgent byte sent to the receiver's mark once it has
    /// reached it, as Linux's `tcp_check_urg` and `tcp_urg` do; whether it
    /// did, to signal the receiver.
    fn arrive(&mut self) -> bool {
        let Some((at, byte)) = self.sending else {
            return false;
        };
        if at >= self.delivered {
            return false;
        }
        self.sending = None;
        if let Some((old, _)) = self.mark
            && old == self.copied
        {
            self.stale = Some(old);
        }
        self.mark = Some((at, Some(byte)));
        self.came += 1;
        true
    }
}
impl Driver for Link {
    /// A side wrote, read, shut down or closed: the bytes move at once.
    fn kick(&self) {
        self.pump();
    }
}
/// `host`'s monotonic clock, in microseconds; 0 without one.
fn micros(host: &Arc<dyn paludarium_host::Host>) -> u64 {
    host.clock(paludarium_host::ClockId::Monotonic).unwrap_or(0) / 1000
}
/// Whether `stream`'s socket has closed it or it was reset.
fn gone(stream: &Stream) -> bool {
    stream.finished().1 || matches!(stream.phase(), Phase::Failed(_))
}

/// A TCP socket's hold on a local port.
#[derive(Clone)]
pub(crate) struct Binding {
    /// Its address, IPv4 as such even on an IPv6 socket; the unspecified
    /// address for every one.
    pub(crate) address: SocketAddr,
    /// An IPv6 socket's, whose unspecified address covers IPv4 too unless
    /// `v6_only`.
    pub(crate) v6: bool,
    pub(crate) v6_only: bool,
    pub(crate) reuse_address: bool,
    pub(crate) reuse_port: bool,
    /// Whether the guest bound the port itself, which Linux's
    /// `SOCK_BINDPORT_LOCK` keeps when the connection ends.
    pub(crate) locked: bool,
    /// A TCP socket's loopback connection, once it opens, and its side.
    pub(crate) link: Option<(Arc<OnceLock<Arc<Link>>>, usize)>,
    /// In a group of sockets sharing the port with `SO_REUSEPORT`, which
    /// a TCP listener joins when it listens, and a UDP socket when it
    /// binds (`inet_reuseport_add_sock`, `udp_reuseport_add_sock`).
    pub(crate) pooled: bool,
    pub(crate) listening: bool,
    /// A connected UDP socket's peer, the only sender it receives from.
    pub(crate) peer: Option<SocketAddr>,
    /// The address of the peer an IPv6 UDP socket had before it
    /// disconnected, which it keeps (`sk_v6_daddr`): the only one it takes
    /// an IPv6 datagram from. IPv4's as such.
    pub(crate) old_peer: Option<IpAddr>,
    /// The device the socket is bound to (`sk_bound_dev_if`), 0 for none:
    /// it takes only what comes in on it, and shares its port with sockets
    /// bound to others.
    pub(crate) device: u32,
    /// The first and last port one it takes with port 0 is of
    /// (`IP_LOCAL_PORT_RANGE`), 0 for the namespace's.
    pub(crate) range: (u16, u16),
    pub(crate) owner: Weak<InetSocket>,
    /// A closed connection's hold in `TIME_WAIT`, after its socket has
    /// gone.
    pub(crate) time_wait: Option<TimeWait>,
}
/// A hold in `TIME_WAIT`: when its socket closed, and its connection and
/// side, whose ends time it ([`Link::holds_until`]); a reset, or the other
/// side's end reaching it first, ends it at once. It keeps its socket's
/// peer and cookie, which `sock_diag` tells of.
#[derive(Clone)]
pub(crate) struct TimeWait {
    closed: u64,
    link: Arc<Link>,
    side: usize,
    peer: SocketAddr,
    cookie: u64,
}
/// A hold in `TIME_WAIT` as `sock_diag` tells of it, as Linux's
/// `inet_timewait_sock`, which outlives its socket.
pub(crate) struct Waiting {
    pub(crate) local: SocketAddr,
    pub(crate) peer: SocketAddr,
    pub(crate) v6: bool,
    /// The device its socket was bound to (`tw_bound_dev_if`).
    pub(crate) device: u32,
    pub(crate) cookie: u64,
    /// Its `tw_substate`: `TCP_FIN_WAIT2` until the other side's end has
    /// come, then `TCP_TIME_WAIT`; `TCP_FIN_WAIT1` while its bytes still go.
    pub(crate) state: u8,
    /// When it ends, once its own end has gone.
    pub(crate) until: Option<u64>,
}
const TCP_FIN_WAIT1: u8 = 4;
const TCP_FIN_WAIT2: u8 = 5;
const TCP_TIME_WAIT: u8 = 6;
impl Binding {
    fn carries(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => !self.v6 || !self.v6_only,
            IpAddr::V6(_) => self.v6,
        }
    }
    /// Whether it holds the port of `to` on an address that covers `to`'s.
    fn covers(&self, to: SocketAddr) -> bool {
        let bound = self.address.ip();
        self.address.port() == to.port()
            && self.carries(to.ip())
            && (bound.is_unspecified() || bound == to.ip())
    }
    /// Whether the two hold the same port on an address both cover, as
    /// Linux's `inet_rcv_saddr_equal` with wildcards.
    fn overlaps(&self, other: &Binding) -> bool {
        if self.address.port() != other.address.port() {
            return false;
        }
        let (a, b) = (self.address.ip(), other.address.ip());
        match (a.is_unspecified(), b.is_unspecified()) {
            (true, true) => {
                (self.carries(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                    && other.carries(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
                    || (self.v6 && other.v6)
            }
            (true, false) => self.carries(b),
            (false, true) => other.carries(a),
            (false, false) => a == b,
        }
    }
    /// Whether the two may meet on a port by their devices: one of them
    /// bound to none, or both to the same (`inet_bind_conflict`,
    /// `udp_lib_lport_inuse`).
    fn devices_meet(&self, other: &Binding) -> bool {
        self.device == 0 || other.device == 0 || self.device == other.device
    }
    /// Whether `self` may not take its port beside `other`, as Linux's
    /// `inet_bind_conflict`: two bound to other devices share it; both
    /// with `SO_REUSEADDR` share it unless `other` listens, and both with
    /// `SO_REUSEPORT` always.
    fn conflicts(&self, other: &Binding) -> bool {
        self.overlaps(other)
            && self.devices_meet(other)
            && !(self.reuse_address && other.reuse_address && !other.listening)
            && !(self.reuse_port && other.reuse_port)
    }
    fn is(&self, owner: &Weak<InetSocket>) -> bool {
        self.time_wait.is_none() && Weak::ptr_eq(&self.owner, owner)
    }
    /// Whether `other` is in `self`'s group: of the same family, on the
    /// same address, port and device (`inet_reuseport_add_sock`,
    /// `udp_reuseport_add_sock`).
    fn pools_with(&self, other: &Binding) -> bool {
        self.pooled
            && other.pooled
            && self.address == other.address
            && self.device == other.device
            && self.v6 == other.v6
            && self.v6_only == other.v6_only
            && self.listening == other.listening
    }
}

/// Which of `count` sockets sharing a port a connection or datagram from
/// `from` to `to` reaches, as Linux's `reuseport_select_sock` scales a hash
/// of the four, though not with Linux's own hash and secret.
fn pick(from: SocketAddr, to: SocketAddr, count: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    (from, to).hash(&mut hasher);
    let hash = hasher.finish() as u32;
    ((u64::from(hash) * count as u64) >> 32) as usize
}

/// The local ports the TCP sockets, or the UDP ones, hold, where the next
/// ephemeral one is looked for, and the ports no ephemeral one is.
pub(crate) struct Ports {
    bindings: Vec<Binding>,
    next: u16,
    host: Vec<u16>,
}
impl Default for Ports {
    fn default() -> Self {
        Self {
            bindings: Vec::new(),
            next: *EPHEMERAL.start(),
            host: Vec::new(),
        }
    }
}
impl Ports {
    /// No ports held yet, and no ephemeral one among `host`, the ports the
    /// guest reaches the host's loopback at.
    pub(crate) fn beside(host: Vec<u16>) -> Self {
        Self {
            host,
            ..Self::default()
        }
    }
    /// Forgets the sockets that have gone, but for those in `TIME_WAIT`.
    fn live(&mut self) {
        self.bindings
            .retain(|binding| binding.owner.strong_count() > 0 || binding.time_wait.is_some());
    }
    /// Forgets the holds in `TIME_WAIT` that have ended by `now`, or whose
    /// side no longer ends its connection first, and the ports open sockets
    /// whose connection has ended gave up by then, but those the guest bound.
    pub(crate) fn expire(&mut self, now: u64) {
        self.bindings.retain(|binding| {
            if !binding.locked
                && let Some((slot, side)) = &binding.link
                && let Some(link) = slot.get()
                && link.released(*side).is_some_and(|until| until <= now)
            {
                return false;
            }
            binding.time_wait.as_ref().is_none_or(|wait| {
                wait.link.closes_first(wait.side)
                    && wait
                        .link
                        .holds_until(wait.side, wait.closed)
                        .is_none_or(|until| until > now)
            })
        });
    }
    /// `owner`, which ends `link` first from `side` to `peer`, closed at
    /// `closed` and keeps its port in `TIME_WAIT`, as it was, with its
    /// `SO_REUSEADDR` and its `cookie`: Linux's `inet_twsk_hashdance` puts a
    /// `TIME_WAIT` socket in its bind bucket.
    pub(crate) fn linger(
        &mut self,
        owner: &Weak<InetSocket>,
        (link, side, peer): (&Arc<Link>, usize, SocketAddr),
        closed: u64,
        cookie: u64,
    ) {
        for binding in &mut self.bindings {
            if binding.is(owner) {
                binding.owner = Weak::new();
                binding.time_wait = Some(TimeWait {
                    closed,
                    link: Arc::clone(link),
                    side,
                    peer,
                    cookie,
                });
            }
        }
    }
    /// Whether `owner` holds a port.
    pub(crate) fn holds(&self, owner: &Weak<InetSocket>) -> bool {
        self.bindings.iter().any(|binding| binding.is(owner))
    }
    /// The holds in `TIME_WAIT`, oldest first.
    pub(crate) fn waiting(&self) -> Vec<Waiting> {
        self.bindings
            .iter()
            .filter_map(|binding| {
                let wait = binding.time_wait.as_ref()?;
                let ended = |side: usize| wait.link.ended[side].load(Ordering::SeqCst) != NOT_ENDED;
                let state = if ended(1 - wait.side) {
                    TCP_TIME_WAIT
                } else if ended(wait.side) {
                    TCP_FIN_WAIT2
                } else {
                    TCP_FIN_WAIT1
                };
                Some(Waiting {
                    local: binding.address,
                    peer: wait.peer,
                    v6: binding.v6,
                    device: binding.device,
                    cookie: wait.cookie,
                    state,
                    until: wait.link.holds_until(wait.side, wait.closed),
                })
            })
            .collect()
    }
    /// Takes `binding`'s port, or with port 0 the next free ephemeral one
    /// that is not among the host's (see [`Self::beside`]); `EADDRINUSE`
    /// when it conflicts, or no ephemeral port is free.
    /// Returns the address taken.
    pub(crate) fn bind(&mut self, mut binding: Binding) -> Result<SocketAddr, Errno> {
        self.live();
        if binding.address.port() == 0 {
            // `inet_sk_get_local_port_range`.
            let of = |port: u16, or: u16| if EPHEMERAL.contains(&port) { port } else { or };
            let first = of(binding.range.0, *EPHEMERAL.start());
            let last = of(binding.range.1, *EPHEMERAL.end());
            let count = usize::from(last.saturating_sub(first)) + usize::from(first <= last);
            let next = self.next.checked_sub(first).filter(|_| self.next <= last);
            let free = (0..count).find_map(|i| {
                let offset = (usize::from(next.unwrap_or(0)) + i) % count;
                let port = first + offset as u16;
                binding.address.set_port(port);
                (!self.host.contains(&port)
                    && !self
                        .bindings
                        .iter()
                        .any(|other| binding.overlaps(other) && binding.devices_meet(other)))
                .then_some(port)
            });
            let port = free.ok_or(EADDRINUSE)?;
            self.next = if port == *EPHEMERAL.end() {
                *EPHEMERAL.start()
            } else {
                port + 1
            };
        } else if self.bindings.iter().any(|other| binding.conflicts(other)) {
            return Err(EADDRINUSE);
        }
        let address = binding.address;
        self.bindings.push(binding);
        Ok(address)
    }
    /// Marks `owner` listening, with its options now: `EADDRINUSE` when
    /// another socket on its port forbids it, as `inet_csk_get_port` checks
    /// again.
    pub(crate) fn listen(
        &mut self,
        owner: &Weak<InetSocket>,
        reuse_address: bool,
        reuse_port: bool,
    ) -> Result<(), Errno> {
        self.live();
        let index = self
            .bindings
            .iter()
            .position(|binding| binding.is(owner))
            .ok_or(Errno::EINVAL)?;
        let mut own = self.bindings[index].clone();
        own.reuse_address = reuse_address;
        own.reuse_port = reuse_port;
        own.pooled = reuse_port;
        let blocked = self
            .bindings
            .iter()
            .enumerate()
            .any(|(i, other)| i != index && own.conflicts(other));
        if blocked {
            return Err(EADDRINUSE);
        }
        own.listening = true;
        self.bindings[index] = own;
        Ok(())
    }
    /// Adds `binding` as it is: an accepted connection's, on its
    /// listener's port.
    pub(crate) fn hold(&mut self, binding: Binding) {
        self.live();
        self.bindings.push(binding);
    }
    /// `owner`'s `SO_REUSEADDR` and `SO_REUSEPORT` now, which Linux reads
    /// as they are when it checks a conflict. A socket stays in the group it
    /// joined, as `sock_setsockopt` only sets `sk_reuseport`; while it is
    /// clear, the socket picks no other ([`Ports::shared`]).
    pub(crate) fn set_reuse(&mut self, owner: &Weak<InetSocket>, address: bool, port: bool) {
        for binding in &mut self.bindings {
            if binding.is(owner) {
                binding.reuse_address = address;
                binding.reuse_port = port;
            }
        }
    }
    /// `owner` is now bound to the device `device` (0 for none), which
    /// Linux checks no conflict of (`sock_bindtoindex_locked`).
    pub(crate) fn set_device(&mut self, owner: &Weak<InetSocket>, device: u32) {
        for binding in &mut self.bindings {
            if binding.is(owner) {
                binding.device = device;
            }
        }
    }
    /// `owner` stopped listening.
    pub(crate) fn stop_listening(&mut self, owner: &Weak<InetSocket>) {
        for binding in &mut self.bindings {
            if binding.is(owner) {
                binding.listening = false;
                binding.pooled = false;
            }
        }
    }
    /// `owner` now holds its port on `address`, as a connection's source.
    pub(crate) fn rebind(&mut self, owner: &Weak<InetSocket>, address: SocketAddr) {
        for binding in &mut self.bindings {
            if binding.is(owner) {
                binding.address = address;
            }
        }
    }
    /// `owner`'s TCP connection on the loopback, `link` from `side`.
    pub(crate) fn attach(
        &mut self,
        owner: &Weak<InetSocket>,
        (link, side): (&Arc<OnceLock<Arc<Link>>>, usize),
    ) {
        for binding in &mut self.bindings {
            if binding.is(owner) {
                binding.link = Some((Arc::clone(link), side));
            }
        }
    }
    /// `owner`, a UDP socket, connected from `address` to `peer`, or with
    /// `None` disconnected, as a TCP socket is that disconnects; on another
    /// address it leaves its group, and comes after the rest, as Linux's
    /// `udp_lib_rehash`.
    pub(crate) fn connect(
        &mut self,
        owner: &Weak<InetSocket>,
        address: SocketAddr,
        peer: Option<SocketAddr>,
    ) {
        let mut moved = false;
        for binding in &mut self.bindings {
            if binding.is(owner) {
                moved = binding.address != address;
                binding.pooled &= !moved;
                binding.address = address;
                binding.peer = peer;
                binding.link = None;
            }
        }
        if moved {
            self.bindings.sort_by_key(|binding| binding.is(owner));
        }
    }
    /// `owner`, an IPv6 UDP socket, disconnected from a peer of the address
    /// `ip`, which it keeps ([`Binding::old_peer`]).
    pub(crate) fn keep_peer(&mut self, owner: &Weak<InetSocket>, ip: Option<IpAddr>) {
        for binding in self.bindings.iter_mut().filter(|b| b.is(owner)) {
            binding.old_peer = ip;
        }
    }
    /// `owner` gave its port up.
    pub(crate) fn unbind(&mut self, owner: &Weak<InetSocket>) {
        self.bindings.retain(|binding| !binding.is(owner));
    }
    /// The listener a connection from `from` to `to` reaches, as Linux's
    /// `__inet_lookup_listener`: one bound to that address before one bound
    /// to every address, and an IPv4 socket before an IPv6 one; among equals
    /// the first to bind, or one of its group ([`pick`]). It comes in on
    /// the device `dif`: one bound to another does not take it, and one bound
    /// to it ranks before one of its family bound to none. A listener bound
    /// to the device ties with one of the other family bound to none when the
    /// first is IPv6's (`compute_score` gives both 2).
    pub(crate) fn listener(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        dif: u32,
    ) -> Option<Arc<InetSocket>> {
        self.live();
        let best = self.best_listener(to, dif)?;
        self.shared(best, from, to, |_| true).owner.upgrade()
    }
    /// Whether a socket other than `except` holds the port of `to` on an
    /// address that covers it, also in `TIME_WAIT`: a connection there is
    /// for the guest's loopback to answer, never the host's.
    pub(crate) fn held(&mut self, to: SocketAddr, except: &Weak<InetSocket>) -> bool {
        self.live();
        self.bindings
            .iter()
            .any(|binding| !binding.is(except) && binding.covers(to))
    }
    /// Whether a socket listens where a connection to `to` in on `dif`
    /// reaches.
    pub(crate) fn listens(&mut self, to: SocketAddr, dif: u32) -> bool {
        self.live();
        self.best_listener(to, dif).is_some()
    }
    /// The device the listener a connection to `to` in on `dif` reaches is
    /// bound to, 0 for none.
    pub(crate) fn listener_device(&mut self, to: SocketAddr, dif: u32) -> u32 {
        self.live();
        self.best_listener(to, dif).map_or(0, |b| b.device)
    }
    /// The listener that ranks first for `to` in on `dif`, before its
    /// group.
    fn best_listener(&self, to: SocketAddr, dif: u32) -> Option<&Binding> {
        let ip = to.ip();
        let score = |binding: &Binding| {
            if !binding.listening
                || binding.address.port() != to.port()
                || !binding.carries(ip)
                || (binding.device != 0 && binding.device != dif)
            {
                return None;
            }
            let bound = binding.address.ip();
            let exact = if bound.is_unspecified() {
                false
            } else if bound == ip {
                true
            } else {
                return None;
            };
            // `compute_score`: 2 bound to the device, else 1, and one more
            // for IPv4.
            let rank = if binding.device != 0 { 2 } else { 1 } + u8::from(!binding.v6);
            Some((exact, rank))
        };
        let mut best: Option<((bool, u8), &Binding)> = None;
        for binding in &self.bindings {
            if let Some(found) = score(binding)
                && best.is_none_or(|(score, _)| found > score)
            {
                best = Some((found, binding));
            }
        }
        best.map(|(_, binding)| binding)
    }
    /// `best`, or when it shares its port with `SO_REUSEPORT` one of its
    /// group that `takes` from `from` to `to`.
    fn shared<'a>(
        &'a self,
        best: &'a Binding,
        from: SocketAddr,
        to: SocketAddr,
        takes: impl Fn(&Binding) -> bool,
    ) -> &'a Binding {
        if !best.reuse_port {
            return best;
        }
        let group: Vec<&Binding> = self
            .bindings
            .iter()
            .filter(|other| best.pools_with(other))
            .collect();
        if group.is_empty() {
            return best;
        }
        // Linux goes on from the one the hash picks past those that do not
        // take it (`reuseport_select_sock_by_hash`).
        let start = pick(from, to, group.len());
        (0..group.len())
            .map(|i| group[(start + i) % group.len()])
            .find(|binding| takes(binding))
            .unwrap_or(best)
    }
    /// The UDP socket a datagram from `from` to `to` reaches, as Linux's
    /// `compute_score` ranks them: a connected one only from its peer; one
    /// bound to that address before others, then one connected, one bound
    /// to the device, or IPv4; among
    /// equals the last to bind, which Linux's hash holds first, or one of its
    /// group that is not connected ([`pick`]). It comes in on the device
    /// `dif`: one bound to another does not take it, and one bound to it
    /// ranks after a connected one, before any other but one that keeps the
    /// address of a peer it had ([`Binding::old_peer`]), which takes an IPv6
    /// datagram from that address alone, and ranks as one bound to a device;
    /// both together rank as one connected.
    pub(crate) fn receiver(
        &mut self,
        to: SocketAddr,
        from: SocketAddr,
        dif: u32,
    ) -> Option<Arc<InetSocket>> {
        self.live();
        let ip = to.ip();
        let score = |binding: &Binding| {
            if binding.address.port() != to.port()
                || !binding.carries(ip)
                || (binding.device != 0 && binding.device != dif)
            {
                return None;
            }
            let mut score = if binding.v6 { 1 } else { 2 };
            let bound = binding.address.ip();
            // One bound to the address first, as Linux looks those up
            // before the wildcard ones (`__udp4_lib_lookup`).
            if !bound.is_unspecified() {
                if bound != ip {
                    return None;
                }
                score += 32;
            }
            if let Some(peer) = binding.peer {
                if peer != from {
                    return None;
                }
                score += 16;
            } else if let (Some(old), IpAddr::V6(_)) = (binding.old_peer, from.ip()) {
                if old != from.ip() {
                    return None;
                }
                score += 8;
            }
            if binding.device != 0 {
                score += 8;
            }
            Some(score)
        };
        let mut best: Option<(u8, &Binding)> = None;
        for binding in self.bindings.iter().rev() {
            if let Some(found) = score(binding)
                && best.is_none_or(|(score, _)| found > score)
            {
                best = Some((found, binding));
            }
        }
        let (_, best) = best?;
        if best.peer.is_some() {
            return best.owner.upgrade();
        }
        self.shared(best, from, to, |binding| binding.peer.is_none())
            .owner
            .upgrade()
    }
    /// Every UDP socket a broadcast datagram from `from` to `to` reaches,
    /// each taking a copy, as Linux's `__udp4_lib_mcast_deliver` finds
    /// them (`__udp_is_mcast_sock`): of `to`'s port, bound to the
    /// unspecified address or to `to`, connected to none or to `from`,
    /// and not `IPV6_V6ONLY`, bound to no device or to `dif`, which it
    /// comes in on; an IPv6 datagram also passes only one whose kept
    /// address of an old peer ([`Binding::old_peer`]) is `from`'s, as
    /// `__udp_v6_is_mcast_sock` checks `sk_v6_daddr`. A connected one bound
    /// to the unspecified address has taken its route's source by then, so
    /// takes none.
    pub(crate) fn broadcast_receivers(
        &mut self,
        to: SocketAddr,
        from: SocketAddr,
        dif: u32,
    ) -> Vec<Arc<InetSocket>> {
        self.live();
        let ip = to.ip();
        self.bindings
            .iter()
            .filter(|binding| {
                binding.address.port() == to.port()
                    && binding.carries(ip)
                    && (binding.address.ip().is_unspecified() || binding.address.ip() == ip)
                    && binding.peer.is_none_or(|peer| peer == from)
                    && match (binding.peer, binding.old_peer, from.ip()) {
                        (None, Some(old), IpAddr::V6(_)) => old == from.ip(),
                        _ => true,
                    }
                    && (binding.device == 0 || binding.device == dif)
            })
            .filter_map(|binding| binding.owner.upgrade())
            .collect()
    }
}

/// Where a connection to `to` goes on the guest's own loopback: an address
/// of the loopback itself, or the unspecified one, which Linux connects to
/// the loopback (`ip_route_output_key_hash_rcu`, `tcp_v6_connect`). `None`
/// for any other address.
pub(crate) fn destination(to: SocketAddr) -> Option<SocketAddr> {
    match to.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => Some(to),
        IpAddr::V4(v4) if v4.is_unspecified() => {
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, to.port())))
        }
        IpAddr::V6(v6) if v6.is_loopback() => Some(to),
        IpAddr::V6(v6) if v6.is_unspecified() => {
            Some(SocketAddr::from((Ipv6Addr::LOCALHOST, to.port())))
        }
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use paludarium_host::net::Event;

    /// The reader hears where an urgent byte is before it has the bytes: one
    /// that runs as they come would read it with them.
    #[test]
    fn an_urgent_byte_s_place_is_known_as_its_bytes_come() {
        let host: Arc<dyn paludarium_host::Host> =
            Arc::new(paludarium_host::testing::RecordingHost::new());
        let address = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (client, server) = (Stream::new(address(80)), Stream::new(address(4000)));
        let (link, told) = (
            Arc::new(OnceLock::<Arc<Link>>::new()),
            Arc::new(Mutex::new(Vec::new())),
        );
        let of = (Arc::clone(&link), Arc::clone(&told));
        server.set_waker(Arc::new(move |event| {
            if let (Event::Received | Event::ReceivedAt(_), Some(link)) = (event, of.0.get()) {
                of.1.lock().unwrap().push(link.urgent_state(1).2);
            }
        }));
        let joined = Link::join(
            &client,
            &server,
            (address(4000), address(80)),
            (&host, &Arc::default()),
            [Arc::new(|| {}), Arc::new(|| {})],
            (65536, None),
            ([None, None], [None, None]),
        );
        let _ = link.set(Arc::clone(&joined));
        for (bytes, mark) in [(&b"abX"[..], 2), (b"cY", 4)] {
            let (n, _) = client
                .write_ended(bytes, |n| joined.wrote(0, n, bytes.last().copied()))
                .unwrap();
            assert_eq!(n, bytes.len());
            assert_eq!(std::mem::take(&mut *told.lock().unwrap()), [Some(mark)]);
        }
    }
    fn binding(address: &str, v6: bool) -> Binding {
        Binding {
            address: address.parse().unwrap(),
            v6,
            v6_only: false,
            reuse_address: false,
            reuse_port: false,
            locked: false,
            link: None,
            pooled: false,
            listening: false,
            peer: None,
            old_peer: None,
            device: 0,
            range: (0, 0),
            owner: Weak::new(),
            time_wait: None,
        }
    }

    #[test]
    fn bindings_overlap_on_shared_addresses() {
        let any4 = binding("0.0.0.0:80", false);
        let local = binding("127.0.0.1:80", false);
        let other = binding("127.0.0.2:80", false);
        let any6 = binding("[::]:80", true);
        let one6 = binding("[::1]:80", true);
        assert!(any4.overlaps(&local));
        assert!(local.overlaps(&any4));
        assert!(!local.overlaps(&other));
        assert!(any6.overlaps(&local));
        assert!(any6.overlaps(&any4));
        assert!(!one6.overlaps(&local));
        assert!(!one6.overlaps(&any4));
        let only6 = Binding {
            v6_only: true,
            ..any6.clone()
        };
        assert!(!only6.overlaps(&any4));
        assert!(only6.overlaps(&one6));
        assert!(!binding("127.0.0.1:81", false).overlaps(&local));
    }

    #[test]
    fn sockets_bound_to_other_devices_share_a_port_and_listeners_rank_by_device() {
        let on = |device, listening| Binding {
            device,
            listening,
            ..binding("0.0.0.0:80", false)
        };
        assert!(!on(1000, false).conflicts(&on(1001, false)));
        assert!(on(1000, false).conflicts(&on(1000, false)));
        assert!(on(0, false).conflicts(&on(1000, false)));
        assert!(on(1000, false).conflicts(&on(0, false)));
        let mut ports = Ports::default();
        for device in [0, 1000] {
            let mut listener = on(device, true);
            listener.v6 = device == 0;
            ports.bindings.push(listener);
        }
        let to: SocketAddr = "10.0.0.1:80".parse().unwrap();
        // Bound to the device it comes in on, before IPv6 bound to none;
        // one bound to another takes it not.
        assert_eq!(ports.best_listener(to, 1000).map(|b| b.device), Some(1000));
        assert_eq!(ports.best_listener(to, 1001).map(|b| b.device), Some(0));
        ports.bindings.retain(|b| b.device != 0);
        assert!(ports.best_listener(to, 1001).is_none());
    }
    #[test]
    fn reuse_shares_a_port_only_beside_no_listener() {
        let reusing = |listening| Binding {
            reuse_address: true,
            listening,
            ..binding("127.0.0.1:80", false)
        };
        assert!(!reusing(false).conflicts(&reusing(false)));
        assert!(reusing(false).conflicts(&reusing(true)));
        assert!(binding("127.0.0.1:80", false).conflicts(&reusing(false)));
        let ported = Binding {
            reuse_port: true,
            listening: true,
            ..binding("127.0.0.1:80", false)
        };
        assert!(!ported.conflicts(&ported));
    }

    #[test]
    fn ephemeral_ports_come_in_turn_and_skip_taken_ones() {
        // These bindings have no socket, so each bind forgets the last one;
        // the search still starts past the port it gave.
        let mut ports = Ports::default();
        let first = ports.bind(binding("127.0.0.1:0", false)).unwrap();
        assert_eq!(first.port(), 32768);
        let second = ports.bind(binding("127.0.0.1:0", false)).unwrap();
        assert_eq!(second.port(), 32769);
        ports.next = *EPHEMERAL.end();
        let last = ports.bind(binding("127.0.0.1:0", false)).unwrap();
        assert_eq!(last.port(), 60999);
        assert_eq!(ports.next, 32768);
    }

    #[test]
    fn ephemeral_ports_leave_out_the_host_loopback_ones() {
        let mut ports = Ports::beside(vec![32768, 32770]);
        let first = ports.bind(binding("0.0.0.0:0", false)).unwrap();
        assert_eq!(first.port(), 32769);
        let second = ports.bind(binding("127.0.0.1:0", false)).unwrap();
        assert_eq!(second.port(), 32771);
        // A port named itself is still taken.
        let named = ports.bind(binding("127.0.0.1:32770", false)).unwrap();
        assert_eq!(named.port(), 32770);
    }

    #[test]
    fn a_binding_covers_its_port_on_its_address_or_every_one() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        let one = binding("127.0.0.2:5000", false);
        assert!(one.covers(at("127.0.0.2:5000")));
        assert!(!one.covers(at("127.0.0.1:5000")));
        assert!(!one.covers(at("127.0.0.2:5001")));
        let every = binding("0.0.0.0:5001", false);
        assert!(every.covers(at("127.0.0.1:5001")));
        // An IPv4 socket's port is not one of IPv6's; an IPv6 one on `::`
        // holds it for both.
        assert!(!every.covers(at("[::1]:5001")));
        let both = binding("[::]:5001", true);
        assert!(both.covers(at("[::1]:5001")));
        assert!(both.covers(at("127.0.0.1:5001")));
    }

    #[test]
    fn loopback_destinations() {
        let to = |text: &str| destination(text.parse().unwrap());
        assert_eq!(to("127.0.0.5:80"), Some("127.0.0.5:80".parse().unwrap()));
        assert_eq!(to("0.0.0.0:80"), Some("127.0.0.1:80".parse().unwrap()));
        assert_eq!(to("[::]:80"), Some("[::1]:80".parse().unwrap()));
        assert_eq!(to("[::1]:80"), Some("[::1]:80".parse().unwrap()));
        assert_eq!(to("192.0.2.1:80"), None);
    }
}
