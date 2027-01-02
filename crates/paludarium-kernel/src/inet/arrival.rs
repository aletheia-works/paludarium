//! What a UDP socket's filter sees of a datagram as it comes, and a TCP
//! socket's of a segment
//! (`sk_filter_trim_cap` from `udp_queue_rcv_one_skb` and
//! `udpv6_queue_rcv_one_skb`): the `sk_buff` that x86-64 Linux 7.0 makes
//! of it as it is sent (`ip_make_skb`, `ip6_make_skb`) and as it comes
//! through the loopback or a veth pair, with `skb->data` at the UDP header
//! and the IP header before it.

use crate::bpf_interp::{Packet, Skb};
use crate::loopback::segments::{Segment, Stamper, Tap};
use crate::loopback::{Link, Names, Offer};
// `SKB_MAX_ALLOC`: past it `__ip_append_data` puts the bytes in pages.
use crate::skb::MAX_ALLOC;
use crate::sockets::Filter;
use core::net::{IpAddr, SocketAddr};
use paludarium_host::net::Stream;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock, Weak};

/// `ARPHRD_ETHER` and `ARPHRD_LOOPBACK`, a device's type.
const ETHER: u16 = 1;
const LOOPBACK: u16 = 772;
/// `PACKET_HOST`, `PACKET_BROADCAST`, `PACKET_MULTICAST` and
/// `PACKET_LOOPBACK`.
const HOST: u32 = 0;
const BROADCAST: u32 = 1;
const MULTICAST: u32 = 2;
const LOOPED: u32 = 5;
/// The loopback's index (`LOOPBACK_IFINDEX`) and MTU.
const LO_INDEX: u32 = 1;
pub(super) const LO_MTU: usize = 65_536;
/// The default of `ip_default_ttl` and of IPv6's `hop_limit` (`IPDEFTTL`,
/// `IPV6_DEFAULT_HOPLIMIT`), which a datagram takes from the sysctls
/// ([`super::InetSocket`]'s `unicast_ttl`); here, what the DNS stub's answer
/// and a TCP segment, as a filter sees it, carry.
pub(super) const HOPS: u8 = 64;
/// `IPPROTO_UDP` and `IPPROTO_TCP`.
const UDP: u8 = 17;
const TCP: u8 = 6;
/// The UDP header's length, which `sk_filter_trim_cap` keeps
/// (`sizeof(struct udphdr)`).
pub(super) const UDP_HEADER: usize = 8;

/// A datagram as it is sent.
#[derive(Clone)]
pub(super) struct Sent {
    /// The source and destination as they go on the wire: IPv4 for an
    /// IPv4-mapped address.
    pub(super) from: SocketAddr,
    pub(super) to: SocketAddr,
    /// `IP_TOS`, of an IPv4 datagram.
    pub(super) tos: u8,
    /// A connected socket's IPv4 ID (`inet_id`, `ip_select_ident_segs`);
    /// `None` for one with no peer, whose ID `__ip_select_ident` hashes from
    /// a secret: drawn at random here, once for every copy. A packet that is
    /// never fragmented has none ([`Self::ipv4`]).
    pub(super) id: Option<u16>,
    /// `IP_MTU_DISCOVER`: what an IPv4 packet does about the MTU.
    pub(super) discover: u8,
    drawn: OnceLock<u16>,
    /// The identification of an IPv6 datagram's fragments, which
    /// `ipv6_select_ident` hashes from a secret: drawn at random here, once
    /// for every copy, so that a stamp of the first fragment holds the
    /// identification the fragment went with, as Linux's clone of it does.
    fragment: OnceLock<u32>,
    /// `skb->hash`: a connected socket's `sk_txhash`
    /// (`skb_set_owner_w`), else for IPv6 the flow's hash, which the auto
    /// flow label takes (`ip6_make_flowlabel`), else 0.
    pub(super) hash: u32,
    /// Whether it carries the auto flow label of its hash, as IPv6's
    /// `auto_flowlabels` and its socket's `IPV6_AUTOFLOWLABEL` say
    /// (`ip6_make_flowlabel`), else none.
    pub(super) labelled: bool,
    /// `sk_priority` and `sk_mark`, or what sendmsg gave.
    pub(super) priority: u32,
    pub(super) mark: u32,
    /// The loopback takes it in as to an address of its own, whatever that
    /// is (`RTCF_LOCAL`).
    pub(super) local: bool,
    /// The real user and group IDs of the task that sends it: the receive
    /// runs in that task, in the softirq that the send raises
    /// ([`crate::proc::caller_ids`]). A TCP segment that a timer sends runs
    /// in no task's call, so it has its socket owner's IDs.
    pub(super) ids: (u32, u32),
    /// Its time to live, or hop limit.
    pub(super) ttl: u8,
    /// An IPv6 packet's traffic class: its socket's `IPV6_TCLASS`, or what
    /// that control message gave sendmsg (an IPv4 one's is [`Self::tos`]).
    pub(super) tclass: u8,
    /// The size of the segments it goes in, where it is longer than one
    /// (`SKB_GSO_UDP_L4`'s `gso_size`), else 0: a socket that does not take
    /// it whole gets each as a datagram of its own.
    pub(super) segment: u16,
    /// It was sent with a segment size, which puts all its bytes, and each
    /// segment's, in page fragments behind a small head
    /// (`__ip_append_data`'s `paged`).
    pub(super) paged: bool,
}

/// What a SYN, or the SYN-ACK that acknowledges it, goes with: its sequence
/// number, what it acknowledges, its timestamp and the one it echoes.
#[derive(Clone, Copy)]
pub(super) struct Shake {
    seq: u32,
    ack: Option<u32>,
    stamps: (u32, u32),
}
impl Shake {
    /// A SYN at `now`, in microseconds.
    pub(super) fn syn(names: &Names, now: u64) -> Self {
        Self {
            seq: names.first[0],
            ack: None,
            stamps: (names.stamp(0, now), 0),
        }
    }
    /// The SYN-ACK at `now`, in microseconds, of a SYN that went at `echo`.
    pub(super) fn answer(names: &Names, now: u64, echo: u64) -> Self {
        Self {
            seq: names.first[1],
            ack: Some(names.first[0].wrapping_add(1)),
            stamps: (names.stamp(1, now), names.stamp(0, echo)),
        }
    }
}

/// How a datagram comes to a socket.
#[derive(Clone, Copy)]
pub(super) enum Way {
    /// Through the loopback, to an address of this namespace.
    Loopback,
    /// In through the veth end `index` of the peer's namespace, from the
    /// Ethernet address `src` to `dst`, out through an end of MTU `mtu`. It
    /// `crosses` where that is another namespace than the sender's.
    Veth {
        index: u32,
        src: [u8; 6],
        dst: [u8; 6],
        mtu: usize,
        crosses: bool,
    },
    /// A broadcast's or a group's copy that `ip_mc_output` loops back on the sending
    /// veth end `index` (`dev_loopback_xmit`), of MTU `mtu`.
    Looped { index: u32, mtu: usize },
}

impl Way {
    /// The MTU of the device it comes through.
    pub(super) fn mtu(self) -> usize {
        match self {
            Way::Loopback => LO_MTU,
            Way::Veth { mtu, .. } | Way::Looped { mtu, .. } => mtu,
        }
    }
}

impl Sent {
    /// Its flow label: where it is [`Self::labelled`], the auto one of its
    /// hash, the low 20 bits of the hash turned left by 16
    /// (`ip6_make_flowlabel`); else 0.
    pub(super) fn label(&self) -> u32 {
        if self.labelled {
            self.hash.rotate_left(16) & 0xf_ffff
        } else {
            0
        }
    }
    /// The mark and the priority it has as it comes `way` (`skb->mark`,
    /// `skb->priority`): `____dev_forward_skb` clears the priority on its way
    /// across a veth pair, and the mark (`skb_scrub_packet`) where that is
    /// into another namespace.
    pub(super) fn marks(&self, way: Way) -> (u32, u32) {
        match way {
            Way::Veth { crosses, .. } => (if crosses { 0 } else { self.mark }, 0),
            Way::Loopback | Way::Looped { .. } => (self.mark, self.priority),
        }
    }
    pub(super) fn new(
        from: SocketAddr,
        to: SocketAddr,
        tos: u8,
        id: Option<u16>,
        hash: u32,
        (priority, mark): (u32, u32),
        ids: (u32, u32),
    ) -> Self {
        Self {
            from,
            to,
            tos,
            id,
            discover: super::WANT,
            drawn: OnceLock::new(),
            fragment: OnceLock::new(),
            hash,
            labelled: true,
            priority,
            mark,
            local: false,
            ids,
            ttl: HOPS,
            tclass: 0,
            segment: 0,
            paged: false,
        }
    }

    /// Runs `filter` on `payload` as it comes `way` to a socket: how many
    /// of its bytes the socket keeps, or `None` when the filter drops it.
    /// A filter's result keeps that many bytes from the UDP header on, and
    /// the header always (`pskb_trim` to `max(cap, pkt_len)`).
    pub(super) fn filter(
        &self,
        filter: &Filter,
        payload: &[u8],
        way: Way,
        host: &Arc<dyn paludarium_host::Host>,
    ) -> Option<usize> {
        let v4 = self.from.is_ipv4();
        let mtu = way.mtu();
        let ip = if v4 { 20 } else { 40 };
        let fragmented = ip + UDP_HEADER + payload.len() > mtu;
        let data = self.udp(payload, fragmented);
        let linear = linear(payload.len(), v4, mtu);
        self.run(
            filter,
            &data,
            (UDP, UDP_HEADER, !fragmented),
            (linear, (0, 0)),
            way,
            host,
        )
    }

    /// Runs the listener's `filter` on the SYN of a connection to it that
    /// came `way`, with a receive window of `window` bytes and an MSS of
    /// `mss`: whether the filter keeps it (`tcp_filter` in `tcp_v4_rcv`
    /// and `tcp_v6_rcv`, before `tcp_v4_do_rcv` takes it). Or the
    /// client's on the SYN-ACK, as `shake` says.
    pub(super) fn syn_kept(
        &self,
        filter: &Filter,
        way: Way,
        window: Offer,
        shake: Shake,
        host: &Arc<dyn paludarium_host::Host>,
    ) -> bool {
        // A SYN counts as one segment (`__tcp_transmit_skb`); a SYN-ACK,
        // which `tcp_make_synack` makes apart from it, as none.
        let segments = u32::from(shake.ack.is_none());
        let data = self.syn(window, shake);
        let len = data.len();
        self.run(
            filter,
            &data,
            (TCP, len, true),
            (len, (segments, 0)),
            way,
            host,
        )
        .is_some()
    }

    /// Runs `filter` on the transport header and payload `data`, of
    /// protocol `proto`, whose first `cap` bytes it always keeps
    /// (`pskb_trim` to `max(cap, pkt_len)`), in one packet if `whole`,
    /// `linear` of its bytes in the linear part and `gso` its segments and
    /// their size, as it came `way`: how many bytes past `cap` it keeps, or `None` when it drops it.
    fn run(
        &self,
        filter: &Filter,
        data: &[u8],
        (proto, cap, whole): (u8, usize, bool),
        (linear, gso): (usize, (u32, u32)),
        way: Way,
        host: &Arc<dyn paludarium_host::Host>,
    ) -> Option<usize> {
        let v4 = self.from.is_ipv4();
        let (mut headers, kind, index) = match way {
            Way::Loopback => (ethernet([0; 6], [0; 6], v4), LOOPBACK, LO_INDEX),
            Way::Veth {
                index, src, dst, ..
            } => (ethernet(dst, src, v4), ETHER, index),
            // `dev_loopback_xmit` sets the MAC header where the network
            // header is.
            Way::Looped { index, .. } => (Vec::new(), ETHER, index),
        };
        let network = headers.len();
        if v4 {
            headers.extend(self.ipv4(proto, data.len(), self.ipv4_id(host), whole));
        } else {
            headers.extend(self.ipv6(proto, data.len()));
        }
        let skb = Skb {
            pkt_type: match way {
                Way::Loopback => HOST,
                Way::Veth { dst, .. } if dst == [0xff; 6] => BROADCAST,
                // `eth_type_trans`: a group's address has its low bit set.
                Way::Veth { dst, .. } if dst[0] & 1 != 0 => MULTICAST,
                Way::Veth { .. } => HOST,
                Way::Looped { .. } => LOOPED,
            },
            mark: self.marks(way).0,
            priority: self.marks(way).1,
            protocol: if v4 { [0x08, 0x00] } else { [0x86, 0xdd] },
            ingress_ifindex: index,
            hash: self.hash,
            device: Some((index, kind)),
            payload_offset: cap as u32,
            gso,
            cb: [0; 20],
        };
        let packet = Packet {
            linear,
            data,
            headers: &headers,
            mac: Some(0),
            network,
            skb,
        };
        let mut kernel = crate::bpf_prog::Receiving {
            host: Some(host),
            uid: self.ids.0,
            gid: self.ids.1,
            socket: filter.socket.clone(),
            owner: filter.owner,
        };
        match filter.program.run(&packet, &mut kernel) {
            0 => None,
            keep => Some((keep as usize).max(cap).min(data.len()) - cap),
        }
    }

    /// Its IPv4 ID: a connected socket's, else the one drawn for it.
    fn ipv4_id(&self, host: &Arc<dyn paludarium_host::Host>) -> u16 {
        self.id.unwrap_or_else(|| {
            *self.drawn.get_or_init(|| {
                let mut b = [0; 2];
                let _ = host.random_bytes(&mut b);
                u16::from_le_bytes(b)
            })
        })
    }

    /// The first packet of this datagram of `payload`, with the link
    /// header from `src` to `dst`, as a device of MTU `mtu` sends it: what
    /// a stamp of it holds, as `__skb_tstamp_tx` clones the `sk_buff` that
    /// `__dev_queue_xmit` and the driver have, `skb->data` at the MAC
    /// header. A datagram that goes in fragments is stamped in its first,
    /// the one `__ip_append_data` (or `__ip6_append_data`) marks, with
    /// `IP_MF` (or a fragment header that says more follow).
    pub(super) fn sent_frame(
        &self,
        payload: &[u8],
        (dst, src): ([u8; 6], [u8; 6]),
        mtu: usize,
        host: &Arc<dyn paludarium_host::Host>,
    ) -> Vec<u8> {
        let v4 = self.from.is_ipv4();
        let ip = if v4 { 20 } else { 40 };
        let fragmented = ip + UDP_HEADER + payload.len() > mtu;
        let data = self.udp(payload, fragmented);
        let mut frame = ethernet(dst, src, v4);
        if !fragmented {
            if v4 {
                frame.extend(self.ipv4(UDP, data.len(), self.ipv4_id(host), true));
            } else {
                frame.extend(self.ipv6(UDP, data.len()));
            }
            frame.extend(data);
            return frame;
        }
        if v4 {
            let part = (mtu - ip) & !7;
            let mut h = self.ipv4(UDP, part, self.ipv4_id(host), false);
            h[6] = 0x20;
            h[10..12].fill(0);
            let check = !fold(add(0, &h));
            h[10..12].copy_from_slice(&check.to_be_bytes());
            frame.extend(h);
            frame.extend(&data[..part]);
        } else {
            let part = ((mtu - ip) & !7) - 8;
            let mut h = self.ipv6(UDP, 8 + part);
            // The next header is the fragment header (`NEXTHDR_FRAGMENT`).
            h[6] = 44;
            frame.extend(h);
            // Of offset 0, more following.
            frame.extend([UDP, 0, 0, 1]);
            let id = *self.fragment.get_or_init(|| {
                let mut b = [0; 4];
                let _ = host.random_bytes(&mut b);
                u32::from_le_bytes(b)
            });
            frame.extend(id.to_be_bytes());
            frame.extend(&data[..part]);
        }
        frame
    }

    /// The UDP header and `payload`. Its checksum is the pseudo-header's
    /// alone, as the loopback and veth take it to the device
    /// (`CHECKSUM_PARTIAL`, `udp4_hwcsum`, `udp6_hwcsum_outgoing`), or for
    /// a datagram that goes in fragments the whole one (`udp_csum`), which
    /// is never 0 (`CSUM_MANGLED_0`).
    fn udp(&self, payload: &[u8], full: bool) -> Vec<u8> {
        let len = UDP_HEADER + payload.len();
        let mut data = Vec::with_capacity(len);
        data.extend(self.from.port().to_be_bytes());
        data.extend(self.to.port().to_be_bytes());
        data.extend((len as u16).to_be_bytes());
        data.extend([0, 0]);
        data.extend(payload);
        let sum = self.pseudo(UDP, len);
        let check = if full {
            match !fold(add(sum, &data)) {
                0 => 0xffff,
                c => c,
            }
        } else {
            fold(sum)
        };
        data[6..8].copy_from_slice(&check.to_be_bytes());
        data
    }

    /// The one's complement sum of the pseudo-header of `len` bytes of
    /// protocol `proto` from its source to its destination.
    fn pseudo(&self, proto: u8, len: usize) -> u32 {
        match (self.from.ip(), self.to.ip()) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                let sum = add(add(0, &from.octets()), &to.octets());
                add(add(sum, &[0, proto]), &(len as u16).to_be_bytes())
            }
            (from, to) => {
                let sum = add(add(0, &v6(from)), &v6(to));
                add(add(sum, &(len as u32).to_be_bytes()), &[0, 0, 0, proto])
            }
        }
    }

    /// A connection's SYN (`tcp_connect`) or SYN-ACK
    /// (`tcp_make_synack`): the first sequence number, the window `window`,
    /// unscaled, and `tcp_syn_options`' options in `tcp_options_write`'s
    /// order, MSS `mss`, SACK permitted with the timestamps, and the window
    /// scale `wscale`.
    /// Its checksum is the pseudo-header's (`CHECKSUM_PARTIAL`,
    /// `__tcp_v4_send_check`).
    fn syn(&self, (window, mss, wscale): Offer, shake: Shake) -> Vec<u8> {
        let mut h = Vec::with_capacity(40);
        h.extend(self.from.port().to_be_bytes());
        h.extend(self.to.port().to_be_bytes());
        h.extend(shake.seq.to_be_bytes());
        h.extend(shake.ack.unwrap_or(0).to_be_bytes());
        // 40 bytes (`doff` 10), and SYN, with ACK in the answer.
        h.extend([0xa0, if shake.ack.is_some() { 0x12 } else { 0x02 }]);
        h.extend(window.to_be_bytes());
        h.extend([0, 0, 0, 0]);
        h.extend([2, 4]);
        h.extend(mss.to_be_bytes());
        h.extend([4, 2, 8, 10]);
        h.extend(shake.stamps.0.to_be_bytes());
        h.extend(shake.stamps.1.to_be_bytes());
        h.extend([1, 3, 3, wscale]);
        let check = fold(self.pseudo(TCP, h.len()));
        h[16..18].copy_from_slice(&check.to_be_bytes());
        h
    }

    /// The IPv4 header of a packet of protocol `proto` and `len` bytes from
    /// its transport header on, of the ID `id`. `DF` is set as
    /// `IP_MTU_DISCOVER` says: of a datagram where it goes `whole` with
    /// `IP_PMTUDISC_WANT`, and always with `IP_PMTUDISC_DO` and
    /// `IP_PMTUDISC_PROBE` (`__ip_make_skb`); of a segment with the first two
    /// (`__ip_queue_xmit`). With it a packet that no one may fragment has an
    /// ID of 0 (`ip_select_ident_segs`): any but `IP_PMTUDISC_WANT`'s
    /// datagram, which its sender still may (`ignore_df`).
    fn ipv4(&self, proto: u8, len: usize, id: u16, whole: bool) -> Vec<u8> {
        let (IpAddr::V4(from), IpAddr::V4(to)) = (self.from.ip(), self.to.ip()) else {
            unreachable!("an IPv4 datagram has IPv4 addresses");
        };
        let (marked, fixed) = match (proto, self.discover) {
            (TCP, 1 | 2) | (_, 2) => (true, true),
            (TCP, _) => (false, false),
            (_, 3) => (true, true),
            (_, 1) => (whole, false),
            _ => (false, false),
        };
        let id = if fixed { 0 } else { id };
        let mut h = vec![0x45, self.tos];
        h.extend(((20 + len) as u16).to_be_bytes());
        h.extend(id.to_be_bytes());
        h.extend(if marked { [0x40, 0] } else { [0, 0] });
        h.extend([self.ttl, proto, 0, 0]);
        h.extend(from.octets());
        h.extend(to.octets());
        let check = !fold(add(0, &h));
        h[10..12].copy_from_slice(&check.to_be_bytes());
        h
    }

    /// The IPv6 header of a packet of protocol `proto` and `len` bytes from
    /// its transport header on: its traffic class and its flow label.
    fn ipv6(&self, proto: u8, len: usize) -> Vec<u8> {
        let first = 6 << 28 | u32::from(self.tclass) << 20 | self.label();
        let mut h = first.to_be_bytes().to_vec();
        h.extend((len as u16).to_be_bytes());
        h.extend([proto, self.ttl]);
        h.extend(v6(self.from.ip()));
        h.extend(v6(self.to.ip()));
        h
    }
}

/// The filter of a connected TCP socket, which each segment that comes to
/// it passes.
pub(super) struct Listening {
    pub(super) filter: Filter,
    /// The listener of a request, whose filter's socket (`skb->sk`) it is
    /// for what comes before it opens (`sk_filter_trim_cap`).
    pub(super) listener: Option<crate::bpf_prog::FilterSocket>,
    /// What is the same of every segment: the addresses and hash.
    pub(super) sent: Sent,
    /// The namespace of the socket it comes to, whose way tells the one
    /// it comes from.
    pub(super) network: Weak<super::Network>,
    pub(super) way: Way,
    /// The side that sends, its stream, and the window scale it offers.
    pub(super) from: usize,
    pub(super) stream: Weak<Stream>,
    pub(super) link: Weak<Link>,
    pub(super) wscale: u8,
    /// The window, MSS and window scale of a SYN-ACK.
    pub(super) syn: Offer,
    pub(super) names: Names,
    pub(super) id: AtomicU16,
    pub(super) host: Arc<dyn paludarium_host::Host>,
}

impl Tap for Listening {
    fn keep(&self, segment: &Segment<'_>) -> Option<u32> {
        let mut data = if segment.syn {
            let shake = Shake::answer(&self.names, segment.at, segment.echo);
            self.sent.syn(self.syn, shake)
        } else {
            tcp_header((&self.sent, &self.names), (self.from, self.wscale), segment)
        };
        let header = data.len();
        tcp_payload(&self.stream, segment, &mut data);
        let segments = match segment {
            // `tcp_v4_send_reset`'s is no connection's.
            Segment {
                reset: true, at: 0, ..
            } => 0,
            // A SYN-ACK sent again is `tcp_make_synack`'s too.
            Segment { syn: true, .. } => 0,
            _ => segment.segments,
        };
        let size = if segments > 1 { segment.mss } else { 0 };
        let mut sent = self.sent.clone();
        if let Some(link) = self.link.upgrade() {
            let sender = link.sender(self.from);
            sent.priority = sender.priority;
            sent.mark = sender.mark;
            sent.tos = sender.tos;
            sent.tclass = sender.tclass;
            // The task whose call sent it, or for a timer's the socket's
            // owner.
            sent.ids = segment.ids.unwrap_or(sender.ids);
            // A SYN-ACK (`ip_build_and_send_pkt`), and what no socket
            // sends (`ip_send_unicast_reply`), a reset for no connection or
            // what a closed side sends once its end has come, are never
            // fragmented.
            sent.discover = match segment {
                Segment { syn: true, .. }
                | Segment {
                    reset: true, at: 0, ..
                } => super::DO,
                _ if link.held(self.from) => super::DO,
                _ => sender.discover,
            };
            sent.ttl = match segment {
                Segment {
                    reset: true, at: 0, ..
                } => sender.answer_ttl,
                _ => sender.ttl,
            };
            // The sending socket's auto flow label, as its namespace's
            // `auto_flowlabels` is now (`ip6_xmit`, `ip6_make_flowlabel`).
            if let Some(network) = self.network.upgrade() {
                sent.labelled = network.labelled_from(self.way, sender.auto_label);
            }
        }
        // `ip_select_ident_segs`.
        let step = segments.max(1) as u16;
        sent.id = Some(self.id.fetch_add(step, Ordering::Relaxed));
        let request;
        let filter = match &self.listener {
            Some(listener) if segment.request => {
                request = Filter {
                    socket: listener.clone(),
                    ..self.filter.clone()
                };
                &request
            }
            _ => &self.filter,
        };
        let kept = sent.run(
            filter,
            &data,
            (TCP, header, true),
            (header, (segments, size)),
            self.way,
            &self.host,
        )?;
        Some(kept as u32)
    }
}

/// The segment's TCP header (`__tcp_transmit_skb`,
/// `tcp_options_write`), its checksum the pseudo-header's.
fn tcp_header(
    (sent, names): (&Sent, &Names),
    (from, wscale): (usize, u8),
    segment: &Segment<'_>,
) -> Vec<u8> {
    let to = 1 - from;
    // The SYN takes a sequence number.
    let seq = |side: usize, at: u64| names.first[side].wrapping_add(1).wrapping_add(at as u32);
    let bare = segment.reset && segment.at == 0;
    let mut h = Vec::with_capacity(60);
    h.extend(sent.from.port().to_be_bytes());
    h.extend(sent.to.port().to_be_bytes());
    h.extend(seq(from, segment.start).to_be_bytes());
    let (ack, window) = if bare {
        (0, 0)
    } else {
        // `__tcp_select_window` rounds up to what the scale tells.
        let window = segment.window.div_ceil(1 << wscale).min(65_535);
        (seq(to, segment.ack), window as u16)
    };
    h.extend(ack.to_be_bytes());
    let urgent = segment
        .urgent
        .and_then(|end| u16::try_from(end - segment.start).ok());
    let mut flags = if bare { 0 } else { 0x10 };
    for (set, flag) in [
        (segment.fin, 1),
        (segment.reset, 4),
        (segment.push && segment.len > 0, 8),
        (urgent.is_some(), 0x20),
    ] {
        flags |= if set { flag } else { 0 };
    }
    h.extend([0, flags]);
    h.extend(window.to_be_bytes());
    h.extend([0, 0]);
    h.extend(urgent.unwrap_or(0).to_be_bytes());
    if !bare {
        h.extend([1, 1, 8, 10]);
        h.extend(names.stamp(from, segment.at).to_be_bytes());
        h.extend(names.stamp(to, segment.echo).to_be_bytes());
        if !segment.sacks.is_empty() {
            h.extend([1, 1, 5, 2 + 8 * segment.sacks.len() as u8]);
            for &(start, end) in segment.sacks {
                h.extend(seq(to, start).to_be_bytes());
                h.extend(seq(to, end).to_be_bytes());
            }
        }
    }
    h[12] = (h.len() as u8 / 4) << 4;
    let len = h.len() + segment.len as usize;
    let check = fold(sent.pseudo(TCP, len));
    h[16..18].copy_from_slice(&check.to_be_bytes());
    h
}

/// The segment's bytes: those the sender's buffer still holds, and
/// before them, of one sent again, those that left it.
fn tcp_payload(stream: &Weak<Stream>, segment: &Segment<'_>, data: &mut Vec<u8>) {
    let mut len = segment.len as usize;
    let before = segment.moved.saturating_sub(segment.start) as usize;
    if before > 0 {
        // What left it before any filter looked is not kept.
        let lost = before.saturating_sub(segment.behind.len()).min(len);
        data.extend(core::iter::repeat_n(0, lost));
        let held = before - before.saturating_sub(segment.behind.len());
        let take = held.min(len - lost);
        data.extend(
            segment
                .behind
                .iter()
                .skip(segment.behind.len() - held)
                .take(take),
        );
        len -= lost + take;
    }
    if len > 0
        && let Some(stream) = stream.upgrade()
    {
        let at = segment.start.saturating_sub(segment.moved) as usize;
        data.extend(stream.waiting(at, len));
    }
}

/// What makes a TCP socket's transmit stamps (`__skb_tstamp_tx`): a clone
/// of the packet as it goes, from its Ethernet header on, or, as its byte
/// is acknowledged, of the buffer that holds its data, which waits on no
/// device. They wait in `queue` for the socket's error queue, and `report`
/// tells of them (`sk_error_report`).
pub(super) struct Stamping {
    /// The addresses, and what is the same of every packet.
    pub(super) sent: Sent,
    pub(super) names: Names,
    /// The side that sends, its stream, and the window scale it offers.
    pub(super) from: usize,
    pub(super) stream: Weak<Stream>,
    pub(super) wscale: u8,
    /// The connection, whose sending socket's TOS, traffic class, TTL and
    /// priority each packet takes as it goes, and that socket's namespace,
    /// whose flow labels it takes then too (`ip_queue_xmit`, `ip6_xmit`).
    pub(super) link: Weak<Link>,
    pub(super) network: Weak<super::Network>,
    /// The Ethernet addresses its packets go with, and the device.
    pub(super) device: ([u8; 6], [u8; 6], u32),
    /// The socket's IPv4 ID (`inet_id`).
    pub(super) id: AtomicU16,
    pub(super) host: Arc<dyn paludarium_host::Host>,
    /// The socket's own: none are made once it has closed.
    pub(super) queue: Weak<super::Transmitted>,
    pub(super) report: crate::loopback::Notify,
}

impl Stamper for Stamping {
    fn sent(&self, segment: &Segment<'_>, kinds: &[u32], key: u64) -> Vec<u8> {
        let mut sent = self.sent.clone();
        if let Some(link) = self.link.upgrade() {
            let sender = link.sender(self.from);
            sent.priority = sender.priority;
            sent.tos = sender.tos;
            sent.tclass = sender.tclass;
            sent.discover = sender.discover;
            sent.ttl = sender.ttl;
            if let Some(network) = self.network.upgrade() {
                sent.labelled = network.labels(sender.auto_label);
            }
        }
        let mut data = tcp_header((&sent, &self.names), (self.from, self.wscale), segment);
        let header = data.len();
        tcp_payload(&self.stream, segment, &mut data);
        let payload = data[header..].to_vec();
        let Some(queue) = self.queue.upgrade().filter(|_| !kinds.is_empty()) else {
            return payload;
        };
        // `ip_select_ident_segs`, a connected socket's.
        let id = self
            .id
            .fetch_add(segment.segments.max(1) as u16, Ordering::Relaxed);
        let (dst, src, device) = self.device;
        let v4 = sent.from.is_ipv4();
        let mut frame = ethernet(dst, src, v4);
        if v4 {
            frame.extend(sent.ipv4(TCP, data.len(), id, true));
        } else {
            frame.extend(sent.ipv6(TCP, data.len()));
        }
        frame.extend(data);
        let end = segment.start + u64::from(segment.len);
        let page = self.hold((segment.start, end));
        let mut kept = false;
        for &kind in kinds {
            kept |= queue.push(self.made(kind, key, (frame.clone(), page.clone()), device));
        }
        if kept {
            (self.report)();
        }
        payload
    }
    fn acked(&self, payload: &[u8], key: u64) {
        let Some(queue) = self.queue.upgrade() else {
            return;
        };
        let page = self.hold((key, key + 1));
        if queue.push(self.made(SCM_TSTAMP_ACK, key, (payload.to_vec(), page), 0)) {
            (self.report)();
        }
    }
}

impl Stamping {
    /// What a stamp of the sending side's bytes from `start` up to `end`
    /// holds the page they were copied into with while it waits
    /// ([`Link::stamped`]).
    fn hold(&self, range: (u64, u64)) -> Option<Arc<super::PageHold>> {
        let hold = Arc::new(super::PageHold);
        self.link.upgrade()?.stamped(self.from, range, &hold);
        Some(hold)
    }
    fn made(
        &self,
        kind: u32,
        key: u64,
        (bytes, page): (Vec<u8>, Option<Arc<super::PageHold>>),
        device: u32,
    ) -> super::Made {
        super::Made {
            page,
            kind,
            key,
            bytes,
            device,
            from: self.sent.from.ip(),
            to: self.sent.to,
            at: self.host.clock(paludarium_host::ClockId::Realtime).ok(),
        }
    }
}

/// `SCM_TSTAMP_ACK`.
const SCM_TSTAMP_ACK: u32 = 2;

impl super::Network {
    /// Whether the packets that come `way` from a socket whose
    /// `IPV6_AUTOFLOWLABEL` is `own` carry an auto flow label, as the
    /// namespace they come from has `auto_flowlabels`
    /// ([`super::Network::labels`]): this one through the loopback, else
    /// the one of the veth end's peer.
    pub(super) fn labelled_from(&self, way: Way, own: Option<bool>) -> bool {
        let Way::Veth { index, .. } = way else {
            return self.labels(own);
        };
        self.devices()
            .by_index(index.cast_signed())
            .and_then(|d| d.veth.as_ref()?.peer.clone())
            .and_then(|peer| peer.network.upgrade())
            .map_or_else(|| self.labels(own), |peer| peer.labels(own))
    }
    /// The Ethernet address and MTU of the peer of its veth end `index`.
    pub(super) fn peer_link(&self, index: i32) -> ([u8; 6], usize) {
        let peer = self
            .devices()
            .by_index(index)
            .and_then(|d| d.veth.as_ref()?.peer.clone());
        peer.and_then(|peer| Some(peer.network.upgrade()?.veth_link(peer.index)))
            .unwrap_or(([0; 6], LO_MTU))
    }

    /// How packets between this namespace's `local` address and `peer`
    /// come to `local`.
    pub(super) fn way(&self, local: IpAddr, peer: SocketAddr, now: Option<u64>) -> Way {
        let here = match peer.ip() {
            IpAddr::V4(ip) => self.addresses_at(now).is_local4(ip),
            ip @ IpAddr::V6(v6) => v6.is_loopback() || self.local_device(ip, now) != 0,
        };
        let index = self.arrival_device(SocketAddr::new(local, 0), now);
        if here || index == crate::netdev::LOOPBACK_OIF {
            return Way::Loopback;
        }
        let (dst, _) = self.veth_link(index.cast_signed());
        let (src, mtu) = self.peer_link(index.cast_signed());
        // The peer's own route back may have an MTU of its own.
        let mtu = self
            .veth_peer(index.cast_signed())
            .and_then(|(there, _)| there)
            .map_or(mtu, |(there, at, _)| {
                there.out_mtu(at, peer.ip(), SocketAddr::new(local, 0), now)
            });
        Way::Veth {
            index,
            src,
            dst,
            mtu,
            crosses: self.crosses(index.cast_signed()),
        }
    }
    /// Whether the peer of its veth end `index` is another namespace's.
    pub(super) fn crosses(&self, index: i32) -> bool {
        let devices = self.devices();
        let veth = devices.by_index(index).and_then(|d| d.veth.as_ref());
        veth.and_then(|v| v.peer.as_ref())
            .is_none_or(|peer| !core::ptr::eq(peer.network.as_ptr(), self))
    }

    /// The Ethernet address and MTU of its veth end `index`, if it has one.
    pub(super) fn veth_link(&self, index: i32) -> ([u8; 6], usize) {
        self.devices()
            .by_index(index)
            .and_then(|d| d.veth.as_ref())
            .map_or(([0; 6], LO_MTU), |v| (v.mac, v.mtu as usize))
    }
}

/// The window, MSS and window scale that a SYN, or with `answer` a SYN-ACK,
/// offers through a device of `mtu`, from a socket whose receive buffer is
/// `buffer`'s bytes, set by the guest or not. The window is what half the
/// buffer holds, in whole segments, which in an answer have the timestamps
/// too, and at most 65,535, unscaled. The scale is what the most the window
/// may grow to takes past 16 bits: `tcp_rmem[2]` (32 MiB), or half of a
/// buffer the guest set.
pub(super) fn syn_window((buffer, set): (i32, bool), mtu: usize, v4: bool, answer: bool) -> Offer {
    let mss = if v4 {
        mtu.saturating_sub(40).min(65_495)
    } else {
        mtu.saturating_sub(60).min(65_535)
    };
    // A device's MTU may leave less than the timestamps take.
    let segment = if answer { mss.saturating_sub(12) } else { mss }.max(1);
    let space = usize::try_from(buffer).unwrap_or(0) / 2;
    let window = if space > segment {
        space - space % segment
    } else {
        space
    };
    let wscale = crate::tcp_info::receive_wscale(set.then_some(buffer as u32));
    (window.min(65_535) as u16, mss as u16, wscale)
}

/// The Ethernet header from `src` to `dst` of an IPv4 or IPv6 packet.
fn ethernet(dst: [u8; 6], src: [u8; 6], v4: bool) -> Vec<u8> {
    let mut h = dst.to_vec();
    h.extend(src);
    h.extend(if v4 { [0x08, 0x00] } else { [0x86, 0xdd] });
    h
}

/// How many of a datagram's bytes from its UDP header on, with `payload`
/// bytes after it, are in the linear part. `__ip_append_data` and
/// `__ip6_append_data` put the bytes there while they fit in
/// [`MAX_ALLOC`] with the IP header and the room they reserve, else in
/// pages; a datagram past the MTU goes in fragments, each its own sk_buff,
/// and reassembled its head is the first's.
fn linear(payload: usize, v4: bool, mtu: usize) -> usize {
    let (ip, reserved) = if v4 { (20, 31) } else { (40, 24) };
    let whole = UDP_HEADER + payload;
    let first = if ip + whole <= mtu {
        whole
    } else if v4 {
        (mtu - ip) & !7
    } else {
        ((mtu - ip) & !7) - 8
    };
    if first + ip + reserved < MAX_ALLOC {
        first
    } else {
        UDP_HEADER
    }
}

/// `skb->hash` of an IPv6 datagram of a socket with no `sk_txhash`
/// (`__get_hash_from_flowi6`): of its addresses and ports, with a secret,
/// as `flow_hash_from_keys`, never 0.
pub(super) fn flow_hash(
    from: SocketAddr,
    to: SocketAddr,
    host: &Arc<dyn paludarium_host::Host>,
) -> u32 {
    use std::hash::{BuildHasher, Hasher};
    static SECRET: OnceLock<u64> = OnceLock::new();
    let secret = *SECRET.get_or_init(|| {
        let mut b = [0; 8];
        let _ = host.random_bytes(&mut b);
        u64::from_le_bytes(b)
    });
    let mut hasher =
        std::hash::BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default()
            .build_hasher();
    hasher.write_u64(secret);
    hasher.write(&v6(from.ip()));
    hasher.write(&v6(to.ip()));
    hasher.write_u16(from.port());
    hasher.write_u16(to.port());
    (hasher.finish() as u32).max(1)
}

/// An address as IPv6's 16 bytes.
fn v6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Adds `bytes` as big-endian 16-bit words to the one's complement `sum`.
fn add(mut sum: u32, bytes: &[u8]) -> u32 {
    for word in bytes.chunks(2) {
        let hi = u32::from(word[0]) << 8;
        sum += hi | word.get(1).map_or(0, |&b| u32::from(b));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// The 16 bits of a one's complement sum.
fn fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_are_rfc_1071_s() {
        // RFC 1071's example: 0001 f203 f4f5 f6f7 sums to ddf2.
        assert_eq!(
            fold(add(0, &[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7])),
            0xddf2
        );
        // An IPv4 header whose checksum is right sums to all ones.
        let sent = Sent::new(
            "127.0.0.1:5000".parse().unwrap(),
            "127.0.0.1:6000".parse().unwrap(),
            0,
            Some(1),
            0,
            (0, 0),
            (0, 0),
        );
        assert_eq!(fold(add(0, &sent.ipv4(UDP, 12, 1, true))), 0xffff);
        // A whole UDP checksum over its pseudo-header sums to all ones too.
        let data = sent.udp(b"abcd", true);
        let mut sum = add(0, &[127, 0, 0, 1, 127, 0, 0, 1, 0, UDP]);
        sum = add(sum, &12u16.to_be_bytes());
        assert_eq!(fold(add(sum, &data)), 0xffff);
    }

    #[test]
    fn a_packet_is_marked_as_its_way_to_discover_the_mtu_says() {
        let mut sent = Sent::new(
            "127.0.0.1:5000".parse().unwrap(),
            "127.0.0.1:6000".parse().unwrap(),
            0,
            Some(7),
            0,
            (0, 0),
            (0, 0),
        );
        // Whether each kind has DF, and its ID: a datagram in one packet and
        // in fragments, and a segment.
        let mut of = |discover| {
            sent.discover = discover;
            [(UDP, true), (UDP, false), (TCP, true)].map(|(proto, whole)| {
                let h = sent.ipv4(proto, 12, 7, whole);
                (h[6] == 0x40, h[5])
            })
        };
        assert_eq!(of(0), [(false, 7), (false, 7), (false, 7)]);
        assert_eq!(of(1), [(true, 7), (false, 7), (true, 0)]);
        assert_eq!(of(2), [(true, 0), (true, 0), (true, 0)]);
        assert_eq!(of(3), [(true, 0), (true, 0), (false, 7)]);
        assert_eq!(of(4), [(false, 7), (false, 7), (false, 7)]);
        assert_eq!(of(5), [(false, 7), (false, 7), (false, 7)]);
    }

    #[test]
    fn a_handshake_offers_linux_s_window_mss_and_scale() {
        let unset = (131_072, false);
        let offers = |buffer, mtu, v4| [false, true].map(|a| syn_window(buffer, mtu, v4, a));
        let lo = offers(unset, LO_MTU, true);
        assert_eq!(lo, [(65_495, 65_495, 10), (65_483, 65_495, 10)]);
        let lo = offers(unset, LO_MTU, false);
        assert_eq!(lo, [(65_476, 65_476, 10), (65_464, 65_476, 10)]);
        let veth = offers(unset, 1500, true);
        assert_eq!(veth, [(64_240, 1460, 10), (65_160, 1460, 10)]);
        let veth = offers(unset, 1500, false);
        assert_eq!(veth, [(64_800, 1440, 10), (64_260, 1440, 10)]);
        // A buffer the guest set bounds the scale, whatever whole segments
        // of it make the window.
        for (buffer, windows, scale) in [
            (10_000, [4380, 4344], 0),
            (66_000, [32_120, 31_856], 0),
            (140_000, [65_535; 2], 1),
            (400_000, [65_535; 2], 2),
        ] {
            let of = offers((buffer, true), 1500, true);
            assert_eq!(of.map(|(window, _, _)| window), windows);
            assert_eq!(of.map(|(_, _, of)| of), [scale; 2]);
        }
        let small = offers((2304, true), LO_MTU, true);
        assert_eq!(small, [(1152, 65_495, 0); 2]);
        for (buffer, scale) in [(131_068, 0), (131_072, 1), (400_000, 2)] {
            assert_eq!(syn_window((buffer, true), 1500, true, false).2, scale);
        }
        // An MTU that leaves no room for a segment, or for the timestamps.
        for mtu in [0, 40, 60, 68, 71, 72, 73] {
            for (v4, answer) in [(true, false), (true, true), (false, false), (false, true)] {
                let (_, mss, _) = syn_window(unset, mtu, v4, answer);
                assert_eq!(mss as usize, mtu.saturating_sub(if v4 { 40 } else { 60 }));
            }
        }
    }

    #[test]
    fn the_linear_part_is_what_the_head_holds() {
        assert_eq!(linear(100, true, LO_MTU), 108);
        // 16,064 bytes is SKB_MAX_ALLOC: 59 of them go to headers and room.
        assert_eq!(linear(16_004, true, LO_MTU), 16_012);
        assert_eq!(linear(16_005, true, LO_MTU), 8);
        assert_eq!(linear(16_000, false, LO_MTU), 8);
        // A fragment's head, across a veth of MTU 1500.
        assert_eq!(linear(2000, true, 1500), 1480);
        assert_eq!(linear(2000, false, 1500), 1448);
    }
}
