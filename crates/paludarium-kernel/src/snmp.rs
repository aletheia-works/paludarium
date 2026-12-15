//! A network namespace's counters of `/proc/net/snmp` and `snmp6` (Linux's
//! `net->mib`), and those files as Linux v7.0 prints them
//! (`net/ipv4/proc.c`'s `snmp_seq_show`, `net/ipv6/proc.c`'s
//! `snmp6_seq_show`). Only what its sockets do counts: the UDP datagrams
//! they send, take in and read, each in the counters of its own IP version,
//! and their TCP connections and the segments of those on the loopback and
//! between network namespaces ([`crate::loopback::segments`]). The rest
//! is 0 (see the limitations).

use core::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// An item of the UDP counters (`UDP_MIB_*`), by its place in the files.
/// Nothing here counts `SndbufErrors` (5), as a send never runs out of
/// buffer, nor `InCsumErrors` (6) or `MemErrors` (8), as no datagram is
/// corrupted and no memory runs out.
#[derive(Clone, Copy)]
pub(crate) enum Udp {
    InDatagrams = 0,
    NoPorts = 1,
    InErrors = 2,
    OutDatagrams = 3,
    RcvbufErrors = 4,
    IgnoredMulti = 7,
}
/// The names of [`Udp`]'s items.
const UDP: [&str; 9] = [
    "InDatagrams",
    "NoPorts",
    "InErrors",
    "OutDatagrams",
    "RcvbufErrors",
    "SndbufErrors",
    "InCsumErrors",
    "IgnoredMulti",
    "MemErrors",
];

/// What `TCP_INC_STATS` counts, by its place after `MaxConn` in `Tcp:`
/// (`snmp4_tcp_list`). `CurrEstab` (4) is the connections open now, which
/// the sockets tell ([`snmp`]); `InCsumErrors` (10) never rises, as no
/// checksum here is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tcp {
    ActiveOpens = 0,
    PassiveOpens = 1,
    /// Connections that ended before they were open (`tcp_done` in
    /// `TCP_SYN_SENT`), and requests a reset dropped (`tcp_check_req`).
    AttemptFails = 2,
    /// Connections that went to `TCP_CLOSE` with this side's end not sent.
    EstabResets = 3,
    /// Packets that came, before any filter.
    InSegs = 5,
    /// Segments that went for the first time, and every SYN-ACK.
    OutSegs = 6,
    RetransSegs = 7,
    /// SYNs that came to an open connection (`tcp_validate_incoming`).
    InErrs = 8,
    OutRsts = 9,
}
/// How many items [`Tcp`] has places for.
pub(crate) const TCP_ITEMS: usize = 11;

/// A network namespace's counters.
#[derive(Default)]
pub(crate) struct Mib {
    /// Of UDP over IPv4 (`udp_statistics`) and over IPv6
    /// (`udp_stats_in6`).
    udp: [[AtomicU64; 9]; 2],
    /// Of TCP, over IPv4 and IPv6 alike (`tcp_statistics`).
    tcp: [AtomicU64; TCP_ITEMS],
}
impl Mib {
    /// `count` more of TCP's `item`.
    pub(crate) fn tcp(&self, item: Tcp, count: u64) {
        self.tcp[item as usize].fetch_add(count, Ordering::Relaxed);
    }
    /// Adds what a connection counted, by [`Tcp`]'s places.
    pub(crate) fn add_tcp(&self, counts: &[u64; TCP_ITEMS]) {
        for (item, &count) in self.tcp.iter().zip(counts) {
            if count > 0 {
                item.fetch_add(count, Ordering::Relaxed);
            }
        }
    }
    /// A SYN comes to where nothing listens, which answers with a reset
    /// (`tcp_v4_send_reset`): counts both here, and what comes of it to the
    /// `client`'s namespace.
    pub(crate) fn refuses(&self, client: &Self) {
        self.tcp(Tcp::InSegs, 1);
        self.tcp(Tcp::OutSegs, 1);
        self.tcp(Tcp::OutRsts, 1);
        client.tcp(Tcp::InSegs, 1);
        client.tcp(Tcp::AttemptFails, 1);
    }
    /// A SYN comes to a listener, which answers with a SYN-ACK if it takes
    /// it (`taken`), and that comes to the `client`'s namespace.
    pub(crate) fn shakes(&self, client: &Self, taken: bool) {
        self.tcp(Tcp::InSegs, 1);
        if taken {
            self.tcp(Tcp::OutSegs, 1);
            client.tcp(Tcp::InSegs, 1);
        }
    }
    /// One more `item` of UDP over IPv6 if `v6`, else over IPv4: a
    /// datagram's IP version, whatever its socket's family is.
    pub(crate) fn udp(&self, v6: bool, item: Udp) {
        self.udp[usize::from(v6)][item as usize].fetch_add(1, Ordering::Relaxed);
    }
    fn udp_counts(&self, v6: bool) -> [u64; 9] {
        let counts = &self.udp[usize::from(v6)];
        core::array::from_fn(|i| counts[i].load(Ordering::Relaxed))
    }
}

/// The items of `Ip:` after `Forwarding` and `DefaultTTL`
/// (`snmp4_ipstats_list`).
const IP: [&str; 18] = [
    "InReceives",
    "InHdrErrors",
    "InAddrErrors",
    "ForwDatagrams",
    "InUnknownProtos",
    "InDiscards",
    "InDelivers",
    "OutRequests",
    "OutDiscards",
    "OutNoRoutes",
    "ReasmTimeout",
    "ReasmReqds",
    "ReasmOKs",
    "ReasmFails",
    "FragOKs",
    "FragFails",
    "FragCreates",
    "OutTransmits",
];
/// The ICMP types `Icmp:` names (`icmpmibmap`), each as `In` then `Out`.
const ICMP: [&str; 11] = [
    "DestUnreachs",
    "TimeExcds",
    "ParmProbs",
    "SrcQuenchs",
    "Redirects",
    "Echos",
    "EchoReps",
    "Timestamps",
    "TimestampReps",
    "AddrMasks",
    "AddrMaskReps",
];
/// The items of `Tcp:` (`snmp4_tcp_list`).
const TCP: [&str; 15] = [
    "RtoAlgorithm",
    "RtoMin",
    "RtoMax",
    "MaxConn",
    "ActiveOpens",
    "PassiveOpens",
    "AttemptFails",
    "EstabResets",
    "CurrEstab",
    "InSegs",
    "OutSegs",
    "RetransSegs",
    "InErrs",
    "OutRsts",
    "InCsumErrors",
];

/// `CurrEstab`'s place, as [`Tcp`]'s.
const CURR_ESTAB: usize = 4;

/// `/proc/net/snmp` of a namespace whose IPv4 `all` `forwarding` is
/// `forwarding`, whose `ip_default_ttl` is `default_ttl`, and which has
/// `established` TCP connections open (`CurrEstab`: in `TCP_ESTABLISHED` or
/// `TCP_CLOSE_WAIT`).
pub(crate) fn snmp(mib: &Mib, forwarding: bool, default_ttl: u8, established: u64) -> String {
    let mut text = String::from("Ip: Forwarding DefaultTTL");
    for name in IP {
        let _ = write!(text, " {name}");
    }
    let _ = write!(
        text,
        "\nIp: {} {default_ttl}",
        if forwarding { 1 } else { 2 }
    );
    text.push_str(&" 0".repeat(IP.len()));
    text.push_str("\nIcmp: InMsgs InErrors InCsumErrors");
    for name in ICMP {
        let _ = write!(text, " In{name}");
    }
    text.push_str(" OutMsgs OutErrors OutRateLimitGlobal OutRateLimitHost");
    for name in ICMP {
        let _ = write!(text, " Out{name}");
    }
    text.push_str("\nIcmp:");
    text.push_str(&" 0".repeat(3 + ICMP.len() + 4 + ICMP.len()));
    // `IcmpMsg:` shows only the types that have counts, which none has.
    text.push_str("\nTcp:");
    for name in TCP {
        let _ = write!(text, " {name}");
    }
    // `tcp_mib_init`'s constants: the algorithm (`other`), `TCP_RTO_MIN`
    // and `TCP_RTO_MAX` in milliseconds, and no limit (`MaxConn`, which is
    // signed).
    text.push_str("\nTcp: 1 200 120000 -1");
    for (place, count) in mib.tcp.iter().enumerate() {
        let count = if place == CURR_ESTAB {
            established
        } else {
            count.load(Ordering::Relaxed)
        };
        let _ = write!(text, " {count}");
    }
    for (prefix, counts) in [("Udp", mib.udp_counts(false)), ("UdpLite", [0; 9])] {
        let _ = write!(text, "\n{prefix}:");
        for name in UDP {
            let _ = write!(text, " {name}");
        }
        let _ = write!(text, "\n{prefix}:");
        for count in counts {
            let _ = write!(text, " {count}");
        }
    }
    text.push('\n');
    text
}

/// The items of `Ip6` (`snmp6_ipstats_list`).
const IP6: [&str; 33] = [
    "InReceives",
    "InHdrErrors",
    "InTooBigErrors",
    "InNoRoutes",
    "InAddrErrors",
    "InUnknownProtos",
    "InTruncatedPkts",
    "InDiscards",
    "InDelivers",
    "OutForwDatagrams",
    "OutRequests",
    "OutDiscards",
    "OutNoRoutes",
    "ReasmTimeout",
    "ReasmReqds",
    "ReasmOKs",
    "ReasmFails",
    "FragOKs",
    "FragFails",
    "FragCreates",
    "InMcastPkts",
    "OutMcastPkts",
    "InOctets",
    "OutOctets",
    "InMcastOctets",
    "OutMcastOctets",
    "InBcastOctets",
    "OutBcastOctets",
    "InNoECTPkts",
    "InECT1Pkts",
    "InECT0Pkts",
    "InCEPkts",
    "OutTransmits",
];
/// The items of `Icmp6` (`snmp6_icmp6_list`).
const ICMP6: [&str; 6] = [
    "InMsgs",
    "InErrors",
    "OutMsgs",
    "OutErrors",
    "InCsumErrors",
    "OutRateLimitHost",
];
/// The ICMPv6 types `snmp6_seq_show_icmpv6msg` names, by their numbers.
const ICMP6_TYPES: [&str; 15] = [
    "DestUnreachs",
    "PktTooBigs",
    "TimeExcds",
    "ParmProblems",
    "Echos",
    "EchoReplies",
    "GroupMembQueries",
    "GroupMembResponses",
    "GroupMembReductions",
    "RouterSolicits",
    "RouterAdvertisements",
    "NeighborSolicits",
    "NeighborAdvertisements",
    "Redirects",
    "MLDv2Reports",
];

/// `/proc/net/snmp6`: an item and its count on each line, the name padded
/// to 32 bytes (`"%-32s\t%lu\n"`).
pub(crate) fn snmp6(mib: &Mib) -> String {
    let mut text = String::new();
    let mut line = |name: &str, count: u64| {
        let _ = writeln!(text, "{name:<32}\t{count}");
    };
    for name in IP6 {
        line(&format!("Ip6{name}"), 0);
    }
    for name in ICMP6 {
        line(&format!("Icmp6{name}"), 0);
    }
    // Every named type, those that came first; the types by number show
    // only those that have counts, which none has.
    for way in ["In", "Out"] {
        for name in ICMP6_TYPES {
            line(&format!("Icmp6{way}{name}"), 0);
        }
    }
    for (name, count) in UDP.iter().zip(mib.udp_counts(true)) {
        line(&format!("Udp6{name}"), count);
    }
    // `snmp6_udplite6_list` has no `IgnoredMulti`.
    for name in UDP.iter().filter(|name| **name != "IgnoredMulti") {
        line(&format!("UdpLite6{name}"), 0);
    }
    text
}
