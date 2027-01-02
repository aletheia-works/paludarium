//! A network namespace's counters of `/proc/net/snmp`, `snmp6` and
//! `netstat` (Linux's `net->mib`), and those files as Linux master prints
//! them (`net/ipv4/proc.c`'s `snmp_seq_show` and `netstat_seq_show`,
//! `net/ipv6/proc.c`'s `snmp6_seq_show`). Only these count: the UDP
//! datagrams its sockets send, take in and read, each in the counters of its
//! own IP version, their TCP connections and the segments of those on the
//! loopback and between network namespaces ([`crate::loopback::segments`]),
//! and the ICMP messages made here. The rest is 0 (see the limitations).

use crate::inet::icmp_limit::Refused;
use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// An item of the UDP counters (`UDP_MIB_*`), by its place in the files.
/// Nothing here counts `InCsumErrors` (6) or `MemErrors` (8), as no datagram
/// is corrupted and no memory runs out.
#[derive(Clone, Copy)]
pub(crate) enum Udp {
    InDatagrams = 0,
    NoPorts = 1,
    InErrors = 2,
    OutDatagrams = 3,
    RcvbufErrors = 4,
    /// A datagram a veth end dropped as it was sent: no send runs out of
    /// buffer.
    SndbufErrors = 5,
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

/// A namespace's counters of ICMP.
#[derive(Clone, Default)]
struct Icmp {
    /// The messages of each type that came and that went, of ICMP and of
    /// ICMPv6 (`icmpmsg_statistics`, `icmpv6msg_statistics`): by whether
    /// they are ICMPv6's, whether they went, and their type. `InMsgs` and
    /// `OutMsgs` are their sums.
    messages: BTreeMap<(bool, bool, u8), u64>,
    /// Of ICMP and ICMPv6, the errors that came and told no socket
    /// (`InErrors`).
    unheard: [u64; 2],
    /// The errors of either the namespace's limit held back
    /// (`OutRateLimitGlobal`, where `icmpv6_global_allow` counts too).
    over_all: u64,
    /// Of ICMP and ICMPv6, those an address's limit held back
    /// (`OutRateLimitHost`).
    over_peer: [u64; 2],
}
impl Icmp {
    /// The messages of ICMPv6 if `v6`, else of ICMP, that went (`out`) or
    /// came, each type with its count, by their numbers.
    fn types(&self, v6: bool, out: bool) -> impl Iterator<Item = (u8, u64)> + '_ {
        self.messages
            .range((v6, out, 0)..=(v6, out, u8::MAX))
            .map(|(&(.., kind), &count)| (kind, count))
    }
    fn all(&self, v6: bool, out: bool) -> u64 {
        self.types(v6, out).map(|(_, count)| count).sum()
    }
    fn of(&self, v6: bool, out: bool, kind: u8) -> u64 {
        self.messages.get(&(v6, out, kind)).copied().unwrap_or(0)
    }
}

/// Counters of `N` items, each 0 at first.
struct Counters<const N: usize>([AtomicU64; N]);
impl<const N: usize> Default for Counters<N> {
    fn default() -> Self {
        Self(core::array::from_fn(|_| AtomicU64::new(0)))
    }
}

/// A network namespace's counters.
#[derive(Default)]
pub(crate) struct Mib {
    /// Of UDP over IPv4 (`udp_statistics`) and over IPv6
    /// (`udp_stats_in6`).
    udp: [[AtomicU64; 9]; 2],
    /// Of TCP, over IPv4 and IPv6 alike (`tcp_statistics`).
    tcp: [AtomicU64; TCP_ITEMS],
    /// Of `TcpExt:` (`net_statistics`), by [`TCP_EXT`]'s places.
    tcp_ext: Counters<{ TCP_EXT.len() }>,
    /// Of IPv4 and of IPv6, the packets no route took (`OutNoRoutes`).
    no_routes: [AtomicU64; 2],
    icmp: Mutex<Icmp>,
}
impl Mib {
    /// `count` more of TCP's `item`.
    pub(crate) fn tcp(&self, item: Tcp, count: u64) {
        self.tcp[item as usize].fetch_add(count, Ordering::Relaxed);
    }
    /// `count` more of `TcpExt:`'s `item`.
    pub(crate) fn tcp_ext(&self, item: TcpExt, count: u64) {
        self.tcp_ext.0[item as usize].fetch_add(count, Ordering::Relaxed);
    }
    /// `count` more packets of IPv6 if `v6`, else of IPv4, that no route
    /// took (`IPSTATS_MIB_OUTNOROUTES`).
    pub(crate) fn no_route(&self, v6: bool, count: u64) {
        self.no_routes[usize::from(v6)].fetch_add(count, Ordering::Relaxed);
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
        self.resets(client);
        client.tcp(Tcp::AttemptFails, 1);
    }
    /// [`Self::refuses`] of a reset the client takes no notice of.
    pub(crate) fn resets(&self, client: &Self) {
        self.tcp(Tcp::InSegs, 1);
        self.tcp(Tcp::OutSegs, 1);
        self.tcp(Tcp::OutRsts, 1);
        client.tcp(Tcp::InSegs, 1);
    }
    /// A SYN the listener's full accept queue drops (`tcp_conn_request`),
    /// counted as an overflow and as the listener's drop
    /// (`tcp_listendrop`).
    pub(crate) fn listen_overflow(&self) {
        self.tcp_ext(TcpExt::ListenOverflows, 1);
        self.tcp_ext(TcpExt::ListenDrops, 1);
    }
    /// A client's SYN sent again after a timeout, if it goes
    /// (`__tcp_retransmit_skb`, once its route is found).
    pub(crate) fn syn_sent_again(&self, sent: bool) {
        if sent {
            self.tcp(Tcp::RetransSegs, 1);
            self.tcp_ext(TcpExt::SynRetrans, 1);
        }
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
    fn icmp(&self) -> MutexGuard<'_, Icmp> {
        self.icmp.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn icmp_message(&self, key: (bool, bool, u8), count: u64) {
        if count > 0 {
            *self.icmp().messages.entry(key).or_default() += count;
        }
    }
    /// `count` messages of type `kind` go, of ICMPv6 if `v6`, else of ICMP
    /// (`icmp_out_count`, `ndisc_send_skb`, `mld_sendpack`).
    pub(crate) fn icmp_out(&self, v6: bool, kind: u8, count: u64) {
        self.icmp_message((v6, true, kind), count);
    }
    /// `count` messages of type `kind` come (`icmp_rcv`, `icmpv6_rcv`).
    pub(crate) fn icmp_in(&self, v6: bool, kind: u8, count: u64) {
        self.icmp_message((v6, false, kind), count);
    }
    /// `count` of the errors that came find no socket to tell
    /// (`__udp4_lib_err`, `tcp_v4_err`, and IPv6's).
    pub(crate) fn icmp_unheard(&self, v6: bool, count: u64) {
        self.icmp().unheard[usize::from(v6)] += count;
    }
    /// An error does not go, as `refused` says.
    pub(crate) fn icmp_refused(&self, v6: bool, refused: Refused) {
        let mut icmp = self.icmp();
        match refused {
            Refused::All => icmp.over_all += 1,
            Refused::Peer => icmp.over_peer[usize::from(v6)] += 1,
        }
    }
    /// One more `item` of UDP over IPv6 if `v6`, else over IPv4: a
    /// datagram's IP version, whatever its socket's family is.
    pub(crate) fn udp(&self, v6: bool, item: Udp) {
        self.udp[usize::from(v6)][item as usize].fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn udp_counts(&self, v6: bool) -> [u64; 9] {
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
/// The ICMP types `Icmp:` names (`icmpmibmap`), each as `In` then `Out`,
/// with their numbers.
const ICMP: [(&str, u8); 11] = [
    ("DestUnreachs", 3),
    ("TimeExcds", 11),
    ("ParmProbs", 12),
    ("SrcQuenchs", 4),
    ("Redirects", 5),
    ("Echos", 8),
    ("EchoReps", 0),
    ("Timestamps", 13),
    ("TimestampReps", 14),
    ("AddrMasks", 17),
    ("AddrMaskReps", 18),
];
/// How many types a line of `IcmpMsg:` shows (`PERLINE`).
const ICMP_PER_LINE: usize = 16;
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
    for name in IP {
        let count = if name == "OutNoRoutes" {
            mib.no_routes[0].load(Ordering::Relaxed)
        } else {
            0
        };
        let _ = write!(text, " {count}");
    }
    text.push_str("\nIcmp: InMsgs InErrors InCsumErrors");
    for (name, _) in ICMP {
        let _ = write!(text, " In{name}");
    }
    text.push_str(" OutMsgs OutErrors OutRateLimitGlobal OutRateLimitHost");
    for (name, _) in ICMP {
        let _ = write!(text, " Out{name}");
    }
    let icmp = mib.icmp().clone();
    let named = |out| ICMP.map(|(_, kind)| icmp.of(false, out, kind));
    text.push_str("\nIcmp:");
    let (came, went) = (icmp.all(false, false), icmp.all(false, true));
    for count in [came, icmp.unheard[0], 0]
        .into_iter()
        .chain(named(false))
        .chain([went, 0, icmp.over_all, icmp.over_peer[0]])
        .chain(named(true))
    {
        let _ = write!(text, " {count}");
    }
    // Only the types that have counts (`icmpmsg_put`).
    let types: Vec<(&str, u8, u64)> = [(false, "In"), (true, "Out")]
        .into_iter()
        .flat_map(|(out, way)| icmp.types(false, out).map(move |(k, n)| (way, k, n)))
        .collect();
    for line in types.chunks(ICMP_PER_LINE) {
        text.push_str("\nIcmpMsg:");
        for (way, kind, _) in line {
            let _ = write!(text, " {way}Type{kind}");
        }
        text.push_str("\nIcmpMsg:");
        for (.., count) in line {
            let _ = write!(text, " {count}");
        }
    }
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
    text.push_str("\nUdp:");
    for name in UDP {
        let _ = write!(text, " {name}");
    }
    text.push_str("\nUdp:");
    for count in mib.udp_counts(false) {
        let _ = write!(text, " {count}");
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
/// The ICMPv6 types `snmp6_seq_show_icmpv6msg` names, with their numbers.
const ICMP6_TYPES: [(&str, u8); 15] = [
    ("DestUnreachs", 1),
    ("PktTooBigs", 2),
    ("TimeExcds", 3),
    ("ParmProblems", 4),
    ("Echos", 128),
    ("EchoReplies", 129),
    ("GroupMembQueries", 130),
    ("GroupMembResponses", 131),
    ("GroupMembReductions", 132),
    ("RouterSolicits", 133),
    ("RouterAdvertisements", 134),
    ("NeighborSolicits", 135),
    ("NeighborAdvertisements", 136),
    ("Redirects", 137),
    ("MLDv2Reports", 143),
];

/// `/proc/net/snmp6`: an item and its count on each line, the name padded
/// to 32 bytes (`"%-32s\t%lu\n"`).
pub(crate) fn snmp6(mib: &Mib) -> String {
    let mut text = String::new();
    let mut line = |name: &str, count: u64| {
        let _ = writeln!(text, "{name:<32}\t{count}");
    };
    for name in IP6 {
        let count = if name == "OutNoRoutes" {
            mib.no_routes[1].load(Ordering::Relaxed)
        } else {
            0
        };
        line(&format!("Ip6{name}"), count);
    }
    let icmp = mib.icmp().clone();
    let (came, went) = (icmp.all(true, false), icmp.all(true, true));
    for (name, count) in
        ICMP6
            .into_iter()
            .zip([came, icmp.unheard[1], went, 0, 0, icmp.over_peer[1]])
    {
        line(&format!("Icmp6{name}"), count);
    }
    // Every named type, those that came first; then, by number, the types
    // that have counts.
    let ways = [("In", false), ("Out", true)];
    for (way, out) in ways {
        for (name, kind) in ICMP6_TYPES {
            line(&format!("Icmp6{way}{name}"), icmp.of(true, out, kind));
        }
    }
    for (way, out) in ways {
        for (kind, count) in icmp.types(true, out) {
            line(&format!("Icmp6{way}Type{kind}"), count);
        }
    }
    for (name, count) in UDP.iter().zip(mib.udp_counts(true)) {
        line(&format!("Udp6{name}"), count);
    }
    text
}

/// An item of `TcpExt:` that is counted, by its place in [`TCP_EXT`]
/// (`LINUX_MIB_*`). The others stay 0 (see the limitations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), expect(dead_code, reason = "counted as the events are"))]
pub(crate) enum TcpExt {
    SyncookiesSent = 0,
    SyncookiesRecv = 1,
    BeyondWindow = 15,
    ListenOverflows = 22,
    ListenDrops = 23,
    Timeouts = 43,
    RetransFail = 80,
    ChallengeAck = 85,
    SynChallenge = 86,
    AbortOnLinger = 58,
    DeferAcceptDrop = 75,
    ReqQFullDoCookies = 78,
    SynRetrans = 100,
    AckSkippedSeq = 108,
    AckSkippedChallenge = 111,
    WinProbe = 112,
    ZeroWindowDrop = 119,
    RcvQDrop = 120,
}
/// The items of `TcpExt:` (`snmp4_net_list`).
const TCP_EXT: [&str; 135] = [
    "SyncookiesSent",
    "SyncookiesRecv",
    "SyncookiesFailed",
    "EmbryonicRsts",
    "PruneCalled",
    "RcvPruned",
    "OfoPruned",
    "OutOfWindowIcmps",
    "LockDroppedIcmps",
    "ArpFilter",
    "TW",
    "TWRecycled",
    "TWKilled",
    "PAWSActive",
    "PAWSEstab",
    "BeyondWindow",
    "TSEcrRejected",
    "PAWSOldAck",
    "PAWSTimewait",
    "DelayedACKs",
    "DelayedACKLocked",
    "DelayedACKLost",
    "ListenOverflows",
    "ListenDrops",
    "TCPHPHits",
    "TCPPureAcks",
    "TCPHPAcks",
    "TCPRenoRecovery",
    "TCPSackRecovery",
    "TCPSACKReneging",
    "TCPSACKReorder",
    "TCPRenoReorder",
    "TCPTSReorder",
    "TCPFullUndo",
    "TCPPartialUndo",
    "TCPDSACKUndo",
    "TCPLossUndo",
    "TCPLostRetransmit",
    "TCPRenoFailures",
    "TCPSackFailures",
    "TCPLossFailures",
    "TCPFastRetrans",
    "TCPSlowStartRetrans",
    "TCPTimeouts",
    "TCPLossProbes",
    "TCPLossProbeRecovery",
    "TCPRenoRecoveryFail",
    "TCPSackRecoveryFail",
    "TCPRcvCollapsed",
    "TCPBacklogCoalesce",
    "TCPDSACKOldSent",
    "TCPDSACKOfoSent",
    "TCPDSACKRecv",
    "TCPDSACKOfoRecv",
    "TCPAbortOnData",
    "TCPAbortOnClose",
    "TCPAbortOnMemory",
    "TCPAbortOnTimeout",
    "TCPAbortOnLinger",
    "TCPAbortFailed",
    "TCPMemoryPressures",
    "TCPMemoryPressuresChrono",
    "TCPSACKDiscard",
    "TCPDSACKIgnoredOld",
    "TCPDSACKIgnoredNoUndo",
    "TCPSpuriousRTOs",
    "TCPMD5NotFound",
    "TCPMD5Unexpected",
    "TCPMD5Failure",
    "TCPSackShifted",
    "TCPSackMerged",
    "TCPSackShiftFallback",
    "TCPBacklogDrop",
    "PFMemallocDrop",
    "TCPMinTTLDrop",
    "TCPDeferAcceptDrop",
    "IPReversePathFilter",
    "TCPTimeWaitOverflow",
    "TCPReqQFullDoCookies",
    "TCPReqQFullDrop",
    "TCPRetransFail",
    "TCPRcvCoalesce",
    "TCPOFOQueue",
    "TCPOFODrop",
    "TCPOFOMerge",
    "TCPChallengeACK",
    "TCPSYNChallenge",
    "TCPFastOpenActive",
    "TCPFastOpenActiveFail",
    "TCPFastOpenPassive",
    "TCPFastOpenPassiveFail",
    "TCPFastOpenListenOverflow",
    "TCPFastOpenCookieReqd",
    "TCPFastOpenBlackhole",
    "TCPSpuriousRtxHostQueues",
    "BusyPollRxPackets",
    "TCPAutoCorking",
    "TCPFromZeroWindowAdv",
    "TCPToZeroWindowAdv",
    "TCPWantZeroWindowAdv",
    "TCPSynRetrans",
    "TCPOrigDataSent",
    "TCPHystartTrainDetect",
    "TCPHystartTrainCwnd",
    "TCPHystartDelayDetect",
    "TCPHystartDelayCwnd",
    "TCPACKSkippedSynRecv",
    "TCPACKSkippedPAWS",
    "TCPACKSkippedSeq",
    "TCPACKSkippedFinWait2",
    "TCPACKSkippedTimeWait",
    "TCPACKSkippedChallenge",
    "TCPWinProbe",
    "TCPKeepAlive",
    "TCPMTUPFail",
    "TCPMTUPSuccess",
    "TCPDelivered",
    "TCPDeliveredCE",
    "TCPAckCompressed",
    "TCPZeroWindowDrop",
    "TCPRcvQDrop",
    "TCPWqueueTooBig",
    "TCPFastOpenPassiveAltKey",
    "TcpTimeoutRehash",
    "TcpDuplicateDataRehash",
    "TCPDSACKRecvSegs",
    "TCPDSACKIgnoredDubious",
    "TCPMigrateReqSuccess",
    "TCPMigrateReqFailure",
    "TCPPLBRehash",
    "TCPAORequired",
    "TCPAOBad",
    "TCPAOKeyNotFound",
    "TCPAOGood",
    "TCPAODroppedIcmps",
];
/// The items of `IpExt:` (`snmp4_ipextstats_list`).
const IP_EXT: [&str; 18] = [
    "InNoRoutes",
    "InTruncatedPkts",
    "InMcastPkts",
    "OutMcastPkts",
    "InBcastPkts",
    "OutBcastPkts",
    "InOctets",
    "OutOctets",
    "InMcastOctets",
    "OutMcastOctets",
    "InBcastOctets",
    "OutBcastOctets",
    "InCsumErrors",
    "InNoECTPkts",
    "InECT1Pkts",
    "InECT0Pkts",
    "InCEPkts",
    "ReasmOverlaps",
];
/// The items of `MPTcpExt:` (`mptcp_snmp_list`), which Linux master has
/// ten more of than 7.0.
const MPTCP_EXT: [&str; 86] = [
    "MPCapableSYNRX",
    "MPCapableSYNTX",
    "MPCapableSYNACKRX",
    "MPCapableACKRX",
    "MPCapableFallbackACK",
    "MPCapableFallbackSYNACK",
    "MPCapableSYNTXDrop",
    "MPCapableSYNTXDisabled",
    "MPCapableEndpAttempt",
    "MPFallbackTokenInit",
    "MPTCPRetrans",
    "MPJoinNoTokenFound",
    "MPJoinNoIdFound",
    "MPJoinSynRx",
    "MPJoinSynBackupRx",
    "MPJoinSynAckRx",
    "MPJoinSynAckBackupRx",
    "MPJoinSynAckHMacFailure",
    "MPJoinSynAckNoMPJoin",
    "MPJoinAckRx",
    "MPJoinAckHMacFailure",
    "MPJoinAckNoMPJoin",
    "MPJoinAckNoCtx",
    "MPJoinRejected",
    "MPJoinNotEstablished",
    "MPJoinSynTx",
    "MPJoinSynTxCreatSkErr",
    "MPJoinSynTxBindErr",
    "MPJoinSynTxConnectErr",
    "DSSNotMatching",
    "DSSCorruptionFallback",
    "DSSCorruptionReset",
    "InfiniteMapTx",
    "InfiniteMapRx",
    "DSSNoMatchTCP",
    "DataCsumErr",
    "OFOQueueTail",
    "OFOQueue",
    "OFOMerge",
    "NoDSSInWindow",
    "DuplicateData",
    "AddAddr",
    "AddAddrTx",
    "AddAddrTxDrop",
    "EchoAdd",
    "EchoAddTx",
    "EchoAddTxDrop",
    "PortAdd",
    "AddAddrDrop",
    "MPJoinPortSynRx",
    "MPJoinPortSynAckRx",
    "MPJoinPortAckRx",
    "MismatchPortSynRx",
    "MismatchPortAckRx",
    "RmAddr",
    "RmAddrDrop",
    "RmAddrTx",
    "RmAddrTxDrop",
    "RmSubflow",
    "MPPrioTx",
    "MPPrioRx",
    "MPFailTx",
    "MPFailRx",
    "MPFastcloseTx",
    "MPFastcloseRx",
    "MPRstTx",
    "MPRstRx",
    "SubflowStale",
    "SubflowRecover",
    "SndWndShared",
    "RcvWndShared",
    "RcvWndConflictUpdate",
    "RcvWndConflict",
    "MPCurrEstab",
    "Blackhole",
    "MPCapableDataFallback",
    "MD5SigFallback",
    "MD5SigReset",
    "DssFallback",
    "DssReset",
    "SimultConnectFallback",
    "FallbackFailed",
    "WinProbe",
    "BacklogDrop",
    "RcvPruned",
    "OFOPruned",
];

/// `/proc/net/netstat`: of each of `TcpExt:`, `IpExt:` and `MPTcpExt:`, a
/// line of its items' names and one of their counts (`netstat_seq_show`,
/// `mptcp_seq_show`). Only `TcpExt:` has counts here.
pub(crate) fn netstat(mib: &Mib) -> String {
    let mut text = String::new();
    let tcp_ext = mib
        .tcp_ext
        .0
        .each_ref()
        .map(|count| count.load(Ordering::Relaxed));
    for (head, names, counts) in [
        ("TcpExt", &TCP_EXT[..], &tcp_ext[..]),
        ("IpExt", &IP_EXT[..], &[0; IP_EXT.len()][..]),
        ("MPTcpExt", &MPTCP_EXT[..], &[0; MPTCP_EXT.len()][..]),
    ] {
        text.push_str(head);
        text.push(':');
        for name in names {
            let _ = write!(text, " {name}");
        }
        let _ = write!(text, "\n{head}:");
        for count in counts {
            let _ = write!(text, " {count}");
        }
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each counted item has its place among `TcpExt:`'s names.
    #[test]
    fn tcp_ext_items_are_at_their_names() {
        for (item, name) in [
            (TcpExt::SyncookiesSent, "SyncookiesSent"),
            (TcpExt::SyncookiesRecv, "SyncookiesRecv"),
            (TcpExt::ListenOverflows, "ListenOverflows"),
            (TcpExt::ListenDrops, "ListenDrops"),
            (TcpExt::Timeouts, "TCPTimeouts"),
            (TcpExt::RetransFail, "TCPRetransFail"),
            (TcpExt::ChallengeAck, "TCPChallengeACK"),
            (TcpExt::SynChallenge, "TCPSYNChallenge"),
            (TcpExt::AbortOnLinger, "TCPAbortOnLinger"),
            (TcpExt::DeferAcceptDrop, "TCPDeferAcceptDrop"),
            (TcpExt::ReqQFullDoCookies, "TCPReqQFullDoCookies"),
            (TcpExt::SynRetrans, "TCPSynRetrans"),
            (TcpExt::AckSkippedSeq, "TCPACKSkippedSeq"),
            (TcpExt::AckSkippedChallenge, "TCPACKSkippedChallenge"),
            (TcpExt::WinProbe, "TCPWinProbe"),
            (TcpExt::BeyondWindow, "BeyondWindow"),
            (TcpExt::ZeroWindowDrop, "TCPZeroWindowDrop"),
            (TcpExt::RcvQDrop, "TCPRcvQDrop"),
        ] {
            assert_eq!(TCP_EXT[item as usize], name, "{item:?}");
        }
    }
}
