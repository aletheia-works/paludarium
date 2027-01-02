//! `struct tcp_info`, as Linux's `tcp_get_info` fills it for
//! `getsockopt(TCP_INFO)` and `INET_DIAG_INFO`.
//!
//! The guest's loopback carries bytes, whose segments
//! [`crate::loopback::segments`] counts as Linux would send them. What
//! Linux's TCP measures of its own (round trips, rates, windows) takes the
//! values Linux gives a loopback connection in the simplest case: the
//! state, options, window scale, listener's queue, congestion window and
//! threshold, reordering, path MTU, advertised MSS, byte and segment counts
//! and bytes waiting are the connection's own.

use crate::loopback::segments::Counts;

/// `sizeof(struct tcp_info)`.
pub(crate) const LEN: usize = 280;
/// The MSS the loopback's MTU gives, with timestamps (`advmss`).
pub(crate) const ADVMSS: u32 = 65_483;
/// The largest MSS IPv4 advertises (`ipv4_default_advmss`), and what the
/// timestamps take of each segment.
const MSS_MAX: usize = 65_495;
const TIMESTAMPS: u32 = 12;
/// What a connection sends per segment, as Linux bounds it to half the
/// window its loopback peer first offers (`tcp_bound_to_half_wnd`).
pub(crate) const SND_MSS: u32 = 32_768;
/// `TCP_MSS_DEFAULT`, before anything has come.
const DEFAULT_MSS: u32 = 536;
/// A loopback path's MTU as `icsk_pmtu_cookie` keeps it.
const PMTU: u32 = 65_535;
/// `TCP_INFINITE_SSTHRESH`, `TCP_INIT_CWND` and `sysctl_tcp_reordering`.
const SSTHRESH: u32 = 0x7fff_ffff;
const CWND: u32 = 10;
const REORDERING: u32 = 3;
/// `TCP_TIMEOUT_INIT` and the retransmission timeout once a loopback round
/// trip has been measured (`TCP_RTO_MIN` and the round trip), in
/// microseconds; `TCP_ATO_MIN` once data has come.
pub(crate) const RTO_INIT: u32 = 1_000_000;
const RTO: u32 = 201_000;
/// The most `tcpi_ato` shows (`tcp_delack_max`): a tick less than
/// `TCP_RTO_MIN`, whatever the time itself.
const DELACK_MAX: u32 = 199_000;
/// `TCP_RTO_MAX`, and the SYN retries that keep the first timeout.
const RTO_MAX: u32 = 120_000_000;
const LINEAR_TIMEOUTS: u8 = 4;
const ATO: u32 = 40_000;
/// A loopback round trip and its variation, in microseconds.
const RTT: u32 = 30;
const RTTVAR: u32 = 15;
/// `mdev_us` before any round trip, `TCP_TIMEOUT_INIT` (`tcp_init_sock`).
const RTTVAR_INIT: u32 = 250_000;
/// The window each side offers on the loopback, after scaling.
const WINDOW: u32 = 65_536;
/// `tcpi_options`: timestamps, SACK and window scaling, as Linux's
/// loopback connections take them.
const OPTIONS: u8 = 0x1 | 0x2 | 0x4;
/// Linux's default `tcp_rmem[2]` (32 MiB), which window scaling covers.
pub(crate) const RMEM_MAX: u32 = 32 << 20;

/// The fields `tcp_get_info` fills, the rest 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TcpInfo {
    pub(crate) state: u8,
    /// `tcpi_ca_state`.
    pub(crate) recovery: u8,
    pub(crate) retransmits: u8,
    /// `tcpi_probes`: the probes out while data waits (`icsk_probes_out`).
    pub(crate) probes: u8,
    pub(crate) backoff: u8,
    pub(crate) options: u8,
    /// `tcpi_snd_wscale` and `tcpi_rcv_wscale`.
    pub(crate) wscale: (u8, u8),
    pub(crate) app_limited: bool,
    /// `tcpi_fastopen_client_fail`: a connect asked for a cookie and had
    /// none.
    pub(crate) no_cookie: bool,
    pub(crate) rto: u32,
    pub(crate) ato: u32,
    pub(crate) snd_mss: u32,
    pub(crate) rcv_mss: u32,
    /// A listener's connections waiting, else the segments in flight.
    pub(crate) unacked: u32,
    /// A listener's backlog.
    pub(crate) sacked: u32,
    pub(crate) lost: u32,
    /// `tcpi_retrans`: the segments sent again and not acknowledged.
    pub(crate) resent: u32,
    /// Milliseconds since data last went and came, and an ACK came.
    pub(crate) last_data_sent: u32,
    pub(crate) last_data_recv: u32,
    pub(crate) last_ack_recv: u32,
    pub(crate) pmtu: u32,
    pub(crate) rcv_ssthresh: u32,
    pub(crate) rtt: u32,
    pub(crate) rttvar: u32,
    pub(crate) snd_ssthresh: u32,
    pub(crate) snd_cwnd: u32,
    pub(crate) advmss: u32,
    pub(crate) reordering: u32,
    pub(crate) rcv_space: u32,
    pub(crate) total_retrans: u32,
    pub(crate) bytes_retrans: u64,
    pub(crate) dsack_dups: u32,
    pub(crate) pacing_rate: u64,
    pub(crate) max_pacing_rate: u64,
    pub(crate) bytes_acked: u64,
    pub(crate) bytes_received: u64,
    pub(crate) segs_out: u32,
    pub(crate) segs_in: u32,
    pub(crate) notsent_bytes: u32,
    pub(crate) min_rtt: u32,
    pub(crate) data_segs_in: u32,
    pub(crate) data_segs_out: u32,
    pub(crate) delivery_rate: u64,
    pub(crate) delivered: u32,
    pub(crate) bytes_sent: u64,
    pub(crate) snd_wnd: u32,
    pub(crate) rcv_wnd: u32,
    pub(crate) reord_seen: u32,
    pub(crate) rcv_ooopack: u32,
    /// `tcpi_rehash`, one for each timeout, and what `tcpi_total_rto` and
    /// the fields after it count.
    pub(crate) rehash: u32,
    pub(crate) total_rto: u16,
    pub(crate) rto_recoveries: u16,
    pub(crate) rto_time: u32,
}

/// What a connection has carried, for [`TcpInfo::connected`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Carried {
    /// This side accepted the connection, so its SYN does not count among
    /// the bytes acknowledged.
    pub(crate) accepted: bool,
    /// The data that reached the peer, and its end too.
    pub(crate) sent: u64,
    pub(crate) fin_sent: bool,
    /// The data that came, read or not, and the peer's end.
    pub(crate) received: u64,
    pub(crate) fin_received: bool,
    /// The bytes written that have not gone yet.
    pub(crate) unsent: u64,
    /// Milliseconds since data went and came, and an acknowledgement came.
    pub(crate) since_sent: u32,
    pub(crate) since_received: u32,
    pub(crate) since_ack: u32,
    /// The peer's receive window scale, and this side's.
    pub(crate) wscale: (u8, u8),
    /// The segments of a loopback connection; a host's are estimated.
    pub(crate) segments: Option<Counts>,
}

impl TcpInfo {
    /// A socket that has not connected, in `state`: what `tcp_init_sock`
    /// leaves, with its times counted from the jiffies' start, `uptime`
    /// milliseconds less Linux's five minutes ahead (`INITIAL_JIFFIES`).
    pub(crate) fn unconnected(state: u8, uptime: u64) -> Self {
        let since = (uptime as u32).wrapping_sub(300_000);
        Self {
            state,
            recovery: 0,
            retransmits: 0,
            probes: 0,
            backoff: 0,
            options: 0,
            wscale: (0, 0),
            app_limited: true,
            no_cookie: false,
            rto: RTO_INIT,
            ato: 0,
            snd_mss: DEFAULT_MSS,
            rcv_mss: 0,
            unacked: 0,
            sacked: 0,
            lost: 0,
            resent: 0,
            last_data_sent: since,
            last_data_recv: since,
            last_ack_recv: since,
            pmtu: 0,
            rcv_ssthresh: 0,
            rtt: 0,
            rttvar: RTTVAR_INIT,
            snd_ssthresh: SSTHRESH,
            snd_cwnd: CWND,
            advmss: 0,
            reordering: REORDERING,
            rcv_space: 0,
            total_retrans: 0,
            bytes_retrans: 0,
            dsack_dups: 0,
            pacing_rate: u64::MAX,
            max_pacing_rate: u64::MAX,
            bytes_acked: 0,
            bytes_received: 0,
            segs_out: 0,
            segs_in: 0,
            notsent_bytes: 0,
            min_rtt: u32::MAX,
            data_segs_in: 0,
            data_segs_out: 0,
            delivery_rate: 0,
            delivered: 0,
            bytes_sent: 0,
            snd_wnd: 0,
            rcv_wnd: 0,
            reord_seen: 0,
            rcv_ooopack: 0,
            rehash: 0,
            total_rto: 0,
            rto_recoveries: 0,
            rto_time: 0,
        }
    }
    /// A listener with `ready` connections waiting of its `backlog`: what
    /// `tcp_get_info` tells of every state, and those two.
    pub(crate) fn listening(ready: u32, backlog: u32) -> Self {
        Self {
            unacked: ready,
            sacked: backlog,
            ..Self::zero(10)
        }
    }
    /// A connection's first segment waiting for its answer, sent again
    /// `tries` times (`tcp_connect_init`, `tcp_retransmit_timer`): the
    /// timeout doubles only past `tcp_syn_linear_timeouts` (4) of them.
    pub(crate) fn connecting(tries: u8, uptime: u64, since_sent: u32) -> Self {
        let backoff = tries.saturating_sub(LINEAR_TIMEOUTS);
        Self {
            retransmits: tries,
            backoff,
            rto: RTO_INIT.saturating_mul(1 << backoff.min(7)).min(RTO_MAX),
            snd_mss: ADVMSS,
            unacked: 1,
            last_data_sent: since_sent,
            pmtu: PMTU,
            rcv_ssthresh: ADVMSS,
            advmss: ADVMSS,
            rcv_space: ADVMSS,
            total_retrans: u32::from(tries),
            segs_out: 1 + u32::from(tries),
            total_rto: u16::from(tries),
            ..Self::unconnected(2, uptime)
        }
    }
    /// What a host's connection counts as: its data each way in segments of
    /// [`SND_MSS`], however the guest split its writes and reads, with an
    /// acknowledgement for each, and its end with the state.
    fn estimated(carried: &Carried, in_flight: u32) -> Counts {
        let (sent, received) = (segments(carried.sent), segments(carried.received));
        Counts {
            segs_out: if carried.accepted { 0 } else { 2 } + sent + received,
            segs_in: if carried.accepted { 2 } else { 1 } + received + sent,
            data_segs_out: sent,
            data_segs_in: received,
            delivered: 1 + sent + u32::from(carried.fin_sent),
            unacked: in_flight,
            sent: carried.sent,
            acked: carried.sent,
            rto: RTO,
            cwnd: CWND,
            ssthresh: SSTHRESH,
            reordering: REORDERING,
            received: carried.received,
            held: carried.unsent,
            end_acked: carried.fin_sent,
            end_came: carried.fin_received,
            ato: if carried.received > 0 { ATO } else { 0 },
            snd_mss: SND_MSS,
            rcv_mss: if carried.received > u64::from(DEFAULT_MSS) {
                SND_MSS
            } else {
                DEFAULT_MSS
            },
            ..Counts::default()
        }
    }
    /// With `SO_MAX_PACING_RATE` at `most`, and its rate come down to
    /// `reached` before it had a connection.
    pub(crate) fn paced(mut self, (most, reached): (u64, u64), connected: bool) -> Self {
        self.max_pacing_rate = most;
        let rate = if connected { most } else { reached };
        self.pacing_rate = self.pacing_rate.min(rate);
        self
    }
    /// A connection in `state` that has carried `carried`, with `in_flight`
    /// segments of a host's connection not yet acknowledged (its end).
    pub(crate) fn connected(state: u8, carried: &Carried, in_flight: u32) -> Self {
        let counts = carried
            .segments
            .unwrap_or_else(|| Self::estimated(carried, in_flight));
        let syn = u64::from(!carried.accepted);
        // `tcp_update_pacing_rate` in slow start: twice the congestion
        // window a round trip.
        let pacing = u64::from(SND_MSS) * 2_000_000 * u64::from(CWND) / u64::from(RTT);
        Self {
            state,
            recovery: counts.state,
            retransmits: counts.retransmits,
            probes: counts.probes,
            backoff: counts.backoff,
            options: OPTIONS,
            wscale: carried.wscale,
            app_limited: true,
            no_cookie: false,
            rto: counts.rto,
            ato: counts.ato,
            snd_mss: counts.snd_mss,
            rcv_mss: counts.rcv_mss,
            unacked: counts.unacked,
            sacked: counts.left.0,
            lost: counts.left.1,
            resent: counts.left.2,
            last_data_sent: carried.since_sent,
            last_data_recv: carried.since_received,
            last_ack_recv: carried.since_ack,
            pmtu: PMTU,
            rcv_ssthresh: ADVMSS,
            rtt: RTT,
            rttvar: RTTVAR,
            snd_ssthresh: counts.ssthresh,
            snd_cwnd: counts.cwnd,
            advmss: ADVMSS,
            reordering: counts.reordering,
            rcv_space: ADVMSS,
            total_retrans: counts.retransmitted,
            bytes_retrans: counts.resent,
            dsack_dups: counts.dsacks,
            pacing_rate: pacing,
            max_pacing_rate: u64::MAX,
            bytes_acked: syn + counts.acked + u64::from(counts.end_acked),
            bytes_received: counts.received + u64::from(counts.end_came),
            segs_out: counts.segs_out,
            segs_in: counts.segs_in,
            notsent_bytes: u32::try_from(counts.held).unwrap_or(u32::MAX),
            min_rtt: RTT,
            data_segs_in: counts.data_segs_in,
            data_segs_out: counts.data_segs_out,
            delivery_rate: if counts.data_segs_out > 0 {
                carried.sent.min(u64::from(SND_MSS)) * 1_000_000 / u64::from(RTT)
            } else {
                0
            },
            delivered: counts.delivered,
            bytes_sent: counts.sent,
            snd_wnd: WINDOW,
            rcv_wnd: WINDOW,
            reord_seen: counts.reordered,
            rcv_ooopack: counts.disordered,
            rehash: u32::from(counts.timeouts),
            total_rto: counts.timeouts,
            rto_recoveries: counts.recoveries,
            rto_time: counts.timeout_ms,
        }
    }
    /// Every field 0 but those `tcp_get_info` fills for any state.
    fn zero(state: u8) -> Self {
        Self {
            state,
            recovery: 0,
            retransmits: 0,
            probes: 0,
            backoff: 0,
            options: 0,
            wscale: (0, 0),
            app_limited: false,
            no_cookie: false,
            rto: 0,
            ato: 0,
            snd_mss: 0,
            rcv_mss: 0,
            unacked: 0,
            sacked: 0,
            lost: 0,
            resent: 0,
            last_data_sent: 0,
            last_data_recv: 0,
            last_ack_recv: 0,
            pmtu: 0,
            rcv_ssthresh: 0,
            rtt: 0,
            rttvar: 0,
            snd_ssthresh: 0,
            snd_cwnd: CWND,
            advmss: 0,
            reordering: REORDERING,
            rcv_space: 0,
            total_retrans: 0,
            bytes_retrans: 0,
            dsack_dups: 0,
            pacing_rate: u64::MAX,
            max_pacing_rate: u64::MAX,
            bytes_acked: 0,
            bytes_received: 0,
            segs_out: 0,
            segs_in: 0,
            notsent_bytes: 0,
            min_rtt: 0,
            data_segs_in: 0,
            data_segs_out: 0,
            delivery_rate: 0,
            delivered: 0,
            bytes_sent: 0,
            snd_wnd: 0,
            rcv_wnd: 0,
            reord_seen: 0,
            rcv_ooopack: 0,
            rehash: 0,
            total_rto: 0,
            rto_recoveries: 0,
            rto_time: 0,
        }
    }
    /// The structure as x86-64 Linux lays it out.
    pub(crate) fn bytes(&self) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        out[0] = self.state;
        out[1] = self.recovery;
        out[2] = self.retransmits;
        out[3] = self.probes;
        out[4] = self.backoff;
        out[5] = self.options;
        out[6] = self.wscale.0 & 0xf | self.wscale.1 << 4;
        out[7] = u8::from(self.app_limited) | u8::from(self.no_cookie) << 1;
        let words = [
            (8, self.rto),
            (12, self.ato.min(DELACK_MAX)),
            (16, self.snd_mss),
            (20, self.rcv_mss),
            (24, self.unacked),
            (28, self.sacked),
            (32, self.lost),
            (36, self.resent),
            (44, self.last_data_sent),
            (52, self.last_data_recv),
            (56, self.last_ack_recv),
            (60, self.pmtu),
            (64, self.rcv_ssthresh),
            (68, self.rtt),
            (72, self.rttvar),
            (76, self.snd_ssthresh),
            (80, self.snd_cwnd),
            (84, self.advmss),
            (88, self.reordering),
            (96, self.rcv_space),
            (100, self.total_retrans),
            (136, self.segs_out),
            (140, self.segs_in),
            (144, self.notsent_bytes),
            (148, self.min_rtt),
            (152, self.data_segs_in),
            (156, self.data_segs_out),
            (192, self.delivered),
            (216, self.dsack_dups),
            (220, self.reord_seen),
            (224, self.rcv_ooopack),
            (228, self.snd_wnd),
            (232, self.rcv_wnd),
            (236, self.rehash),
            (244, self.rto_time),
        ];
        for (at, value) in words {
            out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let longs = [
            (104, self.pacing_rate),
            (112, self.max_pacing_rate),
            (120, self.bytes_acked),
            (128, self.bytes_received),
            (160, self.delivery_rate),
            (200, self.bytes_sent),
            (208, self.bytes_retrans),
        ];
        for (at, value) in longs {
            out[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        out[240..242].copy_from_slice(&self.total_rto.to_le_bytes());
        out[242..244].copy_from_slice(&self.rto_recoveries.to_le_bytes());
        out
    }
}

/// The MSS a connection of IPv4 or IPv6 advertises through a device of
/// `mtu`, less its timestamps (`ipv4_default_advmss`, `ip6_default_advmss`),
/// and no less than it sends whatever the MTU (`tcp_min_snd_mss`).
pub(crate) fn advertised_mss(v4: bool, mtu: usize) -> u32 {
    let headers = if v4 { 40 } else { 60 };
    let mss = mtu.saturating_sub(headers).clamp(48, MSS_MAX);
    u32::try_from(mss).unwrap_or(0).saturating_sub(TIMESTAMPS)
}
/// The segments `bytes` take, of [`SND_MSS`] each.
fn segments(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(u64::from(SND_MSS))).unwrap_or(u32::MAX)
}
/// The window scale a receive space of `space` bytes takes
/// (`tcp_select_initial_window`).
pub(crate) fn wscale(space: u32) -> u8 {
    (space.max(1).ilog2().saturating_sub(15)).min(14) as u8
}
/// The receive window scale of a socket: Linux's default, or what a
/// receive buffer the guest set clamps it to (`tcp_full_space`, half the
/// buffer).
pub(crate) fn receive_wscale(buffer: Option<u32>) -> u8 {
    match buffer {
        Some(buffer) => wscale((buffer / 2).min(RMEM_MAX)),
        None => wscale(RMEM_MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(raw: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn an_unconnected_socket_has_linuxs_defaults() {
        let raw = TcpInfo::unconnected(7, 355_607 + 300_000).bytes();
        assert_eq!(&raw[..8], &[7, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            [8, 16, 44, 72, 76, 80, 88, 148].map(|at| word(&raw, at)),
            [
                1_000_000,
                536,
                355_607,
                250_000,
                0x7fff_ffff,
                10,
                3,
                u32::MAX
            ]
        );
        assert!(raw[104..120].iter().all(|&b| b == 0xff));
    }

    #[test]
    fn the_delayed_acknowledgements_time_is_199_ms_at_most() {
        let mut info = TcpInfo::unconnected(1, 0);
        for (ato, shown) in [(40_000, 40_000), (199_000, 199_000), (200_000, 199_000)] {
            info.ato = ato;
            assert_eq!(word(&info.bytes(), 12), shown);
        }
    }

    #[test]
    fn a_listener_tells_its_queue() {
        let raw = TcpInfo::listening(1, 4).bytes();
        assert_eq!(&raw[..8], &[10, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            [8, 24, 28, 76, 80, 88].map(|at| word(&raw, at)),
            [0, 1, 4, 0, 10, 3]
        );
        assert!(raw[104..120].iter().all(|&b| b == 0xff));
        assert!(raw[120..].iter().all(|&b| b == 0));
    }

    #[test]
    fn a_connection_counts_its_bytes() {
        let carried = Carried {
            sent: 100,
            received: 70_000,
            wscale: (10, 10),
            ..Carried::default()
        };
        let raw = TcpInfo::connected(1, &carried, 0).bytes();
        assert_eq!(&raw[..8], &[1, 0, 0, 0, 0, 7, 0xaa, 1]);
        assert_eq!(u64::from_le_bytes(raw[120..128].try_into().unwrap()), 101);
        assert_eq!(
            u64::from_le_bytes(raw[128..136].try_into().unwrap()),
            70_000
        );
        assert_eq!(
            [60, 84, 152, 156, 192].map(|at| word(&raw, at)),
            [65_535, 65_483, 3, 1, 2]
        );
        let accepted = Carried {
            accepted: true,
            fin_received: true,
            ..carried
        };
        let raw = TcpInfo::connected(8, &accepted, 0).bytes();
        assert_eq!(u64::from_le_bytes(raw[120..128].try_into().unwrap()), 100);
        assert_eq!(
            u64::from_le_bytes(raw[128..136].try_into().unwrap()),
            70_001
        );
    }

    #[test]
    fn segments_follow_the_bytes_however_they_were_read() {
        let carried = Carried {
            received: 40_000,
            ..Carried::default()
        };
        let raw = TcpInfo::connected(1, &carried, 0).bytes();
        assert_eq!(word(&raw, 152), 2);
        let raw = TcpInfo::connected(
            1,
            &Carried {
                received: 100_000,
                sent: 1,
                ..carried
            },
            0,
        )
        .bytes();
        assert_eq!([152, 156].map(|at| word(&raw, at)), [4, 1]);
    }

    #[test]
    fn a_handshake_backs_off() {
        let raw = TcpInfo::connecting(2, 300_000, 5).bytes();
        assert_eq!(&raw[..6], &[2, 0, 2, 0, 0, 0]);
        assert_eq!(
            [8, 24, 44, 100].map(|at| word(&raw, at)),
            [1_000_000, 1, 5, 2]
        );
        let raw = TcpInfo::connecting(6, 300_000, 5).bytes();
        assert_eq!((raw[2], raw[4], word(&raw, 8)), (6, 2, 4_000_000));
    }

    #[test]
    fn window_scales_follow_the_receive_space() {
        assert_eq!(receive_wscale(None), 10);
        assert_eq!(receive_wscale(Some(212_992)), 1);
        assert_eq!(receive_wscale(Some(4608)), 0);
    }
}
