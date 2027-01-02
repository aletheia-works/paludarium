//! Segments that a filter drops or cuts, with the numbers a native Linux
//! 7.0.14 gave for the same writes, reads and filters.

use super::{Counts, Flows, MS, Push, Request, Room, Segment, Tap, Verdict};
use crate::snmp::Tcp;
use std::sync::atomic::AtomicU8;
use std::sync::{Arc, Mutex};

type Rule = fn(&Segment<'_>) -> Option<u32>;

/// A filter that can be set and lifted.
struct Filter(Mutex<Option<Rule>>);
impl Tap for Filter {
    fn keep(&self, segment: &Segment<'_>) -> Option<u32> {
        self.0
            .lock()
            .unwrap()
            .map_or(Some(segment.len), |rule| rule(segment))
    }
}

const DROP_DATA: Rule = |s| (s.len == 0).then_some(0);
const DROP_FIRST: Rule = |s| (s.len == 0 || s.start >= 100).then_some(s.len);
const CUT: Rule = |s| Some(s.len.min(10));
const DROP_ACKS: Rule = |s| (s.len > 0 || s.fin).then_some(s.len);
const DROP_END: Rule = |s| (!s.fin).then_some(s.len);
const DROP_RESET: Rule = |s| (!s.reset).then_some(s.len);
const DROP_ALL: Rule = |_| None;

struct Run {
    flows: Flows,
    filters: [Arc<Filter>; 2],
    now: u64,
}

impl Run {
    fn new() -> Self {
        let mut flows = Flows::new(65_483, Some(1_000_000));
        let filters = [0, 1].map(|_| Arc::new(Filter(Mutex::new(None))));
        for (side, filter) in filters.iter().enumerate() {
            flows.tap(side, Some(Arc::clone(filter) as Arc<dyn Tap>), 1_000_000);
        }
        let push = Push {
            no_delay: true,
            ..Push::default()
        };
        flows.sending(0, push);
        Self {
            flows,
            filters,
            now: 1_060_000,
        }
    }
    fn filter(&self, side: usize, rule: Option<Rule>) {
        *self.filters[side].0.lock().unwrap() = rule;
    }
    fn write(&mut self, len: u64) {
        self.now += 20;
        self.flows.write(0, len, false, self.now);
        self.take();
    }
    /// Moves what has come to the server; how much, and when the last came.
    fn take(&mut self) -> (u64, u64) {
        let mut all = (0, 0);
        while let Some((len, at)) = self.flows.arrival(1) {
            all = (all.0 + len, at.saturating_sub(1_060_000) / MS);
        }
        all
    }
    /// Until `ms` after the start: what came then, and when.
    fn until(&mut self, ms: u64) -> (u64, u64) {
        self.now = 1_060_000 + ms * MS;
        self.flows.advance(self.now);
        self.take()
    }
    fn read(&mut self, len: u64) {
        self.flows.read(1, len, self.now);
    }
    fn counts(&mut self, side: usize) -> Counts {
        self.flows.counts(side, self.now)
    }
    /// ca, retransmits, backoff, unacked, sacked, lost, retrans, cwnd,
    /// ssthresh, total_retrans, segs_out, segs_in, data_segs_out, delivered,
    /// dsacks, bytes acked, sent and resent, timeouts.
    fn sender(&mut self) -> [u64; 19] {
        let c = self.counts(0);
        [
            c.state.into(),
            c.retransmits.into(),
            c.backoff.into(),
            c.unacked.into(),
            c.left.0.into(),
            c.left.1.into(),
            c.left.2.into(),
            c.cwnd.into(),
            c.ssthresh.into(),
            c.retransmitted.into(),
            c.segs_out.into(),
            c.segs_in.into(),
            c.data_segs_out.into(),
            c.delivered.into(),
            c.dsacks.into(),
            c.acked,
            c.sent,
            c.resent,
            c.timeouts.into(),
        ]
    }
    /// segs_out, segs_in, data_segs_in, segments out of order, bytes.
    fn receiver(&mut self) -> [u64; 5] {
        let c = self.counts(1);
        [
            c.segs_out.into(),
            c.segs_in.into(),
            c.data_segs_in.into(),
            c.disordered.into(),
            c.received,
        ]
    }
}
const INF: u64 = 0x7fff_ffff;

#[test]
fn a_segment_dropped_again_and_again_backs_off() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_DATA));
    r.write(100);
    r.until(100);
    assert_eq!(
        r.sender(),
        [0, 0, 0, 1, 0, 0, 0, 10, INF, 0, 3, 1, 1, 1, 0, 0, 100, 0, 0]
    );
    assert_eq!(r.receiver(), [0, 2, 0, 0, 0]);
    r.until(303);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 1, 0, 0, 0, 10, INF, 1, 4, 1, 2, 1, 0, 0, 200, 100, 0
        ]
    );
    r.until(903);
    assert_eq!(
        r.sender(),
        [4, 2, 2, 1, 0, 1, 1, 1, 7, 3, 6, 1, 4, 1, 0, 0, 400, 300, 2]
    );
    r.filter(1, None);
    let (len, at) = r.until(1910);
    assert_eq!((len, (1600..1640).contains(&at)), (100, true), "{at}");
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 7, 4, 7, 2, 5, 2, 0, 100, 500, 400, 3
        ]
    );
    assert_eq!(r.receiver(), [1, 3, 1, 0, 100]);
    r.read(100);
    r.write(10);
    r.until(1970);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 7, 4, 8, 3, 6, 3, 0, 110, 510, 400, 3
        ]
    );
}

#[test]
fn two_dropped_are_sent_again_as_one() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_DATA));
    r.write(100);
    r.write(100);
    r.until(1);
    assert_eq!(
        r.sender(),
        [0, 0, 0, 2, 0, 0, 0, 10, INF, 0, 4, 1, 2, 1, 0, 0, 200, 0, 0]
    );
    r.until(29);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 2, 0, 0, 0, 10, INF, 1, 5, 1, 3, 1, 0, 0, 300, 100, 0
        ]
    );
    r.filter(1, None);
    let (len, at) = r.until(512);
    assert_eq!((len, (201..210).contains(&at)), (200, true), "{at}");
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 7, 2, 6, 2, 4, 2, 0, 200, 500, 300, 1
        ]
    );
    assert_eq!(r.receiver(), [1, 3, 1, 0, 200]);
}

#[test]
fn a_gap_is_found_by_what_came_after() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_FIRST));
    for _ in 0..5 {
        r.write(100);
    }
    assert_eq!(
        r.sender(),
        [3, 0, 0, 2, 1, 1, 1, 1, 7, 1, 5, 2, 3, 2, 0, 0, 300, 100, 0]
    );
    assert_eq!(r.receiver(), [1, 3, 1, 1, 0]);
    r.until(50);
    assert_eq!(
        r.sender(),
        [3, 0, 0, 2, 1, 1, 1, 1, 7, 1, 5, 2, 3, 2, 0, 0, 300, 100, 0]
    );
    r.until(307);
    assert_eq!(
        r.sender(),
        [4, 1, 1, 2, 1, 1, 1, 1, 7, 2, 6, 2, 4, 2, 0, 0, 400, 200, 1]
    );
    r.until(913);
    assert_eq!(
        r.sender(),
        [4, 2, 2, 2, 1, 1, 1, 1, 7, 3, 7, 2, 5, 2, 0, 0, 500, 300, 2]
    );
    r.filter(1, None);
    let (len, at) = r.until(2123);
    assert_eq!((len, (1405..1425).contains(&at)), (500, true), "{at}");
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 7, 4, 9, 4, 7, 4, 0, 500, 900, 400, 3
        ]
    );
    assert_eq!(r.receiver(), [3, 5, 3, 1, 500]);
}

#[test]
fn a_gap_is_filled_at_the_timeout() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_FIRST));
    r.write(100);
    r.write(100);
    r.filter(1, None);
    r.until(20);
    assert_eq!(
        r.sender(),
        [3, 0, 0, 2, 1, 1, 1, 1, 7, 1, 5, 2, 3, 2, 0, 0, 300, 100, 0]
    );
    let (len, _) = r.until(324);
    assert_eq!(len, 200);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 7, 2, 6, 3, 4, 3, 0, 200, 400, 200, 1
        ]
    );
    assert_eq!(r.receiver(), [2, 4, 2, 1, 200]);
}

#[test]
fn a_segment_cut_is_acknowledged_so_far() {
    let mut r = Run::new();
    r.filter(1, Some(CUT));
    r.write(100);
    r.read(10);
    r.until(100);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 1, 0, 0, 0, 10, INF, 0, 3, 2, 1, 1, 0, 10, 100, 0, 0
        ]
    );
    assert_eq!(r.receiver(), [1, 3, 1, 0, 10]);
    assert_eq!(r.until(310).0, 10);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 1, 0, 0, 0, 10, INF, 1, 4, 3, 2, 1, 0, 20, 190, 90, 0
        ]
    );
    r.read(10);
    assert_eq!(r.until(1021).0, 20);
    assert_eq!(
        r.sender(),
        [4, 0, 2, 1, 0, 1, 1, 1, 2, 3, 6, 5, 4, 1, 0, 40, 340, 240, 2]
    );
    assert_eq!(r.counts(0).recoveries, 2);
    r.read(20);
    r.filter(1, None);
    assert_eq!(r.until(3024).0, 60);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 2, 4, 7, 6, 5, 2, 0, 100, 400, 300, 3
        ]
    );
    assert_eq!(r.receiver(), [5, 7, 5, 0, 100]);
}

#[test]
fn two_cut_leave_a_piece_ahead() {
    let mut r = Run::new();
    r.filter(1, Some(CUT));
    r.write(100);
    r.write(100);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 2, 0, 0, 0, 10, INF, 0, 4, 3, 2, 1, 0, 10, 200, 0, 0
        ]
    );
    assert_eq!(r.receiver(), [2, 4, 2, 1, 10]);
    r.read(10);
    r.until(53);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 2, 0, 0, 0, 10, INF, 1, 5, 4, 3, 2, 1, 10, 300, 100, 0
        ]
    );
    r.filter(1, None);
    let (len, at) = r.until(463);
    assert_eq!((len, (200..212).contains(&at)), (190, true), "{at}");
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 3, 7, 2, 6, 5, 4, 4, 2, 200, 490, 290, 1
        ]
    );
    assert_eq!(r.receiver(), [4, 6, 4, 2, 200]);
}

#[test]
fn an_acknowledgement_dropped_leaves_data_sent_again() {
    let mut r = Run::new();
    r.filter(0, Some(DROP_ACKS));
    r.write(100);
    r.read(100);
    r.until(311);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 1, 0, 0, 0, 10, INF, 1, 4, 1, 2, 1, 0, 0, 200, 100, 0
        ]
    );
    assert_eq!(r.receiver(), [2, 4, 2, 0, 100]);
    r.until(521);
    assert_eq!(
        r.sender(),
        [4, 1, 1, 1, 0, 1, 1, 1, 7, 2, 5, 1, 3, 1, 0, 0, 300, 200, 1]
    );
    r.filter(0, None);
    r.until(1223);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 3, 7, 3, 6, 2, 4, 3, 1, 100, 400, 300, 2
        ]
    );
}

#[test]
fn a_timeout_for_nothing_is_undone() {
    let mut r = Run::new();
    r.filter(0, Some(DROP_ACKS));
    for _ in 0..3 {
        r.write(100);
    }
    r.until(58);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 3, 0, 0, 0, 10, INF, 1, 6, 1, 4, 1, 0, 0, 400, 100, 0
        ]
    );
    r.filter(0, None);
    r.until(760);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 10, INF, 2, 7, 2, 5, 5, 1, 300, 500, 200, 1
        ]
    );
}

#[test]
fn an_end_dropped_comes_later() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_END));
    r.flows.end(0, r.now);
    r.until(311);
    assert_eq!(
        r.sender(),
        [0, 0, 0, 1, 0, 0, 0, 10, INF, 1, 4, 1, 0, 1, 0, 0, 0, 0, 0]
    );
    assert_eq!(r.flows.ended(1), None);
    r.filter(1, None);
    r.until(1021);
    assert!(r.flows.ended(1).is_some());
    assert_eq!(
        r.sender(),
        [0, 0, 0, 0, 0, 0, 0, 2, 7, 2, 5, 2, 0, 2, 0, 0, 0, 0, 1]
    );
}

#[test]
fn an_end_on_a_segment_cut_comes_with_what_is_kept() {
    let mut r = Run::new();
    r.filter(1, Some(CUT));
    r.flows.sending(
        0,
        Push {
            more: true,
            ..Push::default()
        },
    );
    r.write(30);
    r.flows.end(0, r.now);
    assert_eq!(r.take().0, 10);
    assert!(r.flows.ended(1).is_some());
    assert_eq!(r.receiver(), [0, 3, 1, 0, 10]);
    r.read(10);
    r.until(310);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 1, 0, 0, 0, 10, INF, 1, 4, 2, 2, 1, 0, 11, 49, 19, 0
        ]
    );
    assert_eq!(r.receiver(), [1, 4, 2, 0, 10]);
    r.until(1220);
    assert_eq!(
        r.sender(),
        [4, 2, 2, 1, 0, 1, 1, 1, 7, 3, 6, 2, 4, 1, 0, 11, 87, 57, 2]
    );
    assert_eq!(r.receiver(), [1, 6, 4, 0, 10]);
}

#[test]
fn a_reset_dropped_is_sent_again_for_each_segment() {
    let mut r = Run::new();
    r.filter(0, Some(DROP_RESET));
    r.write(5);
    assert!(!r.flows.reset(1, r.now));
    r.until(10);
    r.write(5);
    assert_eq!(r.flows.verdict(0), None);
    r.until(330);
    assert_eq!(r.flows.verdict(0), None);
    r.filter(0, None);
    r.until(1020);
    assert_eq!(r.flows.verdict(0), Some(Verdict::Reset));
}

#[test]
fn a_user_timeout_ends_the_connection() {
    let mut r = Run::new();
    r.flows.set_user_timeout(0, 500, r.now);
    r.filter(1, Some(DROP_ALL));
    r.write(100);
    r.until(890);
    assert_eq!(r.flows.verdict(0), None);
    r.until(960);
    assert_eq!(r.flows.verdict(0), Some(Verdict::TimedOut(None)));
    assert!(r.flows.due().is_none());
}

#[test]
fn a_user_timeout_leaves_two_ticks_at_least() {
    let mut r = Run::new();
    r.flows.set_user_timeout(0, 1, r.now);
    r.filter(1, Some(DROP_ALL));
    r.write(100);
    let mut ms = 0;
    while r.counts(0).retransmits == 0 {
        ms += 1;
        assert!(ms < 1000);
        r.until(ms);
    }
    let sent = r.counts(0).data_went.unwrap();
    let (_, at) = r.counts(0).timer.unwrap();
    assert_eq!(at - sent, 2 * MS);
}

#[test]
fn a_windowful_dropped_is_sent_again_as_one() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_DATA));
    for _ in 0..10 {
        r.write(100);
    }
    r.until(100);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 10, 0, 0, 0, 10, INF, 1, 13, 1, 11, 1, 0, 0, 1100, 100, 0
        ]
    );
    r.filter(1, None);
    assert_eq!(r.until(401).0, 1000);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 2, 7, 2, 14, 2, 12, 2, 0, 1000, 2100, 1100, 1
        ]
    );
}

#[test]
fn large_segments_dropped_are_sent_again_one_by_one() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_DATA));
    r.write(60_000);
    r.until(100);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 2, 0, 0, 0, 10, INF, 1, 5, 1, 3, 1, 0, 0, 87_259, 27_259, 0
        ]
    );
    r.filter(1, None);
    assert_eq!(r.until(411).0, 60_000);
    assert_eq!(
        r.sender(),
        [
            0, 0, 0, 0, 0, 0, 0, 3, 7, 3, 7, 3, 5, 3, 0, 60_000, 147_259, 87_259, 1
        ]
    );
    assert_eq!(r.receiver(), [2, 4, 2, 0, 60_000]);
}

#[test]
fn urgent_data_goes_again_a_segment_at_a_time() {
    // How many segments each packet of the first four has as they go again,
    // once they are lost and the five after them have come.
    let again = |urgent: bool| {
        static SEEN: Mutex<Vec<u32>> = Mutex::new(Vec::new());
        const MSS: u64 = 1448;
        let mut r = Run::new();
        r.flows = Flows::new(MSS as u32, Some(1_000_000));
        let filter = Arc::clone(&r.filters[1]) as Arc<dyn Tap>;
        r.flows.tap(1, Some(filter), 1_000_000);
        r.filter(1, Some(DROP_DATA));
        let push = Push {
            no_delay: true,
            urgent,
            ..Push::default()
        };
        r.flows.sending(0, push);
        r.write(4 * MSS);
        r.filter(
            1,
            Some(|s| {
                if s.len > 0 && s.start < 4 * MSS {
                    SEEN.lock().unwrap().push(s.segments);
                }
                Some(s.len)
            }),
        );
        r.write(5 * MSS);
        r.until(2_000);
        assert_eq!(r.receiver()[4], 9 * MSS);
        core::mem::take(&mut *SEEN.lock().unwrap())
    };
    // Linux master has sent urgent data one by one since ce2b807f42ed, each
    // with its own pointer to the urgent byte.
    assert_eq!(again(false), [4]);
    // Here some go twice, as no time passes between them.
    let urgent = again(true);
    assert!(
        urgent.len() >= 4 && urgent.iter().all(|&segments| segments == 1),
        "{urgent:?}"
    );
}

/// A listener's queue with room.
fn room() -> Room {
    Arc::new(|| true)
}

/// Drops what acknowledges and no more.
const DROP_BARE: Rule = |s| (s.len > 0 || s.fin || s.syn || s.reset).then_some(s.len);

#[test]
fn a_request_waits_for_an_acknowledgement() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows.handshake(r.now, room());
    assert!(matches!(r.flows.request(), Request::Waits { tries: 0, .. }));
    // Its SYN-ACK goes again after 1 and 3 seconds, and the client answers.
    r.until(1_500);
    assert_eq!(r.sender()[10..12], [3, 2]);
    r.filter(1, None);
    r.until(3_500);
    assert_eq!(r.flows.request(), Request::Opened);
    assert_eq!(r.sender()[10..12], [4, 3]);
    assert_eq!(r.receiver(), [0, 2, 0, 0, 0]);
    assert_eq!(r.counts(1).retransmitted, 2);
}

/// One that its listener defers outlasts `tcp_synack_retries`, its
/// timeouts at most two minutes long, and its SYN-ACK goes again only at
/// the last of them (`syn_ack_recalc`).
#[test]
fn a_deferred_request_waits_for_data_however_long() {
    let mut r = Run::new();
    r.flows.set_defer(Arc::new(AtomicU8::new(9)));
    r.flows.handshake(r.now, room());
    // 1, 2, 4, 8, 16, 32 and 64 seconds, and 120 twice.
    for (until, ran) in [(126_900, 6), (127_100, 7), (246_900, 7), (247_100, 8)] {
        r.until(until);
        assert!(
            matches!(
                r.flows.request(),
                Request::Waits { tries, sent: 0, acked: true, .. } if tries == ran
            ),
            "{until}: {:?}",
            r.flows.request()
        );
    }
    r.until(366_900);
    assert!(matches!(r.flows.request(), Request::Waits { .. }));
    r.until(367_100);
    assert_eq!(r.flows.request(), Request::Opened);
    assert_eq!(r.counts(1).retransmitted, 1);
}

/// Each run of a request's timer counts in `TCPTimeouts`, the one that
/// drops it too (`tcp_syn_ack_timeout`), and each SYN-ACK it sends again
/// in `TCPSynRetrans` (`tcp_rtx_synack`); each comes to the connected
/// client, which counts it in `TCPSYNChallenge` and its answer in
/// `TCPChallengeACK`.
#[test]
fn a_request_s_timeouts_and_challenges_count() {
    use crate::snmp::TcpExt;
    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows.handshake(r.now, room());
    r.flows.take_counted_ext();
    r.until(70_000);
    assert_eq!(r.flows.request(), Request::Dropped);
    assert_eq!(
        r.flows.take_counted_ext(),
        [
            vec![(TcpExt::SynChallenge, 5), (TcpExt::ChallengeAck, 5)],
            vec![(TcpExt::Timeouts, 6), (TcpExt::SynRetrans, 5)]
        ]
    );
}

/// What answers a request's SYN-ACK finds its listener's queue full: it is
/// dropped and counted (`ListenOverflows`, `ListenDrops`), and the request
/// waits on, to open with the answer that finds room
/// (`tcp_v4_syn_recv_sock`).
#[test]
fn a_full_queue_drops_what_would_open_a_request() {
    use crate::snmp::TcpExt;
    use core::sync::atomic::{AtomicBool, Ordering};
    static ROOM: AtomicBool = AtomicBool::new(false);
    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows
        .handshake(r.now, Arc::new(|| ROOM.load(Ordering::SeqCst)));
    r.filter(1, None);
    r.flows.take_counted_ext();
    r.write(5);
    assert!(matches!(r.flows.request(), Request::Waits { .. }));
    let overflowed = vec![(TcpExt::ListenOverflows, 1), (TcpExt::ListenDrops, 1)];
    assert_eq!(r.flows.take_counted_ext()[1], overflowed);
    // Its SYN-ACK goes again, and what answers it finds the queue still full.
    r.until(1_500);
    assert!(matches!(r.flows.request(), Request::Waits { tries: 1, .. }));
    let counted = r.flows.take_counted_ext()[1].clone();
    let count = |item| counted.iter().find(|(at, _)| *at == item).map(|(_, n)| *n);
    let again = count(TcpExt::ListenOverflows);
    assert!(
        again >= Some(1) && again == count(TcpExt::ListenDrops),
        "{counted:?}"
    );
    ROOM.store(true, Ordering::SeqCst);
    r.until(3_500);
    assert_eq!(r.flows.request(), Request::Opened);
    assert_eq!(r.receiver()[4], 5);
}

#[test]
fn data_opens_a_request() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows.handshake(r.now, room());
    r.write(5);
    assert_eq!(r.flows.request(), Request::Opened);
    assert_eq!(r.receiver(), [1, 2, 1, 0, 5]);
}

#[test]
fn a_request_answers_a_reset_past_what_it_expects() {
    const DROP_DATA_AND_BARE: Rule = |s| (s.syn || s.reset).then_some(s.len);
    let reset = |rule: Rule| {
        let mut r = Run::new();
        r.filter(1, Some(DROP_DATA_AND_BARE));
        r.flows.handshake(r.now, room());
        r.write(5);
        assert!(matches!(r.flows.request(), Request::Waits { .. }));
        r.filter(1, Some(rule));
        r.flows.take_counted();
        let heard = r.flows.reset(0, r.now);
        (r, heard)
    };
    let counted = |r: &mut Run| {
        let counted = r.flows.take_counted();
        [0, 1].map(|side| {
            [Tcp::AttemptFails, Tcp::InSegs, Tcp::OutSegs, Tcp::OutRsts]
                .map(|item| counted[side][item as usize])
        })
    };
    // The request acknowledges the reset, as Linux master's does since
    // a28c4fcbf774; the client, closed, answers with one it takes.
    let (mut r, heard) = reset(DROP_DATA_AND_BARE);
    assert!(heard);
    assert_eq!(r.flows.request(), Request::Dropped);
    assert_eq!(counted(&mut r), [[0, 1, 2, 2], [1, 2, 1, 0]]);

    // Where the filter drops that one, the request waits on: its SYN-ACK
    // goes again, and brings another.
    let (mut r, heard) = reset(|s| (s.start > 0).then_some(s.len));
    assert!(!heard);
    assert!(matches!(r.flows.request(), Request::Waits { .. }));
    assert_eq!(counted(&mut r), [[0, 1, 2, 2], [0, 2, 1, 0]]);
    r.filter(1, None);
    r.until(1_500);
    assert_eq!(r.flows.request(), Request::Dropped);
    assert_eq!(counted(&mut r), [[0, 1, 1, 1], [1, 1, 1, 0]]);
}

#[test]
fn a_request_s_reset_passes_the_listener_s_filter() {
    static SEEN: Mutex<Vec<(bool, bool)>> = Mutex::new(Vec::new());
    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows.handshake(r.now, room());
    assert!(matches!(r.flows.request(), Request::Waits { .. }));
    r.filter(
        1,
        Some(|s| {
            SEEN.lock().unwrap().push((s.reset, s.request));
            Some(s.len)
        }),
    );
    assert!(r.flows.reset(0, r.now));
    assert_eq!(r.flows.request(), Request::Dropped);
    assert_eq!(*SEEN.lock().unwrap(), [(true, true)]);
}

#[test]
fn the_handshake_s_last_acknowledgement_comes_to_a_request() {
    static SEEN: Mutex<Vec<(u32, bool)>> = Mutex::new(Vec::new());
    let mut r = Run::new();
    r.filter(
        1,
        Some(|s| {
            SEEN.lock().unwrap().push((s.len, s.request));
            Some(s.len)
        }),
    );
    r.flows.handshake(r.now, room());
    assert_eq!(r.flows.request(), Request::Never);
    r.write(5);
    // The filter runs as the listener's, then as the connection's.
    assert_eq!(*SEEN.lock().unwrap(), [(0, true), (5, false)]);
}

#[test]
fn a_request_takes_no_less_ttl_than_its_listener() {
    let waiting = || {
        let mut r = Run::new();
        r.filter(1, Some(DROP_BARE));
        r.flows.handshake(r.now, room());
        r.filter(1, None);
        r
    };
    let waits = |r: &Run| matches!(r.flows.request(), Request::Waits { .. });
    // Data opens it only once it has enough.
    let mut r = waiting();
    r.flows.set_short([false, true], [false; 2], r.now);
    r.write(5);
    assert!(waits(&r));
    // Nor does what answers its SYN-ACK, sent again.
    r.until(1_500);
    assert!(waits(&r));
    r.flows.set_short([false; 2], [false; 2], r.now);
    r.until(8_000);
    assert_eq!(r.flows.request(), Request::Opened);
    assert_eq!(r.receiver()[4], 5);

    // A reset does not drop it, until the SYN-ACK sent again brings one
    // that goes with the default TTL, as the client has no socket.
    let mut r = waiting();
    r.flows.set_short([false, true], [false; 2], r.now);
    assert!(!r.flows.reset(0, r.now));
    assert!(waits(&r));
    r.until(1_500);
    assert_eq!(r.flows.request(), Request::Dropped);

    // Nor does that, where it has too little too.
    let mut r = waiting();
    r.flows.set_short([false, true], [false, true], r.now);
    assert!(!r.flows.reset(0, r.now));
    r.until(1_500);
    assert!(waits(&r));
}

#[test]
fn a_request_is_dropped_by_a_reset_or_in_time() {
    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows.handshake(r.now, room());
    assert!(r.flows.reset(0, r.now));
    assert_eq!(r.flows.request(), Request::Dropped);

    let mut r = Run::new();
    r.filter(1, Some(DROP_BARE));
    r.flows.handshake(r.now, room());
    // 1 + 2 + 4 + 8 + 16 + 32 seconds.
    r.until(62_900);
    assert!(matches!(r.flows.request(), Request::Waits { tries: 5, .. }));
    r.until(63_100);
    assert_eq!(r.flows.request(), Request::Dropped);
    // What comes then is answered with a reset.
    r.write(5);
    assert_eq!(r.flows.verdict(0), Some(Verdict::Reset));
}

/// Data sent again into a window shrunk to nothing, while something waits
/// to be read, is dropped as the window takes none of it
/// (`TCPZeroWindowDrop`), as Linux master drops it: it ends within the
/// furthest window offered (`rcv_mwnd_seq`), so `tcp_sequence` lets it on
/// to `tcp_data_queue`. 7.0 dropped it there, uncounted, as it ended past
/// the window last offered: not compared with the CI's kernel.
#[test]
fn data_sent_again_into_a_shut_window_counts_as_dropped_there() {
    let mut r = Run::new();
    r.flows.window(1, 1000, r.now);
    r.write(100);
    // Something waits to be read.
    r.flows.room(1, 1_000_000, false);
    r.filter(1, Some(|s| (s.len == 0 || s.start != 100).then_some(s.len)));
    r.write(100);
    r.filter(1, None);
    r.flows.window(1, 100, r.now);
    r.flows.take_counted_ext();
    let (len, _) = r.until(400);
    assert_eq!(len, 0);
    let [_, receiver] = r.flows.take_counted_ext();
    assert!(
        receiver.contains(&(crate::snmp::TcpExt::ZeroWindowDrop, 1)),
        "{receiver:?}"
    );
}
