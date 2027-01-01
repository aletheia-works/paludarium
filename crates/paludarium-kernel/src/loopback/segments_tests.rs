//! The numbers are those a native run on Linux 7.0.14 gave for the same
//! calls (a loopback connection, IPv4).
use super::*;

const PLAIN: Push = Push {
    more: false,
    urgent: false,
    no_delay: false,
    cork: false,
    end_of_record: false,
    ask: Ask {
        scheduled: false,
        sent: false,
        acked: false,
        keyed: false,
    },
};

fn flows() -> Flows {
    Flows::new(65_483, Some(0))
}
/// `side` writes `len` bytes at `now`, as `push` says.
fn write(f: &mut Flows, side: usize, len: u64, push: Push, now: u64) {
    f.sending(side, push);
    f.write(side, len, false, now);
}
fn of(f: &mut Flows, side: usize, ms: u64) -> [u32; 6] {
    let c = f.counts(side, ms * MS);
    [
        c.unacked,
        c.segs_out,
        c.segs_in,
        c.data_segs_in,
        c.data_segs_out,
        c.delivered,
    ]
}
fn small(f: &mut Flows, count: usize) {
    for _ in 0..count {
        write(f, 0, 1, f.pushes[0], 0);
    }
}

#[test]
fn a_handshake_counts_its_own() {
    let mut f = flows();
    assert_eq!(of(&mut f, 0, 60), [0, 2, 1, 0, 0, 1]);
    assert_eq!(of(&mut f, 1, 60), [0, 0, 2, 0, 0, 1]);
    assert_eq!(f.counts(0, 60 * MS).snd_mss, 32_741);
    assert_eq!(f.counts(1, 60 * MS).snd_mss, 32_768);
}

#[test]
fn small_writes_are_acknowledged_at_once_then_wait() {
    // Sixteen quick acknowledgements.
    let mut f = flows();
    small(&mut f, 16);
    assert_eq!(of(&mut f, 0, 0), [0, 18, 17, 0, 16, 17]);
    assert_eq!(of(&mut f, 1, 0), [0, 16, 18, 16, 0, 1]);
    // The seventeenth's waits 40 ms.
    let mut f = flows();
    small(&mut f, 17);
    assert_eq!(of(&mut f, 0, 0), [1, 19, 17, 0, 17, 17]);
    assert_eq!(of(&mut f, 0, 39), [1, 19, 17, 0, 17, 17]);
    assert_eq!(of(&mut f, 0, 120), [0, 19, 18, 0, 17, 18]);
    assert_eq!(f.counts(1, 120 * MS).ato, 80_000);
    // The rest are held, and go in one.
    let mut f = flows();
    small(&mut f, 30);
    assert_eq!(of(&mut f, 0, 0), [1, 19, 17, 0, 17, 17]);
    assert_eq!(f.counts(0, 0).held, 13);
    assert_eq!(of(&mut f, 0, 120), [0, 20, 19, 0, 18, 19]);
    assert_eq!(of(&mut f, 1, 120), [0, 18, 20, 18, 0, 1]);
}

#[test]
fn a_read_acknowledges_what_waits() {
    let mut f = flows();
    small(&mut f, 20);
    f.read(1, 17, 0);
    assert_eq!(of(&mut f, 0, 0), [1, 20, 18, 0, 18, 18]);
    assert_eq!(of(&mut f, 1, 0), [0, 17, 20, 18, 0, 1]);
    assert_eq!(of(&mut f, 0, 120), [0, 20, 19, 0, 18, 19]);
    // Each write read in turn is acknowledged.
    let mut f = flows();
    for _ in 0..30 {
        write(&mut f, 0, 1, PLAIN, 0);
        f.read(1, 1, 0);
    }
    assert_eq!(of(&mut f, 0, 0), [0, 32, 31, 0, 30, 31]);
    // Held bytes a read takes have gone.
    let mut f = flows();
    small(&mut f, 20);
    f.read(1, 20, 0);
    assert_eq!(f.counts(1, 0).received, 20);
    assert_eq!(f.counts(0, 0).held, 0);
}

#[test]
fn no_delay_sends_each_write_until_the_window_is_full() {
    let mut f = flows();
    f.set_no_delay(0, true, 0);
    f.sending(
        0,
        Push {
            no_delay: true,
            ..PLAIN
        },
    );
    small(&mut f, 30);
    assert_eq!(of(&mut f, 0, 0), [10, 28, 17, 0, 26, 17]);
    assert_eq!(f.counts(0, 0).held, 4);
    // A loss probe sends the rest.
    assert_eq!(of(&mut f, 0, 120), [0, 29, 18, 0, 27, 28]);
    // Set with data held, it sends it, and a probe sends that again.
    let mut f = flows();
    small(&mut f, 20);
    f.set_no_delay(0, true, 0);
    assert_eq!(of(&mut f, 0, 0), [2, 20, 17, 0, 18, 17]);
    assert_eq!(of(&mut f, 0, 120), [0, 21, 18, 0, 19, 20]);
    assert_eq!(of(&mut f, 1, 120), [0, 17, 21, 19, 0, 1]);
    assert_eq!(f.counts(0, 120 * MS).retransmitted, 1);
}

#[test]
fn more_waits_for_the_rest_or_its_timer() {
    let more = Push {
        more: true,
        ..PLAIN
    };
    let mut f = flows();
    for _ in 0..3 {
        write(&mut f, 0, 100, more, 0);
    }
    assert_eq!(of(&mut f, 0, 0), [0, 2, 1, 0, 0, 1]);
    assert_eq!(f.counts(0, 0).held, 300);
    write(&mut f, 0, 100, PLAIN, 0);
    assert_eq!(of(&mut f, 0, 0), [0, 3, 2, 0, 1, 2]);
    let mut f = flows();
    write(&mut f, 0, 100, more, 0);
    assert_eq!(of(&mut f, 0, 100), [0, 2, 1, 0, 0, 1]);
    assert_eq!(of(&mut f, 0, 300), [0, 3, 2, 0, 1, 2]);
}

#[test]
fn a_write_past_the_mss_is_cut() {
    for (len, sent, settled) in [
        (32_741, [0, 3, 2, 0, 1, 2], [0, 3, 2, 0, 1, 2]),
        (32_767, [1, 4, 2, 0, 2, 2], [0, 4, 3, 0, 2, 3]),
        (60_000, [1, 4, 2, 0, 2, 2], [0, 4, 3, 0, 2, 3]),
        // The third segment is the one a probe sends again.
        (65_483, [2, 5, 2, 0, 3, 2], [0, 6, 3, 0, 4, 5]),
    ] {
        let mut f = flows();
        write(&mut f, 0, len, PLAIN, 0);
        assert_eq!(of(&mut f, 0, 0), sent, "{len}");
        assert_eq!(of(&mut f, 0, 120), settled, "{len}");
    }
}

/// What has come to `side` since it was last asked, and when.
fn came(f: &mut Flows, side: usize) -> Vec<(u64, u64)> {
    core::iter::from_fn(|| f.arrival(side)).collect()
}

#[test]
fn data_held_comes_when_its_acknowledgement_does() {
    let mut f = flows();
    small(&mut f, 17);
    assert_eq!(f.wake(), None);
    assert_eq!(came(&mut f, 1), [(17, 0)]);
    small(&mut f, 3);
    // The delayed acknowledgement of the seventeenth lets the rest go.
    assert_eq!(f.wake(), Some(40 * MS));
    assert_eq!(came(&mut f, 1), []);
    f.advance(39 * MS);
    assert_eq!(f.arrived(), [false; 2]);
    // Found late, it came when it was due.
    f.advance(90 * MS);
    assert_eq!(came(&mut f, 1), [(3, 40 * MS)]);
    assert_eq!(f.wake(), None);
    assert_eq!((f.moved(1), f.written(0)), (20, 20));
    // A read acknowledges, which lets it go now.
    let mut f = flows();
    small(&mut f, 20);
    assert_eq!(came(&mut f, 1), [(17, 0)]);
    f.read(1, 17, 5 * MS);
    assert_eq!(came(&mut f, 1), [(3, 5 * MS)]);
    // `MSG_MORE` waits for its timer.
    let mut f = flows();
    let more = Push {
        more: true,
        ..PLAIN
    };
    write(&mut f, 0, 100, more, 0);
    assert_eq!(f.wake(), Some(RTO));
    f.advance(RTO);
    assert_eq!(came(&mut f, 1), [(100, RTO)]);
    // An end takes what waits along.
    let mut f = flows();
    small(&mut f, 20);
    f.end(0, 7 * MS);
    assert_eq!(came(&mut f, 1), [(17, 0), (3, 7 * MS)]);
    assert_eq!(f.ended(1), Some(7 * MS));
    assert_eq!(f.ended(1), None);
    // A write that fills its buffer is all sent.
    let mut f = flows();
    small(&mut f, 20);
    f.write(0, 1, true, 0);
    assert_eq!(came(&mut f, 1), [(21, 0)]);
}

#[test]
fn a_cork_holds_parts_until_it_goes() {
    let corked = Push {
        cork: true,
        ..PLAIN
    };
    let mut f = flows();
    f.set_cork(0, true, 0);
    write(&mut f, 0, 100, corked, 0);
    write(&mut f, 0, 100, corked, 0);
    assert_eq!(came(&mut f, 1), []);
    assert_eq!(f.wake(), Some(RTO));
    f.set_cork(0, false, MS);
    assert_eq!(came(&mut f, 1), [(200, MS)]);
    // It waits for no longer than `MSG_MORE`'s timer, again each time.
    f.set_cork(0, true, MS);
    write(&mut f, 0, 100, corked, MS);
    f.read(1, 200, MS);
    assert_eq!(came(&mut f, 1), []);
    f.advance(10 * RTO);
    let arrived = came(&mut f, 1);
    assert_eq!(arrived.iter().map(|&(len, _)| len).sum::<u64>(), 100);
    // `TCP_NODELAY` lets go once what it holds, and no more.
    write(&mut f, 0, 10, corked, 20 * RTO);
    assert_eq!(came(&mut f, 1), []);
    f.set_no_delay(0, true, 20 * RTO);
    assert_eq!(came(&mut f, 1), [(10, 20 * RTO)]);
    let both = Push {
        no_delay: true,
        ..corked
    };
    write(&mut f, 0, 20, both, 20 * RTO);
    assert_eq!(came(&mut f, 1), []);
    f.set_cork(0, false, 20 * RTO);
    assert_eq!(came(&mut f, 1), [(20, 20 * RTO)]);
    // Nagle's algorithm still holds what a cork let go.
    let mut f = flows();
    small(&mut f, 20);
    assert_eq!(came(&mut f, 1), [(17, 0)]);
    f.set_cork(0, true, 0);
    f.set_cork(0, false, 0);
    assert_eq!(came(&mut f, 1), []);
}

#[test]
fn a_full_window_holds_data_until_a_read() {
    let mut f = flows();
    f.window(1, 1000, 0);
    write(&mut f, 0, 1000, PLAIN, 0);
    write(&mut f, 0, 500, PLAIN, 0);
    assert_eq!(came(&mut f, 1), [(1000, 0)]);
    // No timer sends it; the probe timer only asks for the window.
    assert_eq!(f.counts(0, 500 * MS).held, 500);
    assert!(matches!(
        f.counts(0, 500 * MS).timer,
        Some((SenderTimer::Probe, _))
    ));
    f.read(1, 600, 500 * MS);
    f.window(1, 1600, 500 * MS);
    assert_eq!(came(&mut f, 1), [(500, 500 * MS)]);
    // Neither does an end pass it.
    let mut f = flows();
    f.window(1, 10, 0);
    write(&mut f, 0, 10, PLAIN, 0);
    write(&mut f, 0, 10, PLAIN, 0);
    f.end(0, 0);
    assert_eq!(came(&mut f, 1), [(10, 0)]);
    assert_eq!(f.ended(1), None);
    assert_eq!(f.counts(0, 0).queued, 11);
    f.window(1, 20, 0);
    assert_eq!(came(&mut f, 1), [(10, 0)]);
    assert_eq!(f.ended(1), Some(0));
}

/// What is left of the window takes less than the next segment: the
/// segment waits, though the window is open, and only the probe timer
/// sends the part that fits (`tcp_snd_wnd_test`, `tcp_write_wakeup`).
#[test]
fn a_segment_the_window_does_not_take_whole_waits_for_the_probe() {
    let mut f = flows();
    f.window(1, 100_000, 0);
    write(&mut f, 0, 90_000, PLAIN, 0);
    let first: u64 = came(&mut f, 1).iter().map(|c| c.0).sum();
    assert_eq!(first, 90_000);
    write(&mut f, 0, 20_000, PLAIN, 0);
    assert_eq!(came(&mut f, 1), []);
    // Once what is in flight is acknowledged, only the probe timer runs.
    let Some((SenderTimer::Probe, at)) = f.counts(0, 50 * MS).timer else {
        panic!("no probe timer: {:?}", f.counts(0, 50 * MS).timer);
    };
    f.counts(0, at - 1);
    assert_eq!(came(&mut f, 1), []);
    f.counts(0, at);
    assert_eq!(came(&mut f, 1), [(10_000, at)]);
}

/// A small window cuts segments to half of the largest the peer has
/// offered (`tcp_bound_to_half_wnd`), so that they fit it whole.
#[test]
fn a_small_window_cuts_segments_to_half_of_it() {
    let mut f = flows();
    f.window(1, 4096, 0);
    assert_eq!(f.counts(0, 0).snd_mss, 2048);
    write(&mut f, 0, 6000, PLAIN, 0);
    assert_eq!(came(&mut f, 1).iter().map(|c| c.0).sum::<u64>(), 4096);
    // A larger window later lets segments grow again, to the bound.
    f.read(1, 4096, MS);
    f.window(1, 200_000, MS);
    write(&mut f, 0, 1, PLAIN, MS);
    assert_eq!(f.counts(0, 2 * MS).snd_mss, 32_768);
}

/// The window shut, `side` 0's first probe timer: its time, and its
/// counts of segments and data segments and the peer's of segments.
fn shut(f: &mut Flows) -> (u64, [u32; 3]) {
    f.window(1, 1000, 0);
    write(f, 0, 1000, PLAIN, 0);
    write(f, 0, 500, PLAIN, 0);
    assert_eq!(came(f, 1), [(1000, 0)]);
    let c = f.counts(0, 0);
    let Some((SenderTimer::Probe, at)) = c.timer else {
        panic!("no probe timer: {:?}", c.timer);
    };
    (at, [c.segs_out, c.data_segs_out, f.counts(1, 0).segs_out])
}
fn probe_counts(f: &mut Flows, now: u64) -> [u32; 5] {
    let c = f.counts(0, now);
    [
        c.segs_out,
        c.data_segs_out,
        u32::from(c.probes),
        u32::from(c.backoff),
        f.counts(1, now).segs_out,
    ]
}

/// A shut window is probed (`tcp_send_probe0`): a segment of no data,
/// which the peer answers at once (`tcp_send_dupack`) but no more than
/// once in 500 ms (`tcp_oow_rate_limited`). An answer sets the probes to
/// 0 (`tcp_ack`) and keeps the back-off (`tcp_ack_probe`).
#[test]
fn a_shut_window_is_probed() {
    let mut f = flows();
    let (first, [segs, data, peer]) = shut(&mut f);
    f.take_counted_ext();
    assert_eq!(
        probe_counts(&mut f, first),
        [segs + 1, data, 0, 1, peer + 1]
    );
    // Its network counts it (`TCPWinProbe`).
    assert_eq!(
        f.take_counted_ext(),
        [vec![(crate::snmp::TcpExt::WinProbe, 1)], vec![]]
    );
    // The next waits twice as long, and comes too soon to be answered.
    let second = first + 2 * first;
    assert_eq!(
        probe_counts(&mut f, second - 1),
        [segs + 1, data, 0, 1, peer + 1]
    );
    assert_eq!(
        probe_counts(&mut f, second),
        [segs + 2, data, 1, 2, peer + 1]
    );
    let third = second + 4 * first;
    assert_eq!(
        probe_counts(&mut f, third),
        [segs + 3, data, 0, 3, peer + 2]
    );
    // A read opens the window: the data goes, and the back-off is over.
    f.read(1, 1000, third + MS);
    f.window(1, 2000, third + MS);
    assert_eq!(came(&mut f, 1), [(500, third + MS)]);
    let c = f.counts(0, third + MS);
    assert_eq!((c.probes, c.backoff), (0, 0));
    assert!(!matches!(c.timer, Some((SenderTimer::Probe, _))));
}

/// While urgent data waits to be acknowledged, a probe numbered the first
/// byte not acknowledged goes first (`tcp_write_wakeup`), which the peer
/// takes as it comes and does not answer; both count as probes.
#[test]
fn a_shut_window_with_urgent_data_is_probed_twice() {
    let mut f = flows();
    let (first, [segs, data, peer]) = shut(&mut f);
    let urgent = Push {
        urgent: true,
        ..PLAIN
    };
    write(&mut f, 0, 1, urgent, 0);
    f.take_counted_ext();
    assert_eq!(
        probe_counts(&mut f, first),
        [segs + 2, data, 0, 1, peer + 1]
    );
    assert_eq!(
        f.take_counted_ext(),
        [vec![(crate::snmp::TcpExt::WinProbe, 2)], vec![]]
    );
}

/// With `TCP_USER_TIMEOUT`, a shut window ends the connection that long
/// after the first probe, answered or not: the answers do not set back
/// when the probes began (`tcp_probe_timer`).
#[test]
fn a_shut_window_ends_at_the_user_timeout() {
    let mut f = flows();
    f.set_user_timeout(0, 2200, 0);
    let (first, _) = shut(&mut f);
    f.advance(first + 2200 * MS - 1);
    assert_eq!(f.verdict(0), None);
    f.advance(first + 2200 * MS);
    assert_eq!(f.verdict(0), Some(Verdict::TimedOut(None)));
}

/// Without it, a peer that answers keeps the connection: each answer sets
/// the probes back to 0, so `tcp_retries2` is never reached, though more
/// than 15 probes go.
#[test]
fn a_shut_window_whose_peer_answers_lasts() {
    let mut f = flows();
    let (_, [segs, ..]) = shut(&mut f);
    let later = 3600 * 1000 * MS;
    let c = f.counts(0, later);
    assert_eq!(f.verdict(0), None);
    assert!(c.segs_out > segs + 15, "{}", c.segs_out - segs);
    assert!(c.probes <= 1, "{}", c.probes);
}

/// A peer that no longer answers, as its path has gone: the probes count
/// up, and the connection ends after 15 (`tcp_retries2`) with `ETIMEDOUT`.
#[test]
fn a_shut_window_whose_peer_is_gone_ends_after_15_probes() {
    let mut f = flows();
    let (first, _) = shut(&mut f);
    f.set_paths([Path::NoCarrier, Path::Open], first - 1);
    assert_eq!(probe_counts(&mut f, first + 2 * first)[2], 2);
    f.advance(3600 * 1000 * MS);
    assert_eq!(f.verdict(0), Some(Verdict::TimedOut(None)));
}

/// An answer that comes once `TCP_USER_TIMEOUT` has passed, before the
/// timer has run, sets it to `TCP_TIMEOUT_MIN`, 2 ms, as Linux master does
/// (2b9f6f7065). 7.0, whose time left was unsigned, waited the whole probe
/// time then, about 1.6 s here.
#[test]
fn an_answer_after_the_user_timeout_leaves_2_ms() {
    let mut f = flows();
    f.set_user_timeout(0, 2200, 0);
    let (first, _) = shut(&mut f);
    // The peer's data, which acknowledges nothing new, re-arms the probe
    // timer (`tcp_ack_probe`): 1 ms before the timeout, at it, and 1 ms
    // past it, each before the timer runs.
    for after in [2199, 2200, 2201] {
        write(&mut f, 1, 1, PLAIN, first + after * MS);
        assert_eq!(f.verdict(0), None, "{after}");
    }
    f.advance(first + 2202 * MS);
    assert_eq!(f.verdict(0), None);
    f.advance(first + 2203 * MS);
    assert_eq!(f.verdict(0), Some(Verdict::TimedOut(None)));
}

/// A route lookup that finds no route, and a rejecting route's
/// (`EHOSTUNREACH`).
const UNROUTED: Path = Path::Unrouted(101);
const REJECTED: Path = Path::Unrouted(113);
fn over(v6: bool) -> Flows {
    let mut f = flows();
    if v6 {
        f.over_ipv6();
    }
    f
}

/// A segment that finds no route as it is sent counts in its network's
/// `OutNoRoutes`, each time it is tried: over IPv4 whatever the error
/// (`ip_queue_xmit`), over IPv6 where no route is found
/// (`ip6_dst_lookup_tail`).
#[test]
fn a_send_with_no_route_counts_each_try() {
    for (v6, path, counted) in [
        (false, UNROUTED, 1),
        (false, REJECTED, 1),
        (true, UNROUTED, 1),
        (true, REJECTED, 0),
    ] {
        let mut f = over(v6);
        f.set_paths([path, Path::Open], 0);
        write(&mut f, 0, 100, PLAIN, 0);
        assert_eq!(f.take_no_routes(), [counted, 0], "{v6} {path:?}");
        // The probe timer tries it again.
        let Some((SenderTimer::Probe, at)) = f.counts(0, 0).timer else {
            panic!("no probe timer");
        };
        f.advance(at);
        assert_eq!(f.take_no_routes(), [counted, 0], "{v6} {path:?} again");
    }
}

/// A window probe that finds no route counts as it is sent.
#[test]
fn a_window_probe_with_no_route_counts() {
    let mut f = flows();
    let (first, _) = shut(&mut f);
    f.set_paths([UNROUTED, Path::Open], first - 1);
    f.take_no_routes();
    f.advance(first);
    assert_eq!(f.take_no_routes(), [1, 0]);
}

/// An acknowledgement that finds no route counts as it is sent.
#[test]
fn an_acknowledgement_with_no_route_counts() {
    let mut f = flows();
    f.set_paths([Path::Open, UNROUTED], 0);
    write(&mut f, 0, 100, PLAIN, 0);
    f.advance(MS);
    assert_eq!(f.take_no_routes(), [0, 1]);
}

/// A retransmission that finds no route is not sent. Over IPv4 it counts
/// nothing, as its lookup counts none (`inet_sk_rebuild_header`); over
/// IPv6 it counts where no route is found (`inet6_sk_rebuild_header`).
#[test]
fn a_retransmission_with_no_route_counts_over_ipv6() {
    for (v6, path, counted) in [
        (false, UNROUTED, 0),
        (true, UNROUTED, 1),
        (true, REJECTED, 0),
    ] {
        let mut f = over(v6);
        // The data is lost, then the route goes.
        f.set_paths([Path::NoCarrier, Path::Open], 0);
        write(&mut f, 0, 100, PLAIN, 0);
        f.set_paths([path, Path::Open], 1);
        f.take_no_routes();
        let Some((SenderTimer::Resend, at)) = f.counts(0, 1).timer else {
            panic!("no retransmission timer");
        };
        f.advance(at);
        assert_eq!(f.take_no_routes(), [counted, 0], "{v6} {path:?}");
    }
}

/// Each retransmission timeout counts in `TCPTimeouts`, the one that
/// ends the connection too (`tcp_retransmit_timer`); the loss probe that
/// goes first does not (`tcp_send_loss_probe`). Each but the last sends
/// the data again, as the loss probe does.
#[test]
fn each_retransmission_timeout_counts() {
    let mut f = flows();
    f.set_user_timeout(0, 1000, 0);
    f.set_paths([Path::NoCarrier, Path::Open], 0);
    write(&mut f, 0, 100, PLAIN, 0);
    f.take_counted_ext();
    f.take_counted();
    let (mut timeouts, mut resent) = (0, 0);
    while f.verdict(0).is_none() {
        let Some((_, at)) = f.counts(0, f.now).timer else {
            panic!("no timer");
        };
        f.advance(at);
        for (item, count) in f.take_counted_ext().concat() {
            assert_eq!(item, TcpExt::Timeouts);
            timeouts += count;
        }
        resent += f.take_counted()[0][Tcp::RetransSegs as usize];
    }
    assert!(timeouts > 1);
    assert_eq!(timeouts, resent);
}

/// A SYN-ACK that comes to a connected side counts in `TCPSYNChallenge`,
/// and its answer in `TCPChallengeACK`; one less than 500 ms after the
/// last answer, to it or to a segment out of the window, which share
/// their limit (`last_oow_ack_time`), is not answered and counts in
/// `TCPACKSkippedChallenge`.
#[test]
fn a_syn_is_challenged_once_in_500_ms() {
    let mut f = flows();
    f.take_counted_ext();
    f.challenge(0);
    f.challenge(0);
    assert_eq!(
        f.take_counted_ext(),
        [
            vec![
                (TcpExt::SynChallenge, 2),
                (TcpExt::ChallengeAck, 1),
                (TcpExt::AckSkippedChallenge, 1)
            ],
            vec![]
        ]
    );
    f.advance(f.now + CHALLENGE);
    f.challenge(0);
    assert_eq!(
        f.take_counted_ext(),
        [
            vec![(TcpExt::SynChallenge, 1), (TcpExt::ChallengeAck, 1)],
            vec![]
        ]
    );
}

/// A window probe's answer holds back the answer to a SYN-ACK that comes
/// at once: they share one limit (`last_oow_ack_time`).
#[test]
fn a_probe_s_answer_holds_back_a_challenge() {
    let mut f = flows();
    let (first, _) = shut(&mut f);
    f.advance(first);
    f.take_counted_ext();
    f.challenge(1);
    assert_eq!(
        f.take_counted_ext(),
        [
            vec![],
            vec![(TcpExt::SynChallenge, 1), (TcpExt::AckSkippedChallenge, 1)]
        ]
    );
}

/// A window probe that comes less than 500 ms after the last answer to
/// one is not answered, and counts in `TCPACKSkippedSeq`
/// (`tcp_oow_rate_limited`).
#[test]
fn a_probe_too_soon_to_answer_counts_skipped() {
    let mut f = flows();
    let (first, _) = shut(&mut f);
    f.advance(first);
    f.take_counted_ext();
    let second = first + 2 * first;
    f.advance(second);
    assert_eq!(
        f.take_counted_ext(),
        [
            vec![(TcpExt::WinProbe, 1)],
            vec![(TcpExt::AckSkippedSeq, 1)]
        ]
    );
}

/// A segment that finds no route as it is first sent leaves the lookup's
/// error as the soft error over IPv6 (`inet6_csk_xmit`), which the
/// connection ends with at its timeout; over IPv4 it leaves none
/// (`ip_queue_xmit`), and the connection times out with `ETIMEDOUT`.
#[test]
fn a_send_with_no_route_leaves_its_error_over_ipv6() {
    for (v6, path, soft) in [
        (false, UNROUTED, None),
        (false, REJECTED, None),
        (true, UNROUTED, Some(101)),
        (true, REJECTED, Some(113)),
    ] {
        let mut f = over(v6);
        f.set_user_timeout(0, 2200, 0);
        f.set_paths([path, Path::Open], 0);
        write(&mut f, 0, 100, PLAIN, 0);
        f.advance(3000 * MS);
        assert_eq!(f.verdict(0), Some(Verdict::TimedOut(soft)), "{v6} {path:?}");
    }
}

/// `SO_ERROR` takes the soft error a failed send left, once; the probes
/// that try again leave it again, which the connection ends with.
#[test]
fn a_soft_error_is_taken_once() {
    let mut f = over(true);
    f.set_user_timeout(0, 2200, 0);
    f.set_paths([UNROUTED, Path::Open], 0);
    write(&mut f, 0, 100, PLAIN, 0);
    assert_eq!(f.take_soft(0), Some(101));
    assert_eq!(f.take_soft(0), None);
    f.advance(3000 * MS);
    assert_eq!(f.verdict(0), Some(Verdict::TimedOut(Some(101))));
}

#[test]
fn a_delayed_acknowledgement_s_time_grows_to_200_ms() {
    let mut f = flows();
    small(&mut f, 16);
    let times: Vec<u32> = (0..5)
        .map(|i| {
            let now = 1 + 50 * i;
            write(&mut f, 0, 1, PLAIN, now * MS);
            f.counts(1, (now + 49) * MS).ato
        })
        .collect();
    // Doubled each time, less the half that data within it takes away.
    assert!(times.windows(2).all(|two| two[0] <= two[1]), "{times:?}");
    assert_eq!(times.last(), Some(&200_000), "{times:?}");
    // Nor do segments far apart take it past that.
    write(&mut f, 0, 1, PLAIN, (201 + 190) * MS);
    assert_eq!(f.counts(1, (201 + 190) * MS).ato, 200_000);
}

#[test]
fn each_side_tells_of_its_timers() {
    let timers = |f: &mut Flows, side: usize, ms: u64| {
        let c = f.counts(side, ms * MS);
        (c.timer, c.ack_timer)
    };
    let mut f = flows();
    small(&mut f, 16);
    assert_eq!(timers(&mut f, 0, 0), (None, None));
    assert_eq!(timers(&mut f, 1, 0), (None, None));
    // The seventeenth's acknowledgement waits, and with it its sender.
    small(&mut f, 1);
    let (sender, own) = timers(&mut f, 0, 0);
    assert!(matches!(sender, Some((SenderTimer::Resend, at)) if at > 40 * MS));
    assert_eq!(own, None);
    assert_eq!(timers(&mut f, 1, 39), (None, Some(40 * MS)));
    // It comes, and both end.
    assert_eq!(timers(&mut f, 0, 40), (None, None));
    assert_eq!(timers(&mut f, 1, 40), (None, None));
    // What `MSG_MORE` holds back waits for a probe.
    let more = Push {
        more: true,
        ..PLAIN
    };
    write(&mut f, 0, 9, more, 50 * MS);
    let (sender, _) = timers(&mut f, 0, 50);
    assert!(matches!(sender, Some((SenderTimer::Probe, at)) if at > 50 * MS));
}

#[test]
fn without_a_clock_nothing_waits() {
    let mut f = Flows::new(65_483, None);
    small(&mut f, 100);
    write(
        &mut f,
        0,
        9,
        Push {
            more: true,
            ..PLAIN
        },
        0,
    );
    assert_eq!(came(&mut f, 1), [(109, 0)]);
    assert_eq!(f.wake(), None);
}

#[test]
fn replies_carry_acknowledgements() {
    let mut f = flows();
    for _ in 0..5 {
        write(&mut f, 0, 10, PLAIN, 0);
        f.read(1, 10, 0);
        write(&mut f, 1, 20, PLAIN, 0);
        f.read(0, 20, 0);
    }
    assert_eq!(of(&mut f, 0, 0), [0, 8, 7, 5, 5, 6]);
    assert_eq!(of(&mut f, 1, 0), [1, 6, 8, 5, 5, 5]);
    assert_eq!(of(&mut f, 0, 120), [0, 9, 7, 5, 5, 6]);
    assert_eq!(of(&mut f, 1, 120), [0, 6, 9, 5, 5, 6]);
    // An interactive side delays its acknowledgements.
    let mut f = flows();
    write(&mut f, 0, 1, PLAIN, 0);
    f.read(1, 1, 0);
    write(&mut f, 1, 1, PLAIN, 0);
    f.read(0, 1, 0);
    assert_eq!(of(&mut f, 0, 0), [0, 4, 3, 1, 1, 2]);
    small(&mut f, 5);
    assert_eq!(of(&mut f, 0, 0), [1, 5, 3, 1, 2, 2]);
    assert_eq!(of(&mut f, 0, 120), [0, 6, 5, 1, 3, 4]);
    assert_eq!(of(&mut f, 1, 120), [0, 4, 6, 3, 1, 2]);
}

#[test]
fn ends_are_segments() {
    let mut f = flows();
    write(&mut f, 0, 10, PLAIN, 0);
    f.end(0, 0);
    assert!(f.counts(0, 0).end_waits);
    assert_eq!(of(&mut f, 0, 60), [0, 4, 3, 0, 1, 3]);
    assert_eq!(of(&mut f, 1, 60), [0, 2, 4, 1, 0, 1]);
    f.read(1, 10, 60 * MS);
    write(&mut f, 1, 5, PLAIN, 60 * MS);
    assert_eq!(of(&mut f, 0, 120), [0, 5, 4, 1, 1, 3]);
    assert_eq!(of(&mut f, 1, 120), [0, 3, 5, 1, 1, 2]);
    f.end(1, 120 * MS);
    assert_eq!(of(&mut f, 0, 180), [0, 6, 5, 1, 1, 3]);
    assert_eq!(of(&mut f, 1, 180), [0, 4, 6, 1, 1, 3]);
    // Held data takes the end along, and a probe sends both again.
    let mut f = flows();
    small(&mut f, 20);
    f.end(0, 0);
    assert_eq!(of(&mut f, 0, 0), [2, 20, 17, 0, 18, 17]);
    assert_eq!(of(&mut f, 0, 120), [0, 21, 18, 0, 19, 20]);
    // Alone, its acknowledgement waits.
    let mut f = flows();
    f.end(0, 0);
    assert_eq!(of(&mut f, 0, 0), [1, 3, 1, 0, 0, 1]);
    assert_eq!(of(&mut f, 0, 60), [0, 3, 2, 0, 0, 2]);
    f.end(1, 60 * MS);
    assert_eq!(of(&mut f, 0, 60), [0, 4, 3, 0, 0, 2]);
    assert_eq!(of(&mut f, 1, 60), [0, 2, 4, 0, 0, 2]);
}

#[test]
fn quick_acknowledgements_turn_off_and_come_back() {
    let mut f = flows();
    f.set_quick(1, 0, 0);
    small(&mut f, 5);
    assert_eq!(of(&mut f, 0, 0), [1, 3, 1, 0, 1, 1]);
    assert_eq!(of(&mut f, 0, 120), [0, 4, 3, 0, 2, 3]);
    assert_eq!(f.counts(1, 120 * MS).ato, 40_000);
    f.set_quick(1, 1, 120 * MS);
    assert_eq!(of(&mut f, 1, 120), [0, 2, 4, 2, 0, 1]);
    // After a long gap they begin again.
    let mut f = flows();
    small(&mut f, 17);
    for _ in 0..5 {
        write(&mut f, 0, 1, PLAIN, 300 * MS);
    }
    assert_eq!(of(&mut f, 0, 300), [0, 24, 23, 0, 22, 23]);
}

#[test]
fn both_ways_unread() {
    let mut f = flows();
    for _ in 0..5 {
        write(&mut f, 0, 1, PLAIN, 0);
        write(&mut f, 1, 1, PLAIN, 0);
    }
    assert_eq!(of(&mut f, 0, 0), [0, 8, 7, 5, 5, 6]);
    assert_eq!(of(&mut f, 1, 0), [1, 6, 8, 5, 5, 5]);
    assert_eq!(of(&mut f, 1, 120), [0, 6, 9, 5, 5, 6]);
}

#[test]
fn urgent_data_does_not_wait() {
    let mut f = flows();
    small(&mut f, 18);
    let urgent = Push {
        urgent: true,
        ..PLAIN
    };
    write(&mut f, 0, 3, urgent, 0);
    assert_eq!(f.counts(0, 0).held, 0);
    assert_eq!(f.counts(0, 0).data_segs_out, 18);
}

#[test]
fn urgent_data_goes_a_segment_at_a_time() {
    let sent = |urgent: bool| {
        let mut f = Flows::new(1448, Some(0));
        f.take_sent();
        write(&mut f, 0, 5 * 1448, Push { urgent, ..PLAIN }, 0);
        f.take_sent()[0]
            .iter()
            .map(|&(len, _)| len)
            .collect::<Vec<_>>()
    };
    assert_eq!(sent(false), [HEADER + 5 * 1448]);
    assert_eq!(sent(true), [HEADER + 1448; 5]);
}

#[test]
fn a_reset_is_heard() {
    let mut f = flows();
    f.reset(1, 0);
    assert_eq!(of(&mut f, 0, 0), [0, 2, 2, 0, 0, 1]);
    assert_eq!(f.counts(1, 0).segs_out, 1);
}

#[test]
fn a_veth_s_mss_is_its_mtu_s() {
    let mut f = Flows::new(1448, Some(0));
    write(&mut f, 0, 4000, PLAIN, 0);
    let c = f.counts(0, 120 * MS);
    assert_eq!((c.data_segs_out, c.snd_mss, c.held), (3, 1448, 0));
}

/// A side keeps the route it connected by when a lookup would now find
/// another, until its next packet looks again (`__sk_dst_check`); a
/// dropped route is none until then (`sk_dst_reset`).
#[test]
fn a_side_keeps_its_route_until_its_next_packet() {
    let hop = |device, hoplimit| {
        Some(Hop {
            device,
            hoplimit,
            mtu: 0,
        })
    };
    let mut f = flows();
    f.look_route(0, hop(1000, 0), true);
    f.look_route(1, hop(1001, 0), true);
    f.look_route(0, hop(1000, 9), false);
    assert_eq!(f.kept_route(0), hop(1000, 0));
    write(&mut f, 0, 10, PLAIN, 0);
    assert_eq!(f.kept_route(0), hop(1000, 9));
    f.drop_route(0);
    assert_eq!(f.kept_route(0), None);
    write(&mut f, 0, 10, PLAIN, 0);
    assert_eq!(f.kept_route(0), hop(1000, 9));
    // A lookup that fails leaves none kept.
    f.look_route(0, None, false);
    write(&mut f, 0, 10, PLAIN, 0);
    assert_eq!(f.kept_route(0), None);
}

/// A write takes what fills its last buffer, then a new buffer only while
/// what is not sent, past what the window lets go, is below the low-water
/// mark (`sk_stream_memory_free`, `TCP_NOTSENT_LOWAT`).
#[test]
fn a_write_stops_at_the_low_water_mark() {
    let mut f = flows();
    f.window(1, 1000, 0);
    write(&mut f, 0, 5000, PLAIN, 0);
    let unsent = f.unsent(0);
    assert!(unsent > 0, "{unsent}");
    let (goal, tail) = f.send_room(0);
    let goal = u64::from(goal);
    let open = if tail > 0 { goal - tail } else { 0 };
    // At the mark, only the last buffer's room.
    assert_eq!(f.below_lowat(0, 100_000, unsent), open);
    // One byte below it, a buffer more.
    assert_eq!(f.below_lowat(0, 100_000, unsent + open + 1), open + goal);
    // With no mark, all of it.
    assert_eq!(f.below_lowat(0, 100_000, u64::from(u32::MAX)), 100_000);
    // A window that takes it all lets every buffer go.
    let mut f = flows();
    f.window(1, 10_000_000, 0);
    assert_eq!(f.unsent(0), 0);
    assert_eq!(f.below_lowat(0, 100_000, 1), 100_000);
}
