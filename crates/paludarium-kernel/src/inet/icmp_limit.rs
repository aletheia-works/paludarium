//! How many ICMP errors a network namespace sends: a bucket of credits for
//! the namespace, which `icmp_msgs_per_sec` fills up to `icmp_msgs_burst`,
//! and one of time for each address an error goes to, which lets six go at
//! once and then one each `icmp_ratelimit` (IPv6's `icmp/ratelimit`, a
//! tenth as long at first).
//! Only the types the mask names count: of IPv4, `icmp_ratemask`, which
//! never limits "fragmentation needed"; of IPv6, `icmp/ratemask`, every
//! error type but "packet too big" at first.
//!
//! Time is in milliseconds, as a kernel of 1000 ticks a second counts it.

use core::net::IpAddr;
use std::collections::BTreeMap;

/// A second: the most time one fill of the namespace's credits counts.
const SECOND: u64 = 1000;
/// How long the namespace's credits go unfilled at least before another
/// fill (`HZ / 50`): sooner, nothing is added.
const LEAST_FILL: u64 = SECOND / 50;
/// How many errors' time an address's bucket holds at most.
const BURST: i32 = 6;
/// How long a new address's bucket is taken to have been filling.
const NEW_PEER_AGE: u64 = 60 * SECOND;
/// How many addresses the buckets are kept for before full ones go.
const MOST_PEERS: usize = 4096;

/// ICMP's IPv4 type and code that the mask never limits: destination
/// unreachable, fragmentation needed.
const DEST_UNREACH: u8 = 3;
const FRAG_NEEDED: u8 = 4;
/// The last IPv4 type a mask covers (`NR_ICMP_TYPES`).
const LAST_TYPE4: u8 = 18;
/// ICMPv6's packet too big, which IPv6's first mask leaves out of the
/// error types it names, 0 to 127.
const PACKET_TOO_BIG: u8 = 2;
const LAST_ERROR6: u8 = 127;

/// An ICMP error a namespace is about to send.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Error {
    pub v6: bool,
    pub kind: u8,
    pub code: u8,
    /// The address it goes to, where its route leaves through a device
    /// other than the loopback, which only that address's bucket limits.
    pub peer: Option<IpAddr>,
}

/// Which limit holds an error back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The namespace's.
    All,
    /// The address's.
    Peer,
}

/// An address's bucket: what time it holds, and when it last took any.
#[derive(Clone, Copy, Debug)]
struct Peer {
    tokens: u64,
    last: u64,
}

/// A namespace's settings and buckets.
#[derive(Debug)]
pub(crate) struct Limits {
    /// `icmp_ratelimit`, in milliseconds: what each IPv4 error takes from
    /// its address's bucket; 0 for no limit.
    pub ratelimit4: i32,
    /// IPv6's `icmp/ratelimit`, as IPv4's.
    pub ratelimit6: i32,
    /// `icmp_ratemask`: a bit for each IPv4 type limited.
    pub ratemask4: i32,
    /// IPv6's `icmp/ratemask`: a bit for each ICMPv6 type limited, from
    /// the first word's lowest.
    pub ratemask6: [u64; 4],
    /// `icmp_msgs_per_sec` and `icmp_msgs_burst`, 0 or more.
    pub per_second: i32,
    pub burst: i32,
    /// The namespace's credits, which may fall below 0.
    credit: i64,
    /// When they were last filled; none yet.
    filled: Option<u64>,
    peers4: BTreeMap<IpAddr, Peer>,
    peers6: BTreeMap<IpAddr, Peer>,
}

impl Default for Limits {
    /// A new namespace's: a second each per IPv4 address and a tenth of
    /// one per IPv6 address (`HZ / 10`), the four error types of IPv4 that
    /// are not about the path (destination unreachable, source quench,
    /// time exceeded and parameter problem), and ten thousand a second and
    /// at once, as in Linux master (7.0 had 1000 and 50).
    fn default() -> Self {
        Self {
            ratelimit4: 1000,
            ratelimit6: 100,
            ratemask4: 0x1818,
            ratemask6: {
                let mut mask = [0; 4];
                for kind in 0..=LAST_ERROR6 {
                    if kind != PACKET_TOO_BIG {
                        mask[usize::from(kind / 64)] |= 1 << (kind % 64);
                    }
                }
                mask
            },
            per_second: 10_000,
            burst: 10_000,
            credit: 0,
            filled: None,
            peers4: BTreeMap::new(),
            peers6: BTreeMap::new(),
        }
    }
}

impl Limits {
    /// `error`, which tells of a packet that did not come in through the
    /// loopback, goes at `now`, in milliseconds, or is held back. One of a type
    /// the mask leaves out always goes. Else the namespace must have a
    /// credit left, or a second's share refilled, and then the address's
    /// bucket must hold one error's time; one that goes takes `draw % 3`
    /// credits (none, one or two at random).
    pub(crate) fn send(&mut self, error: Error, now: u64, draw: u32) -> Result<(), Refused> {
        if !self.limited(error) {
            return Ok(());
        }
        if !self.fill(now) {
            return Err(Refused::All);
        }
        if let Some(peer) = error.peer
            && !self.take(error.v6, peer, now)
        {
            return Err(Refused::Peer);
        }
        self.credit -= i64::from(draw % 3);
        Ok(())
    }
    #[cfg(test)]
    fn allow(&mut self, error: Error, now: u64, draw: u32) -> bool {
        self.send(error, now, draw).is_ok()
    }
    /// Whether the mask limits `error`'s type.
    fn limited(&self, error: Error) -> bool {
        if error.v6 {
            return self.ratemask6[usize::from(error.kind / 64)] & (1 << (error.kind % 64)) != 0;
        }
        if error.kind > LAST_TYPE4 || (error.kind == DEST_UNREACH && error.code == FRAG_NEEDED) {
            return false;
        }
        self.ratemask4 & (1 << error.kind) != 0
    }
    /// Whether the namespace may send one more: while it has credits; else
    /// once a fiftieth of a second has gone since the last fill, a share of
    /// `per_second` as large as the time gone (a second at most) is added,
    /// up to `burst`, unless that share is nothing.
    fn fill(&mut self, now: u64) -> bool {
        if self.credit > 0 {
            return true;
        }
        // An error of an earlier time, settled late, counts as one of the
        // last fill's.
        let now = self.filled.map_or(now, |filled| now.max(filled));
        let since = self
            .filled
            .map_or(SECOND, |filled| now.wrapping_sub(filled).min(SECOND));
        if since < LEAST_FILL {
            return false;
        }
        let share = i64::from(self.per_second) * since.cast_signed() / SECOND.cast_signed();
        if share == 0 {
            return false;
        }
        self.filled = Some(now);
        self.credit = (self.credit + share).min(i64::from(self.burst));
        true
    }
    /// Whether `peer`'s bucket of its family holds one error's time, which
    /// it then gives: it gains the time gone since it last took any, up to
    /// six errors' worth.
    fn take(&mut self, v6: bool, peer: IpAddr, now: u64) -> bool {
        let each = if v6 { self.ratelimit6 } else { self.ratelimit4 };
        if each == 0 {
            return true;
        }
        // Counted as an unsigned word takes the `int` settings, a negative
        // one as a vast one.
        let most = i64::from(BURST.wrapping_mul(each)).cast_unsigned();
        let each = i64::from(each).cast_unsigned();
        let peers = if v6 {
            &mut self.peers6
        } else {
            &mut self.peers4
        };
        if peers.len() >= MOST_PEERS && !peers.contains_key(&peer) {
            // Those whose bucket has filled up are as new ones.
            peers.retain(|_, p| p.tokens.saturating_add(now.wrapping_sub(p.last)) < most);
        }
        let p = peers.entry(peer).or_insert(Peer {
            tokens: 0,
            last: now.wrapping_sub(NEW_PEER_AGE),
        });
        let since = now.wrapping_sub(p.last);
        if since != 0 {
            p.last = now;
            p.tokens = p.tokens.wrapping_add(since).min(most);
        }
        if p.tokens < each {
            return false;
        }
        p.tokens -= each;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    fn port_unreachable(v6: bool, peer: Option<IpAddr>) -> Error {
        Error {
            v6,
            kind: if v6 { 1 } else { 3 },
            code: if v6 { 4 } else { 3 },
            peer,
        }
    }
    /// A thousand a second, fifty at once.
    fn fifty() -> Limits {
        Limits {
            per_second: 1000,
            burst: 50,
            ..Limits::default()
        }
    }
    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    #[test]
    fn an_address_takes_six_at_once_then_one_each_ratelimit() {
        for (v6, each) in [(false, 1000), (true, 100)] {
            let mut limits = Limits::default();
            let error = port_unreachable(v6, Some(A));
            let went = (0..10).filter(|_| limits.allow(error, 5000, 1)).count();
            assert_eq!(went, 6);
            assert!(!limits.allow(error, 5000 + each - 1, 1));
            assert!(limits.allow(error, 5000 + each, 1));
            assert!(!limits.allow(error, 5000 + each, 1));
            // Another address has a bucket of its own.
            assert!(limits.allow(port_unreachable(v6, Some(B)), 6000, 1));
            // Time gone fills a bucket up to six errors' worth.
            let went = (0..10).filter(|_| limits.allow(error, 100_000, 1)).count();
            assert_eq!(went, 6);
        }
    }

    #[test]
    fn the_namespace_takes_fifty_credits_then_refills_after_a_fiftieth() {
        let mut limits = fifty();
        let error = port_unreachable(false, None);
        let went = (0..100).filter(|_| limits.allow(error, 5000, 1)).count();
        assert_eq!(went, 50);
        assert!(!limits.allow(error, 5019, 1));
        // 20 ms give 20 credits.
        let went = (0..100).filter(|_| limits.allow(error, 5020, 1)).count();
        assert_eq!(went, 20);
        // Errors that take no credit go on while one is left.
        let mut limits = fifty();
        assert_eq!((0..100).filter(|_| limits.allow(error, 0, 0)).count(), 100);
        // Two each: 25 go.
        let mut limits = fifty();
        assert_eq!((0..100).filter(|_| limits.allow(error, 0, 2)).count(), 25);
    }

    #[test]
    fn a_new_namespace_takes_ten_thousand_at_once_and_a_second() {
        let mut limits = Limits::default();
        let error = port_unreachable(false, None);
        let mut went = |now| (0..20_000).filter(|_| limits.allow(error, now, 1)).count();
        assert_eq!(went(5000), 10_000);
        // 20 ms give 200 credits.
        assert_eq!(went(5020), 200);
    }

    #[test]
    fn an_error_of_an_earlier_time_refills_nothing() {
        let mut limits = fifty();
        let error = port_unreachable(false, None);
        assert_eq!(
            (0..100).filter(|_| limits.allow(error, 5000, 2)).count(),
            25
        );
        // Settled late, at a time before the last fill: no time has gone.
        assert!(!limits.allow(error, 4000, 2));
        assert!(limits.allow(error, 5020, 2));
    }

    #[test]
    fn types_out_of_the_mask_are_never_limited() {
        let mut limits = Limits {
            per_second: 0,
            ..Limits::default()
        };
        let error = port_unreachable(false, Some(A));
        let needed = Error {
            code: FRAG_NEEDED,
            ..error
        };
        assert!((0..100).all(|_| limits.allow(needed, 0, 2)));
        let redirect = Error { kind: 5, ..error };
        assert!((0..100).all(|_| limits.allow(redirect, 0, 2)));
        let too_big = Error {
            v6: true,
            kind: PACKET_TOO_BIG,
            ..error
        };
        assert!((0..100).all(|_| limits.allow(too_big, 0, 2)));
        // IPv6's mask as it is set.
        limits.ratemask6 = [1 << PACKET_TOO_BIG, 0, 0, 0];
        assert!(!limits.allow(too_big, 0, 2));
        let port6 = port_unreachable(true, Some(A));
        assert!((0..100).all(|_| limits.allow(port6, 0, 2)));
        // Nothing a second: no credit ever comes.
        assert!(!limits.allow(error, 0, 2));
    }

    #[test]
    fn a_ratelimit_of_0_leaves_only_the_namespace_s_limit() {
        let mut limits = Limits {
            ratelimit4: 0,
            ..fifty()
        };
        let error = port_unreachable(false, Some(A));
        assert_eq!((0..100).filter(|_| limits.allow(error, 0, 1)).count(), 50);
    }
}
