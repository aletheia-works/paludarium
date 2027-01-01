//! The TCP connections whose segments cross a veth pair, and what becomes
//! of them as the namespaces change after the connection opened: an end
//! that goes down or goes, an address or route that goes. Linux looks a
//! segment's route up again once its kept one is no longer valid, which
//! any change of the routes, addresses or devices makes it
//! (`ipv4_dst_check`'s `rt_genid`, `ip6_dst_check`'s serial numbers);
//! here each change looks again at once, from netlink's notices of it
//! ([`recheck`]), and tells the connection ([`Link::set_paths`]).

use super::{Dest, Network, plain};
use crate::loopback::{Hop, Link, Path};
use core::net::{IpAddr, SocketAddr};
use paludarium_types::Errno;
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// One side of a crossing connection: its namespace, its address and the
/// peer's, the device its socket is bound to (0 for none), the veth end its
/// segments go out through, and its flow hash (`sk_txhash`, 0 where it
/// has none here).
#[derive(Clone)]
pub(super) struct End {
    pub(super) network: Weak<Network>,
    pub(super) own: SocketAddr,
    pub(super) peer: SocketAddr,
    pub(super) bound: u32,
    pub(super) out: i32,
    pub(super) hash: u32,
    /// The narrowest scope of the IPv4 routes its lookups take, as its
    /// socket's `SO_DONTROUTE` was when it connected
    /// ([`crate::multipath::Flow::scope`]).
    pub(super) scope: u8,
}

struct Crossing {
    link: Weak<Link>,
    ends: [End; 2],
    /// What each side's segments met when last looked at.
    paths: [Path; 2],
    /// The route each side's lookup found then ([`Network::hop_of`]).
    hops: [Option<Hop>; 2],
}

/// The crossing connections of every namespace, as a change in one
/// namespace changes what a connection of another meets.
static CROSSINGS: Mutex<Vec<Crossing>> = Mutex::new(Vec::new());

/// Watches `link`, whose client side is `ends[0]`.
pub(super) fn watch(link: &Arc<Link>, ends: [End; 2]) {
    if !link.crosses() {
        return;
    }
    // Each side keeps the route it connects by.
    let now = link.clock();
    let hops = [0, 1].map(|side| {
        ends[side]
            .network
            .upgrade()
            .and_then(|network| network.hop_of(&ends[side], now))
    });
    link.look_routes(hops, true);
    CROSSINGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Crossing {
            link: Arc::downgrade(link),
            ends,
            paths: [Path::Open; 2],
            hops,
        });
}

/// One look at the crossings at a time, so that a look that began before a
/// change never leaves what it saw over what a later look saw.
static LOOKING: Mutex<()> = Mutex::new(());

std::thread_local! {
    /// Whether this thread is looking at the crossings, and whether it is
    /// to look again: a namespace a look lets go tells netlink of it, which
    /// asks for another look from inside this one.
    static INSIDE: core::cell::Cell<(bool, bool)> = const { core::cell::Cell::new((false, false)) };
}

/// Looks again at what each crossing connection's segments meet, after a
/// namespace changed, and tells each connection whose paths changed. It
/// returns once a look that began after the change has ended, but for one
/// asked for from inside a look on this thread, which that look makes
/// once it ends.
pub(crate) fn recheck() {
    if INSIDE.get().0 {
        INSIDE.set((true, true));
        return;
    }
    let _looking = LOOKING.lock().unwrap_or_else(PoisonError::into_inner);
    struct Outside;
    impl Drop for Outside {
        fn drop(&mut self) {
            INSIDE.set((false, false));
        }
    }
    let _outside = Outside;
    loop {
        INSIDE.set((true, false));
        look();
        if !INSIDE.get().1 {
            break;
        }
    }
}

/// A connection whose paths or routes found changed, with the new ones.
type Told = (Arc<Link>, Option<[Path; 2]>, Option<[Option<Hop>; 2]>);

/// One look at the crossings. No socket's state, nor a namespace's lock,
/// is held; nor is the list's while it looks.
fn look() {
    let watched: Vec<(Weak<Link>, [End; 2])> = {
        let mut crossings = CROSSINGS.lock().unwrap_or_else(PoisonError::into_inner);
        crossings.retain(|c| c.link.strong_count() > 0);
        crossings
            .iter()
            .map(|c| (Weak::clone(&c.link), c.ends.clone()))
            .collect()
    };
    let mut seen = Vec::new();
    for (weak, ends) in watched {
        let Some(link) = weak.upgrade() else {
            continue;
        };
        let now = link.clock();
        let networks = ends.each_ref().map(|end| end.network.upgrade());
        let paths = [0, 1].map(|side| match (&networks[side], &networks[1 - side]) {
            (Some(here), Some(there)) => here.path_of(&ends[side], there, now),
            // A namespace that has gone takes its devices with it.
            _ => Path::Unrouted(super::ENETUNREACH.0),
        });
        let hops = [0, 1].map(|side| {
            networks[side]
                .as_ref()
                .and_then(|here| here.hop_of(&ends[side], now))
        });
        seen.push((link, paths, hops));
    }
    // What changed of each: its paths, and the routes its lookups find.
    let told: Vec<Told> = {
        let mut crossings = CROSSINGS.lock().unwrap_or_else(PoisonError::into_inner);
        seen.into_iter()
            .filter_map(|(link, paths, hops)| {
                let weak = Arc::downgrade(&link);
                let c = crossings
                    .iter_mut()
                    .find(|c| Weak::ptr_eq(&c.link, &weak))?;
                let paths = (core::mem::replace(&mut c.paths, paths) != paths).then_some(paths);
                let hops = (core::mem::replace(&mut c.hops, hops) != hops).then_some(hops);
                Some((link, paths, hops))
            })
            .collect()
    };
    for (link, paths, hops) in told {
        // The routes found change what is kept only as the next segment
        // looks again.
        if let Some(hops) = hops {
            link.look_routes(hops, false);
        }
        if let Some(paths) = paths {
            link.set_paths(paths);
        }
    }
}

impl Network {
    /// What a segment of `end`'s meets on its way to the peer in `there` at
    /// `now`: the route this namespace looks up for it, and the veth end it
    /// takes ([`Self::end_path`]). A route that fails leaves its error; one
    /// to a multipath route keeps the hop it had, as a connection's segments
    /// are sent again with the hash they had (until Linux master's
    /// `__sk_rethink_txhash_reset_dst`).
    fn path_of(&self, end: &End, there: &Arc<Self>, now: Option<u64>) -> Path {
        let keys = crate::multipath::Flow {
            socket_hash: end.hash,
            scope: end.scope,
            ..crate::multipath::Flow::socket(super::FLOW_TCP, end.own.port(), end.peer.port())
        };
        let to = SocketAddr::new(plain(end.peer.ip()), end.peer.port());
        let from = Some(plain(end.own.ip()));
        let index = match self.route(to, from, (end.bound, false), keys, now) {
            Err(Errno(errno)) => return Path::Unrouted(errno),
            Ok(Dest::Veth(index, _)) if index == end.out => index,
            Ok(Dest::Veth(index, _)) => {
                // A hop of the same multipath route through its own end.
                match self.route(to, from, (end.out.unsigned_abs(), false), keys, now) {
                    Ok(Dest::Veth(kept, _)) if kept == end.out => kept,
                    _ => index,
                }
            }
            Ok(_) => return Path::Discarded,
        };
        let flow = super::Flow {
            src: from,
            oif: end.bound,
            proto: super::FLOW_TCP,
            sport: end.own.port(),
            dport: end.peer.port(),
            own_port: end.own.port(),
            bound: end.bound,
            port: None,
            packet: false,
            socket_hash: end.hash,
            answer_hash: 0,
            label: 0,
            scope: end.scope,
        };
        self.end_path(index, &flow, (end.own.ip(), end.peer.ip()), there, now)
    }
    /// The route a lookup for `end`'s segments finds at `now`, as a socket
    /// keeps it: the veth end it goes out through and its metrics; none where it fails or does not go out through a
    /// veth end.
    fn hop_of(&self, end: &End, now: Option<u64>) -> Option<Hop> {
        let keys = crate::multipath::Flow {
            socket_hash: end.hash,
            scope: end.scope,
            ..crate::multipath::Flow::socket(super::FLOW_TCP, end.own.port(), end.peer.port())
        };
        let to = SocketAddr::new(plain(end.peer.ip()), end.peer.port());
        let from = Some(plain(end.own.ip()));
        let Ok(Dest::Veth(index, _)) = self.route(to, from, (end.bound, false), keys, now) else {
            return None;
        };
        // A multipath route keeps the hop it had ([`Self::path_of`]).
        let oif = if index == end.out {
            end.bound
        } else {
            match self.route(to, from, (end.out.unsigned_abs(), false), keys, now) {
                Ok(Dest::Veth(kept, _)) if kept == end.out => end.out.unsigned_abs(),
                _ => end.bound,
            }
        };
        let index = if oif == end.bound { index } else { end.out };
        let metrics = self.hop_metrics(to, from, (oif, false), keys, now);
        Some(super::hop(index, metrics))
    }
    /// What a segment from `from` to `to` out through the veth end `index`
    /// meets at `now`: no carrier, as its peer is down; a neighbour that
    /// is not the peer, or a peer not in `there`, or a peer whose namespace
    /// does not take it in, as `to` is not its own or `from` fails its
    /// reverse path filter; else it comes.
    fn end_path(
        &self,
        index: i32,
        flow: &super::Flow,
        (from, to): (IpAddr, IpAddr),
        there: &Arc<Self>,
        now: Option<u64>,
    ) -> Path {
        let (from, to) = (plain(from), plain(to));
        let Some((peer, _)) = self.veth_peer(index) else {
            return Path::Unrouted(super::ENETUNREACH.0);
        };
        let Some((network, peer_index, peer_mac)) = peer else {
            return Path::NoCarrier;
        };
        if !Arc::ptr_eq(&network, there) {
            return Path::Discarded;
        }
        // Its neighbour: the route's gateway, else `to`; one already known
        // must be the peer, and one not yet known is resolved only where
        // the peer has its address.
        let hop = match to {
            IpAddr::V4(to) => self.next_hop4(index, to, flow, now),
            IpAddr::V6(to) => IpAddr::V6(self.next_hop6(index, to, flow, now)),
        };
        let known = self
            .addresses()
            .neighbours()
            .iter()
            .find(|n| n.index == index && n.ip == hop && n.state & crate::interface::NUD_VALID != 0)
            .map(|n| n.lladdr);
        let addresses = there.addresses_at(now);
        match known {
            Some(lladdr) if lladdr != peer_mac => return Path::Discarded,
            None if !local(&addresses, hop) => return Path::Discarded,
            _ => {}
        }
        let takes = local(&addresses, to)
            && match (from, to) {
                (IpAddr::V4(from), IpAddr::V4(_)) => addresses
                    .validate_source4_on(from, 0, 0, there.rp_filter(peer_index), peer_index)
                    .is_ok(),
                _ => true,
            };
        if takes { Path::Open } else { Path::Discarded }
    }
}

/// Whether `ip` is an address of the namespace whose `addresses` these are.
fn local(addresses: &crate::interface::Addresses, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => addresses.local4(ip),
        IpAddr::V6(ip) => addresses.local6(ip),
    }
}
