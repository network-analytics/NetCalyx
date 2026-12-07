// Copyright (C) 2026-present The NetCalyx Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! LPM lookup: resolving one address against `(context, afi-safi)` into the
//! best-matching route.
//!
//! A lookup tries [`RibView`]s in precedence order (`loc-rib` first, then the
//! adj-ribs) and, within an adj-rib view, resolves the caller's neighbor
//! address to a peer through [`PeerIndex`](crate::peers::PeerIndex) rather
//! than scanning every peer. When an address is ambiguous (ties to several
//! candidates) or no neighbor was given at all, the result is the lowest
//! `(peer_address, bgp_id)` among the peers that have a match — arbitrary, but
//! deterministic across calls.
//!
//! A lookup returns one [`Match`]: the active path (best, else primary, else
//! lowest path-id) of the first view with a hit, plus the peer that answered
//! (`Match::peer`, `None` for loc-rib).
//!
//! The [`LookupFamily`] picked at the call site (see [`family`]) fixes the
//! key, prefix and route payload types at compile time.
//!
//! # Example
//!
//! ```
//! use std::net::{IpAddr, Ipv4Addr};
//!
//! use netcalyx_bgp_pkt::nlri::RouteDistinguisher;
//! use netcalyx_rib::{LookupRequest, RibContext, RouterRib, family, lookup};
//!
//! let rib = RouterRib::default();
//! let addr = Ipv4Addr::new(10, 0, 0, 1);
//!
//! // Global IPv4 unicast; the neighbor picks whose adj-rib answers.
//! let req = LookupRequest::<family::Ipv4Unicast>::new(RibContext::Global, addr)
//!     .neighbor(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
//! if let Some(m) = lookup(&rib, &req) {
//!     println!(
//!         "{} from {:?}, path-id {}",
//!         m.prefix, m.view, m.route.path_id
//!     );
//! }
//!
//! // L3VPN: the RD is part of the key and comes back in the prefix.
//! let rd = RouteDistinguisher::As2Administrator {
//!     asn2: 65000,
//!     number: 1,
//! };
//! let req = LookupRequest::<family::L3VpnIpv4Unicast>::new(RibContext::Global, (rd, addr));
//! if let Some(m) = lookup(&rib, &req) {
//!     println!(
//!         "{:?} {} labels {:?}",
//!         m.prefix.rd,
//!         m.prefix.prefix,
//!         m.route.extra.labels()
//!     );
//! }
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use prefix_trie::{Prefix, PrefixMap};
use smallvec::SmallVec;

use netcalyx_bgp_pkt::nlri::RouteDistinguisher;
use netcalyx_bmp_pkt::PeerKey;

use crate::model::{AfiSafiRib, AfiSafiTable, MultiRoute, PeerId, Route, RouterRib};
use crate::types::{AfiSafiType, LabeledRouteExtra, RibContext, RibView, TableId};

// RIB views and their precedence

/// Order in which views are consulted for a lookup: loc-rib is authoritative,
/// otherwise fall back to the nearest available view.
pub const DEFAULT_VIEW_ORDER: [RibView; 5] = [
    RibView::Loc,
    RibView::AdjOutPre,
    RibView::AdjOutPost,
    RibView::AdjInPost,
    RibView::AdjInPre,
];

// Lookup families

/// The AFI-SAFI a lookup reads, fixing what the caller passes in and what
/// the [`Match`] carries back.
pub trait LookupFamily: Sized {
    /// The AFI-SAFI of the table this family reads.
    const AFI_SAFI: AfiSafiType;
    /// What is looked up: an address, plus the RD for the L3VPN families.
    type Key: Copy;
    /// The matched prefix, as stored in the RIB.
    type Prefix;
    /// Per-route payload: `()` or [`LabeledRouteExtra`].
    type Extra: Clone;

    /// Per-family implementation of the lookup: picks this family's table and
    /// trie (the per-RD one for L3VPN) out of `rib`, then runs the LPM.
    /// [`lookup`] dispatches here; call that instead.
    fn find(
        rib: &RouterRib,
        req: &LookupRequest<'_, Self>,
    ) -> Option<Match<Self::Prefix, Self::Extra>>;
}

/// [`LookupFamily`] markers, one per [`AfiSafiTable`] variant.
pub mod family {
    pub struct Ipv4Unicast;
    pub struct Ipv6Unicast;
    pub struct Ipv4LabeledUnicast;
    pub struct Ipv6LabeledUnicast;
    pub struct L3VpnIpv4Unicast;
    pub struct L3VpnIpv6Unicast;
}

/// An L3VPN prefix, qualified by its route distinguisher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VpnPrefix<P> {
    pub rd: RouteDistinguisher,
    pub prefix: P,
}

macro_rules! unicast_family {
    ($family:ident, $addr:ty, $net:ty, $extra:ty) => {
        impl LookupFamily for family::$family {
            const AFI_SAFI: AfiSafiType = AfiSafiType::$family;
            type Key = $addr;
            type Prefix = $net;
            type Extra = $extra;

            fn find(rib: &RouterRib, req: &LookupRequest<'_, Self>) -> Option<Match<$net, $extra>> {
                let AfiSafiTable::$family(t) = table(rib, req)? else {
                    return None;
                };
                find_in(rib, req, t, <$net>::from(req.key), |t| Some(&t.routes))
            }
        }
    };
}

macro_rules! vpn_family {
    ($family:ident, $addr:ty, $net:ty) => {
        impl LookupFamily for family::$family {
            const AFI_SAFI: AfiSafiType = AfiSafiType::$family;
            type Key = (RouteDistinguisher, $addr);
            type Prefix = VpnPrefix<$net>;
            type Extra = LabeledRouteExtra;

            fn find(
                rib: &RouterRib,
                req: &LookupRequest<'_, Self>,
            ) -> Option<Match<VpnPrefix<$net>, LabeledRouteExtra>> {
                let (rd, addr) = req.key;
                let AfiSafiTable::$family(t) = table(rib, req)? else {
                    return None;
                };
                let m = find_in(rib, req, t, <$net>::from(addr), |t| t.table_ref(rd))?;
                Some(Match {
                    prefix: VpnPrefix {
                        rd,
                        prefix: m.prefix,
                    },
                    route: m.route,
                    view: m.view,
                    peer: m.peer,
                })
            }
        }
    };
}

unicast_family!(Ipv4Unicast, Ipv4Addr, Ipv4Net, ());
unicast_family!(Ipv6Unicast, Ipv6Addr, Ipv6Net, ());
unicast_family!(Ipv4LabeledUnicast, Ipv4Addr, Ipv4Net, LabeledRouteExtra);
unicast_family!(Ipv6LabeledUnicast, Ipv6Addr, Ipv6Net, LabeledRouteExtra);
vpn_family!(L3VpnIpv4Unicast, Ipv4Addr, Ipv4Net);
vpn_family!(L3VpnIpv6Unicast, Ipv6Addr, Ipv6Net);

// Lookup request and result

/// A single lookup against one table of one router's RIB.
pub struct LookupRequest<'a, F: LookupFamily> {
    pub context: RibContext,
    pub key: F::Key,
    /// Resolves which peer's adj-rib to read; unused when the match comes from
    /// loc-rib.
    pub neighbor: Option<IpAddr>,
    pub view_order: &'a [RibView],
}

impl<'a, F: LookupFamily> LookupRequest<'a, F> {
    pub fn new(context: RibContext, key: F::Key) -> Self {
        Self {
            context,
            key,
            neighbor: None,
            view_order: &DEFAULT_VIEW_ORDER,
        }
    }

    pub fn neighbor(mut self, neighbor: Option<IpAddr>) -> Self {
        self.neighbor = neighbor;
        self
    }

    pub fn view_order(mut self, order: &'a [RibView]) -> Self {
        self.view_order = order;
        self
    }
}

/// What a lookup returns: the active path (see [`MultiRoute::active_path_of`])
/// of the first [`RibView`] with a hit, exactly as stored in the RIB.
#[derive(Debug, Clone)]
pub struct Match<P, E = ()> {
    /// The trie node that matched, i.e. the LPM result.
    pub prefix: P,
    pub route: Route<E>,
    /// Which of the five views answered.
    pub view: RibView,
    /// The peer whose adj-rib answered; `None` when `view` is `RibView::Loc`.
    /// Normalized like [`peer_identity`](crate::types::peer_identity).
    pub peer: Option<PeerKey>,
}

// Lookup

pub fn lookup<F: LookupFamily>(
    rib: &RouterRib,
    req: &LookupRequest<'_, F>,
) -> Option<Match<F::Prefix, F::Extra>> {
    F::find(rib, req)
}

fn table<'r, F: LookupFamily>(
    rib: &'r RouterRib,
    req: &LookupRequest<'_, F>,
) -> Option<&'r AfiSafiTable> {
    let id = TableId {
        context: req.context,
        afi_safi: F::AFI_SAFI,
    };
    rib.tables.get(&id).map(Arc::as_ref)
}

fn find_in<'a, F, T, P, E>(
    rib: &'a RouterRib,
    req: &LookupRequest<'_, F>,
    table: &'a AfiSafiRib<T>,
    net: P,
    trie: impl Fn(&'a T) -> Option<&'a PrefixMap<P, Arc<MultiRoute<E>>>>,
) -> Option<Match<P, E>>
where
    F: LookupFamily,
    T: Clone,
    P: Prefix + Copy + 'a,
    E: Clone + 'a,
{
    let neighbor_peers = req.neighbor.map(|a| rib.resolve_peer(req.context, a));
    let (peer, prefix, route, view) =
        lookup_views(rib, table, neighbor_peers, req.view_order, net, trie)?;
    Some(Match {
        prefix,
        route: route.clone(),
        view,
        peer,
    })
}

type ViewHit<'a, P, E> = (Option<PeerKey>, P, &'a Route<E>, RibView);

/// Walk the views in precedence order, returning the first active path found.
/// All peers share one trie per view, so the LPM is taken per peer: the
/// deepest node holding a path from that peer, not just the trie's deepest.
fn lookup_views<'a, T, P, E>(
    rib: &'a RouterRib,
    table: &'a AfiSafiRib<T>,
    neighbor_peers: Option<&[PeerId]>,
    view_order: &[RibView],
    net: P,
    trie: impl Fn(&'a T) -> Option<&'a PrefixMap<P, Arc<MultiRoute<E>>>>,
) -> Option<ViewHit<'a, P, E>>
where
    T: Clone,
    P: Prefix + Copy + 'a,
    E: Clone,
{
    for &view in view_order {
        let Some(t) = table.view(view).and_then(&trie) else {
            continue;
        };
        let hit = match view {
            RibView::Loc => deepest_for(t, &net, None)
                .and_then(|(prefix, m)| Some((None, prefix, m.active_path_of(None)?))),
            _ => adj_hit(rib, neighbor_peers, t, &net).and_then(|(id, pk, prefix, m)| {
                Some((Some(pk), prefix, m.active_path_of(Some(id))?))
            }),
        };
        if let Some((peer, prefix, route)) = hit {
            return Some((peer, prefix, route, view));
        }
    }
    None
}

/// Deepest node covering `net` with a path tagged `peer`. Tries the trie's own
/// LPM first and only walks the covering chain when that node lacks `peer`.
fn deepest_for<'a, P, E>(
    trie: &'a PrefixMap<P, Arc<MultiRoute<E>>>,
    net: &P,
    peer: Option<PeerId>,
) -> Option<(P, &'a MultiRoute<E>)>
where
    P: Prefix + Copy + 'a,
{
    let hit = match trie.get_lpm(net) {
        Some(hit) if hit.1.has(peer) => Some(hit),
        Some(_) => trie.cover(net).filter(|(_, m)| m.has(peer)).last(),
        None => None,
    };
    hit.map(|(prefix, m)| (prefix, m.as_ref()))
}

/// `neighbor_peers` is the peers carrying the caller's neighbor address, or
/// `None` when the caller named no neighbor and any peer may answer. With
/// several candidates, the lowest `(peer_address, bgp_id)` among those with a
/// path wins: arbitrary, but deterministic across calls.
fn adj_hit<'a, P, E>(
    rib: &'a RouterRib,
    neighbor_peers: Option<&[PeerId]>,
    trie: &'a PrefixMap<P, Arc<MultiRoute<E>>>,
    net: &P,
) -> Option<(PeerId, PeerKey, P, &'a MultiRoute<E>)>
where
    P: Prefix + Copy + 'a,
{
    if let Some(&[id]) = neighbor_peers {
        let (prefix, multi) = deepest_for(trie, net, Some(id))?;
        return Some((id, *rib.peers.key(id)?, prefix, multi));
    }
    // The lowest-keyed peer may only hold a shorter prefix, so walk the chain.
    // Deepest covering node per peer; later (longer) nodes overwrite earlier.
    let mut hits: SmallVec<[(PeerId, P, &'a MultiRoute<E>); 4]> = SmallVec::new();
    for (prefix, multi) in trie.cover(net) {
        for id in multi.paths.iter().filter_map(|r| r.peer) {
            if neighbor_peers.is_some_and(|c| !c.contains(&id)) {
                continue;
            }
            match hits.iter_mut().find(|(h, ..)| *h == id) {
                Some(h) => *h = (id, prefix, multi.as_ref()),
                None => hits.push((id, prefix, multi.as_ref())),
            }
        }
    }
    hits.into_iter()
        .filter_map(|(id, prefix, multi)| Some((id, *rib.peers.key(id)?, prefix, multi)))
        .min_by_key(|(_, pk, ..)| (pk.peer_address(), pk.bgp_id()))
}

#[cfg(test)]
mod tests;
