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

//! Synchronous BMP message application to a RIB store.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};

use crate::attrs::RouteAttributes;
use crate::interner::AttrInterner;
use crate::model::{LabeledRoutes, PeerId, RibStore, RouterRib, Routes, VpnRoutes};
use crate::types::{RibContext, RibView, RouterId, peer_identity};
use netcalyx_bgp_pkt::BgpMessage;
use netcalyx_bgp_pkt::capabilities::BgpCapability;
use netcalyx_bgp_pkt::nlri::LabeledNextHop;
use netcalyx_bgp_pkt::path_attribute::{MpReach, MpUnreach};
use netcalyx_bgp_pkt::update::BgpUpdateMessage;
use netcalyx_bmp_pkt::iana::BmpMessageType;
use netcalyx_bmp_pkt::v3::{BmpMessageValue as BmpV3, PeerUpNotificationMessage};
use netcalyx_bmp_pkt::v4::{BmpMessageValue as BmpV4, NlriIndex};
use netcalyx_bmp_pkt::{BmpMessage, BmpPeerType, PeerHeader};
use netcalyx_iana::address_family::AddressType;

mod attributes;
mod family;
mod gc;
mod markings;
mod stats;
use attributes::{MpAttribute, build_attrs};
use family::{IngestFamily, PathInfo, family_mut, withdraw_from};
pub use gc::{GcContext, GcState, default_gc_policy};
use markings::{IndexedPathMarkings, PathMarkings, extract_path_markings};
pub use stats::{GC_WITHDRAWAL_THRESHOLD, IngestStats};

#[cfg(test)]
mod tests;

/// Remove a router's RIB and record the clear for the GC policy.
pub fn clear_router<I: AttrInterner>(store: &mut RibStore<I>, gc: &mut GcState, router: RouterId) {
    store.ribs.remove(&router);
    gc.record_router_clear();
}

/// Apply a decoded BMP message from `router` to the store.
///
/// The `RouterId` is the ownership boundary: termination removes that router's
/// entire RIB. Callers must ensure sessions sharing an IP are not independent.
pub fn apply<I: AttrInterner>(
    store: &mut RibStore<I>,
    stats: &mut IngestStats,
    gc: &mut GcState,
    router: RouterId,
    msg: BmpMessage,
) {
    let before = *stats;
    stats.total_messages += 1;

    match msg.get_type() {
        BmpMessageType::Termination => {
            stats.terminations += 1;
            clear_router(store, gc, router);
        }

        BmpMessageType::Initiation => {
            clear_router(store, gc, router);
            store.ribs.insert(router, Arc::new(RouterRib::default()));
        }

        kind @ (BmpMessageType::RouteMonitoring
        | BmpMessageType::PeerUpNotification
        | BmpMessageType::PeerDownNotification) => {
            match kind {
                BmpMessageType::RouteMonitoring => stats.route_monitoring += 1,
                BmpMessageType::PeerUpNotification => stats.peer_up += 1,
                _ => stats.peer_down += 1,
            }

            let mut new_rib = None;
            let rib = store
                .ribs
                .get_mut(&router)
                .map(Arc::make_mut)
                .unwrap_or_else(|| new_rib.get_or_insert_with(RouterRib::default));

            match msg {
                BmpMessage::V3(v) => handle_v3(rib, &mut store.attr_store, v, stats),
                BmpMessage::V4(v) => handle_v4(rib, &mut store.attr_store, v, stats),
            }

            if let Some(rib) = new_rib
                && (rib.table_count() > 0 || !rib.peers.is_empty())
            {
                store.ribs.insert(router, Arc::new(rib));
            }
        }

        _ => stats.skipped += 1,
    }

    gc.record_delta(&before, stats);
}

// ── BMP version dispatch
// ──────────────────────────────────────────────────────

/// Apply a BMP v3 route monitoring or peer-down message to one router's RIB.
fn handle_v3(
    rib: &mut RouterRib,
    store: &mut impl AttrInterner,
    msg: BmpV3,
    stats: &mut IngestStats,
) {
    match msg {
        BmpV3::RouteMonitoring(rm) => {
            let (header, message) = rm.into_parts();
            let path_markings = PathMarkings::default();
            handle_route_monitoring(rib, store, &header, message, &path_markings, stats);
        }

        BmpV3::PeerUpNotification(pu) => handle_peer_up(rib, &pu),

        BmpV3::PeerDownNotification(pd) => {
            handle_peer_down(rib, pd.peer_header());
        }

        _ => unreachable!("handled before rib lookup"),
    }
}

/// Apply a BMP v4 route monitoring or peer-down message, honouring its path
/// marking TLVs.
fn handle_v4(
    rib: &mut RouterRib,
    store: &mut impl AttrInterner,
    msg: BmpV4,
    stats: &mut IngestStats,
) {
    match msg {
        BmpV4::RouteMonitoring(rm) => {
            let path_markings = extract_path_markings(&rm);
            // Only path marking TLVs are used; other TLVs are ignored.
            let (header, message, _tlvs) = rm.into_parts();
            handle_route_monitoring(rib, store, &header, message, &path_markings, stats);
        }

        BmpV4::PeerUpNotification(pu) => handle_peer_up(rib, &pu),

        BmpV4::PeerDownNotification(pd) => {
            handle_peer_down(rib, pd.peer_header());
        }

        _ => unreachable!("handled before rib lookup"),
    }
}

/// Apply the UPDATE wrapped by a route monitoring message.
fn handle_route_monitoring(
    rib: &mut RouterRib,
    store: &mut impl AttrInterner,
    header: &PeerHeader,
    message: BgpMessage,
    path_markings: &PathMarkings,
    stats: &mut IngestStats,
) {
    let update = message
        .try_as_update()
        .expect("route monitoring messages only carry UPDATEs (enforced by builder)");
    handle_update(rib, store, header, update, path_markings, stats);
}

// ── Core update application
// ───────────────────────────────────────────────────

/// The RIB view a peer's routes belong to, from its BMP peer type and
/// post-policy / adj-rib-out flags. Unknown peer types default to adj-rib-in
/// pre-policy.
fn peer_rib_view(peer_type: BmpPeerType) -> RibView {
    match peer_type {
        BmpPeerType::LocRibInstancePeer { .. } => RibView::Loc,
        BmpPeerType::GlobalInstancePeer {
            post_policy,
            adj_rib_out,
            ..
        }
        | BmpPeerType::RdInstancePeer {
            post_policy,
            adj_rib_out,
            ..
        }
        | BmpPeerType::LocalInstancePeer {
            post_policy,
            adj_rib_out,
            ..
        } => RibView::from_peer_flags(post_policy, adj_rib_out),
        _ => RibView::AdjInPre,
    }
}

#[derive(Clone, Copy)]
/// Where one UPDATE's routes land: routing context, owning peer and RIB view.
struct UpdateScope {
    ctx: RibContext,
    peer: Option<PeerId>,
    view: RibView,
}

impl UpdateScope {
    /// Resolve the scope of `update`, or `None` when the peer is unknown: its
    /// peer-up was never seen, so the RIB is in a state we cannot trust.
    /// Loc-rib routes have no peer.
    fn for_update(rib: &RouterRib, header: &PeerHeader) -> Option<Self> {
        let registered = rib.peers.id(&peer_identity(header))?;
        let view = peer_rib_view(header.peer_type());
        Some(Self {
            ctx: RibContext::from(header.rd()),
            peer: (view != RibView::Loc).then_some(registered),
            view,
        })
    }
}

/// Everything needed to apply the NLRIs of one UPDATE.
struct UpdateContext<'a, I: AttrInterner> {
    rib: &'a mut RouterRib,
    store: &'a mut I,
    scope: UpdateScope,
    markings: &'a PathMarkings,
    stats: &'a mut IngestStats,
}

/// Apply one BGP UPDATE: IPv4 withdrawals, then MP attributes, then IPv4
/// announcements. End-of-RIB markers are only counted.
fn handle_update(
    rib: &mut RouterRib,
    store: &mut impl AttrInterner,
    header: &PeerHeader,
    update: BgpUpdateMessage,
    path_markings: &PathMarkings,
    stats: &mut IngestStats,
) {
    let Some(scope) = UpdateScope::for_update(rib, header) else {
        stats.unknown_peer += 1;
        return;
    };

    if update.end_of_rib().is_some() {
        stats.eor_count += 1;
        return;
    }

    let next_hop_v4 = update.next_hop_v4().map(IpAddr::V4);
    let (withdraw_routes, path_attributes, nlri) = update.into_parts();
    let (mut base, mp_attrs) = build_attrs(path_attributes);

    let mut context = UpdateContext {
        rib,
        store,
        scope,
        markings: path_markings,
        stats,
    };

    withdraw::<Routes<Ipv4Net>>(&mut context, &withdraw_routes);
    let next_index = handle_mp_attributes(
        &mut context,
        mp_attrs,
        &base,
        NlriIndex::FIRST.advance(withdraw_routes.len()),
    );

    if !nlri.is_empty() {
        base.next_hop = next_hop_v4;
        announce::<Routes<Ipv4Net>>(&mut context, base, nlri, next_index);
    }
}

/// Intern `attrs` and add every entry of `nlri` to the family's table in the
/// scope's view. `first_index` locates the first entry for path marking lookup.
fn announce<F: IngestFamily>(
    context: &mut UpdateContext<'_, impl AttrInterner>,
    attrs: RouteAttributes,
    nlri: Vec<F::Nlri>,
    first_index: Option<NlriIndex>,
) {
    if nlri.is_empty() {
        return;
    }

    let scope = context.scope;
    let interned = context.store.intern(attrs);
    let markings = IndexedPathMarkings {
        first_index,
        markings: context.markings,
    };
    let table = family_mut::<F>(context.rib, scope.ctx).view_mut(scope.view);

    for (offset, entry) in nlri.into_iter().enumerate() {
        let info = PathInfo {
            attrs: &interned,
            peer: scope.peer,
            path_marking: markings.for_offset(offset),
        };
        table.announce(entry, &info);
        context.stats.routes_added += 1;
    }
}

/// Remove `nlri` paths of the scope's peer from the family's existing table.
/// Creates no table or view, and counts only withdrawals that removed a path.
fn withdraw<F: IngestFamily>(context: &mut UpdateContext<'_, impl AttrInterner>, nlri: &[F::Nlri]) {
    if nlri.is_empty() {
        return;
    }

    let scope = context.scope;
    context.stats.routes_withdrawn +=
        withdraw_from::<F>(context.rib, scope.ctx, scope.view, scope.peer, nlri);
}

/// Apply MP reach/unreach attributes in order and return the index of the NLRI
/// following them, or `None` once a family of unknown size made the position
/// unknowable.
fn handle_mp_attributes(
    context: &mut UpdateContext<'_, impl AttrInterner>,
    mp_attrs: Vec<MpAttribute>,
    base: &RouteAttributes,
    first_index: Option<NlriIndex>,
) -> Option<NlriIndex> {
    let mut nlri_index = first_index;
    for attr in mp_attrs {
        let count = match attr {
            MpAttribute::Reach(reach) => {
                let count = reach.nlri_count();
                handle_mp_reach(context, reach, base, nlri_index);
                count
            }

            MpAttribute::Unreach(unreach) => {
                let count = unreach.nlri_count();
                handle_mp_unreach(context, unreach);
                count
            }
        };

        nlri_index = nlri_index
            .zip(count)
            .and_then(|(index, count)| index.advance(count));
    }

    nlri_index
}

/// Copy of `base` with the next hops of an MP reach attribute set.
fn with_next_hop(
    base: &RouteAttributes,
    next_hop: IpAddr,
    link_local: Option<Ipv6Addr>,
) -> RouteAttributes {
    let mut attrs = base.clone();
    attrs.next_hop = Some(next_hop);
    attrs.link_local_next_hop = link_local;
    attrs
}

/// Like [`with_next_hop`] for VPN next hops, which carry a link-local address
/// only when IPv6.
fn with_labeled_next_hop(base: &RouteAttributes, next_hop: &LabeledNextHop) -> RouteAttributes {
    let link_local = match next_hop {
        LabeledNextHop::Ipv6(nh) => nh.next_hop_local(),
        _ => None,
    };
    with_next_hop(base, next_hop.next_hop(), link_local)
}

/// Withdraw the NLRIs of an MP unreach attribute; unsupported families are
/// counted in `unsupported_mp`.
fn handle_mp_unreach(context: &mut UpdateContext<'_, impl AttrInterner>, unreach: MpUnreach) {
    match unreach {
        MpUnreach::Ipv4Unicast { nlri } => withdraw::<Routes<Ipv4Net>>(context, &nlri),
        MpUnreach::Ipv6Unicast { nlri } => withdraw::<Routes<Ipv6Net>>(context, &nlri),
        MpUnreach::Ipv4NlriMplsLabels { nlri } => {
            withdraw::<LabeledRoutes<Ipv4Net>>(context, &nlri);
        }
        MpUnreach::Ipv6NlriMplsLabels { nlri } => {
            withdraw::<LabeledRoutes<Ipv6Net>>(context, &nlri);
        }
        MpUnreach::Ipv4MplsVpnUnicast { nlri } => withdraw::<VpnRoutes<Ipv4Net>>(context, &nlri),
        MpUnreach::Ipv6MplsVpnUnicast { nlri } => withdraw::<VpnRoutes<Ipv6Net>>(context, &nlri),
        _ => context.stats.unsupported_mp += 1,
    }
}

/// Announce the NLRIs of an MP reach attribute on top of `base`; unsupported
/// families are counted in `unsupported_mp`.
fn handle_mp_reach(
    context: &mut UpdateContext<'_, impl AttrInterner>,
    reach: MpReach,
    base: &RouteAttributes,
    first_index: Option<NlriIndex>,
) {
    match reach {
        MpReach::Ipv4Unicast {
            next_hop,
            next_hop_local,
            nlri,
        } => {
            let attrs = with_next_hop(base, next_hop, next_hop_local);
            announce::<Routes<Ipv4Net>>(context, attrs, nlri, first_index);
        }

        MpReach::Ipv6Unicast {
            next_hop_global,
            next_hop_local,
            nlri,
        } => {
            let attrs = with_next_hop(base, IpAddr::V6(next_hop_global), next_hop_local);
            announce::<Routes<Ipv6Net>>(context, attrs, nlri, first_index);
        }

        MpReach::Ipv4NlriMplsLabels {
            next_hop,
            next_hop_local,
            nlri,
        } => {
            let attrs = with_next_hop(base, next_hop, next_hop_local);
            announce::<LabeledRoutes<Ipv4Net>>(context, attrs, nlri, first_index);
        }

        MpReach::Ipv6NlriMplsLabels {
            next_hop,
            next_hop_local,
            nlri,
        } => {
            let attrs = with_next_hop(base, next_hop, next_hop_local);
            announce::<LabeledRoutes<Ipv6Net>>(context, attrs, nlri, first_index);
        }

        MpReach::Ipv4MplsVpnUnicast { next_hop, nlri } => {
            let attrs = with_labeled_next_hop(base, &next_hop);
            announce::<VpnRoutes<Ipv4Net>>(context, attrs, nlri, first_index);
        }

        MpReach::Ipv6MplsVpnUnicast { next_hop, nlri } => {
            let attrs = with_labeled_next_hop(base, &next_hop);
            announce::<VpnRoutes<Ipv6Net>>(context, attrs, nlri, first_index);
        }

        _ => context.stats.unsupported_mp += 1,
    }
}

// ── Peer up
// ──────────────────────────────────────────────────────────────────

/// Handle a peer-up. A regular peer starts from a clean slate, dropping any
/// state of a previous session. Loc-rib peer-ups are merged: exporters may send
/// one per AFI-SAFI for the same loc-rib (RFC 9069 section 6.1.1), so each one
/// only adds the empty tables its OPEN capabilities announce.
fn handle_peer_up(rib: &mut RouterRib, peer_up: &PeerUpNotificationMessage) {
    let header = peer_up.peer_header();
    let key = peer_identity(header);

    if !header.peer_type().is_loc_rib() {
        rib.remove_peer(&key);
        rib.add_peer(key);
        return;
    }

    rib.add_peer(key);
    let BgpMessage::Open(open) = peer_up.sent_message() else {
        return;
    };
    let ctx = RibContext::from(header.rd());
    for capability in open.capabilities() {
        if let BgpCapability::MultiProtocolExtensions(mp) = capability {
            ensure_table(rib, ctx, mp.address_type());
        }
    }
}

/// Create the empty table of a family we store; other families are ignored.
fn ensure_table(rib: &mut RouterRib, ctx: RibContext, address_type: AddressType) {
    match address_type {
        AddressType::Ipv4Unicast => drop(family_mut::<Routes<Ipv4Net>>(rib, ctx)),
        AddressType::Ipv6Unicast => drop(family_mut::<Routes<Ipv6Net>>(rib, ctx)),
        AddressType::Ipv4NlriMplsLabels => drop(family_mut::<LabeledRoutes<Ipv4Net>>(rib, ctx)),
        AddressType::Ipv6NlriMplsLabels => drop(family_mut::<LabeledRoutes<Ipv6Net>>(rib, ctx)),
        AddressType::Ipv4MplsLabeledVpn => drop(family_mut::<VpnRoutes<Ipv4Net>>(rib, ctx)),
        AddressType::Ipv6MplsLabeledVpn => drop(family_mut::<VpnRoutes<Ipv6Net>>(rib, ctx)),
        _ => {}
    }
}

// ── Peer down
// ─────────────────────────────────────────────────────────────────

/// Handle a peer-down: loc-rib peers also clear the loc-rib of their context,
/// and every peer is forgotten with all its paths removed.
fn handle_peer_down(rib: &mut RouterRib, header: &PeerHeader) {
    let ctx = RibContext::from(header.rd());
    let peer_key = peer_identity(header);
    let is_loc_rib = matches!(header.peer_type(), BmpPeerType::LocRibInstancePeer { .. });

    if is_loc_rib {
        rib.clear_loc_rib(ctx);
    }
    rib.remove_peer(&peer_key);
}
