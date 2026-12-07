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

use netcalyx_bgp_pkt::nlri::MplsLabel;
use netcalyx_bmp_pkt::BmpPeerType;
use netcalyx_bmp_pkt::v4::PathMarking;

use crate::attrs::RouteAttributes;
use crate::lookup::*;
use crate::model::{LabeledRoutes, Routes, VpnRoutes};

const V4_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

fn peer_key(asn: u32, addr: Ipv4Addr) -> PeerKey {
    PeerKey::new(
        Some(IpAddr::V4(addr)),
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: false,
        },
        None,
        asn,
        addr,
    )
}

fn route(path_id: u32) -> Route {
    route_from(None, path_id)
}

fn route_from(peer: Option<PeerId>, path_id: u32) -> Route {
    Route {
        attrs: Arc::new(RouteAttributes {
            local_pref: Some(path_id),
            ..Default::default()
        }),
        peer,
        path_id,
        path_marking: PathMarking::new(netcalyx_bmp_pkt::v4::PathStatus::BEST, None),
        extra: (),
    }
}

fn labeled_from(
    peer: Option<PeerId>,
    path_id: u32,
    extra: LabeledRouteExtra,
) -> Route<LabeledRouteExtra> {
    Route {
        attrs: Arc::new(RouteAttributes::default()),
        peer,
        path_id,
        path_marking: PathMarking::new(netcalyx_bmp_pkt::v4::PathStatus::BEST, None),
        extra,
    }
}

fn router_with_table(context: RibContext, table: AfiSafiTable) -> RouterRib {
    let mut rib = RouterRib::default();
    rib.insert_table(context, table);
    rib
}

fn v4_request<'a>() -> LookupRequest<'a, family::Ipv4Unicast> {
    LookupRequest::new(RibContext::Global, V4_ADDR)
}

#[test]
fn vrf_neighbor_resolves_only_within_its_rd_context() {
    let rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 1 };
    let context = RibContext::Vrf(rd);
    let addr = Ipv4Addr::new(192, 168, 0, 1);
    let mut router = RouterRib::default();
    // Same neighbor address in the global table and in the VRF; the global
    // peer has the lower bgp_id, so it would win if context were ignored.
    let global = peer_key(1, addr);
    let vrf = PeerKey::new(
        Some(IpAddr::V4(addr)),
        BmpPeerType::RdInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: false,
        },
        Some(rd),
        2,
        Ipv4Addr::new(192, 168, 0, 9),
    );
    let id_global = router.add_peer(global);
    let id_vrf = router.add_peer(vrf);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_global), 1), route_from(Some(id_vrf), 2)].into(),
        }),
    );
    router.insert_table(context, AfiSafiTable::Ipv4Unicast(rib));

    let req = LookupRequest::<family::Ipv4Unicast>::new(context, V4_ADDR)
        .neighbor(Some(IpAddr::V4(addr)));
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.route.path_id, 2);
    assert_eq!(m.peer, Some(vrf));
}

#[test]
fn l3vpn_adj_rib_lookup_with_neighbor_reads_the_rd_trie() {
    let rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 1 };
    let other_rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 2 };
    let mut router = RouterRib::default();
    let pe_a = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let pe_b = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    let id_a = router.add_peer(pe_a);
    let id_b = router.add_peer(pe_b);
    let mpls = |label| LabeledRouteExtra::Mpls(Box::new([MplsLabel::new([0, 0, label])]));
    let mut rib = AfiSafiRib::<VpnRoutes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).table_mut(rd).insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [
                labeled_from(Some(id_a), 1, mpls(1)),
                labeled_from(Some(id_b), 2, mpls(2)),
            ]
            .into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::L3VpnIpv4Unicast(rib));

    let neighbor = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)));
    let req = LookupRequest::<family::L3VpnIpv4Unicast>::new(RibContext::Global, (rd, V4_ADDR))
        .neighbor(neighbor);
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.view, RibView::AdjInPre);
    assert_eq!(m.peer, Some(pe_b));
    assert_eq!(
        m.prefix,
        VpnPrefix {
            rd,
            prefix: "10.0.0.0/24".parse().unwrap(),
        }
    );
    assert_eq!(m.route.path_id, 2);
    assert_eq!(m.route.extra, mpls(2));

    let other =
        LookupRequest::<family::L3VpnIpv4Unicast>::new(RibContext::Global, (other_rd, V4_ADDR))
            .neighbor(neighbor);
    assert!(lookup(&router, &other).is_none());
}

#[test]
fn matches_via_loc_rib_and_picks_the_longest_prefix() {
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.loc_rib_mut().routes.insert(
        "10.0.0.0/16".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route(1)].into(),
        }),
    );
    rib.loc_rib_mut().routes.insert(
        "10.0.1.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route(2)].into(),
        }),
    );
    let router = router_with_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let req =
        LookupRequest::<family::Ipv4Unicast>::new(RibContext::Global, Ipv4Addr::new(10, 0, 1, 5));
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.view, RibView::Loc);
    assert_eq!(m.route.path_id, 2);
    assert_eq!(m.prefix, "10.0.1.0/24".parse::<Ipv4Net>().unwrap());
    assert_eq!(m.peer, None);
    // route(1)'s local_pref is 1, route(2)'s is 2.
    assert_eq!(m.route.attrs.local_pref, Some(2));
}

#[test]
fn falls_back_to_adj_rib_when_loc_rib_has_no_match() {
    let mut router = RouterRib::default();
    let peer = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let id = router.add_peer(peer);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id), 9)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let m = lookup(&router, &v4_request()).unwrap();
    assert_eq!(m.view, RibView::AdjInPre);
    assert_eq!(m.route.path_id, 9);
    assert_eq!(m.peer, Some(peer));
}

#[test]
fn view_precedence_prefers_adj_out_pre_over_adj_in_pre_when_both_match() {
    let mut router = RouterRib::default();
    let id = router.add_peer(peer_key(1, Ipv4Addr::new(192, 168, 0, 1)));
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    for ((post_policy, adj_rib_out), path_id) in [((false, false), 1), ((false, true), 2)] {
        rib.adj_rib_view_mut(post_policy, adj_rib_out)
            .routes
            .insert(
                "10.0.0.0/24".parse().unwrap(),
                Arc::new(MultiRoute {
                    paths: [route_from(Some(id), path_id)].into(),
                }),
            );
    }
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let m = lookup(&router, &v4_request()).unwrap();
    // adj_rib_out_pre (path 2) precedes adj_rib_in_pre (path 1) in
    // DEFAULT_VIEW_ORDER.
    assert_eq!(m.view, RibView::AdjOutPre);
    assert_eq!(m.route.path_id, 2);
}

#[test]
fn known_neighbor_selects_its_peer() {
    let mut router = RouterRib::default();
    let peer_a = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let peer_b = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    // `add_peer` also indexes each peer under its own address.
    let id_a = router.add_peer(peer_a);
    let id_b = router.add_peer(peer_b);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_a), 10), route_from(Some(id_b), 20)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let req = v4_request().neighbor(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2))));
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.route.path_id, 20);
    assert_eq!(m.peer, Some(peer_b));
}

#[test]
fn ambiguous_neighbor_picks_the_lowest_peer_address_among_matching_peers() {
    let mut router = RouterRib::default();
    // Same peer address resolves to three candidates (e.g. a flapping
    // session): one with no route for the looked-up prefix, and two
    // with a route, to prove the tie-break considers only the peers
    // that actually match.
    let no_hit = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let lowest_hit = peer_key(2, Ipv4Addr::new(192, 168, 0, 3));
    let higher_hit = peer_key(3, Ipv4Addr::new(192, 168, 0, 7));
    let ids = [no_hit, lowest_hit, higher_hit].map(|pk| router.add_peer(pk));
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(ids[2]), 70), route_from(Some(ids[1]), 30)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));
    let neighbor = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 100));
    for id in ids {
        router.peer_index.insert((RibContext::Global, neighbor), id);
    }

    let m = lookup(&router, &v4_request().neighbor(Some(neighbor))).unwrap();
    assert_eq!(m.route.path_id, 30);
    assert_eq!(m.peer, Some(lowest_hit));
}

#[test]
fn ambiguous_neighbor_prefers_the_longest_prefix_among_its_peers() {
    let mut router = RouterRib::default();
    let outsider = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let low = peer_key(2, Ipv4Addr::new(192, 168, 0, 3));
    let high = peer_key(3, Ipv4Addr::new(192, 168, 0, 7));
    let [id_outsider, id_low, id_high] = [outsider, low, high].map(|pk| router.add_peer(pk));
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    let view = rib.adj_rib_view_mut(false, false);
    for (prefix, id, path_id) in [
        ("10.0.0.0/16", id_low, 16),
        ("10.0.0.0/24", id_high, 24),
        ("10.0.0.0/28", id_outsider, 28),
    ] {
        view.routes.insert(
            prefix.parse().unwrap(),
            Arc::new(MultiRoute {
                paths: [route_from(Some(id), path_id)].into(),
            }),
        );
    }
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));
    let neighbor = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 100));
    for id in [id_low, id_high] {
        router.peer_index.insert((RibContext::Global, neighbor), id);
    }

    // The /28 is skipped (outsider is not a neighbor peer), and the /24 beats
    // the /16 despite its peer's higher address.
    let m = lookup(&router, &v4_request().neighbor(Some(neighbor))).unwrap();
    assert_eq!(m.prefix, "10.0.0.0/24".parse::<Ipv4Net>().unwrap());
    assert_eq!(m.route.path_id, 24);
    assert_eq!(m.peer, Some(high));
}

#[test]
fn known_neighbor_falls_back_to_a_shorter_prefix_from_its_peer() {
    let mut router = RouterRib::default();
    // The trie is shared: the deepest node (/24) belongs to another peer, so
    // the neighbor's own LPM is its /16, not a miss.
    let mine = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let other = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    let id_mine = router.add_peer(mine);
    let id_other = router.add_peer(other);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    let view = rib.adj_rib_view_mut(false, false);
    view.routes.insert(
        "10.0.0.0/16".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_mine), 16)].into(),
        }),
    );
    view.routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_other), 24)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let req = v4_request().neighbor(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.route.path_id, 16);
    assert_eq!(m.prefix, "10.0.0.0/16".parse::<Ipv4Net>().unwrap());
    assert_eq!(m.peer, Some(mine));
}

#[test]
fn known_neighbor_skips_views_without_its_peer() {
    let mut router = RouterRib::default();
    let mine = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let other = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    let id_mine = router.add_peer(mine);
    let id_other = router.add_peer(other);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    // adj-rib-out-pre comes first in DEFAULT_VIEW_ORDER but only has `other`.
    for ((post_policy, adj_rib_out), id, path_id) in
        [((false, true), id_other, 2), ((false, false), id_mine, 1)]
    {
        rib.adj_rib_view_mut(post_policy, adj_rib_out)
            .routes
            .insert(
                "10.0.0.0/24".parse().unwrap(),
                Arc::new(MultiRoute {
                    paths: [route_from(Some(id), path_id)].into(),
                }),
            );
    }
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let req = v4_request().neighbor(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.view, RibView::AdjInPre);
    assert_eq!(m.route.path_id, 1);
    assert_eq!(m.peer, Some(mine));
}

#[test]
fn unknown_neighbor_yields_no_match_even_if_other_peers_have_one() {
    let mut router = RouterRib::default();
    let id = router.add_peer(peer_key(1, Ipv4Addr::new(192, 168, 0, 1)));
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id), 1)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let req = v4_request().neighbor(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 99))));
    assert!(lookup(&router, &req).is_none());
}

#[test]
fn missing_neighbor_picks_the_lowest_peer_address_on_a_tie() {
    let mut router = RouterRib::default();
    let peer_a = peer_key(1, Ipv4Addr::new(192, 168, 0, 5));
    let peer_b = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    let id_a = router.add_peer(peer_a);
    let id_b = router.add_peer(peer_b);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_a), 10), route_from(Some(id_b), 20)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let m = lookup(&router, &v4_request()).unwrap();
    // 192.168.0.2 < 192.168.0.5
    assert_eq!(m.route.path_id, 20);
    assert_eq!(m.peer, Some(peer_b));
}

#[test]
fn l3vpn_ipv4_loc_rib_lookup_requires_the_matching_rd() {
    let rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 1 };
    let other_rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 2 };
    let mut rib = AfiSafiRib::<VpnRoutes<Ipv4Net>>::default();
    rib.loc_rib_mut().table_mut(rd).insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [labeled_from(None, 1, LabeledRouteExtra::default())].into(),
        }),
    );
    let router = router_with_table(RibContext::Global, AfiSafiTable::L3VpnIpv4Unicast(rib));

    let miss =
        LookupRequest::<family::L3VpnIpv4Unicast>::new(RibContext::Global, (other_rd, V4_ADDR));
    assert!(lookup(&router, &miss).is_none());

    let hit = LookupRequest::<family::L3VpnIpv4Unicast>::new(RibContext::Global, (rd, V4_ADDR));
    let m = lookup(&router, &hit).unwrap();
    assert_eq!(m.prefix.rd, rd);
    assert_eq!(m.route.path_id, 1);
    assert_eq!(m.view, RibView::Loc);
    assert_eq!(m.peer, None);
    assert_eq!(m.route.extra, LabeledRouteExtra::default());
}

#[test]
fn adj_rib_lookup_threads_peer_and_extra_for_labeled_families() {
    let mut router = RouterRib::default();
    let peer = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let id = router.add_peer(peer);
    let mut rib = AfiSafiRib::<LabeledRoutes<Ipv4Net>>::default();
    let extra = LabeledRouteExtra::Mpls(Box::new([MplsLabel::new([0, 0, 1])]));
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [labeled_from(Some(id), 1, extra.clone())].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4LabeledUnicast(rib));

    let req = LookupRequest::<family::Ipv4LabeledUnicast>::new(RibContext::Global, V4_ADDR);
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.view, RibView::AdjInPre);
    assert_eq!(m.peer, Some(peer));
    assert_eq!(m.route.extra, extra);
}

#[test]
fn lookup_only_reads_the_requested_family_table() {
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.loc_rib_mut().routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route(1)].into(),
        }),
    );
    let router = router_with_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let req = LookupRequest::<family::Ipv4LabeledUnicast>::new(RibContext::Global, V4_ADDR);
    assert!(lookup(&router, &req).is_none());
}

#[test]
fn view_order_can_be_overridden() {
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.loc_rib_mut().routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route(1)].into(),
        }),
    );
    let router = router_with_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    // Excluding `Loc` from the order means the same lookup now misses.
    let no_loc = [
        RibView::AdjOutPre,
        RibView::AdjOutPost,
        RibView::AdjInPost,
        RibView::AdjInPre,
    ];
    assert!(lookup(&router, &v4_request().view_order(&no_loc)).is_none());
}

#[test]
fn ipv6_unicast_lookup_matches_via_loc_rib() {
    let mut rib = AfiSafiRib::<Routes<Ipv6Net>>::default();
    rib.loc_rib_mut().routes.insert(
        "2001:db8::/32".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route(1)].into(),
        }),
    );
    let router = router_with_table(RibContext::Global, AfiSafiTable::Ipv6Unicast(rib));

    let req = LookupRequest::<family::Ipv6Unicast>::new(
        RibContext::Global,
        "2001:db8::1".parse().unwrap(),
    );
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.view, RibView::Loc);
    assert_eq!(m.prefix, "2001:db8::/32".parse::<Ipv6Net>().unwrap());
    assert_eq!(m.route.path_id, 1);
}

#[test]
fn ipv6_labeled_unicast_lookup_matches_via_adj_rib() {
    let mut router = RouterRib::default();
    let peer = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let id = router.add_peer(peer);
    let mut rib = AfiSafiRib::<LabeledRoutes<Ipv6Net>>::default();
    let extra = LabeledRouteExtra::Mpls(Box::new([MplsLabel::new([0, 0, 3])]));
    rib.adj_rib_view_mut(false, false).routes.insert(
        "2001:db8::/32".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [labeled_from(Some(id), 1, extra.clone())].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv6LabeledUnicast(rib));

    let req = LookupRequest::<family::Ipv6LabeledUnicast>::new(
        RibContext::Global,
        "2001:db8::1".parse().unwrap(),
    );
    let m = lookup(&router, &req).unwrap();
    assert_eq!(m.view, RibView::AdjInPre);
    assert_eq!(m.peer, Some(peer));
    assert_eq!(m.route.extra, extra);
}

#[test]
fn l3vpn_ipv6_unicast_lookup_requires_the_matching_rd() {
    let rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 1 };
    let other_rd = RouteDistinguisher::As2Administrator { asn2: 1, number: 2 };
    let mut rib = AfiSafiRib::<VpnRoutes<Ipv6Net>>::default();
    rib.loc_rib_mut().table_mut(rd).insert(
        "2001:db8::/32".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [labeled_from(None, 1, LabeledRouteExtra::default())].into(),
        }),
    );
    let router = router_with_table(RibContext::Global, AfiSafiTable::L3VpnIpv6Unicast(rib));
    let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let miss = LookupRequest::<family::L3VpnIpv6Unicast>::new(RibContext::Global, (other_rd, addr));
    assert!(lookup(&router, &miss).is_none());

    let hit = LookupRequest::<family::L3VpnIpv6Unicast>::new(RibContext::Global, (rd, addr));
    let m = lookup(&router, &hit).unwrap();
    assert_eq!(
        m.prefix,
        VpnPrefix {
            rd,
            prefix: "2001:db8::/32".parse().unwrap(),
        }
    );
    assert_eq!(m.route.path_id, 1);
    assert_eq!(m.view, RibView::Loc);
}

#[test]
fn loc_rib_hit_with_no_active_path_falls_through_to_adj_rib() {
    let mut router = RouterRib::default();
    let id = router.add_peer(peer_key(1, Ipv4Addr::new(192, 168, 0, 1)));
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    // loc-rib has an LPM hit, but its `MultiRoute` has no paths at all, so
    // `lookup_views` must not stop at `Loc` here -- it has to try the
    // adj-ribs next.
    rib.loc_rib_mut()
        .routes
        .insert("10.0.0.0/24".parse().unwrap(), Arc::default());
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id), 1)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let m = lookup(&router, &v4_request()).unwrap();
    assert_eq!(m.view, RibView::AdjInPre);
    assert_eq!(m.route.path_id, 1);
}

#[test]
fn loc_rib_empty_deepest_node_falls_back_to_a_shorter_loc_rib_prefix() {
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.loc_rib_mut().routes.insert(
        "10.0.0.0/16".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route(16)].into(),
        }),
    );
    rib.loc_rib_mut()
        .routes
        .insert("10.0.0.0/24".parse().unwrap(), Arc::default());
    let router = router_with_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let m = lookup(&router, &v4_request()).unwrap();
    assert_eq!(m.view, RibView::Loc);
    assert_eq!(m.prefix, "10.0.0.0/16".parse::<Ipv4Net>().unwrap());
}

#[test]
fn missing_neighbor_prefers_the_longest_prefix_over_a_lower_peer_address() {
    let mut router = RouterRib::default();
    let low = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let high = peer_key(2, Ipv4Addr::new(192, 168, 0, 9));
    let id_low = router.add_peer(low);
    let id_high = router.add_peer(high);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    let view = rib.adj_rib_view_mut(false, false);
    view.routes.insert(
        "10.0.0.0/16".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_low), 16)].into(),
        }),
    );
    view.routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_high), 24)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    let m = lookup(&router, &v4_request()).unwrap();
    assert_eq!(m.route.path_id, 24);
    assert_eq!(m.peer, Some(high));
}

#[test]
fn missing_neighbor_returns_the_active_path_of_the_lowest_address_peer() {
    let mut router = RouterRib::default();
    let lowest = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let other = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    let id_lowest = router.add_peer(lowest);
    let id_other = router.add_peer(other);
    let unmarked = |id, path_id| Route {
        path_marking: PathMarking::new(netcalyx_bmp_pkt::v4::PathStatus::empty(), None),
        ..route_from(Some(id), path_id)
    };
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [
                route_from(Some(id_other), 1),
                unmarked(id_lowest, 5),
                unmarked(id_lowest, 3),
            ]
            .into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));

    // `lowest` wins the tie-break; `other`'s BEST path is not considered, so
    // `lowest`'s own lowest path-id is returned.
    let m = lookup(&router, &v4_request()).unwrap();
    assert_eq!(m.peer, Some(lowest));
    assert_eq!(m.route.path_id, 3);
}

#[test]
fn removed_peer_routes_are_no_longer_returned() {
    let mut router = RouterRib::default();
    let gone = peer_key(1, Ipv4Addr::new(192, 168, 0, 1));
    let kept = peer_key(2, Ipv4Addr::new(192, 168, 0, 2));
    let id_gone = router.add_peer(gone);
    let id_kept = router.add_peer(kept);
    let mut rib = AfiSafiRib::<Routes<Ipv4Net>>::default();
    rib.adj_rib_view_mut(false, false).routes.insert(
        "10.0.0.0/24".parse().unwrap(),
        Arc::new(MultiRoute {
            paths: [route_from(Some(id_gone), 1), route_from(Some(id_kept), 2)].into(),
        }),
    );
    router.insert_table(RibContext::Global, AfiSafiTable::Ipv4Unicast(rib));
    router.remove_peer(&gone);

    let by_neighbor = v4_request().neighbor(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
    assert!(lookup(&router, &by_neighbor).is_none());

    let m = lookup(&router, &v4_request()).unwrap();
    assert_eq!(m.peer, Some(kept));
}
