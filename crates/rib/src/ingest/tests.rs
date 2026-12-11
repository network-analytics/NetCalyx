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

use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use netcalyx_bgp_pkt::BgpMessage;
use netcalyx_bgp_pkt::capabilities::{BgpCapability, MultiProtocolExtensionsCapability};
use netcalyx_bgp_pkt::nlri::{
    Ipv4MplsVpnUnicastAddress, Ipv4NlriMplsLabelsAddress, Ipv4Unicast, Ipv4UnicastAddress,
    Ipv6Unicast, Ipv6UnicastAddress, LabeledIpv4NextHop, LabeledNextHop, MplsLabel,
    RouteDistinguisher,
};
use netcalyx_bgp_pkt::open::{BgpOpenMessage, BgpOpenMessageParameter};
use netcalyx_bgp_pkt::path_attribute::{PathAttribute, PathAttributeValue};
use netcalyx_bgp_pkt::update::BgpUpdateMessage;
use netcalyx_bmp_pkt::v3::{
    BmpMessageValue, InitiationMessage, PeerDownNotificationMessage, PeerDownNotificationReason,
    PeerUpNotificationMessage, RouteMonitoringMessage, TerminationMessage,
};
use netcalyx_bmp_pkt::{BmpMessage, BmpPeerType, PeerHeader};
use netcalyx_iana::address_family::AddressType;

use super::markings::default_path_marking;
use super::*;
use crate::model::{AfiSafiTable, RibStore, RouterRib};
use crate::types::{AfiSafiType, RibView, TableId};
use netcalyx_bmp_pkt::v4::{
    GroupIndex, NlriIndex, PathMarking, PathStatus, RouteMonitoringTlvIndex,
};

fn nlri_index(position: u16) -> NlriIndex {
    NlriIndex::new(position).expect("NLRI positions are 1-based")
}

fn group_tlv_index(id: u16) -> RouteMonitoringTlvIndex {
    RouteMonitoringTlvIndex::Group(GroupIndex::new(id).expect("group ids are 15 bits"))
}

fn nlri_indices(positions: &[u16]) -> Vec<NlriIndex> {
    positions.iter().copied().map(nlri_index).collect()
}

fn header(last_octet: u8) -> PeerHeader {
    let addr = Ipv4Addr::new(192, 0, 2, last_octet);
    PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: false,
        },
        None,
        Some(IpAddr::V4(addr)),
        65000,
        addr,
        None,
    )
}

fn nlri() -> Ipv4UnicastAddress {
    Ipv4UnicastAddress::new_no_path_id(
        Ipv4Unicast::from_net("10.0.0.0/8".parse::<Ipv4Net>().unwrap()).unwrap(),
    )
}

fn update(peer: PeerHeader, withdraw: bool) -> BmpMessage {
    let (withdrawn, announced) = if withdraw {
        (vec![nlri()], vec![])
    } else {
        (vec![], vec![nlri()])
    };
    BmpMessage::V3(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            peer,
            BgpMessage::Update(BgpUpdateMessage::new(withdrawn, vec![], announced)),
        )
        .unwrap(),
    ))
}

fn message(update: BgpUpdateMessage) -> BmpMessage {
    BmpMessage::V3(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(header(1), BgpMessage::Update(update)).unwrap(),
    ))
}

fn mp_attr(value: PathAttributeValue) -> PathAttribute {
    PathAttribute::from(true, false, false, false, value).unwrap()
}

fn peer_up(peer: PeerHeader, families: &[AddressType]) -> BmpMessage {
    let open = || {
        let capabilities = families
            .iter()
            .map(|family| {
                BgpCapability::MultiProtocolExtensions(MultiProtocolExtensionsCapability::new(
                    *family,
                ))
            })
            .collect();
        BgpMessage::Open(BgpOpenMessage::new(
            64512,
            90,
            Ipv4Addr::new(192, 0, 2, 1),
            vec![BgpOpenMessageParameter::Capabilities(capabilities)],
        ))
    };
    BmpMessage::V3(BmpMessageValue::PeerUpNotification(
        PeerUpNotificationMessage::build(peer, None, None, None, open(), open(), vec![]).unwrap(),
    ))
}

/// Register `peer` the way a peer-up would, without touching any statistics.
fn register<I: AttrInterner>(store: &mut RibStore<I>, router: RouterId, peer: PeerHeader) {
    apply(
        store,
        &mut IngestStats::default(),
        &mut GcState::default(),
        router,
        peer_up(peer, &[]),
    );
}

#[test]
fn message_counters_include_both_bmp_versions() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    let v4_update = netcalyx_bmp_pkt::v4::RouteMonitoringMessage::build(
        header(1),
        BgpMessage::Update(BgpUpdateMessage::new(vec![], vec![], vec![nlri()])),
        vec![],
    )
    .unwrap();
    let v4_down = netcalyx_bmp_pkt::v4::PeerDownNotificationMessage::build(
        header(1),
        PeerDownNotificationReason::RemoteSystemClosedNoData,
        vec![],
    )
    .unwrap();
    let v3_down = PeerDownNotificationMessage::build(
        header(1),
        PeerDownNotificationReason::RemoteSystemClosedNoData,
    )
    .unwrap();
    let messages = [
        update(header(1), false),
        BmpMessage::V4(netcalyx_bmp_pkt::v4::BmpMessageValue::RouteMonitoring(
            v4_update,
        )),
        BmpMessage::V3(BmpMessageValue::PeerDownNotification(v3_down)),
        BmpMessage::V4(netcalyx_bmp_pkt::v4::BmpMessageValue::PeerDownNotification(
            v4_down,
        )),
    ];

    for msg in messages {
        apply(&mut store, &mut stats, &mut gc, router, msg);
    }

    assert_eq!(stats.total_messages, 4);
    assert_eq!(stats.route_monitoring, 2);
    assert_eq!(stats.peer_down, 2);
    assert_eq!(stats.skipped, 0);
    assert_eq!(gc.stats_since_gc().route_monitoring, 2);
    assert_eq!(gc.stats_since_gc().peer_down, 2);
}

#[test]
fn updates_use_the_selected_rib_view() {
    let mut cases = vec![
        (
            BmpPeerType::LocRibInstancePeer { filtered: false },
            RibView::Loc,
        ),
        (
            BmpPeerType::LocRibInstancePeer { filtered: true },
            RibView::Loc,
        ),
        (BmpPeerType::Experimental251 { flags: 0 }, RibView::AdjInPre),
    ];
    for (post_policy, adj_rib_out, view) in [
        (false, false, RibView::AdjInPre),
        (true, false, RibView::AdjInPost),
        (false, true, RibView::AdjOutPre),
        (true, true, RibView::AdjOutPost),
    ] {
        cases.extend([
            (
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy,
                    asn2: false,
                    adj_rib_out,
                },
                view,
            ),
            (
                BmpPeerType::RdInstancePeer {
                    ipv6: false,
                    post_policy,
                    asn2: false,
                    adj_rib_out,
                },
                view,
            ),
            (
                BmpPeerType::LocalInstancePeer {
                    ipv6: false,
                    post_policy,
                    asn2: false,
                    adj_rib_out,
                },
                view,
            ),
        ]);
    }

    for (peer_type, view) in cases {
        let router = "198.51.100.1".parse().unwrap();
        let mut store: RibStore = RibStore::default();
        let mut stats = IngestStats::default();
        let mut gc = GcState::default();
        let peer = PeerHeader::new(
            peer_type,
            None,
            Some("192.0.2.1".parse().unwrap()),
            65000,
            Ipv4Addr::new(192, 0, 2, 1),
            None,
        );
        register(&mut store, router, peer.clone());
        let v6 = Ipv6UnicastAddress::new(
            None,
            Ipv6Unicast::from_net("2001:db8::/32".parse().unwrap()).unwrap(),
        );
        let announcement = BgpUpdateMessage::new(
            vec![],
            vec![mp_attr(PathAttributeValue::MpReach(MpReach::Ipv6Unicast {
                next_hop_global: "2001:db8::1".parse().unwrap(),
                next_hop_local: None,
                nlri: vec![v6],
            }))],
            vec![nlri()],
        );
        let rm =
            RouteMonitoringMessage::build(peer.clone(), BgpMessage::Update(announcement)).unwrap();
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            BmpMessage::V3(BmpMessageValue::RouteMonitoring(rm)),
        );
        let rib = &store.ribs[&router];
        assert_eq!(rib.peers.len(), 1);
        let v4_table = &rib
            .table(&TableId {
                context: RibContext::Global,
                afi_safi: AfiSafiType::Ipv4Unicast,
            })
            .unwrap();
        let v6_table = &rib
            .table(&TableId {
                context: RibContext::Global,
                afi_safi: AfiSafiType::Ipv6Unicast,
            })
            .unwrap();
        let AfiSafiTable::Ipv4Unicast(v4_family) = v4_table.as_ref() else {
            panic!("wrong family")
        };
        let AfiSafiTable::Ipv6Unicast(v6_family) = v6_table.as_ref() else {
            panic!("wrong family")
        };
        for candidate in [
            RibView::Loc,
            RibView::AdjInPre,
            RibView::AdjInPost,
            RibView::AdjOutPre,
            RibView::AdjOutPost,
        ] {
            assert_eq!(v4_family.view(candidate).is_some(), candidate == view);
            assert_eq!(v6_family.view(candidate).is_some(), candidate == view);
        }

        let withdrawal = BgpUpdateMessage::new(
            vec![nlri()],
            vec![mp_attr(PathAttributeValue::MpUnreach(
                MpUnreach::Ipv6Unicast { nlri: vec![v6] },
            ))],
            vec![],
        );
        let rm = RouteMonitoringMessage::build(peer, BgpMessage::Update(withdrawal)).unwrap();
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            BmpMessage::V3(BmpMessageValue::RouteMonitoring(rm)),
        );
        assert_eq!(stats.routes_withdrawn, 2);
    }
}

#[test]
fn shared_prefix_withdrawal_preserves_other_peers_and_snapshots() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    register(&mut store, router, header(2));
    for peer in [1, 2] {
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            update(header(peer), false),
        );
    }
    let snapshot = Arc::clone(store.ribs.get(&router).unwrap());
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), true),
    );
    let table = |rib: &RouterRib| {
        let table = rib
            .table(&TableId {
                context: RibContext::Global,
                afi_safi: AfiSafiType::Ipv4Unicast,
            })
            .unwrap();
        table.route_count()
    };
    assert_eq!(table(&snapshot), 2);
    assert_eq!(table(store.ribs.get(&router).unwrap()), 1);
    let rib = store.ribs.get(&router).unwrap();
    let table = rib
        .table(&TableId {
            context: RibContext::Global,
            afi_safi: AfiSafiType::Ipv4Unicast,
        })
        .unwrap();
    let AfiSafiTable::Ipv4Unicast(family) = table.as_ref() else {
        panic!("wrong family")
    };
    assert_eq!(family.view(RibView::AdjInPre).unwrap().routes.len(), 1);
    assert_eq!(stats.routes_withdrawn, 1);
}

#[test]
fn termination_removes_only_the_named_router() {
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    let first = "198.51.100.1".parse().unwrap();
    let second = "198.51.100.2".parse().unwrap();
    for router in [first, second] {
        register(&mut store, router, header(1));
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            update(header(1), false),
        );
    }
    let msg = BmpMessage::V3(BmpMessageValue::Termination(TerminationMessage::new(
        vec![],
    )));
    apply(&mut store, &mut stats, &mut gc, first, msg);
    assert!(!store.ribs.contains_key(&first));
    assert!(store.ribs.contains_key(&second));
}

#[test]
fn peer_down_removes_only_that_peers_routes() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    register(&mut store, router, header(2));
    for peer in [1, 2] {
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            update(header(peer), false),
        );
    }

    let down = BmpMessage::V3(BmpMessageValue::PeerDownNotification(
        PeerDownNotificationMessage::build(
            header(1),
            PeerDownNotificationReason::RemoteSystemClosedNoData,
        )
        .unwrap(),
    ));
    apply(&mut store, &mut stats, &mut gc, router, down);
    let rib = store.ribs.get(&router).unwrap();
    assert_eq!(rib.peers.len(), 1);
    assert_eq!(rib.tables().map(|(_, t)| t.route_count()).sum::<usize>(), 1);
}

#[test]
fn peer_up_registers_peer_and_resets_previous_session() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        peer_up(header(1), &[]),
    );
    assert_eq!(stats.peer_up, 1);
    assert_eq!(store.ribs[&router].peers.len(), 1);
    assert_eq!(store.ribs[&router].table_count(), 0);

    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), false),
    );
    register(&mut store, router, header(2));
    assert_eq!(store.ribs[&router].peers.len(), 2);
    assert_eq!(routes(&store, router), 1);

    register(&mut store, router, header(1));
    assert_eq!(store.ribs[&router].peers.len(), 2);
    assert_eq!(routes(&store, router), 0);
}

#[test]
fn loc_rib_peer_ups_merge_and_add_empty_tables() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    let loc = PeerHeader::new(
        BmpPeerType::LocRibInstancePeer { filtered: false },
        None,
        None,
        65000,
        Ipv4Addr::new(192, 0, 2, 1),
        None,
    );
    for family in [AddressType::Ipv4Unicast, AddressType::Ipv6Unicast] {
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            peer_up(loc.clone(), &[family]),
        );
    }
    let rib = &store.ribs[&router];
    assert_eq!(rib.peers.len(), 1);
    assert_eq!(rib.table_count(), 2);

    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(loc.clone(), false),
    );
    assert_eq!(routes(&store, router), 1);
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        peer_up(loc, &[AddressType::Ipv4Unicast]),
    );
    assert_eq!(routes(&store, router), 1);
}

#[test]
fn initiation_resets_the_router_rib() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), false),
    );
    let init = BmpMessage::V3(BmpMessageValue::Initiation(InitiationMessage::new(vec![])));
    apply(&mut store, &mut stats, &mut gc, router, init);
    let rib = &store.ribs[&router];
    assert_eq!(rib.peers.len(), 0);
    assert_eq!(rib.table_count(), 0);
}

fn routes(store: &RibStore, router: RouterId) -> usize {
    store.ribs[&router]
        .tables()
        .map(|(_, t)| t.route_count())
        .sum()
}

#[test]
fn add_path_withdraws_only_the_named_path() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    let paths = [1, 2].map(|id| Ipv4UnicastAddress::new(Some(id), nlri().network()));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![], vec![], paths.to_vec())),
    );
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![paths[0]], vec![], vec![])),
    );
    let rib = &store.ribs[&router];
    let table = &rib
        .table(&TableId {
            context: RibContext::Global,
            afi_safi: AfiSafiType::Ipv4Unicast,
        })
        .unwrap();
    let AfiSafiTable::Ipv4Unicast(family) = table.as_ref() else {
        panic!("wrong family")
    };
    let paths = &family
        .view(RibView::AdjInPre)
        .unwrap()
        .routes
        .get(&nlri().network().address())
        .unwrap()
        .paths;
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].path_id, 2);
}

#[test]
fn bmp_v4_path_marking_is_stored() {
    use netcalyx_bmp_pkt::v4::{
        BmpMessageValue, RouteMonitoringMessage, RouteMonitoringTlv, RouteMonitoringTlvValue,
    };
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    let route = |prefix: &str| {
        Ipv4UnicastAddress::new_no_path_id(
            Ipv4Unicast::from_net(prefix.parse::<Ipv4Net>().unwrap()).unwrap(),
        )
    };
    let (grouped_first, directly_marked, grouped_second, default_marked) = (
        route("10.1.0.0/16"),
        route("10.2.0.0/16"),
        route("10.3.0.0/16"),
        route("10.4.0.0/16"),
    );
    let group_index = group_tlv_index(1);
    let group = RouteMonitoringTlv::build(
        group_index,
        RouteMonitoringTlvValue::GroupTlv(nlri_indices(&[3, 4, 5])),
    )
    .unwrap();
    let group_marking = RouteMonitoringTlv::build(
        group_index,
        RouteMonitoringTlvValue::PathMarking(PathMarking::new(PathStatus::PRIMARY, None)),
    )
    .unwrap();
    let direct_marking = RouteMonitoringTlv::build(
        nlri_index(4).into(),
        RouteMonitoringTlvValue::PathMarking(PathMarking::new(PathStatus::BEST, None)),
    )
    .unwrap();
    let default_marking = RouteMonitoringTlv::build(
        RouteMonitoringTlvIndex::Message,
        RouteMonitoringTlvValue::PathMarking(PathMarking::new(PathStatus::BACKUP, None)),
    )
    .unwrap();
    let unreachable_v6 = Ipv6UnicastAddress::new(
        None,
        Ipv6Unicast::from_net("2001:db8::/32".parse().unwrap()).unwrap(),
    );
    let rm = RouteMonitoringMessage::build(
        header(1),
        BgpMessage::Update(BgpUpdateMessage::new(
            vec![nlri()],
            vec![
                mp_attr(PathAttributeValue::MpUnreach(MpUnreach::Ipv6Unicast {
                    nlri: vec![unreachable_v6],
                })),
                mp_attr(PathAttributeValue::MpReach(MpReach::Ipv4Unicast {
                    next_hop: "192.0.2.1".parse().unwrap(),
                    next_hop_local: None,
                    nlri: vec![grouped_first, directly_marked],
                })),
            ],
            vec![grouped_second, default_marked],
        )),
        vec![group, group_marking, direct_marking, default_marking],
    )
    .unwrap();
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        BmpMessage::V4(BmpMessageValue::RouteMonitoring(rm)),
    );
    let table = &store.ribs[&router]
        .table(&TableId {
            context: RibContext::Global,
            afi_safi: AfiSafiType::Ipv4Unicast,
        })
        .unwrap();
    let AfiSafiTable::Ipv4Unicast(family) = table.as_ref() else {
        panic!("wrong family")
    };
    let routes = &family.view(RibView::AdjInPre).unwrap().routes;
    let marking_for = |route: &Ipv4UnicastAddress| {
        routes.get(&route.network().address()).unwrap().paths[0].path_marking
    };
    assert_eq!(
        marking_for(&grouped_first),
        PathMarking::new(PathStatus::PRIMARY, None)
    );
    assert_eq!(
        marking_for(&directly_marked),
        PathMarking::new(PathStatus::BEST, None)
    );
    assert_eq!(
        marking_for(&grouped_second),
        PathMarking::new(PathStatus::PRIMARY, None)
    );
    assert_eq!(
        marking_for(&default_marked),
        PathMarking::new(PathStatus::BACKUP, None)
    );
}

#[test]
fn path_marking_uses_first_matching_group_and_direct_markings_take_precedence() {
    use netcalyx_bmp_pkt::v4::{
        RouteMonitoringMessage, RouteMonitoringTlv, RouteMonitoringTlvValue,
    };

    let first_group = group_tlv_index(1);
    let second_group = group_tlv_index(2);
    let missing_group = group_tlv_index(3);
    let marking = |index, status| {
        RouteMonitoringTlv::build(
            index,
            RouteMonitoringTlvValue::PathMarking(PathMarking::new(status, None)),
        )
        .unwrap()
    };
    let group = |index, indices| {
        RouteMonitoringTlv::build(index, RouteMonitoringTlvValue::GroupTlv(indices)).unwrap()
    };
    let rm = RouteMonitoringMessage::build(
        header(1),
        BgpMessage::Update(BgpUpdateMessage::new(vec![], vec![], vec![])),
        vec![
            marking(first_group, PathStatus::PRIMARY),
            marking(second_group, PathStatus::BEST),
            marking(first_group, PathStatus::BACKUP),
            marking(missing_group, PathStatus::BEST),
            marking(nlri_index(3).into(), PathStatus::BACKUP),
            marking(nlri_index(3).into(), PathStatus::BEST),
            marking(RouteMonitoringTlvIndex::Message, PathStatus::BACKUP),
            marking(RouteMonitoringTlvIndex::Message, PathStatus::BEST),
            group(first_group, nlri_indices(&[1])),
            group(second_group, nlri_indices(&[2, 3])),
            group(first_group, nlri_indices(&[2, 3, 4])),
        ],
    )
    .unwrap();
    let markings = extract_path_markings(&rm);
    assert_eq!(markings.by_nlri.len(), 3);
    assert_eq!(
        markings.for_nlri(nlri_index(1)),
        PathMarking::new(PathStatus::PRIMARY, None)
    );
    assert_eq!(
        markings.for_nlri(nlri_index(2)),
        PathMarking::new(PathStatus::BEST, None)
    );
    assert_eq!(
        markings.for_nlri(nlri_index(3)),
        PathMarking::new(PathStatus::BACKUP, None)
    );
    assert!(!markings.by_nlri.contains_key(&nlri_index(4)));
    assert_eq!(
        markings.for_nlri(nlri_index(4)),
        PathMarking::new(PathStatus::BACKUP, None)
    );
    assert_eq!(
        markings.for_nlri(nlri_index(5)),
        PathMarking::new(PathStatus::BACKUP, None)
    );
}

#[test]
fn group_tlvs_without_path_markings_produce_no_markings() {
    use netcalyx_bmp_pkt::v4::{
        RouteMonitoringMessage, RouteMonitoringTlv, RouteMonitoringTlvValue,
    };
    let rm = RouteMonitoringMessage::build(
        header(1),
        BgpMessage::Update(BgpUpdateMessage::new(vec![], vec![], vec![])),
        vec![
            RouteMonitoringTlv::build(
                group_tlv_index(1),
                RouteMonitoringTlvValue::GroupTlv(nlri_indices(&[1, 2])),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let markings = extract_path_markings(&rm);
    assert!(markings.by_nlri.is_empty());
    assert!(markings.default.is_none());
    assert_eq!(markings.for_nlri(nlri_index(1)), default_path_marking());
}

#[test]
fn multiple_mp_attributes_are_applied_and_unsupported_counted() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    let reach = |nlri| {
        mp_attr(PathAttributeValue::MpReach(MpReach::Ipv4Unicast {
            next_hop: "192.0.2.1".parse().unwrap(),
            next_hop_local: None,
            nlri,
        }))
    };
    let second = Ipv4UnicastAddress::new_no_path_id(
        Ipv4Unicast::from_net("10.1.0.0/16".parse().unwrap()).unwrap(),
    );
    let unsupported = mp_attr(PathAttributeValue::MpReach(MpReach::Ipv4Multicast {
        next_hop: "192.0.2.1".parse().unwrap(),
        next_hop_local: None,
        nlri: vec![],
    }));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(
            vec![],
            vec![reach(vec![nlri()]), reach(vec![second]), unsupported],
            vec![],
        )),
    );
    assert_eq!(
        store.ribs[&router]
            .tables()
            .map(|(_, t)| t.route_count())
            .sum::<usize>(),
        2
    );
    assert_eq!(stats.unsupported_mp, 1);
}

#[test]
fn vpn_withdrawal_prunes_rd_and_preserves_snapshot() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    let rd = RouteDistinguisher::As2Administrator {
        asn2: 65000,
        number: 42,
    };
    let entry = Ipv4MplsVpnUnicastAddress::new(
        Some(7),
        rd,
        vec![MplsLabel::new([0, 0, 1])],
        nlri().network(),
    );
    let reach = mp_attr(PathAttributeValue::MpReach(MpReach::Ipv4MplsVpnUnicast {
        next_hop: LabeledNextHop::Ipv4(LabeledIpv4NextHop::new(rd, Ipv4Addr::LOCALHOST)),
        nlri: vec![entry.clone()],
    }));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![], vec![reach], vec![])),
    );
    let snapshot = Arc::clone(&store.ribs[&router]);
    let unreach = mp_attr(PathAttributeValue::MpUnreach(
        MpUnreach::Ipv4MplsVpnUnicast { nlri: vec![entry] },
    ));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![], vec![unreach], vec![])),
    );
    let key = TableId {
        context: RibContext::Global,
        afi_safi: AfiSafiType::L3VpnIpv4Unicast,
    };
    let family = |rib: &RouterRib| match rib.table(&key).unwrap().as_ref() {
        AfiSafiTable::L3VpnIpv4Unicast(f) => f.view(RibView::AdjInPre).unwrap().tables.len(),
        _ => panic!("wrong family"),
    };
    assert_eq!(family(&snapshot), 1);
    assert_eq!(family(&store.ribs[&router]), 0);
}

#[test]
fn withdrawal_matching_nothing_does_not_copy_shared_state() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    register(&mut store, router, header(2));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), false),
    );
    let snapshot = Arc::clone(&store.ribs[&router]);

    // Another peer withdraws a prefix it never announced.
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(2), true),
    );

    let key = TableId {
        context: RibContext::Global,
        afi_safi: AfiSafiType::Ipv4Unicast,
    };
    let before = &snapshot.table(&key).unwrap();
    let after = &store.ribs[&router].table(&key).unwrap();
    assert!(Arc::ptr_eq(before, after));
    assert_eq!(stats.routes_withdrawn, 0);
}

/// Peer 1 announces with `reach`; then `unreach` is withdrawn by peer 2 (which
/// never announced it) and the table must stay shared with the snapshot.
fn assert_unmatched_withdrawal_keeps_table_shared(
    reach: PathAttributeValue,
    unreach: PathAttributeValue,
    afi_safi: AfiSafiType,
) {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    register(&mut store, router, header(2));
    let from_peer = |peer: u8, attr: PathAttributeValue| {
        BmpMessage::V3(BmpMessageValue::RouteMonitoring(
            RouteMonitoringMessage::build(
                header(peer),
                BgpMessage::Update(BgpUpdateMessage::new(vec![], vec![mp_attr(attr)], vec![])),
            )
            .unwrap(),
        ))
    };

    apply(&mut store, &mut stats, &mut gc, router, from_peer(1, reach));
    let snapshot = Arc::clone(&store.ribs[&router]);
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        from_peer(2, unreach),
    );

    let key = TableId {
        context: RibContext::Global,
        afi_safi,
    };
    assert!(Arc::ptr_eq(
        snapshot.table(&key).unwrap(),
        store.ribs[&router].table(&key).unwrap()
    ));
    assert_eq!(stats.routes_withdrawn, 0);
}

#[test]
fn unmatched_withdrawal_does_not_copy_ipv6_unicast_table() {
    let entry = Ipv6UnicastAddress::new(
        None,
        Ipv6Unicast::from_net("2001:db8::/32".parse().unwrap()).unwrap(),
    );
    assert_unmatched_withdrawal_keeps_table_shared(
        PathAttributeValue::MpReach(MpReach::Ipv6Unicast {
            next_hop_global: "2001:db8::1".parse().unwrap(),
            next_hop_local: None,
            nlri: vec![entry],
        }),
        PathAttributeValue::MpUnreach(MpUnreach::Ipv6Unicast { nlri: vec![entry] }),
        AfiSafiType::Ipv6Unicast,
    );
}

#[test]
fn unmatched_withdrawal_does_not_copy_labeled_table() {
    let entry = Ipv4NlriMplsLabelsAddress::new_no_path_id(
        vec![MplsLabel::new([0, 0, 1])],
        "10.0.0.0/8".parse().unwrap(),
    )
    .unwrap();
    assert_unmatched_withdrawal_keeps_table_shared(
        PathAttributeValue::MpReach(MpReach::Ipv4NlriMplsLabels {
            next_hop: "192.0.2.1".parse().unwrap(),
            next_hop_local: None,
            nlri: vec![entry.clone()],
        }),
        PathAttributeValue::MpUnreach(MpUnreach::Ipv4NlriMplsLabels { nlri: vec![entry] }),
        AfiSafiType::Ipv4LabeledUnicast,
    );
}

#[test]
fn unmatched_withdrawal_does_not_copy_vpn_table() {
    let rd = RouteDistinguisher::As2Administrator {
        asn2: 65000,
        number: 42,
    };
    let entry =
        Ipv4MplsVpnUnicastAddress::new(None, rd, vec![MplsLabel::new([0, 0, 1])], nlri().network());
    let other_rd = Ipv4MplsVpnUnicastAddress::new(
        None,
        RouteDistinguisher::As2Administrator {
            asn2: 65000,
            number: 43,
        },
        vec![MplsLabel::new([0, 0, 1])],
        nlri().network(),
    );
    let reach = PathAttributeValue::MpReach(MpReach::Ipv4MplsVpnUnicast {
        next_hop: LabeledNextHop::Ipv4(LabeledIpv4NextHop::new(rd, Ipv4Addr::LOCALHOST)),
        nlri: vec![entry.clone()],
    });
    // Another peer withdrawing the same route, and the same peer withdrawing
    // the prefix under a different RD, must both leave the table shared.
    assert_unmatched_withdrawal_keeps_table_shared(
        reach.clone(),
        PathAttributeValue::MpUnreach(MpUnreach::Ipv4MplsVpnUnicast { nlri: vec![entry] }),
        AfiSafiType::L3VpnIpv4Unicast,
    );
    assert_unmatched_withdrawal_keeps_table_shared(
        reach,
        PathAttributeValue::MpUnreach(MpUnreach::Ipv4MplsVpnUnicast {
            nlri: vec![other_rd],
        }),
        AfiSafiType::L3VpnIpv4Unicast,
    );
}

#[test]
fn messages_from_unknown_peers_are_skipped() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    for withdraw in [true, false] {
        apply(
            &mut store,
            &mut stats,
            &mut gc,
            router,
            update(header(1), withdraw),
        );
    }
    assert_eq!(stats.unknown_peer, 2);
    assert!(!store.ribs.contains_key(&router));

    register(&mut store, router, header(1));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(2), false),
    );
    assert_eq!(stats.unknown_peer, 3);
    assert_eq!(store.ribs[&router].peers.len(), 1);
    assert_eq!(store.ribs[&router].table_count(), 0);
}

#[test]
fn missing_withdrawals_do_not_create_state() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), true),
    );
    assert_eq!(store.ribs[&router].table_count(), 0);

    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), false),
    );
    let missing = mp_attr(PathAttributeValue::MpUnreach(MpUnreach::Ipv6Unicast {
        nlri: vec![],
    }));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![nlri()], vec![missing], vec![])),
    );
    assert_eq!(store.ribs[&router].table_count(), 1);
}

#[test]
fn end_of_rib_and_gc_are_independent_of_stats_reset() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store = RibStore::<crate::StrongAttrStore>::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    assert_eq!(gc.last_gc(), None);
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![], vec![], vec![])),
    );
    assert_eq!(stats.eor_count, 1);
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), false),
    );
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), true),
    );
    gc.stats_since_gc.routes_withdrawn = GC_WITHDRAWAL_THRESHOLD - 1;
    default_gc_policy(&mut GcContext::new(&mut gc, &mut store, &mut stats));
    assert_eq!(stats.gc_runs, 0);
    stats = IngestStats::default();
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), false),
    );
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        update(header(1), true),
    );
    assert_eq!(
        gc.stats_since_gc().routes_withdrawn,
        GC_WITHDRAWAL_THRESHOLD
    );
    default_gc_policy(&mut GcContext::new(&mut gc, &mut store, &mut stats));
    assert_eq!(stats.gc_runs, 1);
    assert!(gc.last_gc().is_some());
    assert_eq!(gc.stats_since_gc(), &IngestStats::default());
}

#[test]
fn default_gc_policy_tracks_peer_down_and_router_clear() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store = RibStore::<crate::StrongAttrStore>::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    let down = BmpMessage::V3(BmpMessageValue::PeerDownNotification(
        PeerDownNotificationMessage::build(
            header(1),
            PeerDownNotificationReason::RemoteSystemClosedNoData,
        )
        .unwrap(),
    ));
    apply(&mut store, &mut stats, &mut gc, router, down);
    assert_eq!(gc.stats_since_gc().peer_down, 1);
    default_gc_policy(&mut GcContext::new(&mut gc, &mut store, &mut stats));
    assert_eq!(stats.gc_runs, 1);
    default_gc_policy(&mut GcContext::new(&mut gc, &mut store, &mut stats));
    assert_eq!(stats.gc_runs, 1);
    clear_router(&mut store, &mut gc, router);
    assert_eq!(gc.router_clears_since_gc(), 1);
    default_gc_policy(&mut GcContext::new(&mut gc, &mut store, &mut stats));
    assert_eq!(gc.router_clears_since_gc(), 0);
    assert_eq!(stats.gc_runs, 2);
}

#[test]
fn default_policy_skips_weak_but_manual_gc_is_accounted() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store = RibStore::<crate::interner::WeakAttrStore>::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    clear_router(&mut store, &mut gc, router);
    default_gc_policy(&mut GcContext::new(&mut gc, &mut store, &mut stats));
    assert_eq!(stats.gc_runs, 0);
    assert_eq!(gc.router_clears_since_gc(), 1);
    assert!(gc.last_gc().is_none());
    gc.run_gc(&mut store, &mut stats);
    assert_eq!(stats.gc_runs, 1);
    assert_eq!(gc.router_clears_since_gc(), 0);
    assert!(gc.last_gc().is_some());
}

#[test]
fn ipv6_mp_reach_and_unreach_keep_next_hops_and_path_id() {
    let router = "198.51.100.1".parse().unwrap();
    let mut store: RibStore = RibStore::default();
    let mut stats = IngestStats::default();
    let mut gc = GcState::default();
    register(&mut store, router, header(1));
    let network = Ipv6Unicast::from_net("2001:db8::/32".parse().unwrap()).unwrap();
    let entry = Ipv6UnicastAddress::new(Some(9), network);
    let global = "2001:db8::1".parse().unwrap();
    let local = "fe80::1".parse().unwrap();
    let reach = mp_attr(PathAttributeValue::MpReach(MpReach::Ipv6Unicast {
        next_hop_global: global,
        next_hop_local: Some(local),
        nlri: vec![entry],
    }));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![], vec![reach], vec![])),
    );
    let key = TableId {
        context: RibContext::Global,
        afi_safi: AfiSafiType::Ipv6Unicast,
    };
    let AfiSafiTable::Ipv6Unicast(family) = store.ribs[&router].table(&key).unwrap().as_ref()
    else {
        panic!("wrong family")
    };
    let paths = &family
        .view(RibView::AdjInPre)
        .unwrap()
        .routes
        .get(&network.address())
        .unwrap()
        .paths;
    assert_eq!(paths[0].path_id, 9);
    assert_eq!(paths[0].attrs.next_hop, Some(IpAddr::V6(global)));
    assert_eq!(paths[0].attrs.link_local_next_hop, Some(local));
    let unreach = mp_attr(PathAttributeValue::MpUnreach(MpUnreach::Ipv6Unicast {
        nlri: vec![entry],
    }));
    apply(
        &mut store,
        &mut stats,
        &mut gc,
        router,
        message(BgpUpdateMessage::new(vec![], vec![unreach], vec![])),
    );
    assert_eq!(store.ribs[&router].table(&key).unwrap().route_count(), 0);
}
