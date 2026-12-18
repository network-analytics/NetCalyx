// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2022-present The NetGauze Authors.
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

#[cfg(feature = "codec")]
use crate::codec::BmpCodec;
use crate::v4::*;
use crate::wire::deserializer::v4::*;
use crate::wire::deserializer::{
    BmpMessageParsingError, BmpParsingContext, LocatedBmpMessageParsingError,
};
use crate::wire::serializer::BmpMessageWritingError;
use crate::wire::serializer::v4::BmpMessageValueWritingError;
use crate::*;
#[cfg(feature = "codec")]
use bytes::BytesMut;
#[cfg(not(feature = "fuzz"))]
use chrono::TimeZone;
use ipnet::Ipv4Net;
use netcalyx_bgp_pkt::BgpMessage;
use netcalyx_bgp_pkt::capabilities::{
    AddPathAddressFamily, AddPathCapability, BgpCapability, MultipleLabel, MultipleLabelsCapability,
};
use netcalyx_bgp_pkt::nlri::{
    Ipv4NlriMplsLabelsAddress, Ipv4Unicast, Ipv4UnicastAddress, MplsLabel,
};
use netcalyx_bgp_pkt::path_attribute::{
    As4PathSegment, AsPath, AsPathSegmentType, MpReach, MultiExitDiscriminator, NextHop, Origin,
    PathAttribute, PathAttributeValue,
};
use netcalyx_bgp_pkt::update::BgpUpdateMessage;
use netcalyx_bgp_pkt::wire::deserializer::update::BgpUpdateMessageParsingError;
use netcalyx_bgp_pkt::wire::deserializer::{
    AddPathMap, BgpMessageParsingError, BgpParsingContext, Ipv4PrefixParsingError,
    MultipleLabelsMap,
};
use netcalyx_iana::address_family::AddressType;
use netcalyx_parse_utils::Span;
use netcalyx_parse_utils::test_helpers::{
    test_parse_error, test_parse_error_with_one_input, test_parsed_completely,
    test_parsed_completely_with_one_input, test_write,
};
use nom::error::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
#[cfg(feature = "codec")]
use tokio_util::codec::{Decoder, Encoder};

#[test]
fn test_bmp_v4_route_monitoring() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
        0x02, 0x34, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x34, 0x64, 0x91, 0xa6, 0xa2, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x06, 0x00, 0x00, 0x67, 0x6c, 0x6f, 0x62, 0x61, 0x6c,
        0x00, 0x64, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x32, 0x00,
        0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x00, 0x32, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02,
        0x00, 0x0e, 0x02, 0x03, 0x00, 0x01, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x13, 0x20, 0xc6, 0x33, 0x64, 0x13,
    ];

    let good = BmpMessage::V4(v4::BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new_no_path_id(
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::VrfTableName("global".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::Unknown {
                        code: 100,
                        value: vec![0x00, 0x00, 0x00, 0x0a],
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);

    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_v4_route_monitoring_with_groups() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x8c, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
        0x02, 0x34, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x34, 0x64, 0x91, 0xa6, 0xa2, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x02, 0x00, 0x08, 0x84, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03,
        0x00, 0x04, 0x00, 0x03, 0x00, 0x06, 0x00, 0x00, 0x67, 0x6c, 0x6f, 0x62, 0x61, 0x6c, 0x00,
        0x64, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x32, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x32, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00,
        0x0e, 0x02, 0x03, 0x00, 0x01, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x13,
        0x20, 0xc6, 0x33, 0x64, 0x13,
    ];

    let good = BmpMessage::V4(v4::BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new_no_path_id(
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Group(GroupIndex::new(1024).unwrap()),
                    RouteMonitoringTlvValue::GroupTlv(
                        [1, 2, 3, 4]
                            .map(|position| NlriIndex::new(position).unwrap())
                            .to_vec(),
                    ),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::VrfTableName("global".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::Unknown {
                        code: 100,
                        value: vec![0x00, 0x00, 0x00, 0x0a],
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
fn test_bmp_v4_route_monitoring_with_stateless_parsing() -> Result<(), BmpMessageWritingError> {
    let good_wire: [u8; 120] = [
        4, 0, 0, 0, 120, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192,
        0, 2, 52, 0, 1, 0, 0, 192, 0, 2, 52, 100, 145, 166, 162, 0, 13, 81, 82, 0, 1, 0, 6, 0, 0,
        69, 4, 0, 1, 1, 3, 0, 4, 0, 54, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 0, 54, 2, 0, 0, 0, 22, 64, 1, 1, 0, 80, 2, 0, 14, 2, 3, 0, 1,
        0, 56, 0, 1, 0, 0, 0, 1, 0, 19, 0, 0, 0, 69, 32, 198, 51, 100, 19,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new(
                    Some(69),
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::StatelessParsing(BgpCapability::AddPath(
                        AddPathCapability::new(vec![AddPathAddressFamily::new(
                            AddressType::Ipv4Unicast,
                            true,
                            true,
                        )]),
                    )),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;
    Ok(())
}

#[test]
#[cfg(feature = "codec")]
fn test_bmp_v4_stateless_multiple_labels_uses_current_direction() {
    let peer_header = PeerHeader::new(
        BmpPeerType::GlobalInstancePeer {
            ipv6: false,
            post_policy: false,
            asn2: false,
            adj_rib_out: true,
        },
        None,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        64512,
        Ipv4Addr::new(192, 0, 2, 1),
        None,
    );
    let labels = vec![
        MplsLabel::new([0, 0x10, 0]),
        MplsLabel::new([0, 0x20, 0]),
        MplsLabel::new([0, 0x30, 1]),
    ];
    let nlri =
        Ipv4NlriMplsLabelsAddress::from(None, labels, "198.51.100.0/24".parse().unwrap()).unwrap();
    let update = BgpMessage::Update(BgpUpdateMessage::new(
        vec![],
        vec![
            PathAttribute::from(
                true,
                false,
                false,
                false,
                PathAttributeValue::MpReach(MpReach::Ipv4NlriMplsLabels {
                    next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    next_hop_local: None,
                    nlri: vec![nlri],
                }),
            )
            .unwrap(),
        ],
        vec![],
    ));
    let capability = BgpCapability::MultipleLabels(
        MultipleLabelsCapability::new(vec![
            MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, 3),
            MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, 2),
        ])
        .unwrap(),
    );
    let stateless_parsing = RouteMonitoringTlv::build(
        RouteMonitoringTlvIndex::Message,
        RouteMonitoringTlvValue::StatelessParsing(capability),
    )
    .unwrap();
    let message = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(peer_header, update, vec![stateless_parsing]).unwrap(),
    ));

    let mut codec = BmpCodec::default();
    let mut buffer = BytesMut::new();
    codec.encode(message.clone(), &mut buffer).unwrap();
    assert_eq!(codec.decode(&mut buffer).unwrap(), Some(message));
    assert!(buffer.is_empty());
}

#[test]
fn test_bmp_v4_route_monitoring_without_stateless_parsing() -> Result<(), BmpMessageWritingError> {
    let good_wire: [u8; 108] = [
        4, 0, 0, 0, 108, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192,
        0, 2, 52, 0, 1, 0, 0, 192, 0, 2, 52, 100, 145, 166, 162, 0, 13, 81, 82, 0, 4, 0, 54, 0, 0,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 54, 2,
        0, 0, 0, 22, 64, 1, 1, 0, 80, 2, 0, 14, 2, 3, 0, 1, 0, 56, 0, 1, 0, 0, 0, 1, 0, 19, 0, 0,
        0, 69, 32, 198, 51, 100, 19,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: false,
                    post_policy: true,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V4(Ipv4Addr::from_str("192.0.2.52").unwrap())),
                65536,
                Ipv4Addr::new(192, 0, 2, 52),
                Some(Utc.timestamp_opt(1687266978, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![
                            As4PathSegment::new(
                                AsPathSegmentType::AsSequence,
                                vec![65592, 65536, 65555],
                            ),
                        ])),
                    )
                    .unwrap(),
                ],
                vec![Ipv4UnicastAddress::new(
                    Some(69),
                    Ipv4Unicast::from_net(
                        Ipv4Net::new(Ipv4Addr::from_str("198.51.100.19").unwrap(), 32).unwrap(),
                    )
                    .unwrap(),
                )],
            )),
            vec![],
        )
        .unwrap(),
    ));

    let error = LocatedBmpMessageParsingError::new(
        unsafe { Span::new_from_raw_offset(102, &good_wire[102..]) },
        BmpMessageParsingError::BmpV4MessageValueError(
            BmpMessageValueParsingError::RouteMonitoringMessageError(
                RouteMonitoringMessageParsingError::BgpMessage(
                    BgpMessageParsingError::BgpUpdateMessageParsingError(
                        BgpUpdateMessageParsingError::Ipv4PrefixError(
                            Ipv4PrefixParsingError::InvalidIpv4PrefixLen(69),
                        ),
                    ),
                ),
            ),
        ),
    );

    let mut no_context = Default::default();
    test_parse_error_with_one_input::<
        BmpMessage,
        &mut BmpParsingContext,
        LocatedBmpMessageParsingError<'_>,
    >(&good_wire, &mut no_context, &error);

    let mut good_context = BmpParsingContext::default();
    let per_peer_header = match &good {
        BmpMessage::V4(BmpMessageValue::RouteMonitoring(rm)) => rm.peer_header(),
        _ => unreachable!(),
    };

    good_context.add_peer(
        PeerKey::from_peer_header(per_peer_header),
        BgpParsingContext::new(
            true,
            MultipleLabelsMap::default(),
            AddPathMap::from_iter([AddPathAddressFamily::new(
                AddressType::Ipv4Unicast,
                true,
                true,
            )]),
            true,
            true,
            true,
            true,
        ),
    );

    test_parsed_completely_with_one_input(&good_wire, &mut good_context, &good);
    Ok(())
}

#[test]
fn test_bmp_v4_peer_down_notification() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x3f, 0x02, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0xfc, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x63, 0x3b, 0x2a, 0x53, 0x00,
        0x07, 0x71, 0xe3, 0x02, 0x00, 0x02, 0x00, 0x10, 0x00, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07,
    ];
    let bad_eof_wire = [];

    let good = BmpMessage::V4(BmpMessageValue::PeerDownNotification(
        PeerDownNotificationMessage::build(
            PeerHeader::new(
                BmpPeerType::GlobalInstancePeer {
                    ipv6: true,
                    post_policy: false,
                    asn2: false,
                    adj_rib_out: false,
                },
                None,
                Some(IpAddr::V6(Ipv6Addr::from_str("fc00::1").unwrap())),
                64512,
                Ipv4Addr::new(10, 0, 0, 1),
                Some(Utc.timestamp_opt(1664821843, 487907000).unwrap()),
            ),
            v3::PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(2),
            vec![PeerDownTlv::Unknown {
                code: 16,
                value: vec![0, 1, 2, 3, 4, 5, 6, 7],
            }],
        )
        .unwrap(),
    ));

    let bad_eof = LocatedBmpMessageValueParsingError::new(
        Span::new(&bad_eof_wire),
        BmpMessageValueParsingError::NomError(ErrorKind::Eof),
    );

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input::<
        BmpMessageValue,
        &mut BmpParsingContext,
        LocatedBmpMessageValueParsingError<'_>,
    >(&bad_eof_wire, &mut Default::default(), &bad_eof);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_bmp_v4_path_marking() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x7e, 0x00, 0x03, 0x00, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x38, 0xc0, 0x00, 0x1f, 0x9c, 0x64, 0x91, 0xa6, 0xda, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x43, 0x31, 0x30, 0x00, 0x05, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x35, 0x00, 0x00, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        0x35, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00, 0x00, 0x40,
        0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x18, 0x01, 0x01, 0x01,
    ];

    let bad_eof_wire = [];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: false },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 74,
                }),
                None,
                65592,
                Ipv4Addr::new(192, 0, 31, 156),
                Some(Utc.timestamp_opt(1687267034, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::NextHop(NextHop::new(
                            Ipv4Addr::from_str("0.0.0.0").unwrap(),
                        )),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        false,
                        PathAttributeValue::MultiExitDiscriminator(MultiExitDiscriminator::new(0)),
                    )
                    .unwrap(),
                ],
                vec![
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("1.1.1.0/24").unwrap()).unwrap(),
                    ),
                ],
            )),
            vec![
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::VrfTableName("C10".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::PathMarking(PathMarking::new(
                        PathStatus::BEST | PathStatus::PRIMARY,
                        None,
                    )),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    let bad_eof = LocatedBmpMessageValueParsingError::new(
        Span::new(&bad_eof_wire),
        BmpMessageValueParsingError::NomError(ErrorKind::Eof),
    );

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input::<
        BmpMessageValue,
        &mut BmpParsingContext,
        LocatedBmpMessageValueParsingError<'_>,
    >(&bad_eof_wire, &mut Default::default(), &bad_eof);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_bmp_v4_path_marking_invalid_with_reason() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0x80, 0x00, 0x03, 0x00, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x38, 0xc0, 0x00, 0x1f, 0x9c, 0x64, 0x91, 0xa6, 0xda, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x43, 0x31, 0x30, 0x00, 0x05, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x35, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x35, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50, 0x02, 0x00,
        0x00, 0x40, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x18, 0x01, 0x01, 0x01,
    ];

    let bad_eof_wire = [];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: false },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 74,
                }),
                None,
                65592,
                Ipv4Addr::new(192, 0, 31, 156),
                Some(Utc.timestamp_opt(1687267034, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::NextHop(NextHop::new(
                            Ipv4Addr::from_str("0.0.0.0").unwrap(),
                        )),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        false,
                        PathAttributeValue::MultiExitDiscriminator(MultiExitDiscriminator::new(0)),
                    )
                    .unwrap(),
                ],
                vec![
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("1.1.1.0/24").unwrap()).unwrap(),
                    ),
                ],
            )),
            vec![
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::VrfTableName("C10".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::PathMarking(PathMarking::new(
                        PathStatus::INVALID,
                        Some(WellKnownPathMarkingReasonCode::InvalidAsLoop.into()),
                    )),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    let bad_eof = LocatedBmpMessageValueParsingError::new(
        Span::new(&bad_eof_wire),
        BmpMessageValueParsingError::NomError(ErrorKind::Eof),
    );

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);

    test_parse_error_with_one_input::<
        BmpMessageValue,
        &mut BmpParsingContext,
        LocatedBmpMessageValueParsingError<'_>,
    >(&bad_eof_wire, &mut Default::default(), &bad_eof);

    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_path_status_bitor() {
    let status1 = PathStatus::INVALID | PathStatus::BEST;
    let mut status2 = PathStatus::PRIMARY | PathStatus::BACKUP;

    let combined = status1 | status2;
    let expected =
        PathStatus::INVALID | PathStatus::BEST | PathStatus::PRIMARY | PathStatus::BACKUP;

    assert_eq!(combined, expected);

    // Test BitOrAssign as well
    status2 |= status1;
    assert_eq!(status2, expected);
}

#[test]
fn test_path_status_json_serialization() {
    let status =
        PathStatus::INVALID | PathStatus::BEST | PathStatus::ADD_PATH | PathStatus::PRIMARY;

    // Serialize to JSON and check
    let json = serde_json::to_string(&status).unwrap();
    assert_eq!(json, r#""INVALID | BEST | PRIMARY | ADD_PATH""#);

    // Deserialize back and check
    let deserialized: PathStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(status, deserialized);
}

#[test]
fn test_path_status_contains() {
    let status = PathStatus::INVALID | PathStatus::BEST | PathStatus::PRIMARY;

    assert!(status.contains(PathStatus::INVALID));
    assert!(status.contains(PathStatus::BEST));
    assert!(status.contains(PathStatus::PRIMARY));
    assert!(!status.contains(PathStatus::BACKUP));

    // Can also check multiple flags at once
    assert!(status.contains(PathStatus::INVALID | PathStatus::BEST));
}

#[test]
fn test_path_status_flags_to_vec() {
    let status = PathStatus::INVALID
        | PathStatus::BEST
        | PathStatus::PRIMARY
        | PathStatus::NON_INSTALLED
        | PathStatus::ADD_PATH
        | PathStatus::FILTERED_IN_OUTBOUND_POLICY
        | PathStatus::SUPPRESSED;

    let flags = status.to_vec();
    let expected = vec![
        "Invalid",
        "Best",
        "Primary",
        "Non-installed",
        "Add-Path",
        "Filtered in outbound policy",
        "Suppressed",
    ];

    assert_eq!(flags, expected);
}

#[test]
fn test_path_status_with_unknown_bits() {
    // Set mixed bits (known and unknown)
    let mixed_bits = 0b1111000000001011;
    let status = PathStatus::from_bits_truncate(mixed_bits);

    // Check that known flags are preserved
    assert!(status.contains(PathStatus::INVALID));
    assert!(status.contains(PathStatus::BEST));
    assert!(status.contains(PathStatus::PRIMARY));

    // to_vec() should only show known flags
    let flags = status.to_vec();
    assert_eq!(flags, vec!["Invalid", "Best", "Primary"]);

    // JSON serialization should show all bits (known + unknown)
    let json = serde_json::to_string(&status).unwrap();
    assert_eq!(json, r#""INVALID | BEST | PRIMARY | 0xf000""#);

    // Deserialize back - unknown bits should be preserved
    let deserialized: PathStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(status, deserialized);
}

#[test]
fn test_bmp_value_experimental_messages() -> Result<(), BmpMessageValueWritingError> {
    let good_251_wire = [
        0xfb, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let good_252_wire = [
        0xfc, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let good_253_wire = [
        0xfd, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];
    let good_254_wire = [
        0xfe, 0x00, 0x01, 0x00, 0x06, 0x74, 0x65, 0x73, 0x74, 0x31, 0x31, 0x00, 0x02, 0x00, 0x03,
        0x50, 0x45, 0x32,
    ];

    let good_251 = BmpMessageValue::Experimental251(good_251_wire[1..].to_vec());
    let good_252 = BmpMessageValue::Experimental252(good_252_wire[1..].to_vec());
    let good_253 = BmpMessageValue::Experimental253(good_253_wire[1..].to_vec());
    let good_254 = BmpMessageValue::Experimental254(good_254_wire[1..].to_vec());

    test_parsed_completely_with_one_input(&good_251_wire, &mut Default::default(), &good_251);
    test_parsed_completely_with_one_input(&good_252_wire, &mut Default::default(), &good_252);
    test_parsed_completely_with_one_input(&good_253_wire, &mut Default::default(), &good_253);
    test_parsed_completely_with_one_input(&good_254_wire, &mut Default::default(), &good_254);

    test_write(&good_251, &good_251_wire)?;
    test_write(&good_252, &good_252_wire)?;
    test_write(&good_253, &good_253_wire)?;
    test_write(&good_254, &good_254_wire)?;
    Ok(())
}

#[test]
fn test_bmp_experimental() -> Result<(), BmpMessageWritingError> {
    let good_251_wire = [
        0x04, 0x00, 0x00, 0x00, 0x0c, 0xfb, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    ];
    let good_252_wire = [
        0x04, 0x00, 0x00, 0x00, 0x0b, 0xfc, 0x06, 0x07, 0x08, 0x09, 0x0a,
    ];
    let good_253_wire = [
        0x04, 0x00, 0x00, 0x00, 0x0d, 0xfd, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let good_254_wire = [0x04, 0x00, 0x00, 0x00, 0x06, 0xfe];

    let good_251 = BmpMessage::V4(BmpMessageValue::Experimental251(
        good_251_wire[6..].to_vec(),
    ));
    let good_252 = BmpMessage::V4(BmpMessageValue::Experimental252(
        good_252_wire[6..].to_vec(),
    ));
    let good_253 = BmpMessage::V4(BmpMessageValue::Experimental253(
        good_253_wire[6..].to_vec(),
    ));
    let good_254 = BmpMessage::V4(BmpMessageValue::Experimental254(
        good_254_wire[6..].to_vec(),
    ));

    test_parsed_completely_with_one_input(&good_251_wire, &mut Default::default(), &good_251);
    test_parsed_completely_with_one_input(&good_252_wire, &mut Default::default(), &good_252);
    test_parsed_completely_with_one_input(&good_253_wire, &mut Default::default(), &good_253);
    test_parsed_completely_with_one_input(&good_254_wire, &mut Default::default(), &good_254);

    test_write(&good_251, &good_251_wire)?;
    test_write(&good_252, &good_252_wire)?;
    test_write(&good_253, &good_253_wire)?;
    test_write(&good_254, &good_254_wire)?;

    Ok(())
}

#[test]
fn test_rx_peer_address_parsing() {
    let ipv6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let ipv6_bytes = ipv6.octets().to_vec();

    let cases: Vec<(Vec<u8>, RxPeerAddress)> = vec![
        (vec![0x01], RxPeerAddress::SelfOriginated),
        (
            vec![0x02, 192, 0, 2, 1],
            RxPeerAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        (
            [vec![0x03], ipv6_bytes.clone()].concat(),
            RxPeerAddress::Ipv6(ipv6),
        ),
        (
            [vec![0x04], ipv6_bytes.clone(), vec![0x00, 0x00, 0x00, 0x02]].concat(),
            RxPeerAddress::Ipv6WithInterfaceId {
                address: ipv6,
                interface_id: vec![0x00, 0x00, 0x00, 0x02],
            },
        ),
        (
            [vec![0x05], ipv6_bytes.clone(), b"eth0".to_vec()].concat(),
            RxPeerAddress::Ipv6WithInterfaceName {
                address: ipv6,
                interface_name: "eth0".to_string(),
            },
        ),
    ];

    for (wire, expected) in &cases {
        test_parsed_completely::<RxPeerAddress, LocatedRxPeerAddressParsingError<'_>>(
            wire, expected,
        );
    }
}

/// Span positioned right after the 1-byte Address Type, which is where
/// the parser reports its errors
fn span_after_address_type(wire: &[u8]) -> Span<'_> {
    let (rest, _) =
        nom::number::complete::be_u8::<_, nom::error::Error<Span<'_>>>(Span::new(wire)).unwrap();
    rest
}

#[test]
fn test_rx_peer_address_parsing_errors() {
    // Address type 0 (reserved) and 6 (undefined) must be rejected
    for address_type in [0x00u8, 0x06] {
        let wire = [address_type];
        let expected = LocatedRxPeerAddressParsingError::new(
            span_after_address_type(&wire),
            RxPeerAddressParsingError::UndefinedAddressType(address_type),
        );
        test_parse_error::<RxPeerAddress, LocatedRxPeerAddressParsingError<'_>>(&wire, &expected);
    }

    // IPv4 address with only 3 bytes instead of 4
    let wire = [0x02, 192, 0, 2];
    let expected = LocatedRxPeerAddressParsingError::new(
        span_after_address_type(&wire),
        RxPeerAddressParsingError::BadLength {
            address_type: 2,
            length: 3,
        },
    );
    test_parse_error::<RxPeerAddress, LocatedRxPeerAddressParsingError<'_>>(&wire, &expected);
}

#[test]
fn test_loc_peer_tlvs() -> Result<(), crate::wire::serializer::v4::RouteMonitoringTlvWritingError> {
    // Layout: type (2) | length (2, excludes index) | index (2) | value
    let cases: Vec<(Vec<u8>, RouteMonitoringTlv)> = vec![
        (
            vec![0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x02, 192, 0, 2, 1],
            RouteMonitoringTlv::build(
                RouteMonitoringTlvIndex::Message,
                RouteMonitoringTlvValue::RxPeerAddress(RxPeerAddress::Ipv4(Ipv4Addr::new(
                    192, 0, 2, 1,
                ))),
            )
            .unwrap(),
        ),
        (
            vec![0x00, 0x09, 0x00, 0x03, 0x00, 0x00, b'C', b'1', b'0'],
            RouteMonitoringTlv::build(
                RouteMonitoringTlvIndex::Message,
                RouteMonitoringTlvValue::OriginVrf("C10".to_string()),
            )
            .unwrap(),
        ),
        (
            vec![0x00, 0x0a, 0x00, 0x01, 0x00, 0x00, b'A'],
            RouteMonitoringTlv::build(
                RouteMonitoringTlvIndex::Message,
                RouteMonitoringTlvValue::PreviousVrf("A".to_string()),
            )
            .unwrap(),
        ),
        (
            vec![0x00, 0x0b, 0x00, 0x04, 0x00, 0x00, 0x01, b'B', 0x01, b'A'],
            RouteMonitoringTlv::build(
                RouteMonitoringTlvIndex::Message,
                RouteMonitoringTlvValue::PreviousVrfSequence(vec![
                    "B".to_string(),
                    "A".to_string(),
                ]),
            )
            .unwrap(),
        ),
    ];

    for (wire, expected) in &cases {
        netcalyx_parse_utils::test_helpers::test_parsed_completely_with_three_inputs::<
            RouteMonitoringTlv,
            &mut BgpParsingContext,
            netcalyx_bgp_pkt::wire::deserializer::MessageDirection,
            bool,
            LocatedRouteMonitoringTlvParsingError<'_>,
        >(
            wire,
            &mut BgpParsingContext::default(),
            netcalyx_bgp_pkt::wire::deserializer::MessageDirection::Inbound,
            false,
            expected,
        );
        test_write(expected, wire)?;
    }
    Ok(())
}

#[test]
fn test_loc_peer_tlvs_bad_data() {
    use netcalyx_parse_utils::ReadablePduWithThreeInputs;

    let bad_wires: Vec<Vec<u8>> = vec![
        // Origin VRF with invalid UTF-8
        vec![0x00, 0x09, 0x00, 0x01, 0x00, 0x00, 0xff],
        // Previous VRF Sequence: entry says 5 bytes but only 2 are left
        vec![0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x05, b'B', b'A'],
    ];

    for wire in &bad_wires {
        let mut ctx = BgpParsingContext::default();
        let parsed: nom::IResult<
            Span<'_>,
            RouteMonitoringTlv,
            LocatedRouteMonitoringTlvParsingError<'_>,
        > = RouteMonitoringTlv::from_wire(
            Span::new(wire),
            &mut ctx,
            netcalyx_bgp_pkt::wire::deserializer::MessageDirection::Inbound,
            false,
        );
        assert!(parsed.is_err(), "bad wire was accepted: {wire:?}");
    }
}

#[test]
fn test_loc_peer_tlvs_empty_vrf_name() {
    use netcalyx_parse_utils::ReadablePduWithThreeInputs;

    let values = vec![
        RouteMonitoringTlvValue::OriginVrf(String::new()),
        RouteMonitoringTlvValue::PreviousVrf(String::new()),
        RouteMonitoringTlvValue::PreviousVrfSequence(vec!["A".to_string(), String::new()]),
    ];
    for value in values {
        assert_eq!(
            RouteMonitoringTlv::build(RouteMonitoringTlvIndex::Message, value),
            Err(RouteMonitoringTlvError::VrfTableNameStringIsEmpty)
        );
    }

    // Same thing coming from the wire: Origin VRF with a zero-length name
    let wire = [0x00, 0x09, 0x00, 0x00, 0x00, 0x00];
    let mut ctx = BgpParsingContext::default();
    let parsed: nom::IResult<
        Span<'_>,
        RouteMonitoringTlv,
        LocatedRouteMonitoringTlvParsingError<'_>,
    > = RouteMonitoringTlv::from_wire(
        Span::new(&wire),
        &mut ctx,
        netcalyx_bgp_pkt::wire::deserializer::MessageDirection::Inbound,
        false,
    );
    assert!(parsed.is_err());
}

#[test]
fn test_bmp_v4_route_monitoring_with_loc_peer_tlvs() -> Result<(), BmpMessageWritingError> {
    let good_wire = [
        0x04, 0x00, 0x00, 0x00, 0xaf, 0x00, 0x03, 0x00, 0x00, 0x00, 0xfb, 0xf3, 0x00, 0x00, 0x00,
        0x4a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x38, 0xc0, 0x00, 0x1f, 0x9c, 0x64, 0x91, 0xa6, 0xda, 0x00,
        0x0d, 0x51, 0x52, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x43, 0x31, 0x30, 0x00, 0x05, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x02, 0xc0,
        0x00, 0x02, 0x01, 0x00, 0x09, 0x00, 0x03, 0x00, 0x00, 0x43, 0x31, 0x30, 0x00, 0x0a, 0x00,
        0x05, 0x00, 0x00, 0x56, 0x52, 0x46, 0x2d, 0x42, 0x00, 0x0b, 0x00, 0x0c, 0x00, 0x00, 0x05,
        0x56, 0x52, 0x46, 0x2d, 0x42, 0x05, 0x56, 0x52, 0x46, 0x2d, 0x41, 0x00, 0x04, 0x00, 0x35,
        0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0x00, 0x35, 0x02, 0x00, 0x00, 0x00, 0x16, 0x40, 0x01, 0x01, 0x00, 0x50,
        0x02, 0x00, 0x00, 0x40, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x04, 0x04, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x01, 0x01, 0x01,
    ];

    let good = BmpMessage::V4(BmpMessageValue::RouteMonitoring(
        RouteMonitoringMessage::build(
            PeerHeader::new(
                BmpPeerType::LocRibInstancePeer { filtered: false },
                Some(RouteDistinguisher::As2Administrator {
                    asn2: 64499,
                    number: 74,
                }),
                None,
                65592,
                Ipv4Addr::new(192, 0, 31, 156),
                Some(Utc.timestamp_opt(1687267034, 872786000).unwrap()),
            ),
            BgpMessage::Update(BgpUpdateMessage::new(
                vec![],
                vec![
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::Origin(Origin::IGP),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        true,
                        PathAttributeValue::AsPath(AsPath::As4PathSegments(vec![])),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        false,
                        true,
                        false,
                        false,
                        PathAttributeValue::NextHop(NextHop::new(
                            Ipv4Addr::from_str("0.0.0.0").unwrap(),
                        )),
                    )
                    .unwrap(),
                    PathAttribute::from(
                        true,
                        false,
                        false,
                        false,
                        PathAttributeValue::MultiExitDiscriminator(MultiExitDiscriminator::new(0)),
                    )
                    .unwrap(),
                ],
                vec![
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("0.0.0.0/0").unwrap()).unwrap(),
                    ),
                    Ipv4UnicastAddress::new(
                        None,
                        Ipv4Unicast::from_net(Ipv4Net::from_str("1.1.1.0/24").unwrap()).unwrap(),
                    ),
                ],
            )),
            vec![
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::VrfTableName("C10".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::PathMarking(PathMarking::new(
                        PathStatus::BEST | PathStatus::PRIMARY,
                        None,
                    )),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::RxPeerAddress(RxPeerAddress::Ipv4(Ipv4Addr::new(
                        192, 0, 2, 1,
                    ))),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::OriginVrf("C10".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::PreviousVrf("VRF-B".to_string()),
                )
                .unwrap(),
                RouteMonitoringTlv::build(
                    RouteMonitoringTlvIndex::Message,
                    RouteMonitoringTlvValue::PreviousVrfSequence(vec![
                        "VRF-B".to_string(),
                        "VRF-A".to_string(),
                    ]),
                )
                .unwrap(),
            ],
        )
        .unwrap(),
    ));

    test_parsed_completely_with_one_input(&good_wire, &mut Default::default(), &good);
    test_write(&good, &good_wire)?;

    Ok(())
}

#[test]
fn test_loc_peer_tlvs_value_too_long() {
    let name = "a".repeat(255);

    // 255 names of 255 bytes + 255 length octets = 65280 bytes: fits
    let fits = RouteMonitoringTlvValue::PreviousVrfSequence(vec![name.clone(); 255]);
    assert!(RouteMonitoringTlv::build(RouteMonitoringTlvIndex::Message, fits).is_ok());

    // 256 names: 65536 bytes, one more than the 16-bit length can carry
    let too_long = RouteMonitoringTlvValue::PreviousVrfSequence(vec![name; 256]);
    assert_eq!(
        RouteMonitoringTlv::build(RouteMonitoringTlvIndex::Message, too_long).err(),
        Some(RouteMonitoringTlvError::ValueTooLong(65536))
    );

    let address = std::net::Ipv6Addr::LOCALHOST;
    // address type (1) + address (16) + 65518 = 65535 bytes: fits
    let fits = RouteMonitoringTlvValue::RxPeerAddress(RxPeerAddress::Ipv6WithInterfaceId {
        address,
        interface_id: vec![0; 65518],
    });
    assert!(RouteMonitoringTlv::build(RouteMonitoringTlvIndex::Message, fits).is_ok());

    // one byte more
    let too_long = RouteMonitoringTlvValue::RxPeerAddress(RxPeerAddress::Ipv6WithInterfaceId {
        address,
        interface_id: vec![0; 65519],
    });
    assert_eq!(
        RouteMonitoringTlv::build(RouteMonitoringTlvIndex::Message, too_long).err(),
        Some(RouteMonitoringTlvError::ValueTooLong(65536))
    );
}
