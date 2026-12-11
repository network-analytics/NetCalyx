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

//! BGP path-attribute conversion.

use std::fmt::Display;
use std::net::Ipv4Addr;
use std::sync::Arc;

use netcalyx_bgp_pkt::path_attribute::{
    Aggregator, Aigp, AsPathSegmentType, BgpSidAttribute, MpReach, MpUnreach, PathAttribute,
    PathAttributeValue,
};

use crate::attrs::{AsPathSegment, RouteAttributes};

/// A multiprotocol attribute split out of the path attributes, in order.
pub enum MpAttribute {
    Reach(MpReach),
    Unreach(MpUnreach),
}

/// Widen the AS numbers of a 2- or 4-byte AS path segment to `u32`.
fn as_path_segment<N: Into<u32>>(
    segment_type: AsPathSegmentType,
    as_numbers: Vec<N>,
) -> AsPathSegment {
    AsPathSegment {
        segment_type,
        as_numbers: as_numbers.into_iter().map(Into::into).collect(),
    }
}

/// Render communities as the strings stored in the attribute model.
fn community_strings<C: Display>(communities: Vec<C>) -> Arc<[Box<str>]> {
    communities
        .into_iter()
        .map(|c| c.to_string().into_boxed_str())
        .collect()
}

/// Convert a path attribute list into route attributes, separating out the
/// multiprotocol attributes, which are applied per NLRI rather than shared.
pub fn build_attrs(path_attrs: Vec<PathAttribute>) -> (RouteAttributes, Vec<MpAttribute>) {
    use netcalyx_bgp_pkt::path_attribute::AsPath;

    let mut attrs = RouteAttributes::default();
    let mut raw_as_path: Vec<AsPathSegment> = Vec::new();
    let mut raw_as4_path: Option<Vec<AsPathSegment>> = None;
    let mut cluster_list_ids: Vec<Ipv4Addr> = Vec::new();
    let mut mp_attrs = Vec::new();

    for attr in path_attrs {
        match attr.into_value() {
            PathAttributeValue::Origin(o) => attrs.origin = o,
            PathAttributeValue::AsPath(asp) => {
                raw_as_path = match asp {
                    AsPath::As2PathSegments(segs) => segs
                        .into_iter()
                        .map(|s| {
                            let (segment_type, as_numbers) = s.into_parts();
                            as_path_segment(segment_type, as_numbers)
                        })
                        .collect(),
                    AsPath::As4PathSegments(segs) => segs
                        .into_iter()
                        .map(|s| {
                            let (segment_type, as_numbers) = s.into_parts();
                            as_path_segment(segment_type, as_numbers)
                        })
                        .collect(),
                };
            }
            PathAttributeValue::As4Path(as4) => {
                raw_as4_path = Some(
                    as4.into_segments()
                        .into_iter()
                        .map(|s| {
                            let (segment_type, as_numbers) = s.into_parts();
                            as_path_segment(segment_type, as_numbers)
                        })
                        .collect(),
                );
            }
            PathAttributeValue::MultiExitDiscriminator(med) => attrs.med = Some(med.metric()),
            PathAttributeValue::LocalPreference(lp) => attrs.local_pref = Some(lp.metric()),
            PathAttributeValue::Aggregator(agg) => match agg {
                Aggregator::As2Aggregator(a) => attrs.aggregator = Some(a),
                Aggregator::As4Aggregator(a) => attrs.aggregator4 = Some(a),
            },
            PathAttributeValue::AtomicAggregate(_) => attrs.atomic_aggregate = true,
            PathAttributeValue::Originator(o) => attrs.originator_id = Some(o.id()),
            PathAttributeValue::ClusterList(cl) => {
                cluster_list_ids = cl.into_cluster_list().into_iter().map(|c| c.id()).collect();
            }
            PathAttributeValue::Aigp(Aigp::AccumulatedIgpMetric(m)) => attrs.aigp_metric = Some(m),
            PathAttributeValue::Communities(comms) => {
                attrs.communities = Some(community_strings(comms.into_communities()));
            }
            PathAttributeValue::ExtendedCommunities(ext) => {
                attrs.ext_communities = Some(community_strings(ext.into_communities()));
            }
            PathAttributeValue::LargeCommunities(lc) => {
                attrs.large_communities = Some(community_strings(lc.into_communities()));
            }
            PathAttributeValue::ExtendedCommunitiesIpv6(ext) => {
                attrs.ext_communities_ipv6 = Some(community_strings(ext.into_communities()));
            }
            PathAttributeValue::MpReach(reach) => {
                mp_attrs.push(MpAttribute::Reach(reach));
            }
            PathAttributeValue::MpUnreach(unreach) => {
                mp_attrs.push(MpAttribute::Unreach(unreach));
            }
            PathAttributeValue::OnlyToCustomer(o) => attrs.otc = Some(o.asn()),
            PathAttributeValue::PrefixSegmentIdentifier(p) => {
                attrs.psid_label_index = p
                    .tlvs()
                    .iter()
                    .find_map(|tlv| match tlv {
                        BgpSidAttribute::LabelIndex { label_index, .. } => Some(*label_index),
                        _ => None,
                    })
                    .or(attrs.psid_label_index);
            }
            _ => {}
        }
    }

    attrs.as_path = (!raw_as_path.is_empty()).then(|| Arc::from(raw_as_path.as_slice()));
    attrs.as4_path = raw_as4_path.map(|p| Arc::from(p.as_slice()));
    attrs.cluster_list =
        (!cluster_list_ids.is_empty()).then(|| Arc::from(cluster_list_ids.as_slice()));

    (attrs, mp_attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_path_and_cluster_list_remain_none() {
        let (attrs, _) = build_attrs(Vec::new());
        assert!(attrs.as_path.is_none());
        assert!(attrs.cluster_list.is_none());
    }
}
