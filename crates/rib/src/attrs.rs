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

//! Flattened BGP path attributes. Deduplication lives in [`crate::interner`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use netcalyx_bgp_pkt::path_attribute::{As2Aggregator, As4Aggregator, AsPathSegmentType, Origin};

/// Flattened route attributes for fast enricher field access.
/// Arc-wrapped collections enable sharing across routes with identical sets.
/// Absent collections default to `None`; interning also normalizes empty
/// slices.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteAttributes {
    pub origin: Origin,
    pub as_path: Option<Arc<[AsPathSegment]>>,
    pub as4_path: Option<Arc<[AsPathSegment]>>,

    pub next_hop: Option<IpAddr>,
    pub link_local_next_hop: Option<Ipv6Addr>,

    pub med: Option<u32>,
    pub local_pref: Option<u32>,

    pub aggregator: Option<As2Aggregator>,
    pub aggregator4: Option<As4Aggregator>,
    pub atomic_aggregate: bool,

    pub originator_id: Option<Ipv4Addr>,
    pub cluster_list: Option<Arc<[Ipv4Addr]>>,
    pub aigp_metric: Option<u64>,
    pub otc: Option<u32>,
    pub psid_label_index: Option<u32>,

    // TODO: consider more compact storage (Arc<[u32]> / Arc<[[u8; 8]]>)
    //       (but would require more work when matching).
    pub communities: Option<Arc<[Box<str>]>>,
    pub ext_communities: Option<Arc<[Box<str>]>>,
    pub ext_communities_ipv6: Option<Arc<[Box<str>]>>,
    pub large_communities: Option<Arc<[Box<str>]>>,
}

impl Default for RouteAttributes {
    fn default() -> Self {
        Self {
            origin: Origin::Incomplete,
            as_path: None,
            as4_path: None,
            next_hop: None,
            link_local_next_hop: None,
            med: None,
            local_pref: None,
            aggregator: None,
            aggregator4: None,
            atomic_aggregate: false,
            originator_id: None,
            cluster_list: None,
            aigp_metric: None,
            communities: None,
            ext_communities: None,
            ext_communities_ipv6: None,
            large_communities: None,
            otc: None,
            psid_label_index: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AsPathSegment {
    pub segment_type: AsPathSegmentType,
    /// Normalized to u32 even for AS2 paths.
    pub as_numbers: Box<[u32]>,
}
