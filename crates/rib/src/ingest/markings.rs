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

//! BMP v4 path marking extraction and per-NLRI lookup.

use rustc_hash::FxHashMap;

use netcalyx_bmp_pkt::v4::{
    NlriIndex, PathMarking, PathStatus, RouteMonitoringMessage, RouteMonitoringTlvIndex,
    RouteMonitoringTlvValue,
};

/// Marking of a path the message carries no marking for.
pub(super) fn default_path_marking() -> PathMarking {
    PathMarking::new(PathStatus::empty(), None)
}

#[derive(Default)]
pub(super) struct PathMarkings {
    pub(super) default: Option<PathMarking>,
    pub(super) by_nlri: FxHashMap<NlriIndex, PathMarking>,
}

impl PathMarkings {
    /// Marking of the NLRI at `index`: direct or group marking, else the
    /// message-wide one, else the default.
    pub(super) fn for_nlri(&self, index: NlriIndex) -> PathMarking {
        self.by_nlri
            .get(&index)
            .copied()
            .or(self.default)
            .unwrap_or_else(default_path_marking)
    }

    /// Marking applied when no per-NLRI marking can be matched.
    fn default_marking(&self) -> PathMarking {
        self.default.unwrap_or_else(default_path_marking)
    }
}

/// Markings for a run of NLRIs starting at `first_index`. The index is `None`
/// once an earlier attribute carried NLRIs of an undecoded family, since the
/// position is then unknown and only the message-wide marking applies.
#[derive(Clone, Copy)]
pub(super) struct IndexedPathMarkings<'a> {
    pub first_index: Option<NlriIndex>,
    pub markings: &'a PathMarkings,
}

impl IndexedPathMarkings<'_> {
    /// Marking of the NLRI `offset` positions into the run.
    pub fn for_offset(self, offset: usize) -> PathMarking {
        match self.first_index.and_then(|index| index.advance(offset)) {
            Some(index) => self.markings.for_nlri(index),
            None => self.markings.default_marking(),
        }
    }
}

/// Collect the path markings of a BMP v4 route monitoring message. Per-NLRI
/// entries come from group and direct TLVs, with direct ones taking precedence
/// and the first TLV winning within each kind.
pub(super) fn extract_path_markings(rm: &RouteMonitoringMessage) -> PathMarkings {
    let mut markings = PathMarkings::default();
    let mut group_markings = FxHashMap::default();
    let mut direct_markings = FxHashMap::default();

    for tlv in rm.tlvs() {
        let RouteMonitoringTlvValue::PathMarking(marking) = tlv.value() else {
            continue;
        };

        match tlv.index() {
            RouteMonitoringTlvIndex::Message => {
                markings.default.get_or_insert(*marking);
            }
            RouteMonitoringTlvIndex::Group(group) => {
                let members = rm
                    .tlvs()
                    .iter()
                    .find_map(|candidate| match candidate.value() {
                        RouteMonitoringTlvValue::GroupTlv(members)
                            if candidate.index() == RouteMonitoringTlvIndex::Group(group) =>
                        {
                            Some(members)
                        }
                        _ => None,
                    });
                for member in members.into_iter().flatten() {
                    group_markings.entry(*member).or_insert(*marking);
                }
            }
            RouteMonitoringTlvIndex::Nlri(index) => {
                direct_markings.entry(index).or_insert(*marking);
            }
        }
    }

    markings.by_nlri = group_markings;
    markings.by_nlri.extend(direct_markings);

    markings
}
