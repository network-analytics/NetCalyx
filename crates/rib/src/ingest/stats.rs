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

//! Ingestion statistics.

/// Statistics from ingesting BMP messages into a RIB.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IngestStats {
    pub total_messages: usize,
    pub route_monitoring: usize,
    pub peer_down: usize,
    pub peer_up: usize,
    pub terminations: usize,
    /// Announced NLRI processed, including replacements.
    pub routes_added: usize,
    /// Withdrawn NLRI that removed at least one path (not a path count).
    pub routes_withdrawn: usize,
    pub eor_count: usize,
    pub skipped: usize,
    /// Route monitoring messages from a peer without a peer-up, so the RIB is
    /// in a state we cannot trust. They are ignored.
    pub unknown_peer: usize,
    /// MP_REACH/MP_UNREACH attributes with an unsupported address family.
    pub unsupported_mp: usize,
    pub gc_runs: usize,
}

impl IngestStats {
    pub(super) fn accumulate_delta(&mut self, before: &Self, after: &Self) {
        /// Adds `after - before` (saturating) to each named counter of `self`.
        macro_rules! accumulate {
            ($($field:ident),+ $(,)?) => {
                $(self.$field = self.$field.saturating_add(after.$field.saturating_sub(before.$field));)+
            };
        }
        accumulate!(
            total_messages,
            route_monitoring,
            peer_down,
            peer_up,
            terminations,
            routes_added,
            routes_withdrawn,
            eor_count,
            skipped,
            unknown_peer,
            unsupported_mp,
            gc_runs,
        );
    }
}

/// Run a GC pass when this many withdrawals have accumulated since the last gc.
pub const GC_WITHDRAWAL_THRESHOLD: usize = 10_000;
