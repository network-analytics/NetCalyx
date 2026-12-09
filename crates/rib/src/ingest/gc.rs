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

//! Attribute GC bookkeeping and policy.

use std::time::Instant;

use super::stats::{GC_WITHDRAWAL_THRESHOLD, IngestStats};
use crate::interner::AttrInterner;
use crate::model::RibStore;

/// Attribute GC bookkeeping. Keep one state per store across ingestion calls
/// and use [`GcState::run_gc`] for explicit sweeps.
#[derive(Debug, Default)]
pub struct GcState {
    pub(super) stats_since_gc: IngestStats,
    router_clears_since_gc: usize,
    last_gc: Option<Instant>,
}

impl GcState {
    /// Ingestion statistics accumulated since the last explicit sweep.
    /// These remain independent of resets to the caller's cumulative stats.
    pub fn stats_since_gc(&self) -> &IngestStats {
        &self.stats_since_gc
    }

    /// Router clear events since the last sweep, including BMP terminations.
    pub fn router_clears_since_gc(&self) -> usize {
        self.router_clears_since_gc
    }

    /// Completion time of the last explicit interner sweep, if any.
    pub fn last_gc(&self) -> Option<Instant> {
        self.last_gc
    }

    /// Sweep the interner and reset the accumulated state, even when it does
    /// not normally require scheduled GC.
    pub fn run_gc<I: AttrInterner>(&mut self, store: &mut RibStore<I>, stats: &mut IngestStats) {
        store.attr_store.gc();
        self.last_gc = Some(Instant::now());
        self.stats_since_gc = IngestStats::default();
        self.router_clears_since_gc = 0;
        stats.gc_runs += 1;
    }

    /// Note that a router's RIB was cleared, for the GC policy.
    pub(super) fn record_router_clear(&mut self) {
        self.router_clears_since_gc = self.router_clears_since_gc.saturating_add(1);
    }

    /// Account for the statistics change a message caused.
    pub(super) fn record_delta(&mut self, before: &IngestStats, after: &IngestStats) {
        self.stats_since_gc.accumulate_delta(before, after);
    }
}

/// Provides a GC policy with bookkeeping and an accounted sweep operation.
pub struct GcContext<'a, I: AttrInterner> {
    state: &'a mut GcState,
    store: &'a mut RibStore<I>,
    stats: &'a mut IngestStats,
}

impl<'a, I: AttrInterner> GcContext<'a, I> {
    /// Create a policy context for one store and its ingestion bookkeeping.
    pub fn new(
        state: &'a mut GcState,
        store: &'a mut RibStore<I>,
        stats: &'a mut IngestStats,
    ) -> Self {
        Self {
            state,
            store,
            stats,
        }
    }

    /// Bookkeeping accumulated since the last explicit sweep.
    pub fn state(&self) -> &GcState {
        self.state
    }

    /// Whether the interner typically needs scheduled explicit sweeps.
    pub fn needs_scheduled_gc(&self) -> bool {
        I::NEEDS_SCHEDULED_GC
    }

    /// Perform an accounted sweep regardless of the interner's scheduling hint.
    pub fn run_gc(&mut self) {
        self.state.run_gc(self.store, self.stats);
    }
}

/// Sweep interners that need scheduled GC after peer-down, router clear, or
/// [`GC_WITHDRAWAL_THRESHOLD`] successful withdrawal NLRIs.
pub fn default_gc_policy<I: AttrInterner>(gc: &mut GcContext<'_, I>) {
    let state = gc.state();
    if gc.needs_scheduled_gc()
        && (state.stats_since_gc.peer_down > 0
            || state.router_clears_since_gc > 0
            || state.stats_since_gc.routes_withdrawn >= GC_WITHDRAWAL_THRESHOLD)
    {
        gc.run_gc();
    }
}
