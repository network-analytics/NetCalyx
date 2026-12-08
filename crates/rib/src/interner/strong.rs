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

//! Strong-reference pools: they own their values until swept.

use std::hash::Hash;
use std::sync::Arc;

use rustc_hash::FxHashSet;

use super::pool::{Pool, PoolFamily, PoolOps};

/// Holds a strong reference to every value, so values outlive their last
/// external owner until `sweep()` evicts them.
pub struct StrongPool<T: ?Sized> {
    pool: FxHashSet<Arc<T>>,
}

impl<T: ?Sized> Default for StrongPool<T> {
    fn default() -> Self {
        Self {
            pool: FxHashSet::default(),
        }
    }
}

impl<T: ?Sized> PoolOps for StrongPool<T> {
    /// Evicts entries whose only strong reference is this pool.
    fn sweep(&mut self) {
        self.pool.retain(|a| Arc::strong_count(a) > 1);
    }

    fn len(&self) -> usize {
        self.pool.len()
    }
}

impl<T: ?Sized + Hash + Eq> Pool<T> for StrongPool<T> {
    fn get(&self, value: &T) -> Option<Arc<T>> {
        self.pool.get(value).map(Arc::clone)
    }

    fn insert(&mut self, value: Arc<T>) {
        self.pool.insert(value);
    }
}

/// Selects `StrongPool` at every level of an interner.
#[derive(Debug, Clone, Copy, Default)]
pub struct StrongPools;

impl PoolFamily for StrongPools {
    const NEEDS_SCHEDULED_GC: bool = true;

    type Pool<T: ?Sized + Hash + Eq> = StrongPool<T>;
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::attrs::{AsPathSegment, RouteAttributes};
    use crate::interner::pool::intern_slice;
    use crate::interner::{AttrInterner, StrongAttrStore};
    use netcalyx_bgp_pkt::path_attribute::AsPathSegmentType;

    #[test]
    fn gc_evicts_only_unreferenced_entries() {
        let mut store = StrongAttrStore::default();
        let kept = store.intern(RouteAttributes {
            local_pref: Some(1),
            ..Default::default()
        });
        store.intern(RouteAttributes {
            local_pref: Some(2),
            ..Default::default()
        });
        assert_eq!(store.stats().attr_sets, 2);

        store.gc();
        assert_eq!(store.stats().attr_sets, 1);
        assert_eq!(kept.local_pref, Some(1));
    }

    #[test]
    fn gc_evicts_sub_pools_only_after_the_whole_attrs_arc_is_dropped() {
        let mut store = StrongAttrStore::default();
        let attrs = store.intern(RouteAttributes {
            as_path: Some(Arc::from(vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                as_numbers: Box::new([65000]),
            }])),
            ..Default::default()
        });
        assert_eq!(store.stats().attr_instances, 1);

        // `attrs` still references the sub-pool entry (through the store's
        // own whole-attrs copy), so neither gc pass may evict it yet.
        store.gc();
        assert_eq!(store.stats().attr_sets, 1);
        assert_eq!(store.stats().attr_instances, 1);

        drop(attrs);
        store.gc();
        assert_eq!(store.stats().attr_sets, 0);
        assert_eq!(store.stats().attr_instances, 0);
    }

    #[test]
    fn pool_dedups_and_sweeps() {
        let mut pool = StrongPool::<[Ipv4Addr]>::default();
        let mut a = Some(Arc::from(vec![Ipv4Addr::LOCALHOST]));
        let mut b = a.clone().map(|s: Arc<[Ipv4Addr]>| Arc::from(s.to_vec()));
        intern_slice(&mut pool, &mut a);
        intern_slice(&mut pool, &mut b);
        assert!(Arc::ptr_eq(a.as_ref().unwrap(), b.as_ref().unwrap()));
        assert_eq!(pool.len(), 1);

        drop((a, b));
        pool.sweep();
        assert_eq!(pool.len(), 0);
    }
}
