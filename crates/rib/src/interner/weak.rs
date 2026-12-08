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

//! Weak-reference pools: they do not own their values.
//!
//! Dead entries are swept before a pool would grow or when `gc()` is called;
//! this can pause the writer. Explicit cleanup is optional for value
//! reclamation but removes dead weak pointers and their backing allocations.
//! Pool capacity is not reduced by cleanup.

use std::hash::{BuildHasher, Hash};
use std::sync::{Arc, Weak};

use hashbrown::HashTable;
use rustc_hash::FxBuildHasher;

use super::pool::{Pool, PoolFamily, PoolOps};

/// Fraction of capacity, in percent, a full pool may still hold after its
/// sweep before it grows.
const MAX_POST_SWEEP_LOAD_PERCENT: usize = 75;

/// Stores `Weak` pointers, so values drop with their last external owner.
pub struct WeakPool<T: ?Sized> {
    // Cached hashes allow rehashing even after the value has been dropped.
    table: HashTable<(u64, Weak<T>)>,
}

impl<T: ?Sized> Default for WeakPool<T> {
    fn default() -> Self {
        Self {
            table: HashTable::new(),
        }
    }
}

impl<T: ?Sized> WeakPool<T> {
    fn capacity(&self) -> usize {
        self.table.capacity()
    }
}

impl<T: ?Sized> PoolOps for WeakPool<T> {
    fn sweep(&mut self) {
        self.table.retain(|(_, weak)| weak.strong_count() > 0);
    }

    fn len(&self) -> usize {
        self.table.len()
    }
}

impl<T: ?Sized + Hash + Eq> Pool<T> for WeakPool<T> {
    fn get(&self, value: &T) -> Option<Arc<T>> {
        let hash = FxBuildHasher.hash_one(value);
        let mut found = None;
        self.table.find(hash, |(h, weak)| {
            if *h != hash {
                return false;
            }
            found = weak.upgrade().filter(|existing| **existing == *value);
            found.is_some()
        });
        found
    }

    fn insert(&mut self, value: Arc<T>) {
        if self.len() == self.capacity() && self.capacity() > 0 {
            // capacity() excludes tombstones left by retain, so measure the
            // load against the capacity from before the sweep.
            let capacity = self.capacity();
            self.sweep();
            if self.len() > capacity * MAX_POST_SWEEP_LOAD_PERCENT / 100 {
                self.table.reserve(capacity, |(h, _)| *h);
            }
        }
        let hash = FxBuildHasher.hash_one(&*value);
        self.table
            .insert_unique(hash, (hash, Arc::downgrade(&value)), |(h, _)| *h);
    }
}

/// Selects `WeakPool` at every level of an interner.
#[derive(Debug, Clone, Copy, Default)]
pub struct WeakPools;

impl PoolFamily for WeakPools {
    const NEEDS_SCHEDULED_GC: bool = false;

    type Pool<T: ?Sized + Hash + Eq> = WeakPool<T>;
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::RibStore;
    use crate::attrs::{AsPathSegment, RouteAttributes};
    use crate::interner::pool::intern_owned;
    use crate::interner::{AttrInterner, InternerStats, WeakAttrStore};
    use netcalyx_bgp_pkt::path_attribute::AsPathSegmentType;

    #[test]
    fn values_drop_with_their_last_external_owner() {
        let mut rib = RibStore::<WeakAttrStore>::default();
        let attrs = RouteAttributes {
            communities: Some(Arc::from(vec![Box::from("65000:1")])),
            ..Default::default()
        };
        let a = rib.attr_store.intern(attrs.clone());
        let b = rib.attr_store.intern(attrs.clone());
        let c = rib.attr_store.intern(RouteAttributes {
            local_pref: Some(100),
            ..attrs
        });
        let weak = Arc::downgrade(&a);
        drop(a);
        assert!(weak.upgrade().is_some());
        drop(b);
        assert!(weak.upgrade().is_none());
        let component = Arc::downgrade(c.communities.as_ref().unwrap());
        drop(c);
        assert!(component.upgrade().is_none());
    }

    #[test]
    fn growth_reclaims_dead_entries_and_preserves_live_values() {
        let mut pool = WeakPool::<u64>::default();
        let kept = intern_owned(&mut pool, 42);
        let dead = intern_owned(&mut pool, 0);
        let initial_capacity = pool.capacity();
        let dead_weak = Arc::downgrade(&dead);
        drop(dead);
        for i in 100..10_000 {
            drop(intern_owned(&mut pool, i));
        }
        assert!(Arc::ptr_eq(&kept, &intern_owned(&mut pool, 42)));
        assert!(!pool.table.iter().any(|(_, w)| Weak::ptr_eq(w, &dead_weak)));
        assert_eq!(pool.capacity(), initial_capacity);
        let fresh = intern_owned(&mut pool, 0);
        assert_eq!(*fresh, 0);
        assert!(!Weak::ptr_eq(&Arc::downgrade(&fresh), &dead_weak));
    }

    #[test]
    fn gc_removes_dead_entries_from_every_pool() {
        let mut store = WeakAttrStore::default();
        let as_path: Arc<[AsPathSegment]> = Arc::from(vec![AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            as_numbers: Box::new([65000]),
        }]);
        let cluster_list: Arc<[Ipv4Addr]> = Arc::from(vec![Ipv4Addr::LOCALHOST]);
        let communities: Arc<[Box<str>]> = Arc::from(vec![Box::from("65000:1")]);
        let ext_communities: Arc<[Box<str>]> = Arc::from(vec![Box::from("65000:2")]);
        let ext_communities_ipv6: Arc<[Box<str>]> = Arc::from(vec![Box::from("65000:3")]);
        let large_communities: Arc<[Box<str>]> = Arc::from(vec![Box::from("65000:4")]);
        let attrs = store.intern(RouteAttributes {
            as_path: Some(Arc::clone(&as_path)),
            as4_path: Some(Arc::clone(&as_path)),
            cluster_list: Some(Arc::clone(&cluster_list)),
            communities: Some(Arc::clone(&communities)),
            ext_communities: Some(Arc::clone(&ext_communities)),
            ext_communities_ipv6: Some(Arc::clone(&ext_communities_ipv6)),
            large_communities: Some(Arc::clone(&large_communities)),
            ..Default::default()
        });

        drop((
            attrs,
            as_path,
            cluster_list,
            communities,
            ext_communities,
            ext_communities_ipv6,
            large_communities,
        ));

        // Dead entries stay in the pools until swept.
        let dead = InternerStats {
            attr_sets: 1,
            attr_instances: 6,
        };
        assert_eq!(store.stats(), dead);

        store.gc();

        assert_eq!(store.stats(), InternerStats::default());
    }

    #[test]
    fn explicit_gc_sweeps_all_pools_and_preserves_live_values() {
        fn attrs(id: u8) -> RouteAttributes {
            let component: Arc<[Box<str>]> = Arc::from(vec![format!("65000:{id}").into()]);
            RouteAttributes {
                as_path: Some(Arc::from(vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    as_numbers: Box::new([u32::from(id)]),
                }])),
                cluster_list: Some(Arc::from(vec![Ipv4Addr::new(192, 0, 2, id)])),
                communities: Some(Arc::clone(&component)),
                ext_communities: Some(Arc::clone(&component)),
                ext_communities_ipv6: Some(Arc::clone(&component)),
                large_communities: Some(component),
                ..Default::default()
            }
        }

        let mut store = WeakAttrStore::default();
        let live = store.intern(attrs(1));
        let dead = store.intern(attrs(2));
        drop(dead);
        assert_eq!(store.stats().attr_sets, 2);
        store.gc();

        assert_eq!(
            store.stats(),
            InternerStats {
                attr_sets: 1,
                attr_instances: 6
            }
        );
        assert!(Arc::ptr_eq(&live, &store.intern(attrs(1))));

        drop(live);
        store.gc();
        assert_eq!(store.stats(), InternerStats::default());
    }

    #[test]
    fn full_pool_grows_only_above_post_sweep_load_limit() {
        for grow in [false, true] {
            let mut pool = WeakPool {
                table: HashTable::with_capacity(4096),
            };
            let capacity = pool.capacity();
            let limit = capacity * MAX_POST_SWEEP_LOAD_PERCENT / 100;
            let mut owners: Vec<_> = (0..capacity).map(|i| intern_owned(&mut pool, i)).collect();
            owners.truncate(limit + usize::from(grow));

            let _new_owner = intern_owned(&mut pool, capacity);
            assert_eq!(pool.capacity() > capacity, grow);
        }
    }

    #[test]
    fn lookups_still_hit_after_growth_rehashes_live_entries() {
        let mut sized = WeakPool::<u64>::default();
        let sized_owners: Vec<_> = (0..5_000).map(|i| intern_owned(&mut sized, i)).collect();
        let mut slices = WeakPool::<[u64]>::default();
        let slice_owners: Vec<Arc<[u64]>> = (0..5_000_u64)
            .map(|i| {
                let owner: Arc<[u64]> = Arc::from(vec![i, i + 1]);
                slices.insert(Arc::clone(&owner));
                owner
            })
            .collect();

        for (i, owner) in (0..5_000_u64).zip(&sized_owners) {
            assert!(Arc::ptr_eq(owner, &intern_owned(&mut sized, i)));
        }
        for (i, owner) in (0..5_000_u64).zip(&slice_owners) {
            assert!(Arc::ptr_eq(owner, &slices.get(&[i, i + 1]).unwrap()));
        }
        assert_eq!(sized.len(), 5_000);
        assert_eq!(slices.len(), 5_000);
    }

    #[test]
    fn hash_collisions_do_not_merge_distinct_values() {
        #[derive(PartialEq, Eq)]
        struct Collision(u32);
        impl Hash for Collision {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                0u32.hash(state);
            }
        }
        let mut pool = WeakPool::<Collision>::default();
        let a = intern_owned(&mut pool, Collision(1));
        let b = intern_owned(&mut pool, Collision(2));
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&a, &intern_owned(&mut pool, Collision(1))));
        drop(a);
        assert!(Arc::ptr_eq(&b, &intern_owned(&mut pool, Collision(2))));
    }
}
