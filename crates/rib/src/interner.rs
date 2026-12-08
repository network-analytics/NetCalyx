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

//! Attribute interning strategies independent of the RIB's trie layout.
//!
//! An [`Interner`] deduplicates in two levels: the slice-typed attributes
//! (AS paths, communities, ...) first, then the whole attribute set. The
//! pooling strategy is a type parameter:
//!
//! - [`StrongAttrStore`] retains strong references until an explicit sweep.
//! - [`WeakAttrStore`] lets values drop with their last owner. Dead entries are
//!   swept before a pool grows or on `gc()`; this can pause the writer. Cleanup
//!   never shrinks pool capacity.
//!
//! ```
//! use netcalyx_rib::{AttrInterner, RouteAttributes, WeakAttrStore};
//! use std::sync::Arc;
//!
//! let mut interner = WeakAttrStore::default();
//! let a = interner.intern(RouteAttributes::default());
//! let b = interner.intern(RouteAttributes::default());
//! assert!(Arc::ptr_eq(&a, &b));
//! ```

mod pool;
mod strong;
mod sub_pools;
mod weak;

use std::sync::Arc;

use pool::{PoolFamily, PoolOps, intern_owned};
use sub_pools::SubPools;

use crate::attrs::RouteAttributes;

use strong::StrongPools;
use weak::WeakPools;

/// Number of entries held by an interner's two deduplication levels.
///
/// Weak interners may still count entries whose values were dropped until the
/// next sweep (`gc()` or pool growth).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InternerStats {
    /// Distinct whole attribute sets.
    pub attr_sets: usize,
    /// Distinct singular attribute instances (AS paths, communities, ...).
    pub attr_instances: usize,
}

/// Deduplicates attributes without prescribing their retention policy.
pub trait AttrInterner: Default {
    /// Whether this interner typically needs scheduled explicit sweeps.
    const NEEDS_SCHEDULED_GC: bool;

    /// Returns the shared instance equal to `attrs`, interning it if new.
    /// Empty optional slices are normalized to `None` first.
    fn intern(&mut self, attrs: RouteAttributes) -> Arc<RouteAttributes>;

    /// Removes entries no longer owned by callers, if applicable.
    fn gc(&mut self);

    /// Current pool sizes, for testing and observability.
    fn stats(&self) -> InternerStats;
}

/// Two-level interner over the pooling strategy `F`.
pub struct Interner<F: PoolFamily> {
    sub_pools: SubPools<F>,

    /// Whole-attribute pool. Sub-components are interned first so equal attrs
    /// deduplicate here too.
    attrs: F::Pool<RouteAttributes>,
}

/// Interner whose pools own their values until `gc()` finds that only the
/// pool still references them. Call `gc()` periodically
/// ([`AttrInterner::NEEDS_SCHEDULED_GC`]), e.g. after a peer reset or bulk
/// withdrawals.
pub type StrongAttrStore = Interner<StrongPools>;

/// Interner whose pools do not own their values.
///
/// Routes and retained snapshots own attributes through `Arc`. Values drop
/// when those owners release them. Dead weak entries are removed when an
/// insertion would otherwise require growth or when `gc()` is called.
pub type WeakAttrStore = Interner<WeakPools>;

impl<F: PoolFamily> Default for Interner<F> {
    fn default() -> Self {
        Self {
            sub_pools: SubPools::default(),
            attrs: Default::default(),
        }
    }
}

impl<F: PoolFamily> AttrInterner for Interner<F> {
    const NEEDS_SCHEDULED_GC: bool = F::NEEDS_SCHEDULED_GC;

    fn intern(&mut self, mut attrs: RouteAttributes) -> Arc<RouteAttributes> {
        self.sub_pools.intern(&mut attrs);
        intern_owned(&mut self.attrs, attrs)
    }

    /// Order matters: whole-attr entries are swept first so sub-component
    /// refcounts fall before the sub-pools are scanned.
    fn gc(&mut self) {
        self.attrs.sweep();
        self.sub_pools.gc();
    }

    fn stats(&self) -> InternerStats {
        InternerStats {
            attr_sets: self.attrs.len(),
            attr_instances: self.sub_pools.instance_count(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::attrs::AsPathSegment;
    use netcalyx_bgp_pkt::path_attribute::AsPathSegmentType;

    fn as_path(asn: u32) -> Arc<[AsPathSegment]> {
        Arc::from(vec![AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            as_numbers: Box::new([asn]),
        }])
    }

    fn assert_same<T: ?Sized>(a: &Option<Arc<T>>, b: &Option<Arc<T>>) {
        assert!(Arc::ptr_eq(a.as_ref().unwrap(), b.as_ref().unwrap()));
    }

    fn deduplicates_equal_attrs<I: AttrInterner>() {
        let mut store = I::default();
        let attrs = RouteAttributes {
            local_pref: Some(100),
            ..Default::default()
        };
        let a = store.intern(attrs.clone());
        let b = store.intern(attrs);
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(store.stats().attr_sets, 1);
    }

    fn keeps_distinct_attrs_separate<I: AttrInterner>() {
        let mut store = I::default();
        let a = store.intern(RouteAttributes {
            local_pref: Some(100),
            ..Default::default()
        });
        let b = store.intern(RouteAttributes {
            local_pref: Some(200),
            ..Default::default()
        });
        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(store.stats().attr_sets, 2);
    }

    fn normalizes_empty_optional_slices<I: AttrInterner>() {
        for empty_first in [false, true] {
            let mut store = I::default();
            let empty = RouteAttributes {
                as_path: Some(Arc::new([])),
                as4_path: Some(Arc::new([])),
                cluster_list: Some(Arc::new([])),
                communities: Some(Arc::new([])),
                ext_communities: Some(Arc::new([])),
                ext_communities_ipv6: Some(Arc::new([])),
                large_communities: Some(Arc::new([])),
                ..Default::default()
            };
            let absent = RouteAttributes::default();
            let (first, second) = if empty_first {
                (empty, absent)
            } else {
                (absent, empty)
            };
            let a = store.intern(first);
            let b = store.intern(second);

            assert_eq!(*a, RouteAttributes::default());
            assert!(Arc::ptr_eq(&a, &b));
            assert_eq!(
                store.stats(),
                InternerStats {
                    attr_sets: 1,
                    attr_instances: 0
                }
            );
        }
    }

    /// Every slice field must reach its own pool, and `as_path` and
    /// `as4_path` must share one.
    fn wires_every_slice_field_to_its_pool<I: AttrInterner>() {
        let mut store = I::default();
        let as_path = as_path(65000);
        let cluster_list: Arc<[Ipv4Addr]> = Arc::from(vec![Ipv4Addr::new(1, 1, 1, 1)]);
        let community = |value: &str| -> Arc<[Box<str>]> { Arc::from(vec![Box::from(value)]) };
        let attrs = RouteAttributes {
            as_path: Some(Arc::clone(&as_path)),
            as4_path: Some(Arc::clone(&as_path)),
            cluster_list: Some(cluster_list),
            communities: Some(community("65000:1")),
            ext_communities: Some(community("65000:2")),
            ext_communities_ipv6: Some(community("65000:3")),
            large_communities: Some(community("65000:4")),
            ..Default::default()
        };
        let a = store.intern(attrs.clone());
        let b = store.intern(RouteAttributes {
            local_pref: Some(100),
            ..attrs
        });

        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(*a.as_path.as_ref().unwrap(), as_path);
        assert_same(&a.as_path, &a.as4_path);
        assert_same(&a.as_path, &b.as_path);
        assert_same(&a.as4_path, &b.as4_path);
        assert_same(&a.cluster_list, &b.cluster_list);
        assert_same(&a.communities, &b.communities);
        assert_same(&a.ext_communities, &b.ext_communities);
        assert_same(&a.ext_communities_ipv6, &b.ext_communities_ipv6);
        assert_same(&a.large_communities, &b.large_communities);

        // Equal-looking slices in different fields use different pools.
        assert_eq!(store.stats().attr_instances, 6);
    }

    /// Sub-components dedup across attribute sets that differ elsewhere.
    fn shares_sub_components_across_attrs<I: AttrInterner>() {
        let mut store = I::default();
        let as_path = as_path(65000);
        let a = store.intern(RouteAttributes {
            local_pref: Some(1),
            as_path: Some(Arc::clone(&as_path)),
            ..Default::default()
        });
        let b = store.intern(RouteAttributes {
            local_pref: Some(2),
            as4_path: Some(Arc::clone(&as_path)),
            ..Default::default()
        });
        assert!(!Arc::ptr_eq(&a, &b));
        assert_same(&a.as_path, &b.as4_path);
    }

    macro_rules! contract_tests {
        ($($module:ident => $store:ty),* $(,)?) => {$(
            mod $module {
                use super::*;

                #[test]
                fn deduplicates_equal_attrs() {
                    super::deduplicates_equal_attrs::<$store>();
                }

                #[test]
                fn keeps_distinct_attrs_separate() {
                    super::keeps_distinct_attrs_separate::<$store>();
                }

                #[test]
                fn normalizes_empty_optional_slices() {
                    super::normalizes_empty_optional_slices::<$store>();
                }

                #[test]
                fn wires_every_slice_field_to_its_pool() {
                    super::wires_every_slice_field_to_its_pool::<$store>();
                }

                #[test]
                fn shares_sub_components_across_attrs() {
                    super::shares_sub_components_across_attrs::<$store>();
                }
            }
        )*};
    }

    contract_tests!(strong => StrongAttrStore, weak => WeakAttrStore);
}
