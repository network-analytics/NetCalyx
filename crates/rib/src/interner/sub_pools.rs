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

//! Pools for the slice-typed attributes, shared by every interner.

use std::net::Ipv4Addr;

use super::pool::{PoolFamily, PoolOps, intern_slice};
use crate::attrs::{AsPathSegment, RouteAttributes};

/// One pool per slice-typed attribute.
pub(super) struct SubPools<F: PoolFamily> {
    // `as_path` and `as4_path` share a pool.
    as_path: F::Pool<[AsPathSegment]>,
    cluster_list: F::Pool<[Ipv4Addr]>,
    communities: F::Pool<[Box<str>]>,
    ext_communities: F::Pool<[Box<str>]>,
    ext_communities_ipv6: F::Pool<[Box<str>]>,
    large_communities: F::Pool<[Box<str>]>,
}

impl<F: PoolFamily> Default for SubPools<F> {
    fn default() -> Self {
        Self {
            as_path: Default::default(),
            cluster_list: Default::default(),
            communities: Default::default(),
            ext_communities: Default::default(),
            ext_communities_ipv6: Default::default(),
            large_communities: Default::default(),
        }
    }
}

impl<F: PoolFamily> SubPools<F> {
    /// Replaces every slice in `attrs` with its pooled `Arc`. Empty slices
    /// are normalized to `None`.
    pub(super) fn intern(&mut self, attrs: &mut RouteAttributes) {
        intern_slice(&mut self.as_path, &mut attrs.as_path);
        intern_slice(&mut self.as_path, &mut attrs.as4_path);
        intern_slice(&mut self.cluster_list, &mut attrs.cluster_list);
        intern_slice(&mut self.communities, &mut attrs.communities);
        intern_slice(&mut self.ext_communities, &mut attrs.ext_communities);
        intern_slice(
            &mut self.ext_communities_ipv6,
            &mut attrs.ext_communities_ipv6,
        );
        intern_slice(&mut self.large_communities, &mut attrs.large_communities);
    }

    pub(super) fn gc(&mut self) {
        for pool in self.pools_mut() {
            pool.sweep();
        }
    }

    /// Total entries across all pools.
    pub(super) fn instance_count(&self) -> usize {
        self.pools().iter().map(|pool| pool.len()).sum()
    }

    fn pools(&self) -> [&dyn PoolOps; 6] {
        [
            &self.as_path,
            &self.cluster_list,
            &self.communities,
            &self.ext_communities,
            &self.ext_communities_ipv6,
            &self.large_communities,
        ]
    }

    fn pools_mut(&mut self) -> [&mut dyn PoolOps; 6] {
        [
            &mut self.as_path,
            &mut self.cluster_list,
            &mut self.communities,
            &mut self.ext_communities,
            &mut self.ext_communities_ipv6,
            &mut self.large_communities,
        ]
    }
}
