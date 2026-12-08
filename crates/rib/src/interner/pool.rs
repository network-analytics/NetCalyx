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

//! The pooling strategy that distinguishes the interners.

use std::hash::Hash;
use std::sync::Arc;

/// Type-independent pool operations.
pub trait PoolOps {
    /// Removes entries no longer owned by anyone but the pool itself.
    fn sweep(&mut self);

    /// Number of entries held. Weak pools also count dead entries that have
    /// not been swept yet.
    fn len(&self) -> usize;
}

/// A set of shared `Arc<T>` values that deduplicates by content.
pub trait Pool<T: ?Sized>: PoolOps + Default {
    /// Returns the pooled value equal to `value`, if any.
    fn get(&self, value: &T) -> Option<Arc<T>>;

    /// Adds a value known to be absent from the pool.
    fn insert(&mut self, value: Arc<T>);
}

/// Selects the [`Pool`] implementation used at every level of an interner.
pub trait PoolFamily {
    /// Whether pools of this family typically need scheduled explicit sweeps.
    const NEEDS_SCHEDULED_GC: bool;

    type Pool<T: ?Sized + Hash + Eq>: Pool<T>;
}

/// Interns an owned value, deduplicating against `pool`.
pub(super) fn intern_owned<T: Hash + Eq>(pool: &mut impl Pool<T>, value: T) -> Arc<T> {
    if let Some(existing) = pool.get(&value) {
        return existing;
    }
    let value = Arc::new(value);
    pool.insert(Arc::clone(&value));
    value
}

/// Replaces `slot` with its pooled equivalent. Empty slices become `None`.
pub(super) fn intern_slice<T: Hash + Eq>(pool: &mut impl Pool<[T]>, slot: &mut Option<Arc<[T]>>) {
    *slot = slot.take().filter(|s| !s.is_empty()).map(|s| {
        pool.get(&s).unwrap_or_else(|| {
            pool.insert(Arc::clone(&s));
            s
        })
    });
}
