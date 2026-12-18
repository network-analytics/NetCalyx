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

//! Per-AFI-SAFI table operations shared by announcements and withdrawals.

use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use netcalyx_bgp_pkt::nlri::{
    Ipv4MplsVpnUnicastAddress, Ipv4NlriMplsLabelsAddress, Ipv4UnicastAddress,
    Ipv6MplsVpnUnicastAddress, Ipv6NlriMplsLabelsAddress, Ipv6UnicastAddress,
};
use netcalyx_bmp_pkt::v4::PathMarking;

use crate::attrs::RouteAttributes;
use crate::model::{
    AfiSafiRib, AfiSafiTable, LabeledRoutes, MultiRoute, PeerId, RibTable, Route, RouterRib,
    Routes, VpnRoutes,
};
use crate::types::{AfiSafiType, LabeledRouteExtra, RibContext, RibView, TableId};

/// What every path announced by one UPDATE shares.
pub(super) struct PathInfo<'a> {
    pub attrs: &'a Arc<RouteAttributes>,
    pub peer: Option<PeerId>,
    pub path_marking: PathMarking,
}

impl PathInfo<'_> {
    /// The path to store for one NLRI.
    fn route<E>(&self, path_id: Option<u32>, extra: E) -> Route<E> {
        Route {
            attrs: Arc::clone(self.attrs),
            path_id: path_id.unwrap_or(0),
            path_marking: self.path_marking,
            peer: self.peer,
            extra,
        }
    }
}

/// A view container the ingestion code can announce to and withdraw from,
/// keyed by the NLRI type its AFI-SAFI is carried in.
pub(super) trait IngestFamily: RibTable {
    type Nlri;
    const AFI_SAFI: AfiSafiType;

    /// Wrap a table of this family into the type-erased [`AfiSafiTable`].
    fn wrap(rib: AfiSafiRib<Self>) -> AfiSafiTable;
    /// Read-only [`IngestFamily::unwrap_mut`].
    fn unwrap_ref(table: &AfiSafiTable) -> Option<&AfiSafiRib<Self>>;
    /// The table of this family inside `table`, if it is one.
    fn unwrap_mut(table: &mut AfiSafiTable) -> Option<&mut AfiSafiRib<Self>>;
    /// Insert or replace the path for `nlri`.
    fn announce(&mut self, nlri: Self::Nlri, info: &PathInfo<'_>);
    /// Whether [`IngestFamily::withdraw`] would remove a path. Lets callers
    /// avoid making shared tables unique for a withdrawal that cannot match.
    fn matches(&self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool;
    /// Returns whether a path was removed.
    fn withdraw(&mut self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool;
}

/// The family's table, created on first use. `RouterRib` keeps its tables
/// private and keyed by the AFI-SAFI they hold, so the variant always matches.
pub(super) fn family_mut<F: IngestFamily>(
    rib: &mut RouterRib,
    context: RibContext,
) -> &mut AfiSafiRib<F> {
    let table =
        rib.table_slot_or_insert_with(context, F::AFI_SAFI, || F::wrap(AfiSafiRib::default()));
    F::unwrap_mut(Arc::make_mut(table)).expect("table is stored under its own AFI-SAFI")
}

/// Withdraw `nlri` from the family's `view`, returning how many removed a path.
/// The table is looked up once and made unique only for an entry that matches,
/// so withdrawals that cannot match leave shared snapshots alone.
pub(super) fn withdraw_from<F: IngestFamily>(
    rib: &mut RouterRib,
    context: RibContext,
    view: RibView,
    peer: Option<PeerId>,
    nlri: &[F::Nlri],
) -> usize {
    let key = TableId {
        context,
        afi_safi: F::AFI_SAFI,
    };
    let Some(slot) = rib.table_slot_mut(&key) else {
        return 0;
    };

    let mut removed = 0;
    for entry in nlri {
        let matches = F::unwrap_ref(slot)
            .and_then(|family| family.view(view))
            .is_some_and(|table| table.matches(entry, peer));
        if !matches {
            continue;
        }

        // `matches` held, so `slot` is this family's table: no copy is made for
        // another variant and the `expect` cannot fire.
        let family =
            F::unwrap_mut(Arc::make_mut(slot)).expect("table is stored under its own AFI-SAFI");
        if family.view_mut(view).withdraw(entry, peer) {
            removed += 1;
        }
    }
    removed
}

/// Whether a withdrawal by `peer` of `path_id` (or of every path, when `None`)
/// removes `route`.
fn is_withdrawn_by<E>(route: &Route<E>, peer: Option<PeerId>, path_id: Option<u32>) -> bool {
    route.peer == peer && path_id.is_none_or(|id| route.path_id == id)
}

/// Whether `peer` has a path at `prefix` that a withdrawal of `path_id` (or of
/// every path, when `None`) would remove.
fn has_path<P, E>(
    routes: &prefix_trie::PrefixMap<P, Arc<MultiRoute<E>>>,
    prefix: &P,
    peer: Option<PeerId>,
    path_id: Option<u32>,
) -> bool
where
    P: prefix_trie::Prefix,
{
    routes.get(prefix).is_some_and(|multi| {
        multi
            .paths
            .iter()
            .any(|r| is_withdrawn_by(r, peer, path_id))
    })
}

/// Insert or replace the path keyed by `(route.peer, route.path_id)`.
fn insert_path<P, E>(
    routes: &mut prefix_trie::PrefixMap<P, Arc<MultiRoute<E>>>,
    prefix: P,
    route: Route<E>,
) where
    P: prefix_trie::Prefix + Copy,
    E: Clone,
{
    if let Some(multi) = routes.get_mut(&prefix) {
        Arc::make_mut(multi).upsert(route);
    } else {
        let mut multi = MultiRoute::default();
        multi.paths.push(route);
        routes.insert(prefix, Arc::new(multi));
    }
}

/// Remove `peer`'s path `path_id` at `prefix`, or all of `peer`'s paths there
/// when `path_id` is `None` (non add-path withdraw). Prunes emptied prefixes.
fn remove_path<P, E>(
    routes: &mut prefix_trie::PrefixMap<P, Arc<MultiRoute<E>>>,
    prefix: &P,
    peer: Option<PeerId>,
    path_id: Option<u32>,
) -> bool
where
    P: prefix_trie::Prefix,
    E: Clone,
{
    let Some(slot) = routes.get_mut(prefix) else {
        return false;
    };
    // Checked through the shared handle so a miss never copies the prefix.
    if !slot.paths.iter().any(|r| is_withdrawn_by(r, peer, path_id)) {
        return false;
    }
    let multi = Arc::make_mut(slot);
    let removed = match path_id {
        None => multi.remove_all(peer) > 0,
        Some(id) => multi.remove(peer, id).is_some(),
    };

    if multi.paths.is_empty() {
        routes.remove(prefix);
    }

    removed
}

/// The [`IngestFamily`] items that only depend on which [`AfiSafiTable`]
/// variant holds the family: `AFI_SAFI`, `wrap`, `unwrap_ref` and `unwrap_mut`.
macro_rules! table_glue {
    ($variant:ident, $afi_safi:ident) => {
        const AFI_SAFI: AfiSafiType = AfiSafiType::$afi_safi;

        fn wrap(rib: AfiSafiRib<Self>) -> AfiSafiTable {
            AfiSafiTable::$variant(rib)
        }

        fn unwrap_ref(table: &AfiSafiTable) -> Option<&AfiSafiRib<Self>> {
            match table {
                AfiSafiTable::$variant(rib) => Some(rib),
                _ => None,
            }
        }

        fn unwrap_mut(table: &mut AfiSafiTable) -> Option<&mut AfiSafiRib<Self>> {
            match table {
                AfiSafiTable::$variant(rib) => Some(rib),
                _ => None,
            }
        }
    };
}

/// Implements [`IngestFamily`] for `Routes<$net>`, keyed by the NLRI's network
/// address, with `$variant` as its [`AfiSafiTable`] variant.
macro_rules! unicast_family {
    ($net:ty, $variant:ident, $afi_safi:ident, $nlri:ty) => {
        impl IngestFamily for Routes<$net> {
            type Nlri = $nlri;
            table_glue!($variant, $afi_safi);

            fn announce(&mut self, nlri: Self::Nlri, info: &PathInfo<'_>) {
                let route = info.route(nlri.path_id(), ());
                insert_path(&mut self.routes, nlri.network().address(), route);
            }

            fn matches(&self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool {
                has_path(
                    &self.routes,
                    &nlri.network().address(),
                    peer,
                    nlri.path_id(),
                )
            }

            fn withdraw(&mut self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool {
                remove_path(
                    &mut self.routes,
                    &nlri.network().address(),
                    peer,
                    nlri.path_id(),
                )
            }
        }
    };
}

/// Implements [`IngestFamily`] for `LabeledRoutes<$net>`; the NLRI's label
/// stack is stored as the route's extra data.
macro_rules! labeled_family {
    ($net:ty, $variant:ident, $afi_safi:ident, $nlri:ty) => {
        impl IngestFamily for LabeledRoutes<$net> {
            type Nlri = $nlri;
            table_glue!($variant, $afi_safi);

            fn announce(&mut self, nlri: Self::Nlri, info: &PathInfo<'_>) {
                let (path_id, labels, prefix) = nlri.into_parts();
                let extra = LabeledRouteExtra::Mpls(labels.into_boxed_slice());
                insert_path(&mut self.routes, prefix, info.route(path_id, extra));
            }

            fn matches(&self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool {
                has_path(&self.routes, &nlri.prefix(), peer, nlri.path_id())
            }

            fn withdraw(&mut self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool {
                remove_path(&mut self.routes, &nlri.prefix(), peer, nlri.path_id())
            }
        }
    };
}

/// Implements [`IngestFamily`] for `VpnRoutes<$net>`: routes live in one trie
/// per route distinguisher, created on first announcement.
macro_rules! vpn_family {
    ($net:ty, $variant:ident, $afi_safi:ident, $nlri:ty) => {
        impl IngestFamily for VpnRoutes<$net> {
            type Nlri = $nlri;
            table_glue!($variant, $afi_safi);

            fn announce(&mut self, nlri: Self::Nlri, info: &PathInfo<'_>) {
                let (path_id, rd, labels, network) = nlri.into_parts();
                let extra = LabeledRouteExtra::Mpls(labels.into_boxed_slice());
                let inner = Arc::make_mut(
                    self.tables
                        .entry(rd)
                        .or_insert_with(|| Arc::new(prefix_trie::PrefixMap::new())),
                );
                insert_path(inner, network.address(), info.route(path_id, extra));
            }

            fn matches(&self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool {
                self.tables.get(&nlri.rd()).is_some_and(|inner| {
                    has_path(inner, &nlri.network().address(), peer, nlri.path_id())
                })
            }

            fn withdraw(&mut self, nlri: &Self::Nlri, peer: Option<PeerId>) -> bool {
                let rd = nlri.rd();
                let Some(inner) = self.tables.get_mut(&rd).map(Arc::make_mut) else {
                    return false;
                };
                let removed = remove_path(inner, &nlri.network().address(), peer, nlri.path_id());
                if inner.is_empty() {
                    self.tables.remove(&rd);
                }
                removed
            }
        }
    };
}

unicast_family!(Ipv4Net, Ipv4Unicast, Ipv4Unicast, Ipv4UnicastAddress);
unicast_family!(Ipv6Net, Ipv6Unicast, Ipv6Unicast, Ipv6UnicastAddress);
labeled_family!(
    Ipv4Net,
    Ipv4LabeledUnicast,
    Ipv4LabeledUnicast,
    Ipv4NlriMplsLabelsAddress
);
labeled_family!(
    Ipv6Net,
    Ipv6LabeledUnicast,
    Ipv6LabeledUnicast,
    Ipv6NlriMplsLabelsAddress
);
vpn_family!(
    Ipv4Net,
    L3VpnIpv4Unicast,
    L3VpnIpv4Unicast,
    Ipv4MplsVpnUnicastAddress
);
vpn_family!(
    Ipv6Net,
    L3VpnIpv6Unicast,
    L3VpnIpv6Unicast,
    Ipv6MplsVpnUnicastAddress
);
