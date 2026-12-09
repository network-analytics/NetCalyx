# RIB

In-memory BGP RIB storage for a BMP collector: attribute interning and
per-router, per-AFI-SAFI containers (`loc-rib` plus the four adj-ribs) with
`Arc` copy-on-write down to the prefix, so a write after a snapshot publish
only copies the one prefix it touches.

Supported: the data model (`types`, `attrs`, `interner`, `model`, `peers`),
LPM lookup (`lookup`) and synchronous BMP ingestion (`ingest`).

## Structure

```text
RibStore<I: AttrInterner = WeakAttrStore>
├─ attr_store: I
└─ ribs: FxHashMap<IpAddr, Arc<RouterRib>>                     [Arc 1]  one entry per router
    └─ RouterRib
        ├─ peers: PeerTable                                    PeerKey <-> router-local PeerId
        ├─ peer_index: PeerIndex<(RibContext, IpAddr), PeerId>
        └─ tables: FxHashMap<TableId, Arc<AfiSafiTable>>       [Arc 2]  one per (context, afi-safi)
            └─ AfiSafiTable::Ipv4Unicast(AfiSafiRib<Routes<Ipv4Net>>)
                └─ views: [Option<Arc<Routes<Ipv4Net>>>; 5]    [Arc 3]  one trie per view, shared by all peers
                    │      loc, adj_out_pre, adj_out_post, adj_in_post, adj_in_pre
                    └─ routes: PrefixMap<Ipv4Net, Arc<MultiRoute>>  [TRIE]
                        └─ Arc<MultiRoute>                          [Arc 5]  one per prefix
                            └─ paths: Route { peer: Option<PeerId>, path_id, .. }
```

`Ipv6Unicast`, `Ipv4LabeledUnicast` and `Ipv6LabeledUnicast` repeat the same
shape with `Ipv6Net` and/or `LabeledRoutes` in place of `Routes`.

The two L3VPN variants (`L3VpnIpv4Unicast`, `L3VpnIpv6Unicast`) replace every
view leaf above with one extra layer, keyed by route distinguisher:

```text
AfiSafiTable::L3VpnIpv4Unicast(AfiSafiRib<VpnRoutes<Ipv4Net>>)
    └─ each view: Option<Arc<VpnRoutes<Ipv4Net>>>                                 [Arc 3]
        └─ VpnRoutes::tables: FxHashMap<RouteDistinguisher, Arc<PrefixMap<..>>>   [Arc 4]
            └─ [TRIE]  one per VRF; prefixes hold Arc<MultiRoute> as above  [Arc 5]
```

`Arc` legend:

| | wraps | shared until |
|---|---|---|
| Arc 1 | `RouterRib` | next publish of that router |
| Arc 2 | `AfiSafiTable` | next write to that table |
| Arc 3 | one view's trie (`Routes`/`LabeledRoutes`/`VpnRoutes`) | next write to that view |
| Arc 4 | one VRF's `PrefixMap` (VPN only) | next write to that VRF |
| Arc 5 | one prefix's `MultiRoute` (all peers' paths for it) | next write to that prefix |

Trie count for one router with P AFI-SAFIs and V VRFs, independent of the
number of peers K:

```text
tries = P × 5_views     # the VPN families additionally multiply by V (one trie per RD)
```

Each route carries the `PeerId` it was learned from (`None` for loc-rib
paths). Path-IDs are only unique per peer, so on an adj-rib view a
`MultiRoute` can hold several paths with the same ID; its peer-scoped accessors
(`active_path_of`, `find_by_path_id`) take `Some(peer)`, and `None` means any
peer. Peers are interned per router in `PeerTable`, and ids are recycled
when a peer is removed.

## Copy-on-write

`Arc` sits at up to five levels, not just on `RouterRib`. A write after a publish
walks down that chain calling `Arc::make_mut` at each level: every level above
the touched prefix is a shallow clone of a map of `Arc`s. Cloning the trie
itself costs one refcount bump per prefix, because each prefix's `MultiRoute`
is behind its own `Arc`; only the prefix actually written is deep-copied.
Without that last level, the first write to a view would copy every peer's
paths in it. Superseded versions are reclaimed by plain refcounting when the
next publish drops the old snapshot — the cascade stops wherever the new
snapshot still shares the value. See also the module doc on
[`../src/model.rs`](../src/model.rs).

## Ingestion

`ingest::apply` writes decoded BMP messages into a `RibStore`; each AFI-SAFI is
handled through the `IngestFamily` trait. See [ingestion.md](ingestion.md).

## Lookups

`lookup::lookup` resolves one key against one `(context, afi-safi)` table of a
`RouterRib`. The table is picked at compile time by a `LookupFamily` marker
from `lookup::family` (e.g. `family::L3VpnIpv4Unicast`), which also fixes the
key type (an address, plus the RD for L3VPN), the matched prefix type
(`Ipv4Net`, `VpnPrefix<Ipv4Net>`, ...) and the route payload (`()` or
`LabeledRouteExtra`). Views are consulted in `DEFAULT_VIEW_ORDER` (`loc-rib`
first, then the adj-ribs; overridable per request), and the first view with a
hit returns its active path, an owned clone of the RIB's `Route`, as a
`Match`. On adj-rib views the optional neighbor address is resolved to its
`PeerId`s via `RouterRib::resolve_peer`, and the LPM is taken per peer (the
deepest prefix holding a path from that peer). With no neighbor, or an
ambiguous one, the lowest `(peer_address, bgp_id)` among matching peers wins.
See the module doc on [`src/lookup.rs`](../src/lookup.rs) for an example.

## RIB views

Five perspectives on one table's routes (`RibView`): `loc-rib` (the local
decision process's output: the best path, and optionally additional backup or
ECMP paths) plus four adj-ribs (what was received from, or is being advertised
to, each peer; all peers share the view's trie, told apart by `Route::peer`),
keyed by policy stage and direction:

| | pre-policy | post-policy |
|---|---|---|
| adj-rib-in  | `RibView::AdjInPre`  | `RibView::AdjInPost`  |
| adj-rib-out | `RibView::AdjOutPre` | `RibView::AdjOutPost` |

The whole `RouterRib` is published as one unit — every view of every table
together.

## Attribute interning

`RibStore<I = WeakAttrStore>` accepts any `AttrInterner`. The default uses
weak-reference pools:

```rust
use netcalyx_rib::{AttrInterner, RibStore, RouteAttributes, StrongAttrStore};

let mut rib: RibStore = RibStore::default();
let attrs = rib.attr_store.intern(RouteAttributes::default());
```

Select `RibStore::<StrongAttrStore>::default()` explicitly to retain the original
strong-reference pools and explicit `gc()` behavior.

Both implementations deduplicate sub-components before whole attribute sets,
and share one interner across the store's routers and views. Generic callers
can use `I::NEEDS_SCHEDULED_GC` as a hint when choosing a GC policy.

`AttrInterner::stats()` returns an `InternerStats` with the number of whole
attribute sets (`attr_sets`) and singular attribute instances (`attr_instances`) currently
pooled. For `WeakAttrStore` this includes dead entries not yet swept.

`WeakAttrStore` does not own attribute values. They are dropped when the last
route or retained snapshot releases its `Arc`. On an insertion miss into a
full pool, that pool scans out dead weak entries; if it remains more than 75%
full, it reserves additional capacity. This is occasional synchronous cleanup,
not background or pause-free GC. Calling `gc()` synchronously scans every pool
and removes dead weak entries, which is optional for value reclamation but can
free their backing allocations after a period without inserts. Cleanup does not
shrink pool capacity.

Without subsequent inserts or an explicit `gc()`, dead weak entries and their
backing allocations, including inline slice storage, can remain indefinitely.
Values retained by routes or snapshots are not removed.
Dropping values also does not guarantee immediate return of memory to the OS.

When using the default interner without an otherwise constraining type context,
write `let rib: RibStore = RibStore::default()` to select the default type.
