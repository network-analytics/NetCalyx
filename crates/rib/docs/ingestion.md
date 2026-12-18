# BMP ingestion

`ingest::apply` applies decoded BMP v3 and v4 messages synchronously. Keep one
`GcState` per `RibStore` across calls. `RouterId` (the router's IP) identifies the router; an
Initiation creates or resets that router's RIB and a Termination removes it,
so callers must not use the same IP for independent sessions. Peer-up
registers the peer, dropping any state of a previous session; loc-rib peer-ups
are merged and add an empty table for each AFI-SAFI in their OPEN, since
exporters may send one per family. Peer-down removes that peer's paths across
views; loc-rib peer-down also clears the loc-rib for its routing context.
Route Monitoring from a peer without a peer-up is ignored and counted in
`unknown_peer`.
`ingest::clear_router` does the same as a Termination for a router, for callers
that tear a session down themselves; it records the clear in the `GcState`.

Route Monitoring supports IPv4/IPv6 unicast, MPLS labeled unicast and MPLS VPN
unicast, including Add-Path IDs and BMP v4 path marking. End-of-RIB markers
are counted. Unsupported MP attributes are counted in `unsupported_mp`, while
unhandled BMP message types are counted in `skipped`. Not every BGP attribute
is represented in the model; unsupported attributes, including SRv6 details,
are not preserved.
BMP v4 path markings are applied by NLRI index, group index, or message-wide
index zero. Withdrawals for absent paths do not create router, table, view, or
peer state.

Ingestion updates `GcState` but does not itself run GC. Its
`stats_since_gc()` accumulates ingestion statistics independently of resets
to the caller's cumulative counters, and `router_clears_since_gc()` counts
clear events, including terminations. Synchronous callers can inspect this
state and call `GcState::run_gc` for an explicit sweep of either interner.
This resets the accumulated state, updates `last_gc`, and increments
`stats.gc_runs`, even if the sweep finds nothing to remove. A synchronous
caller may also construct a `GcContext` and apply a GC policy.
The provided `ingest::default_gc_policy` sweeps interners that need scheduled
GC after peer-down or router clear, or after 10,000 withdrawal NLRI that
removed paths. The default weak interner does not need scheduled GC, but a
custom policy can request a sweep. Insertion-time weak cleanup is not counted
as an explicit sweep. Statistics count processed announcements and successful
withdrawal NLRI, not distinct paths.

## Module layout

- `ingest/mod.rs`: `apply` and `clear_router`, plus the per-message dispatch.
- `ingest/family.rs`: the `IngestFamily` trait, implemented for the six table
  types, so announcing and withdrawing share one code path per AFI-SAFI.
- `ingest/attributes.rs`: conversion of BGP path attributes into `RouteAttributes`.
- `ingest/markings.rs`: BMP v4 path marking extraction and per-NLRI lookup.
- `ingest/gc.rs`: `GcState`, `GcContext` and `default_gc_policy`.
- `ingest/stats.rs`: `IngestStats` and `GC_WITHDRAWAL_THRESHOLD`.
