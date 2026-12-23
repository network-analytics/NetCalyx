# NetCalyx YANG-Push crate

[![Crates.io][crates-badge]][crates-url]
[![Documentation][docs-badge]][docs-url]
[![Apache licensed][apache-badge]][apache-url]


[crates-badge]: https://img.shields.io/crates/v/netcalyx-yang-push.svg

[crates-url]: https://crates.io/crates/netcalyx-yang-push

[apache-badge]: https://img.shields.io/badge/license-Apache-blue.svg

[apache-url]: https://github.com/network-analytics/NetCalyx/blob/main/LICENSE

[docs-badge]: https://docs.rs/netcalyx-yang-push/badge.svg

[docs-url]: https://docs.rs/netcalyx-yang-push


YANG-Push support for the NetCalyx ecosystem,
including [IETF Telemetry Message](https://datatracker.ietf.org/doc/html/draft-netana-nmop-message-broker-telemetry-message)
model, a persistent YANG library store, and actor-based validation for
UDP-Notif packets.

## What this crate provides

- **YANG data models**: YANG-Push (RFC 8639/8641), YANG Library (RFC 8525),
  UDP-Notif notification payloads and the IETF telemetry message
- **YANG library store** with disk persistence and subscription indexing
- **Schema builder** that resolves the modules a subscription needs from a
  device and walks their dependencies
- **NETCONF/SSH fetcher** that connects to devices to run the builder
- **Validation actor** that validates incoming YANG-Push notifications using
  stored schemas
- **OpenTelemetry metrics** for the YANG schema actor and validation behavior

## Module overview

- `model`: YANG data models: `yang_push`, `yanglib`, `yangparser`, `xpath`,
  `notification`, `decoded` (UDP-Notif packets with a decoded payload) and
  `telemetry`
- `yang_schema`: YANG library store, schema builder, fetchers, shared YANG
  module cache, and actor-based access
- `validation`: Actor that validates UDP-Notif YANG-Push packets

## Quick start (actor pipeline)

This crate is typically wired between a UDP-Notif receiver and your downstream
processor. The flow is:

1. Receive UDP-Notif packets
2. YANG schema actor retrieves or fetches YANG libraries
3. Validation actor validates packets (or forwards unvalidated when schemas
   are not available)

## YANG library store

The store keeps YANG libraries by content ID and associates them with
subscription metadata. It persists to disk with the following layout:

```text
<yang_schema_store_path>/
  <content-id>/
    yang-lib.xml
    subscriptions-info.json
    modules/
      <module>.yang
```

Use `yang_schema::store::YangLibraryStore` for direct access or
`yang_schema::actor::YangSchemaActorHandle` for concurrent access and fetch deduplication.

## Schema builder

`yang_schema::builder::YangSchemaBuilder` works out which modules a
subscription needs (from its `module-version`, or from its filter against the
device YANG Library), then fetches them and their dependencies. It talks to the
device only through the `yang_schema::builder::NetconfOps` trait (`get`,
`get_schema`, `capabilities`), implemented for the `netcalyx-netconf-proto`
SSH client.

## NETCONF fetcher

`yang_schema::fetcher::NetconfYangLibraryFetcher` connects to devices over
NETCONF/SSH and runs the schema builder. It implements the
`yang_schema::fetcher::YangLibraryFetcher` trait and is used by the YANG schema
actor on store misses.

## Examples

- `examples/fetch_schemas.rs`: Fetch a device YANG Library and the schemas of
  some modules, save them to disk, extend an existing YANG Library
- `examples/udp-notif-print-decoded.rs`, `examples/udp-notif-actor-decoded.rs`:
  Receive UDP-Notif packets and print them with the payload decoded

## Validation actor

`validation::ValidationActorHandle` validates UDP-Notif payloads when schemas
are available. It:

- Caches packets while schemas are loading
- Enforces per-peer and per-subscription cache limits
- Forwards unvalidated packets when schemas are unavailable

## Telemetry model

`model::telemetry` defines the telemetry message wrapper and metadata types for
serialization and deserialization using `serde`.

## License

Licensed under Apache License, Version 2.0 ([LICENSE](LICENSE) or http://www.apache.org/licenses/LICENSE-2.0)

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
licensed as above, without any additional terms or conditions.
