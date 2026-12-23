# UDP-Notif Packet Library

[![Crates.io][crates-badge]][crates-url]
[![Documentation][docs-badge]][docs-url]
[![Apache licensed][apache-badge]][apache-url]


[crates-badge]: https://img.shields.io/crates/v/netcalyx-udp-notif-pkt.svg

[crates-url]: https://crates.io/crates/netcalyx-udp-notif-pkt

[apache-badge]: https://img.shields.io/badge/license-Apache-blue.svg

[apache-url]: https://github.com/network-analytics/NetCalyx/blob/main/LICENSE

[docs-badge]: https://docs.rs/netcalyx-udp-notif-pkt/badge.svg

[docs-url]: https://docs.rs/netcalyx-udp-notif-pkt


A complete Rust implementation
of [draft-ietf-netconf-udp-notif](https://datatracker.ietf.org/doc/html/draft-ietf-netconf-udp-notif) for UDP-based
transport of YANG-Push streaming telemetry notifications.

## Features

- **Zero-copy parsing**: Efficient `Bytes`-based raw payload handling
- **Media types**: the payload media type (JSON, CBOR, XML, ...) is exposed, the payload itself is kept as raw bytes
- **Protocol options**: Segmentation and private encoding extensions
- **Async codec**: Tokio-based UDP framing for stream processing

Decoding the payload into YANG-Push notifications (RFC 8639/RFC 8641 and
[draft-ietf-netconf-notif-envelope](https://datatracker.ietf.org/doc/html/draft-ietf-netconf-notif-envelope))
is done by the `netcalyx-yang-push` crate (`model::decoded` and
`model::notification`).

## Architecture

### `raw` - Wire Format Layer

Direct access to UDP-Notif packet structure with unparsed payload bytes. Use for maximum performance, custom processing,
or protocol-level inspection.

```rust,ignore
use netcalyx_udp_notif_pkt::raw::UdpNotifPacket;

// Access packet metadata and raw payload
let version = packet.version();
let publisher_id = packet.publisher_id();
let payload_bytes = packet.payload();
```
