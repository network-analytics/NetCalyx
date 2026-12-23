# netcalyx-netconf-proto

[![Crates.io][crates-badge]][crates-url]
[![Documentation][docs-badge]][docs-url]
[![Apache licensed][apache-badge]][apache-url]


[crates-badge]: https://img.shields.io/crates/v/netcalyx-netconf-proto.svg

[crates-url]: https://crates.io/crates/netcalyx-netconf-proto

[apache-badge]: https://img.shields.io/badge/license-Apache-blue.svg

[apache-url]: https://github.com/network-analytics/NetCalyx/blob/main/LICENSE

[docs-badge]: https://docs.rs/netcalyx-netconf-proto/badge.svg

[docs-url]: https://docs.rs/netcalyx-netconf-proto


Low-level NETCONF protocol implementation with XML serialization and
NETCONF-over-SSH client helpers. This crate provides the building blocks for
NETCONF message handling. The content of NETCONF messages is treated as opaque
XML: YANG data models (YANG Library, YANG-Push) live in `netcalyx-yang-push`.

## Features

- NETCONF message model (`Hello`, `Rpc`, `RpcReply`) with XML (de)serialization
- NETCONF-over-SSH client configuration and session helpers
- XML parsing/writing utilities with namespace support

## Modules

- `protocol`: NETCONF messages and XML encoding/decoding
- `client`: SSH client and session helpers
- `codec`: NETCONF framing over SSH channels
- `xml_utils`: XML parser/writer traits and helpers
- `capabilities`: NETCONF capability types

## Usage

Parse a NETCONF `<hello>` message:

```rust,ignore
use netcalyx_netconf_proto::protocol::{NetConfMessage, Hello};
use netcalyx_netconf_proto::xml_utils::{XmlParser, XmlDeserialize};
use quick_xml::NsReader;

let xml = r#"
    <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
        <capabilities>
            <capability>urn:ietf:params:netconf:base:1.0</capability>
        </capabilities>
    </hello>"#;

let mut reader = NsReader::from_str(xml);
let mut parser = XmlParser::new(reader)?;
let hello = Hello::xml_deserialize(&mut parser)?;
```

Connect to a NETCONF server and get a YANG module:

```rust,ignore
use netcalyx_netconf_proto::client::{NetconfSshConnectConfig, SshAuth, SshHandler, connect};
use std::sync::Arc;

let auth = SshAuth::Password { user, password };
let config = NetconfSshConnectConfig::new(
    auth,
    host,
    None,
    None,
    announce_caps,
    SshHandler::default(),
    Arc::new(ssh_cfg),
);
let mut client = connect(config).await?;
let schema = client.get_schema("ietf-interfaces", None).await?;
client.close().await?;
```

## Examples

- `examples/example.rs`: Connect to a device and get a YANG module with
  `<get-schema>`

Run an example:

```sh
cargo run --example example -- --help
```

## License

Licensed under Apache License, Version 2.0 ([LICENSE](LICENSE) or http://www.apache.org/licenses/LICENSE-2.0)

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
licensed as above, without any additional terms or conditions.
