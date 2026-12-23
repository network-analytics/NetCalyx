// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2024-present The NetGauze Authors.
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

//! # UDP-Notif Packet Library
//!
//! This crate provides an implementation of the
//! [draft-ietf-netconf-udp-notif](https://datatracker.ietf.org/doc/html/draft-ietf-netconf-udp-notif)
//! transport: header, options, segmentation and the payload as raw bytes.
//! Decoding the payload into YANG-Push notifications is done by the
//! `netcalyx-yang-push` crate.
//!
//! ## Module Overview
//!
//! ### [`raw`] - Wire Format Layer
//!
//! Direct access to UDP-Notif packet structure with unparsed payload bytes.
//! Use this when you need:
//! - Maximum performance with zero-copy operations
//! - Custom payload processing
//! - Protocol-level inspection or manipulation
//! - Building custom transport layers
//!
//! Key types: [`raw::UdpNotifPacket`], [`raw::MediaType`],
//! [`raw::UdpNotifOption`]
//!
//! ### Optional Features
//!
//! - [`codec`] - Tokio codec for async stream processing (requires `codec`
//!   feature)
//! - [`wire`] - Serialization/deserialization for UDP-Notif packets from the
//!   wire (requires `serde` feature)
//!
//! ## Performance Considerations
//!
//! - [`raw::UdpNotifPacket`] uses `Bytes` for zero-copy payload handling
//! - The payload is never deserialized here, so packets can be filtered at the
//!   `raw` layer before paying for decoding

#[cfg(feature = "codec")]
pub mod codec;
pub mod raw;
#[cfg(feature = "serde")]
pub mod wire;

#[cfg(feature = "fuzz")]
pub(crate) fn arbitrary_bytes(
    u: &mut arbitrary::Unstructured<'_>,
) -> arbitrary::Result<bytes::Bytes> {
    let value: Vec<u8> = u.arbitrary()?;
    Ok(bytes::Bytes::from(value))
}
