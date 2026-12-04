// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2022-present The NetGauze Authors.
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

//! BGP Capabilities advertised in BGP Open Messages.
//! See [RFC5492 Capabilities Advertisement with BGP-4](https://datatracker.ietf.org/doc/html/rfc5492)

use crate::iana::{BgpCapabilityCode, BgpRoleValue};
use netcalyx_iana::address_family::{AddressFamily, AddressType};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt::Display;
use strum_macros::{Display, FromRepr};

/// BGP Capabilities are included as parameters in the
/// [`crate::open::BgpOpenMessage`] message to indicate support of certain BGP
/// Features.
///
/// See [RFC5492 Capabilities Advertisement with BGP-4](https://datatracker.ietf.org/doc/html/rfc5492)
///
/// ```text
/// +------------------------------+
/// | Capability Code (1 octet)    |
/// +------------------------------+
/// | Capability Length (1 octet)  |
/// +------------------------------+
/// | Capability Value (variable)  |
/// ~                              ~
/// +------------------------------+
/// ```
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum BgpCapability {
    /// Defined in [RFC4760](https://datatracker.ietf.org/doc/html/rfc4760)
    MultiProtocolExtensions(MultiProtocolExtensionsCapability),

    /// Defined in [RFC2918](https://datatracker.ietf.org/doc/html/rfc2918)
    RouteRefresh,

    /// Defined in [RFC7313](https://datatracker.ietf.org/doc/html/rfc7313)
    EnhancedRouteRefresh,

    CiscoRouteRefresh,

    /// Defined in [RFC4724](https://datatracker.ietf.org/doc/html/rfc4724)
    /// and [RFC8538](https://datatracker.ietf.org/doc/html/rfc8538)
    GracefulRestartCapability(GracefulRestartCapability),

    /// Defined in [RFC7911](https://datatracker.ietf.org/doc/html/rfc7911)
    AddPath(AddPathCapability),

    /// Defined in [RFC8654](https://datatracker.ietf.org/doc/html/rfc8654)
    ExtendedMessage,

    /// Defined in [RFC8277](https://datatracker.ietf.org/doc/html/rfc8277)
    MultipleLabels(MultipleLabelsCapability),

    /// The BGP Role characterizes the relationship between the eBGP speakers
    /// forming a session. BGP Role used in the route leak prevention and
    /// detection procedures.
    ///
    /// Defined in [RFC9234](https://datatracker.ietf.org/doc/html/rfc9234)
    BgpRole(BgpRoleCapability),

    /// Defined in [RFC6793](https://datatracker.ietf.org/doc/html/rfc6793)
    FourOctetAs(FourOctetAsCapability),

    /// Defined in [RFC8950](https://datatracker.ietf.org/doc/html/rfc8950)
    ExtendedNextHopEncoding(ExtendedNextHopEncodingCapability),

    Experimental(ExperimentalCapability),

    Unrecognized(UnrecognizedCapability),
}

impl BgpCapability {
    pub const fn code(&self) -> Result<BgpCapabilityCode, u8> {
        match self {
            Self::MultiProtocolExtensions(_) => Ok(BgpCapabilityCode::MultiProtocolExtensions),
            Self::RouteRefresh => Ok(BgpCapabilityCode::RouteRefreshCapability),
            Self::EnhancedRouteRefresh => Ok(BgpCapabilityCode::EnhancedRouteRefresh),
            Self::CiscoRouteRefresh => Ok(BgpCapabilityCode::CiscoRouteRefresh),
            Self::GracefulRestartCapability(_) => Ok(BgpCapabilityCode::GracefulRestartCapability),
            Self::AddPath(_) => Ok(BgpCapabilityCode::AddPathCapability),
            Self::ExtendedMessage => Ok(BgpCapabilityCode::BgpExtendedMessage),
            Self::MultipleLabels(_) => Ok(BgpCapabilityCode::MultipleLabelsCapability),
            Self::BgpRole(_) => Ok(BgpCapabilityCode::BgpRole),
            Self::FourOctetAs(_) => Ok(BgpCapabilityCode::FourOctetAs),
            Self::ExtendedNextHopEncoding(_) => Ok(BgpCapabilityCode::ExtendedNextHopEncoding),
            Self::Experimental(value) => match value.code() {
                ExperimentalCapabilityCode::Experimental239 => {
                    Ok(BgpCapabilityCode::Experimental239)
                }
                ExperimentalCapabilityCode::Experimental240 => {
                    Ok(BgpCapabilityCode::Experimental240)
                }
                ExperimentalCapabilityCode::Experimental241 => {
                    Ok(BgpCapabilityCode::Experimental241)
                }
                ExperimentalCapabilityCode::Experimental242 => {
                    Ok(BgpCapabilityCode::Experimental242)
                }
                ExperimentalCapabilityCode::Experimental243 => {
                    Ok(BgpCapabilityCode::Experimental243)
                }
                ExperimentalCapabilityCode::Experimental244 => {
                    Ok(BgpCapabilityCode::Experimental244)
                }
                ExperimentalCapabilityCode::Experimental245 => {
                    Ok(BgpCapabilityCode::Experimental245)
                }
                ExperimentalCapabilityCode::Experimental246 => {
                    Ok(BgpCapabilityCode::Experimental246)
                }
                ExperimentalCapabilityCode::Experimental247 => {
                    Ok(BgpCapabilityCode::Experimental247)
                }
                ExperimentalCapabilityCode::Experimental248 => {
                    Ok(BgpCapabilityCode::Experimental248)
                }
                ExperimentalCapabilityCode::Experimental249 => {
                    Ok(BgpCapabilityCode::Experimental249)
                }
                ExperimentalCapabilityCode::Experimental250 => {
                    Ok(BgpCapabilityCode::Experimental250)
                }
                ExperimentalCapabilityCode::Experimental251 => {
                    Ok(BgpCapabilityCode::Experimental251)
                }
                ExperimentalCapabilityCode::Experimental252 => {
                    Ok(BgpCapabilityCode::Experimental252)
                }
                ExperimentalCapabilityCode::Experimental253 => {
                    Ok(BgpCapabilityCode::Experimental253)
                }
                ExperimentalCapabilityCode::Experimental254 => {
                    Ok(BgpCapabilityCode::Experimental254)
                }
            },
            Self::Unrecognized(value) => Err(value.code),
        }
    }
}

/// Generic struct to carry all the unsupported BGP capabilities
#[repr(C)]
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UnrecognizedCapability {
    code: u8,
    value: Vec<u8>,
}

impl UnrecognizedCapability {
    pub const fn new(code: u8, value: Vec<u8>) -> Self {
        Self { code, value }
    }

    pub const fn code(&self) -> &u8 {
        &self.code
    }

    pub const fn value(&self) -> &Vec<u8> {
        &self.value
    }
}

/// Experimental Capabilities Codes as defined by [RFC8810](https://datatracker.ietf.org/doc/html/RFC8810)
#[repr(u8)]
#[derive(Display, FromRepr, Hash, Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum ExperimentalCapabilityCode {
    Experimental239 = 239,
    Experimental240 = 240,
    Experimental241 = 241,
    Experimental242 = 242,
    Experimental243 = 243,
    Experimental244 = 244,
    Experimental245 = 245,
    Experimental246 = 246,
    Experimental247 = 247,
    Experimental248 = 248,
    Experimental249 = 249,
    Experimental250 = 250,
    Experimental251 = 251,
    Experimental252 = 252,
    Experimental253 = 253,
    Experimental254 = 254,
}

/// Generic struct to carry all capabilities that are designated as experimental
/// by IANA See [RFC8810](https://datatracker.ietf.org/doc/html/RFC8810)
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExperimentalCapability {
    code: ExperimentalCapabilityCode,
    value: Vec<u8>,
}

impl ExperimentalCapability {
    pub const fn new(code: ExperimentalCapabilityCode, value: Vec<u8>) -> Self {
        Self { code, value }
    }

    pub const fn code(&self) -> ExperimentalCapabilityCode {
        self.code
    }

    pub const fn value(&self) -> &Vec<u8> {
        &self.value
    }
}

/// Capability advertisement to speak a multi-protocol for a given
/// [`AddressType`] as defined in [RFC4760 Multiprotocol Extensions for BGP-4](https://datatracker.ietf.org/doc/html/rfc4760)
///
/// ```text
/// 0       7      15      23      31
/// +-------+-------+-------+-------+
/// |      AFI      | Res.  | SAFI  |
/// +-------+-------+-------+-------+
/// ```
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MultiProtocolExtensionsCapability {
    address_type: AddressType,
}

impl MultiProtocolExtensionsCapability {
    pub const fn new(address_type: AddressType) -> Self {
        Self { address_type }
    }

    pub const fn address_type(&self) -> AddressType {
        self.address_type
    }
}

/// Defined in [RFC6793](https://datatracker.ietf.org/doc/html/rfc6793)
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct FourOctetAsCapability {
    asn4: u32,
}

impl FourOctetAsCapability {
    pub const fn new(asn4: u32) -> Self {
        Self { asn4 }
    }

    pub const fn asn4(&self) -> u32 {
        self.asn4
    }
}

/// Defined in [RFC4724](https://datatracker.ietf.org/doc/html/rfc4724)
/// and [RFC8538](https://datatracker.ietf.org/doc/html/rfc8538)
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GracefulRestartCapability {
    restart: bool,
    graceful_notification: bool,
    time: u16,
    address_families: Vec<GracefulRestartAddressFamily>,
}

impl GracefulRestartCapability {
    pub fn new(
        restart: bool,
        graceful_notification: bool,
        time: u16,
        address_families: Vec<GracefulRestartAddressFamily>,
    ) -> Self {
        Self {
            restart,
            graceful_notification,
            time,
            address_families,
        }
    }

    pub const fn restart(&self) -> bool {
        self.restart
    }

    pub const fn graceful_notification(&self) -> bool {
        self.graceful_notification
    }

    pub const fn time(&self) -> u16 {
        self.time
    }

    pub const fn address_families(&self) -> &Vec<GracefulRestartAddressFamily> {
        &self.address_families
    }
}

#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GracefulRestartAddressFamily {
    forwarding_state: bool,
    address_type: AddressType,
}

impl GracefulRestartAddressFamily {
    pub const fn new(forwarding_state: bool, address_type: AddressType) -> Self {
        Self {
            forwarding_state,
            address_type,
        }
    }

    pub const fn forwarding_state(&self) -> bool {
        self.forwarding_state
    }

    pub const fn address_type(&self) -> AddressType {
        self.address_type
    }
}

/// Size of one ADD-PATH tuple in octets.
pub(crate) const ADD_PATH_TUPLE_LENGTH: usize = 4;
const MAX_ADD_PATH_TUPLES: usize = u8::MAX as usize / ADD_PATH_TUPLE_LENGTH;

/// Allows the advertisement on multiple paths for the same address prefix
/// without replacing any previous ones.
///
/// See [RFC7911](https://datatracker.ietf.org/doc/html/RFC7911#section-4)
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "AddPathCapabilityValue")]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AddPathCapability {
    address_families: Vec<AddPathAddressFamily>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct InvalidAddPathTupleCount(pub usize);

impl Display for InvalidAddPathTupleCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ADD-PATH requires 1 to {MAX_ADD_PATH_TUPLES} tuples, got {}",
            self.0
        )
    }
}

impl Error for InvalidAddPathTupleCount {}

impl AddPathCapability {
    /// Constructs a capability with 1 to 63 address-family tuples.
    ///
    /// The capability length field is one octet and each tuple is four octets.
    pub fn new(
        address_families: Vec<AddPathAddressFamily>,
    ) -> Result<Self, InvalidAddPathTupleCount> {
        if (1..=MAX_ADD_PATH_TUPLES).contains(&address_families.len()) {
            Ok(Self { address_families })
        } else {
            Err(InvalidAddPathTupleCount(address_families.len()))
        }
    }

    pub const fn address_families(&self) -> &Vec<AddPathAddressFamily> {
        &self.address_families
    }
}

#[derive(Deserialize)]
#[serde(rename = "AddPathCapability")]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
struct AddPathCapabilityValue {
    #[cfg_attr(feature = "json-schema", schemars(length(min = 1, max = 63)))]
    address_families: Vec<AddPathAddressFamily>,
}

impl TryFrom<AddPathCapabilityValue> for AddPathCapability {
    type Error = InvalidAddPathTupleCount;

    fn try_from(value: AddPathCapabilityValue) -> Result<Self, Self::Error> {
        Self::new(value.address_families)
    }
}

#[cfg(feature = "fuzz")]
impl<'a> arbitrary::Arbitrary<'a> for AddPathCapability {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(1..=MAX_ADD_PATH_TUPLES)?;
        let mut address_families = Vec::with_capacity(len);
        for _ in 0..len {
            address_families.push(AddPathAddressFamily::arbitrary(u)?);
        }
        Self::new(address_families).map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

/// The directions advertised for an ADD-PATH address family.
#[derive(Debug, Hash, Clone, Copy, Eq, PartialEq)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[repr(u8)]
pub enum AddPathDirection {
    Receive = 1,
    Send = 2,
    Both = 3,
}

impl AddPathDirection {
    pub const fn from_flags(send: bool, receive: bool) -> Option<Self> {
        match (send, receive) {
            (true, false) => Some(Self::Send),
            (false, true) => Some(Self::Receive),
            (true, true) => Some(Self::Both),
            (false, false) => None,
        }
    }
}

/// Single Address Family with Add Path capability enabled
/// ```text
/// +------------------------------------------------+
/// | Address Family Identifier (2 octets)           |
/// +------------------------------------------------+
/// | Subsequent Address Family Identifier (1 octet) |
/// +------------------------------------------------+
/// | Send/Receive (1 octet)                         |
/// +------------------------------------------------+
/// ```
#[derive(Debug, Hash, Clone, Copy, Eq, PartialEq)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
pub struct AddPathAddressFamily {
    address_type: AddressType,
    direction: AddPathDirection,
}

impl AddPathAddressFamily {
    pub const fn new(address_type: AddressType, direction: AddPathDirection) -> Self {
        Self {
            address_type,
            direction,
        }
    }

    pub const fn address_type(&self) -> AddressType {
        self.address_type
    }

    pub const fn direction(&self) -> AddPathDirection {
        self.direction
    }

    ///  This field indicates whether the sender is able to send multiple paths
    /// to its peer the [`AddressType`]
    pub const fn send(&self) -> bool {
        matches!(
            self.direction,
            AddPathDirection::Send | AddPathDirection::Both
        )
    }

    ///  This field indicates whether the sender is able to receive multiple
    /// paths from its peer the [`AddressType`]
    pub const fn receive(&self) -> bool {
        matches!(
            self.direction,
            AddPathDirection::Receive | AddPathDirection::Both
        )
    }
}

impl Serialize for AddPathAddressFamily {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("AddPathAddressFamily", 3)?;
        fields.serialize_field("address_type", &self.address_type())?;
        fields.serialize_field("send", &self.send())?;
        fields.serialize_field("receive", &self.receive())?;
        fields.end()
    }
}

impl<'de> Deserialize<'de> for AddPathAddressFamily {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename = "AddPathAddressFamily")]
        struct Fields {
            address_type: AddressType,
            send: bool,
            receive: bool,
        }

        let fields = Fields::deserialize(deserializer)?;
        let direction =
            AddPathDirection::from_flags(fields.send, fields.receive).ok_or_else(|| {
                serde::de::Error::custom("ADD-PATH requires at least one enabled direction")
            })?;
        Ok(Self::new(fields.address_type, direction))
    }
}

#[cfg(feature = "json-schema")]
impl schemars::JsonSchema for AddPathAddressFamily {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AddPathAddressFamily".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "properties": {
                "address_type": generator.subschema_for::<AddressType>(),
                "send": { "type": "boolean" },
                "receive": { "type": "boolean" }
            },
            "required": ["address_type", "send", "receive"],
            "anyOf": [
                { "properties": { "send": { "const": true } } },
                { "properties": { "receive": { "const": true } } }
            ]
        })
    }
}

/// Advertising IPv4 Network Layer Reachability Information with an IPv6 Next
/// Hop
//
/// defined by: [RFC8950](https://datatracker.ietf.org/doc/html/rfc8950)
///
/// ```text
/// +-----------------------------------------------------+
/// | NLRI AFI - 1 (2 octets)                             |
/// +-----------------------------------------------------+
/// | NLRI SAFI - 1 (2 octets)                            |
/// +-----------------------------------------------------+
/// | Nexthop AFI - 1 (2 octets)                          |
/// +-----------------------------------------------------+
/// | .....                                               |
/// +-----------------------------------------------------+
/// | NLRI AFI - N (2 octets)                             |
/// +-----------------------------------------------------+
/// | NLRI SAFI - N (2 octets)                            |
/// +-----------------------------------------------------+
/// | Nexthop AFI - N (2 octets)                          |
/// +-----------------------------------------------------+
/// ```
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExtendedNextHopEncodingCapability {
    encodings: Vec<ExtendedNextHopEncoding>,
}

impl ExtendedNextHopEncodingCapability {
    pub const fn new(encodings: Vec<ExtendedNextHopEncoding>) -> Self {
        Self { encodings }
    }

    pub const fn encodings(&self) -> &Vec<ExtendedNextHopEncoding> {
        &self.encodings
    }
}

/// Encoding for a single extended next hop
///
/// ```text
/// +-----------------------------------------------------+
/// | NLRI AFI - 1 (2 octets)                             |
/// +-----------------------------------------------------+
/// | NLRI SAFI - 1 (2 octets)                            |
/// +-----------------------------------------------------+
/// | Nexthop AFI - 1 (2 octets)                          |
/// +-----------------------------------------------------+
/// ```
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExtendedNextHopEncoding {
    address_type: AddressType,
    next_hop_afi: AddressFamily,
}

impl ExtendedNextHopEncoding {
    pub const fn new(address_type: AddressType, next_hop_afi: AddressFamily) -> Self {
        Self {
            address_type,
            next_hop_afi,
        }
    }

    pub const fn address_type(&self) -> AddressType {
        self.address_type
    }

    pub const fn next_hop_afi(&self) -> AddressFamily {
        self.next_hop_afi
    }
}

/// Maximum number of Multiple Labels entries: RFC5492's one-octet capability
/// length permits 255 bytes, and each RFC8277 Section 2.1 entry uses four
/// bytes.
pub const MAX_MULTIPLE_LABELS: usize = 63;

/// Multiple Labels Capability with 1 to [`MAX_MULTIPLE_LABELS`] entries.
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Vec<MultipleLabel>")]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MultipleLabelsCapability(Vec<MultipleLabel>);

#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct InvalidMultipleLabelCount(pub usize);

impl Display for InvalidMultipleLabelCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid Multiple Labels count: {}", self.0)
    }
}

impl Error for InvalidMultipleLabelCount {}

impl MultipleLabelsCapability {
    /// Drops entries with a count of zero or one and validates the remaining
    /// length.
    pub fn new(mut labels: Vec<MultipleLabel>) -> Result<Self, InvalidMultipleLabelCount> {
        labels.retain(|label| label.count() > 1);
        if (1..=MAX_MULTIPLE_LABELS).contains(&labels.len()) {
            Ok(Self(labels))
        } else {
            Err(InvalidMultipleLabelCount(labels.len()))
        }
    }

    pub const fn labels(&self) -> &[MultipleLabel] {
        self.0.as_slice()
    }

    pub fn into_inner(self) -> Vec<MultipleLabel> {
        self.0
    }
}

impl TryFrom<Vec<MultipleLabel>> for MultipleLabelsCapability {
    type Error = InvalidMultipleLabelCount;

    fn try_from(labels: Vec<MultipleLabel>) -> Result<Self, Self::Error> {
        Self::new(labels)
    }
}

#[cfg(feature = "fuzz")]
impl<'a> arbitrary::Arbitrary<'a> for MultipleLabelsCapability {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(1..=MAX_MULTIPLE_LABELS)?;
        let mut labels = Vec::with_capacity(len);
        for _ in 0..len {
            labels.push(MultipleLabel::new(
                AddressType::arbitrary(u)?,
                u.int_in_range(2..=255)?,
            ));
        }
        Self::new(labels).map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

/// Addresses support for Multiple Labels Capability
/// defined by: [RFC8277](https://datatracker.ietf.org/doc/html/rfc8277)
/// ```text
/// 0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |              AFI              |    SAFI       |    Count      ~
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MultipleLabel {
    address_type: AddressType,
    count: u8,
}

impl MultipleLabel {
    pub const fn new(address_type: AddressType, count: u8) -> Self {
        Self {
            address_type,
            count,
        }
    }

    pub const fn address_type(&self) -> AddressType {
        self.address_type
    }

    pub const fn count(&self) -> u8 {
        self.count
    }
}

/// BGP Role used in the route leak prevention and detection procedures
/// defined by: [RFC9234](https://datatracker.ietf.org/doc/html/rfc9234)
#[derive(Debug, Hash, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BgpRoleCapability {
    role: BgpRoleValue,
}

impl BgpRoleCapability {
    pub const fn new(role: BgpRoleValue) -> Self {
        Self { role }
    }

    pub const fn role(&self) -> BgpRoleValue {
        self.role
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(len: usize) -> Vec<MultipleLabel> {
        vec![MultipleLabel::new(AddressType::Ipv4Unicast, 2); len]
    }

    #[test]
    fn multiple_label_json_preserves_counts() {
        for count in [0, 1, 2, 255] {
            let entry = MultipleLabel::new(AddressType::Ipv4NlriMplsLabels, count);
            let json = serde_json::to_value(&entry).unwrap();
            assert_eq!(
                serde_json::from_value::<MultipleLabel>(json).unwrap(),
                entry
            );
        }
    }

    #[test]
    fn multiple_labels_length_limit() {
        for len in [1, MAX_MULTIPLE_LABELS] {
            let entries = labels(len);
            let capability = MultipleLabelsCapability::new(entries.clone()).unwrap();
            assert_eq!(capability.labels(), entries.as_slice());
            assert_eq!(capability.into_inner(), entries);
            assert!(MultipleLabelsCapability::try_from(labels(len)).is_ok());
        }
        for len in [0, MAX_MULTIPLE_LABELS + 1, 256] {
            assert_eq!(
                MultipleLabelsCapability::new(labels(len)),
                Err(InvalidMultipleLabelCount(len))
            );
            assert_eq!(
                MultipleLabelsCapability::try_from(labels(len)),
                Err(InvalidMultipleLabelCount(len))
            );
        }
    }

    #[test]
    fn multiple_labels_json_length_limit() {
        for len in [0, 1, MAX_MULTIPLE_LABELS, MAX_MULTIPLE_LABELS + 1, 256] {
            let entries = labels(len);
            let json = serde_json::to_string(&entries).unwrap();
            let result = serde_json::from_str::<MultipleLabelsCapability>(&json);
            if (1..=MAX_MULTIPLE_LABELS).contains(&len) {
                let capability = result.unwrap();
                assert_eq!(serde_json::to_string(&capability).unwrap(), json);
                assert_eq!(capability.into_inner(), entries);
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains(&InvalidMultipleLabelCount(len).to_string())
                );
            }
            let json = format!(r#"{{"MultipleLabels":{json}}}"#);
            assert_eq!(
                serde_json::from_str::<BgpCapability>(&json).is_ok(),
                (1..=MAX_MULTIPLE_LABELS).contains(&len)
            );
        }
    }

    #[cfg(feature = "fuzz")]
    #[test]
    fn multiple_labels_arbitrary_length_limit() {
        use arbitrary::{Arbitrary, Unstructured};

        let mut max_len = 0;
        for byte in 0..=u8::MAX {
            let mut data = vec![0; 4096];
            data[0] = byte;
            let capability =
                MultipleLabelsCapability::arbitrary(&mut Unstructured::new(&data)).unwrap();
            assert!(capability.labels().len() <= MAX_MULTIPLE_LABELS);
            max_len = max_len.max(capability.labels().len());
        }
        assert_eq!(max_len, MAX_MULTIPLE_LABELS);
    }
}
