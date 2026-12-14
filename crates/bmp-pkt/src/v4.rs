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

use crate::iana::{BmpMessageType, InitiationInformationTlvType};
use crate::{PeerHeader, v3};
use bitflags::bitflags;
use either::Either;
use netcalyx_bgp_pkt::BgpMessage;
use netcalyx_bgp_pkt::capabilities::BgpCapability;
use netcalyx_bgp_pkt::iana::BgpMessageType;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use strum_macros::{Display, FromRepr};

/// Group bit of the 2-byte TLV index field on the wire. It only flags the
/// remaining 15 bits as a [`GroupIndex`]; it is not part of any index value
/// and is only handled by the conversions of [`RouteMonitoringTlvIndex`].
pub const BMPV4_TLV_GROUP_GBIT: u16 = 0x8000;

/// Largest value of the 15-bit index carried by a TLV index field.
pub const BMPV4_TLV_INDEX_MAX: u16 = 0x7FFF;

/// A TLV index value outside the 15 bits an index can use.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct TlvIndexOutOfRange(pub u16);

impl std::fmt::Display for TlvIndexOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TLV index {} does not fit in {BMPV4_TLV_INDEX_MAX} (15 bits)",
            self.0
        )
    }
}

impl std::error::Error for TlvIndexOutOfRange {}

/// 1-based position of an NLRI within a BGP UPDATE, counted across the
/// withdrawn routes, the MP reach/unreach attributes and the announced NLRIs,
/// in that order. It is at most [`BMPV4_TLV_INDEX_MAX`] and never 0, which
/// designates the whole message.
///
/// Draft: [draft-ietf-grow-bmp-tlv](https://datatracker.ietf.org/doc/draft-ietf-grow-bmp-tlv/)
/// section 4.3.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16")]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct NlriIndex(NonZeroU16);

impl NlriIndex {
    /// Position of the first NLRI.
    pub const FIRST: Self = Self(NonZeroU16::MIN);

    /// `None` for 0 (the whole message) and above [`BMPV4_TLV_INDEX_MAX`].
    pub const fn new(position: u16) -> Option<Self> {
        match NonZeroU16::new(position) {
            Some(position) if position.get() <= BMPV4_TLV_INDEX_MAX => Some(Self(position)),
            _ => None,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// The position `count` NLRIs later, or `None` once it exceeds
    /// [`BMPV4_TLV_INDEX_MAX`]: no TLV can refer to it.
    pub fn advance(self, count: usize) -> Option<Self> {
        let position = usize::from(self.get()).checked_add(count)?;
        u16::try_from(position).ok().and_then(Self::new)
    }
}

impl TryFrom<u16> for NlriIndex {
    type Error = TlvIndexOutOfRange;

    fn try_from(position: u16) -> Result<Self, Self::Error> {
        Self::new(position).ok_or(TlvIndexOutOfRange(position))
    }
}

#[cfg(feature = "fuzz")]
impl<'a> arbitrary::Arbitrary<'a> for NlriIndex {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::new(u.int_in_range(1..=BMPV4_TLV_INDEX_MAX)?).expect("in range"))
    }
}

/// Identifier of a Group TLV, at most [`BMPV4_TLV_INDEX_MAX`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16")]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupIndex(u16);

impl GroupIndex {
    /// `None` above [`BMPV4_TLV_INDEX_MAX`].
    pub const fn new(id: u16) -> Option<Self> {
        if id <= BMPV4_TLV_INDEX_MAX {
            Some(Self(id))
        } else {
            None
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for GroupIndex {
    type Error = TlvIndexOutOfRange;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        Self::new(id).ok_or(TlvIndexOutOfRange(id))
    }
}

#[cfg(feature = "fuzz")]
impl<'a> arbitrary::Arbitrary<'a> for GroupIndex {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::new(u.int_in_range(0..=BMPV4_TLV_INDEX_MAX)?).expect("in range"))
    }
}

/// What the index of a route monitoring TLV refers to.
///
/// Serialized as the raw 2-byte wire field (group bit included), as it was
/// before the index was typed, so the JSON output stays compatible.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(from = "u16", into = "u16")]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
pub enum RouteMonitoringTlvIndex {
    /// The TLV applies to the whole message.
    Message,
    /// The TLV applies to the NLRIs of the
    /// [`RouteMonitoringTlvValue::GroupTlv`] with this identifier.
    Group(GroupIndex),
    /// The TLV applies to a single NLRI of the BGP UPDATE.
    Nlri(NlriIndex),
}

/// Split the 2-byte index field into its group bit and 15-bit value. This is
/// the only place the group bit is interpreted.
impl From<u16> for RouteMonitoringTlvIndex {
    fn from(field: u16) -> Self {
        let value = field & BMPV4_TLV_INDEX_MAX;
        let index = if field & BMPV4_TLV_GROUP_GBIT != 0 {
            GroupIndex::new(value).map(Into::into)
        } else {
            NlriIndex::new(value).map(Into::into)
        };
        // Only 0 outside a group has no index: it designates the whole message
        index.unwrap_or(Self::Message)
    }
}

/// The 2-byte index field: the group bit followed by the 15-bit value. This
/// is the only place the group bit is set.
impl From<RouteMonitoringTlvIndex> for u16 {
    fn from(index: RouteMonitoringTlvIndex) -> Self {
        match index {
            RouteMonitoringTlvIndex::Message => 0,
            RouteMonitoringTlvIndex::Nlri(position) => position.get(),
            RouteMonitoringTlvIndex::Group(group) => BMPV4_TLV_GROUP_GBIT | group.get(),
        }
    }
}

impl From<NlriIndex> for RouteMonitoringTlvIndex {
    fn from(index: NlriIndex) -> Self {
        Self::Nlri(index)
    }
}

impl From<GroupIndex> for RouteMonitoringTlvIndex {
    fn from(index: GroupIndex) -> Self {
        Self::Group(index)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum BmpMessageValue {
    RouteMonitoring(RouteMonitoringMessage),
    StatisticsReport(v3::StatisticsReportMessage),
    PeerDownNotification(PeerDownNotificationMessage),
    PeerUpNotification(v3::PeerUpNotificationMessage),
    Initiation(v3::InitiationMessage),
    Termination(v3::TerminationMessage),
    RouteMirroring(v3::RouteMirroringMessage),
    Experimental251(Vec<u8>),
    Experimental252(Vec<u8>),
    Experimental253(Vec<u8>),
    Experimental254(Vec<u8>),
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum PeerDownTlv {
    Unknown { code: u16, value: Vec<u8> },
}

impl PeerDownTlv {
    pub const fn code(&self) -> u16 {
        match self {
            PeerDownTlv::Unknown { code, .. } => *code,
        }
    }
}

impl BmpMessageValue {
    pub const fn get_type(&self) -> BmpMessageType {
        match self {
            BmpMessageValue::RouteMonitoring(_) => BmpMessageType::RouteMonitoring,
            BmpMessageValue::StatisticsReport(_) => BmpMessageType::StatisticsReport,
            BmpMessageValue::PeerDownNotification { .. } => BmpMessageType::PeerDownNotification,
            BmpMessageValue::PeerUpNotification(_) => BmpMessageType::PeerUpNotification,
            BmpMessageValue::Initiation(_) => BmpMessageType::Initiation,
            BmpMessageValue::Termination(_) => BmpMessageType::Termination,
            BmpMessageValue::RouteMirroring(_) => BmpMessageType::RouteMirroring,
            BmpMessageValue::Experimental251(_) => BmpMessageType::Experimental251,
            BmpMessageValue::Experimental252(_) => BmpMessageType::Experimental252,
            BmpMessageValue::Experimental253(_) => BmpMessageType::Experimental253,
            BmpMessageValue::Experimental254(_) => BmpMessageType::Experimental254,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RouteMonitoringTlv {
    index: RouteMonitoringTlvIndex,
    value: RouteMonitoringTlvValue,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum RouteMonitoringTlvError {
    BadGroupTlvIndex(RouteMonitoringTlvIndex),
    BadBgpMessageType(BgpMessageType),
    VrfTableNameStringIsTooLong(usize),
    VrfTableNameStringIsEmpty,
    /// The TLV value does not fit the 16-bit TLV length field.
    ValueTooLong(usize),
}

impl RouteMonitoringTlv {
    pub fn build(
        index: RouteMonitoringTlvIndex,
        value: RouteMonitoringTlvValue,
    ) -> Result<Self, RouteMonitoringTlvError> {
        match &value {
            RouteMonitoringTlvValue::GroupTlv(_)
                if !matches!(index, RouteMonitoringTlvIndex::Group(_)) =>
            {
                // A Group TLV must carry a group index
                return Err(RouteMonitoringTlvError::BadGroupTlvIndex(index));
            }
            RouteMonitoringTlvValue::VrfTableName(str) => {
                let len = str.len();
                if len > 255 {
                    return Err(RouteMonitoringTlvError::VrfTableNameStringIsTooLong(len));
                }
            }
            RouteMonitoringTlvValue::OriginVrf(str) | RouteMonitoringTlvValue::PreviousVrf(str) => {
                if str.is_empty() {
                    return Err(RouteMonitoringTlvError::VrfTableNameStringIsEmpty);
                }
                if str.len() > 255 {
                    return Err(RouteMonitoringTlvError::VrfTableNameStringIsTooLong(
                        str.len(),
                    ));
                }
            }
            RouteMonitoringTlvValue::PreviousVrfSequence(names) => {
                if names.iter().any(|x| x.is_empty()) {
                    return Err(RouteMonitoringTlvError::VrfTableNameStringIsEmpty);
                }
                if let Some(name) = names.iter().find(|x| x.len() > 255) {
                    return Err(RouteMonitoringTlvError::VrfTableNameStringIsTooLong(
                        name.len(),
                    ));
                }
                let total: usize = names.iter().map(|x| 1 + x.len()).sum();
                if total > usize::from(u16::MAX) {
                    return Err(RouteMonitoringTlvError::ValueTooLong(total));
                }
            }
            RouteMonitoringTlvValue::RxPeerAddress(addr) => {
                let len = 1 + match addr {
                    RxPeerAddress::SelfOriginated => 0,
                    RxPeerAddress::Ipv4(_) => 4,
                    RxPeerAddress::Ipv6(_) => 16,
                    RxPeerAddress::Ipv6WithInterfaceId { interface_id, .. } => {
                        16 + interface_id.len()
                    }
                    RxPeerAddress::Ipv6WithInterfaceName { interface_name, .. } => {
                        16 + interface_name.len()
                    }
                };
                if len > usize::from(u16::MAX) {
                    return Err(RouteMonitoringTlvError::ValueTooLong(len));
                }
            }
            RouteMonitoringTlvValue::BgpUpdate(update_pdu)
                if update_pdu.get_type() != BgpMessageType::Update =>
            {
                return Err(RouteMonitoringTlvError::BadBgpMessageType(
                    update_pdu.get_type(),
                ));
            }
            _ => {}
        };

        Ok(Self { index, value })
    }

    pub const fn get_type(&self) -> Either<RouteMonitoringTlvType, u16> {
        match self.value {
            RouteMonitoringTlvValue::BgpUpdate(_) => {
                Either::Left(RouteMonitoringTlvType::BgpUpdatePdu)
            }
            RouteMonitoringTlvValue::VrfTableName(_) => {
                Either::Left(RouteMonitoringTlvType::VrfTableName)
            }
            RouteMonitoringTlvValue::GroupTlv(_) => Either::Left(RouteMonitoringTlvType::GroupTlv),
            RouteMonitoringTlvValue::StatelessParsing { .. } => {
                Either::Left(RouteMonitoringTlvType::StatelessParsing)
            }
            RouteMonitoringTlvValue::PathMarking(..) => {
                Either::Left(RouteMonitoringTlvType::PathMarking)
            }
            RouteMonitoringTlvValue::RxPeerAddress(_) => {
                Either::Left(RouteMonitoringTlvType::RxPeerAddress)
            }
            RouteMonitoringTlvValue::OriginVrf(_) => {
                Either::Left(RouteMonitoringTlvType::OriginVrf)
            }
            RouteMonitoringTlvValue::PreviousVrf(_) => {
                Either::Left(RouteMonitoringTlvType::PreviousVrf)
            }
            RouteMonitoringTlvValue::PreviousVrfSequence(_) => {
                Either::Left(RouteMonitoringTlvType::PreviousVrfSequence)
            }
            RouteMonitoringTlvValue::Unknown { code, .. } => Either::Right(code),
        }
    }
    pub const fn index(&self) -> RouteMonitoringTlvIndex {
        self.index
    }

    pub const fn value(&self) -> &RouteMonitoringTlvValue {
        &self.value
    }
}

// TODO assign real codes and move to IANA when draft becomes RFC
#[repr(u16)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, FromRepr, Display)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum RouteMonitoringTlvType {
    StatelessParsing = 1,
    GroupTlv = 2,
    VrfTableName = 3,
    BgpUpdatePdu = 4,
    PathMarking = 5,

    // Loc-Peer draft (TBD1-TBD4), temporary code points
    RxPeerAddress = 8,
    OriginVrf = 9,
    PreviousVrf = 10,
    PreviousVrfSequence = 11,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum RouteMonitoringTlvValue {
    StatelessParsing(BgpCapability),
    GroupTlv(Vec<NlriIndex>),
    VrfTableName(String),
    BgpUpdate(BgpMessage),
    PathMarking(PathMarking),
    RxPeerAddress(RxPeerAddress),
    OriginVrf(String),
    PreviousVrf(String),
    PreviousVrfSequence(Vec<String>),
    Unknown { code: u16, value: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum RxPeerAddress {
    SelfOriginated,
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Ipv6WithInterfaceId {
        address: Ipv6Addr,
        interface_id: Vec<u8>,
    },
    Ipv6WithInterfaceName {
        address: Ipv6Addr,
        interface_name: String,
    },
}

impl RxPeerAddress {
    pub const fn address_type(&self) -> u8 {
        match self {
            Self::SelfOriginated => 1,
            Self::Ipv4(_) => 2,
            Self::Ipv6(_) => 3,
            Self::Ipv6WithInterfaceId { .. } => 4,
            Self::Ipv6WithInterfaceName { .. } => 5,
        }
    }
}

/// Path Status TLV [draft-ietf-grow-bmp-path-marking-tlv](https://datatracker.ietf.org/doc/html/draft-ietf-grow-bmp-path-marking-tlv)
/// ```text
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-------------------------------+-------------------------------+
/// |E|       Type (15 bits)        |       Length (2 octets)       |
/// +---------------------------------------------------------------+
/// |        Index (2 octets)       |
/// +-------------------------------+-------------------------------+
/// |                      Path Status (4 octets)                   |
/// +---------------------------------------------------------------+
/// |                 Reason Code (2 octets, optional)              |
/// +---------------------------------------------------------------+
/// ```
#[derive(Debug, Hash, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PathMarking {
    /// [PathStatus] is just a collection of all possible flags in this bitflag
    path_status: PathStatus,
    /// Represented as u16 instead of [PathMarkingReason] to accept
    /// non-IANA-defined reason codes Well-known reason codes are defined in
    /// [PathMarkingReason] Reason codes are used (Some(_)) with
    /// [PathStatus::Invalid] and [PathStatus::NonSelected]
    reason: Option<PathMarkingReason>,
}

impl PathMarking {
    pub fn new(path_status: PathStatus, reason_code: Option<PathMarkingReason>) -> PathMarking {
        Self {
            path_status,
            reason: reason_code,
        }
    }

    pub const fn path_status(&self) -> &PathStatus {
        &self.path_status
    }

    pub const fn reason(&self) -> Option<PathMarkingReason> {
        self.reason
    }
    pub fn reason_code(&self) -> Option<u16> {
        self.reason.map(|x| x.code())
    }
}

// TODO assign real codes and move to IANA when draft becomes RFC
//  (https://datatracker.ietf.org/doc/html/draft-ietf-grow-bmp-path-marking-tlv)
bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
    pub struct PathStatus: u32 {
        const INVALID = 0x00000001;
        const BEST = 0x00000002;
        const NON_SELECTED = 0x00000004;
        const PRIMARY = 0x00000008;
        const BACKUP = 0x00000010;
        const NON_INSTALLED = 0x00000020;
        const BEST_EXTERNAL = 0x00000040;
        const ADD_PATH = 0x00000080;
        const FILTERED_IN_INBOUND_POLICY = 0x00000100;
        const FILTERED_IN_OUTBOUND_POLICY = 0x00000200;
        const STALE = 0x00000400;
        const SUPPRESSED = 0x00000800;

        // accept any additional unknown bits
        const _ = !0;
    }
}

impl PathStatus {
    pub fn to_vec(&self) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if self.contains(Self::INVALID) {
            flags.push("Invalid");
        }
        if self.contains(Self::BEST) {
            flags.push("Best");
        }
        if self.contains(Self::NON_SELECTED) {
            flags.push("NonSelected");
        }
        if self.contains(Self::PRIMARY) {
            flags.push("Primary");
        }
        if self.contains(Self::BACKUP) {
            flags.push("Backup");
        }
        if self.contains(Self::NON_INSTALLED) {
            flags.push("Non-installed");
        }
        if self.contains(Self::BEST_EXTERNAL) {
            flags.push("Best-external");
        }
        if self.contains(Self::ADD_PATH) {
            flags.push("Add-Path");
        }
        if self.contains(Self::FILTERED_IN_INBOUND_POLICY) {
            flags.push("Filtered in inbound policy");
        }
        if self.contains(Self::FILTERED_IN_OUTBOUND_POLICY) {
            flags.push("Filtered in outbound policy");
        }
        if self.contains(Self::STALE) {
            flags.push("Stale");
        }
        if self.contains(Self::SUPPRESSED) {
            flags.push("Suppressed");
        }
        flags
    }
}

#[cfg(feature = "json-schema")]
mod json_schema_impl {
    use schemars::{JsonSchema, Schema, SchemaGenerator};
    use std::borrow::Cow;

    impl JsonSchema for super::RouteMonitoringTlvIndex {
        fn schema_name() -> Cow<'static, str> {
            "RouteMonitoringTlvIndex".into()
        }

        fn json_schema(_: &mut SchemaGenerator) -> Schema {
            schemars::json_schema!({
                "type": "integer",
                "minimum": 0,
                "maximum": 65535
            })
        }
    }

    impl JsonSchema for super::PathStatus {
        fn schema_name() -> Cow<'static, str> {
            "PathStatus".into()
        }

        fn json_schema(_: &mut SchemaGenerator) -> Schema {
            schemars::json_schema!({
                "type": "string",
                "description": "Bitflags serialized as a `|`-separated string, e.g. \"BEST | PRIMARY\".",
                "examples": ["BEST | PRIMARY", "STALE"]
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum PathMarkingReason {
    WellKnown(WellKnownPathMarkingReasonCode),
    Unknown(u16),
}

impl PathMarkingReason {
    pub const fn code(&self) -> u16 {
        match self {
            PathMarkingReason::WellKnown(x) => *x as u16,
            PathMarkingReason::Unknown(x) => *x,
        }
    }

    pub const fn is_well_known(&self) -> bool {
        matches!(self, PathMarkingReason::WellKnown(..))
    }

    pub const fn from_code(code: u16) -> Self {
        match WellKnownPathMarkingReasonCode::from_repr(code) {
            Some(code) => PathMarkingReason::WellKnown(code),
            None => PathMarkingReason::Unknown(code),
        }
    }
}

impl From<WellKnownPathMarkingReasonCode> for PathMarkingReason {
    fn from(value: WellKnownPathMarkingReasonCode) -> Self {
        PathMarkingReason::WellKnown(value)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, FromRepr, strum_macros::Display,
)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[repr(u16)]
pub enum WellKnownPathMarkingReasonCode {
    #[strum(to_string = "Invalid due to AS loop")]
    InvalidAsLoop = 0x0001,
    #[strum(to_string = "Invalid due to unresolvable nexthop")]
    InvalidUnresolvableNexthop = 0x0002,
    #[strum(to_string = "Not preferred for local preference")]
    NotPreferredLocalPref = 0x0003,
    #[strum(to_string = "Not preferred for AS Path Length")]
    NotPreferredAsPathLength = 0x0004,
    #[strum(to_string = "Not preferred for origin")]
    NotPreferredOrigin = 0x0005,
    #[strum(to_string = "Not preferred for MED")]
    NotPreferredMed = 0x0006,
    #[strum(to_string = "Not preferred for peer type")]
    NotPreferredPeerType = 0x0007,
    #[strum(to_string = "Not preferred for IGP cost")]
    NotPreferredIgpCost = 0x0008,
    #[strum(to_string = "Not preferred for router ID")]
    NotPreferredRouterId = 0x0009,
    #[strum(to_string = "Not preferred for peer address")]
    NotPreferredPeerAddress = 0x000A,
    #[strum(to_string = "Not preferred for AIGP")]
    NotPreferredAigp = 0x000B,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum RouteMonitoringError {
    TlvError(RouteMonitoringTlvError),
}

impl From<RouteMonitoringTlvError> for RouteMonitoringError {
    fn from(value: RouteMonitoringTlvError) -> Self {
        Self::TlvError(value)
    }
}

/// Route Monitoring messages are used for initial synchronization of the
/// RIBs. They are also used for incremental updates of the RIB state.
/// Route monitoring messages are state-compressed.
/// This is all discussed in more detail in Section 5 [RFC7854 Section 5](https://www.rfc-editor.org/rfc/rfc7854#section-5).
///
/// Following the common BMP header and per-peer header is a BGP Update
/// PDU.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RouteMonitoringMessage {
    peer_header: PeerHeader,
    update_pdu: RouteMonitoringTlv,
    tlvs: Vec<RouteMonitoringTlv>,
}

impl RouteMonitoringMessage {
    pub fn build(
        peer_header: PeerHeader,
        update_pdu: BgpMessage,
        tlvs: Vec<RouteMonitoringTlv>,
    ) -> Result<Self, RouteMonitoringError> {
        let update_pdu = RouteMonitoringTlv::build(
            RouteMonitoringTlvIndex::Message,
            RouteMonitoringTlvValue::BgpUpdate(update_pdu),
        )?;

        Ok(Self {
            peer_header,
            update_pdu,
            tlvs,
        })
    }

    pub const fn peer_header(&self) -> &PeerHeader {
        &self.peer_header
    }

    pub const fn update_message_tlv(&self) -> &RouteMonitoringTlv {
        &self.update_pdu
    }

    pub fn update_message(&self) -> &BgpMessage {
        match &self.update_pdu.value {
            RouteMonitoringTlvValue::BgpUpdate(update) => update,
            _ => {
                unreachable!("This TLV has to be BgpUpdatePdu (enforced by builder)");
            }
        }
    }

    pub fn into_parts(self) -> (PeerHeader, BgpMessage, Vec<RouteMonitoringTlv>) {
        let update = match self.update_pdu.value {
            RouteMonitoringTlvValue::BgpUpdate(update) => update,
            _ => unreachable!("This TLV has to be BgpUpdatePdu (enforced by builder)"),
        };
        (self.peer_header, update, self.tlvs)
    }

    pub const fn tlvs(&self) -> &Vec<RouteMonitoringTlv> {
        &self.tlvs
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzz", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PeerDownNotificationMessage {
    peer_header: PeerHeader,
    reason: v3::PeerDownNotificationReason,
    tlvs: Vec<PeerDownTlv>,
}

impl PeerDownNotificationMessage {
    pub fn build(
        peer_header: PeerHeader,
        reason: v3::PeerDownNotificationReason,
        tlvs: Vec<PeerDownTlv>,
    ) -> Result<Self, v3::PeerDownNotificationMessageError> {
        match &reason {
            v3::PeerDownNotificationReason::LocalSystemClosedNotificationPduFollows(msg)
            | v3::PeerDownNotificationReason::RemoteSystemClosedNotificationPduFollows(msg) => {
                if msg.get_type() != BgpMessageType::Notification {
                    return Err(
                        v3::PeerDownNotificationMessageError::UnexpectedBgpMessageType(
                            msg.get_type(),
                        ),
                    );
                }
            }
            v3::PeerDownNotificationReason::LocalSystemClosedFsmEventFollows(_) => {}
            v3::PeerDownNotificationReason::RemoteSystemClosedNoData => {}
            v3::PeerDownNotificationReason::PeerDeConfigured => {}
            v3::PeerDownNotificationReason::LocalSystemClosedTlvDataFollows(information) => {
                if information.get_type() != InitiationInformationTlvType::VrfTableName {
                    return Err(
                        v3::PeerDownNotificationMessageError::UnexpectedInitiationInformationTlvType(
                            information.get_type(),
                        ),
                    );
                }
            }
            v3::PeerDownNotificationReason::Experimental251(_) => {}
            v3::PeerDownNotificationReason::Experimental252(_) => {}
            v3::PeerDownNotificationReason::Experimental253(_) => {}
            v3::PeerDownNotificationReason::Experimental254(_) => {}
        }

        Ok(Self {
            peer_header,
            reason,
            tlvs,
        })
    }

    pub const fn peer_header(&self) -> &PeerHeader {
        &self.peer_header
    }

    pub const fn reason(&self) -> &v3::PeerDownNotificationReason {
        &self.reason
    }

    pub const fn tlvs(&self) -> &Vec<PeerDownTlv> {
        &self.tlvs
    }
}

#[cfg(test)]
mod tlv_index_tests {
    use super::*;

    #[test]
    fn index_serializes_as_the_raw_wire_field() {
        let cases = [
            (RouteMonitoringTlvIndex::Message, "0"),
            (RouteMonitoringTlvIndex::Nlri(NlriIndex::FIRST), "1"),
            (
                RouteMonitoringTlvIndex::Group(GroupIndex::new(1).unwrap()),
                "32769",
            ),
        ];
        for (index, json) in cases {
            assert_eq!(serde_json::to_string(&index).unwrap(), json);
            assert_eq!(
                serde_json::from_str::<RouteMonitoringTlvIndex>(json).unwrap(),
                index
            );
        }
    }

    #[test]
    fn indices_are_limited_to_15_bits() {
        assert_eq!(NlriIndex::new(0), None);
        assert_eq!(NlriIndex::new(BMPV4_TLV_INDEX_MAX + 1), None);
        assert_eq!(GroupIndex::new(BMPV4_TLV_INDEX_MAX + 1), None);
        assert_eq!(
            GroupIndex::new(BMPV4_TLV_INDEX_MAX).map(GroupIndex::get),
            Some(BMPV4_TLV_INDEX_MAX)
        );
        assert_eq!(GroupIndex::new(0).map(GroupIndex::get), Some(0));
    }

    #[test]
    fn nlri_index_advances_up_to_the_limit() {
        let last = usize::from(BMPV4_TLV_INDEX_MAX);
        assert_eq!(NlriIndex::FIRST.advance(2), NlriIndex::new(3));
        assert_eq!(
            NlriIndex::FIRST.advance(last - 1),
            NlriIndex::new(BMPV4_TLV_INDEX_MAX)
        );
        assert!(NlriIndex::new(BMPV4_TLV_INDEX_MAX).is_some());
        assert_eq!(NlriIndex::FIRST.advance(last), None);
        assert_eq!(NlriIndex::FIRST.advance(usize::MAX), None);
    }

    #[test]
    fn group_tlv_requires_a_group_index() {
        let group = || RouteMonitoringTlvValue::GroupTlv(vec![NlriIndex::FIRST]);
        let group_index = RouteMonitoringTlvIndex::Group(GroupIndex::new(1).unwrap());
        let nlri_index = RouteMonitoringTlvIndex::Nlri(NlriIndex::FIRST);
        assert!(RouteMonitoringTlv::build(group_index, group()).is_ok());
        for index in [RouteMonitoringTlvIndex::Message, nlri_index] {
            assert_eq!(
                RouteMonitoringTlv::build(index, group()),
                Err(RouteMonitoringTlvError::BadGroupTlvIndex(index))
            );
        }
    }
}
