// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2025-present The NetGauze Authors.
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

//! YANG data models.
//!
//! These models are independent of the transport they are carried over
//! (NETCONF or UDP-Notif), so neither protocol crate depends on them.
//!
//! - [yang_push]: YANG-Push and Subscribed Notifications configuration data
//!   ([RFC 8639], [RFC 8641]), as read from a device over NETCONF.
//! - [yanglib]: YANG Library ([RFC 8525]) and the module set builder.
//! - [yangparser]: Lightweight YANG module parser (imports, includes,
//!   metadata).
//! - [xpath]: Schema-agnostic helpers over the XPath subset used in filters.
//! - [notification]: YANG-Push notification content carried by UDP-Notif.
//! - [decoded]: UDP-Notif packets with their payload decoded into
//!   [notification] types.
//! - [telemetry]: Telemetry Message models used for serde serialization.
//!
//! [RFC 8525]: https://datatracker.ietf.org/doc/html/rfc8525
//! [RFC 8639]: https://datatracker.ietf.org/doc/html/rfc8639
//! [RFC 8641]: https://datatracker.ietf.org/doc/html/rfc8641

pub mod decoded;
pub mod notification;
pub mod telemetry;
pub mod xpath;
pub mod yang_push;
pub mod yanglib;
pub mod yangparser;

#[cfg(test)]
pub(crate) mod test_helpers {
    use netcalyx_netconf_proto::xml_utils::{
        ParsingError, XmlDeserialize, XmlParser, XmlSerialize, XmlWriter,
    };
    use quick_xml::NsReader;
    use std::{fmt, io};

    pub(crate) fn test_xml_value<
        'a,
        T: XmlDeserialize<'a, T> + XmlSerialize + PartialEq + fmt::Debug + Clone,
    >(
        input_str: &'_ str,
        expected: T,
    ) -> Result<(), ParsingError> {
        // Check first we can deserialize value correctly
        let mut reader = NsReader::from_str(input_str);
        reader.config_mut().trim_text(false);
        let mut xml_parser = XmlParser::new(reader)?;
        let parsed = T::xml_deserialize(&mut xml_parser);
        assert!(parsed.is_ok(), "{parsed:?}");
        let parsed = parsed?;
        assert_eq!(
            parsed, expected,
            "Expecting:\n{expected:#?}\nparsed:\n{parsed:#?}"
        );

        // Check after we serialize the test value we can deserialize back the
        // same value
        let writer = quick_xml::writer::Writer::new(io::Cursor::new(Vec::new()));
        let mut writer = XmlWriter::new(writer);
        parsed.xml_serialize(&mut writer)?;

        let serialize_str = String::from_utf8(writer.into_inner().into_inner())
            .expect("Serialized value is not valid UTF-8");

        let reader = NsReader::from_str(&serialize_str);
        let mut xml_parser = XmlParser::new(reader)?;
        let parsed = <T as XmlDeserialize<T>>::xml_deserialize(&mut xml_parser)?;
        assert_eq!(parsed, expected, "In second round of serialized value");
        Ok(())
    }
}
