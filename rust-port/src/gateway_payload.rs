// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fluxer Gateway JSON envelopes and control payloads at upstream 59c8ccd2.

use std::fmt;

use serde_core::de::{Deserializer as _, MapAccess, Visitor};
use serde_json::{Deserializer, Value};

pub const MAX_PAYLOAD_SIZE: usize = 16_384;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 41_250;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opcode {
    Dispatch,
    Heartbeat,
    Identify,
    PresenceUpdate,
    VoiceStateUpdate,
    Resume,
    Reconnect,
    RequestGuildMembers,
    InvalidSession,
    Hello,
    HeartbeatAck,
    GatewayError,
    VoiceSignal,
    LazyRequest,
    RequestGuildCounts,
    RequestChannelMemberCounts,
    RequestForumUnreads,
    Unknown,
}

impl Opcode {
    pub const fn from_wire(value: i64) -> Self {
        match value {
            0 => Self::Dispatch,
            1 => Self::Heartbeat,
            2 => Self::Identify,
            3 => Self::PresenceUpdate,
            4 => Self::VoiceStateUpdate,
            6 => Self::Resume,
            7 => Self::Reconnect,
            8 => Self::RequestGuildMembers,
            9 => Self::InvalidSession,
            10 => Self::Hello,
            11 => Self::HeartbeatAck,
            12 => Self::GatewayError,
            13 => Self::VoiceSignal,
            14 => Self::LazyRequest,
            15 => Self::RequestGuildCounts,
            16 => Self::RequestChannelMemberCounts,
            28 => Self::RequestForumUnreads,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct IncomingFrame {
    pub opcode: Opcode,
    /// An absent field is `None`. An explicit JSON null is `Some(Value::Null)`.
    pub data: Option<Value>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatSequence {
    Missing,
    Null,
    Number(i64),
    Invalid,
}

impl IncomingFrame {
    /// Returns the syntactic sequence state for a heartbeat. Session state
    /// determines whether an invalid sequence should close the connection.
    pub fn heartbeat_sequence(&self) -> Option<HeartbeatSequence> {
        if self.opcode != Opcode::Heartbeat {
            return None;
        }
        Some(match &self.data {
            None => HeartbeatSequence::Missing,
            Some(Value::Null) => HeartbeatSequence::Null,
            Some(value) => value
                .as_i64()
                .map_or(HeartbeatSequence::Invalid, HeartbeatSequence::Number),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    PayloadTooLarge,
    DecodeFailed,
    MissingOpcode,
}

impl DecodeError {
    pub const CLOSE_CODE: u16 = 4002;

    pub const fn close_reason(self) -> &'static str {
        match self {
            Self::PayloadTooLarge => "Payload too large",
            Self::DecodeFailed => "Decode failed",
            Self::MissingOpcode => "Invalid payload",
        }
    }
}

/// Decodes a complete, uncompressed Gateway message. The WebSocket transport
/// separately applies its frame and fragment size limits before decompression.
/// Body values retain serde_json's nested object and numeric representation.
pub fn decode(payload: &[u8]) -> Result<IncomingFrame, DecodeError> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(DecodeError::PayloadTooLarge);
    }

    let mut parser = Deserializer::from_slice(payload);
    let (op, data) = parser
        .deserialize_map(EnvelopeFields)
        .map_err(|_| DecodeError::DecodeFailed)?;
    parser.end().map_err(|_| DecodeError::DecodeFailed)?;

    let op = op.ok_or(DecodeError::MissingOpcode)?;
    let opcode = op.as_i64().map_or(Opcode::Unknown, Opcode::from_wire);
    Ok(IncomingFrame { opcode, data })
}

struct EnvelopeFields;

impl<'de> Visitor<'de> for EnvelopeFields {
    type Value = (Option<Value>, Option<Value>);

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a Gateway envelope object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
        let mut opcode = None;
        let mut data = None;
        // OTP's JSON parser retains the first value for a duplicate object key.
        while let Some((key, value)) = fields.next_entry::<String, Value>()? {
            match key.as_str() {
                "op" => opcode.get_or_insert(value),
                "d" => data.get_or_insert(value),
                _ => continue,
            };
        }
        Ok((opcode, data))
    }
}

pub fn encode_hello(heartbeat_interval_ms: u64) -> String {
    format!(r#"{{"d":{{"heartbeat_interval":{heartbeat_interval_ms}}},"op":10}}"#)
}

pub const fn encode_heartbeat_request() -> &'static str {
    r#"{"d":null,"op":1}"#
}

pub const fn encode_heartbeat_ack() -> &'static str {
    r#"{"op":11}"#
}

pub const fn encode_reconnect() -> &'static str {
    r#"{"op":7}"#
}

pub const fn encode_invalid_session(resumable: bool) -> &'static str {
    if resumable {
        r#"{"d":true,"op":9}"#
    } else {
        r#"{"d":false,"op":9}"#
    }
}

pub fn encode_dispatch(sequence: i64, event: &str, data: &Value) -> String {
    encode_dispatch_json(sequence, event, &data.to_string())
}

pub(crate) fn encode_dispatch_json(sequence: i64, event: &str, data: &str) -> String {
    let event = serde_json::to_string(event).expect("encoding a JSON string is infallible");
    format!(r#"{{"op":0,"t":{event},"s":{sequence},"d":{data}}}"#)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn control_payloads_match_upstream_bytes() {
        assert_eq!(
            encode_hello(DEFAULT_HEARTBEAT_INTERVAL_MS),
            r#"{"d":{"heartbeat_interval":41250},"op":10}"#,
        );
        assert_eq!(
            encode_hello(300),
            r#"{"d":{"heartbeat_interval":300},"op":10}"#
        );
        assert_eq!(encode_heartbeat_request(), r#"{"d":null,"op":1}"#);
        assert_eq!(encode_heartbeat_ack(), r#"{"op":11}"#);
        assert_eq!(encode_reconnect(), r#"{"op":7}"#);
        assert_eq!(encode_invalid_session(false), r#"{"d":false,"op":9}"#);
        assert_eq!(encode_invalid_session(true), r#"{"d":true,"op":9}"#);
    }

    #[test]
    fn dispatch_preserves_envelope_and_encodes_a_json_event_name() {
        assert_eq!(
            encode_dispatch(42, "MESSAGE_CREATE", &json!({"id": "1"})),
            r#"{"op":0,"t":"MESSAGE_CREATE","s":42,"d":{"id":"1"}}"#,
        );
        let escaped = encode_dispatch(1, "event\"", &Value::Null);
        assert_eq!(
            serde_json::from_str::<Value>(&escaped).unwrap()["t"],
            "event\""
        );
    }

    #[test]
    fn recognized_opcodes_match_the_pinned_gateway() {
        let supported = [
            Opcode::Dispatch,
            Opcode::Heartbeat,
            Opcode::Identify,
            Opcode::PresenceUpdate,
            Opcode::VoiceStateUpdate,
            Opcode::Unknown,
            Opcode::Resume,
            Opcode::Reconnect,
            Opcode::RequestGuildMembers,
            Opcode::InvalidSession,
            Opcode::Hello,
            Opcode::HeartbeatAck,
            Opcode::GatewayError,
            Opcode::VoiceSignal,
            Opcode::LazyRequest,
            Opcode::RequestGuildCounts,
            Opcode::RequestChannelMemberCounts,
        ];
        for (number, opcode) in supported.into_iter().enumerate() {
            let frame = decode(format!(r#"{{"op":{number}}}"#).as_bytes()).unwrap();
            assert_eq!(frame.opcode, opcode);
        }
        assert_eq!(
            decode(br#"{"op":28}"#).unwrap().opcode,
            Opcode::RequestForumUnreads
        );
        for payload in [
            br#"{"op":-1}"#.as_slice(),
            br#"{"op":29}"#,
            br#"{"op":"1"}"#,
            br#"{"op":1.0}"#,
            br#"{"op":null}"#,
        ] {
            assert_eq!(decode(payload).unwrap().opcode, Opcode::Unknown);
        }
    }

    #[test]
    fn heartbeat_sequences_distinguish_absent_null_integer_and_invalid() {
        let cases: &[(&[u8], HeartbeatSequence)] = &[
            (br#"{"op":1}"#, HeartbeatSequence::Missing),
            (br#"{"op":1,"d":null}"#, HeartbeatSequence::Null),
            (br#"{"op":1,"d":0}"#, HeartbeatSequence::Number(0)),
            (br#"{"op":1,"d":-42}"#, HeartbeatSequence::Number(-42)),
            (br#"{"op":1,"d":1.0}"#, HeartbeatSequence::Invalid),
            (br#"{"op":1,"d":"3"}"#, HeartbeatSequence::Invalid),
            (br#"{"op":1,"d":true}"#, HeartbeatSequence::Invalid),
        ];
        for &(payload, sequence) in cases {
            assert_eq!(
                decode(payload).unwrap().heartbeat_sequence(),
                Some(sequence)
            );
        }
        assert_eq!(
            decode(br#"{"op":2,"d":null}"#)
                .unwrap()
                .heartbeat_sequence(),
            None
        );
    }

    #[test]
    fn invalid_json_non_objects_and_missing_opcodes_have_distinct_errors() {
        assert_eq!(decode(b"{"), Err(DecodeError::DecodeFailed));
        assert_eq!(decode(b"[1]"), Err(DecodeError::DecodeFailed));
        assert_eq!(decode(br#"{"op":1}false"#), Err(DecodeError::DecodeFailed));
        assert_eq!(decode(br#"{"d":1}"#), Err(DecodeError::MissingOpcode));
        assert_eq!(DecodeError::CLOSE_CODE, 4002);
        assert_eq!(DecodeError::DecodeFailed.close_reason(), "Decode failed");
        assert_eq!(DecodeError::MissingOpcode.close_reason(), "Invalid payload");
    }

    #[test]
    fn first_envelope_fields_win_after_decoding_key_escapes() {
        let frame = decode(br#"{"\u006f\u0070":1,"op":2,"\u0064":null,"d":3}"#).unwrap();
        assert_eq!(frame.opcode, Opcode::Heartbeat);
        assert_eq!(frame.heartbeat_sequence(), Some(HeartbeatSequence::Null));
        assert_eq!(
            decode(br#"{"op":null,"op":1}"#).unwrap().opcode,
            Opcode::Unknown
        );
        assert_eq!(decode(br#"{"OP":1}"#), Err(DecodeError::MissingOpcode));
        assert_eq!(
            decode(br#"{"op":1,"op":bad}"#),
            Err(DecodeError::DecodeFailed)
        );
    }

    #[test]
    fn incoming_json_limit_is_inclusive_and_measured_in_bytes() {
        let base = r#"{"op":2,"d":"é"}"#.as_bytes();
        let mut frame = base.to_vec();
        frame.resize(MAX_PAYLOAD_SIZE, b' ');
        assert_eq!(decode(&frame).unwrap().data, Some(json!("é")));
        frame.push(b' ');
        assert_eq!(decode(&frame), Err(DecodeError::PayloadTooLarge));
        assert_eq!(
            DecodeError::PayloadTooLarge.close_reason(),
            "Payload too large"
        );
    }
}
