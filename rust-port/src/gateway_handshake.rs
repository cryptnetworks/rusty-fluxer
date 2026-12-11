// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::gateway_payload::DEFAULT_HEARTBEAT_INTERVAL_MS;
use serde_json::Value;

pub(crate) const HEARTBEAT_CHECK_INTERVAL_MS: u64 = DEFAULT_HEARTBEAT_INTERVAL_MS / 3;
pub(crate) const HEARTBEAT_REQUEST_AFTER_MS: u64 = DEFAULT_HEARTBEAT_INTERVAL_MS * 9 / 10;
pub(crate) const HEARTBEAT_TIMEOUT_MS: u64 = 45_000;
pub(crate) const IDENTIFY_TIMEOUT_MS: u64 = DEFAULT_HEARTBEAT_INTERVAL_MS;

const MAX_TOKEN_BYTES: usize = 256;
const MAX_IGNORED_EVENTS: usize = 256;
const MAX_SHARDS: u64 = 16_384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Close {
    pub(crate) code: u16,
    pub(crate) reason: &'static str,
}

const INVALID_IDENTIFY: Close = Close {
    code: 4002,
    reason: "Invalid identify payload",
};
const INVALID_RESUME: Close = Close {
    code: 4002,
    reason: "Invalid resume payload",
};
const INVALID_TOKEN: Close = Close {
    code: 4004,
    reason: "Invalid token",
};
const INVALID_SHARD: Close = Close {
    code: 4010,
    reason: "Invalid shard",
};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Identify<'a> {
    pub(crate) token: &'a str,
    pub(crate) shard: Option<(u64, u64)>,
    pub(crate) mobile: bool,
    pub(crate) afk: bool,
    /// Requested presence before account settings are applied.
    pub(crate) status: &'static str,
}

/// Parses a present `d` field. The socket handles an omitted `d` separately.
pub(crate) fn parse_identify(data: &Value) -> Result<Identify<'_>, Close> {
    let fields = data.as_object().ok_or(INVALID_IDENTIFY)?;
    let token = fields.get("token").ok_or(INVALID_IDENTIFY)?;
    let properties = fields.get("properties").ok_or(INVALID_IDENTIFY)?;
    let token = token
        .as_str()
        .filter(|token| token.len() <= MAX_TOKEN_BYTES && token.bytes().any(|byte| byte > 32))
        .ok_or(INVALID_TOKEN)?;

    for required in ["os", "browser", "device"] {
        if !properties.get(required).is_some_and(Value::is_string) {
            return Err(INVALID_IDENTIFY);
        }
    }
    if let Some(events) = fields
        .get("ignored_events")
        .filter(|value| !value.is_null())
    {
        let events = events.as_array().ok_or(INVALID_IDENTIFY)?;
        if events.len() > MAX_IGNORED_EVENTS || !events.iter().all(Value::is_string) {
            return Err(INVALID_IDENTIFY);
        }
    }
    if fields.get("flags").is_some_and(|flags| !flags.is_u64()) {
        return Err(INVALID_IDENTIFY);
    }
    let shard = fields
        .get("shard")
        .filter(|value| !value.is_null())
        .map(parse_shard)
        .transpose()?;

    let presence = fields.get("presence").filter(|value| !value.is_null());
    let mobile = match presence {
        Some(presence) => presence.get("mobile").and_then(Value::as_bool),
        None => properties.get("mobile").and_then(Value::as_bool),
    }
    .unwrap_or(false);
    let afk = presence
        .and_then(|presence| presence.get("afk"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let status = match presence
        .and_then(|presence| presence.get("status"))
        .and_then(Value::as_str)
    {
        Some("idle") => "idle",
        Some("dnd") => "dnd",
        Some("invisible") => "invisible",
        Some("offline") => "offline",
        _ => "online",
    };

    Ok(Identify {
        token,
        shard,
        mobile,
        afk,
        status,
    })
}

fn parse_shard(value: &Value) -> Result<(u64, u64), Close> {
    let pair = value.as_array().ok_or(INVALID_SHARD)?;
    let [id, count] = pair.as_slice() else {
        return Err(INVALID_SHARD);
    };
    let id = id.as_u64().ok_or(INVALID_SHARD)?;
    let count = count.as_u64().ok_or(INVALID_SHARD)?;
    if id >= count || count > MAX_SHARDS {
        return Err(INVALID_SHARD);
    }
    Ok((id, count))
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Resume<'a> {
    pub(crate) token: &'a str,
    pub(crate) session_id: &'a str,
    pub(crate) sequence: i128,
}

pub(crate) fn parse_resume(data: &Value) -> Result<Resume<'_>, Close> {
    let fields = data.as_object().ok_or(INVALID_RESUME)?;
    let seq = fields.get("seq").ok_or(INVALID_RESUME)?;
    Ok(Resume {
        token: fields
            .get("token")
            .and_then(Value::as_str)
            .ok_or(INVALID_RESUME)?,
        session_id: fields
            .get("session_id")
            .and_then(Value::as_str)
            .ok_or(INVALID_RESUME)?,
        sequence: seq
            .as_i64()
            .map(i128::from)
            .or_else(|| seq.as_u64().map(i128::from))
            .ok_or(INVALID_RESUME)?,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeartbeatAction {
    Wait,
    Request,
    Close,
}

pub(crate) fn heartbeat_action(since_ack_ms: u64, waiting_for_ack: bool) -> HeartbeatAction {
    if waiting_for_ack && since_ack_ms > HEARTBEAT_TIMEOUT_MS {
        HeartbeatAction::Close
    } else if since_ack_ms >= HEARTBEAT_REQUEST_AFTER_MS {
        HeartbeatAction::Request
    } else {
        HeartbeatAction::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn identify_data() -> Value {
        json!({
            "token": "flx_example",
            "properties": {"os": "Windows", "browser": "Chrome", "device": ""}
        })
    }

    #[test]
    fn requires_both_fields_and_validates_token_before_property_details() {
        assert_eq!(parse_identify(&Value::Null), Err(INVALID_IDENTIFY));
        assert_eq!(
            parse_identify(&json!({"token": 123})),
            Err(INVALID_IDENTIFY)
        );
        assert_eq!(
            parse_identify(&json!({"properties": {}})),
            Err(INVALID_IDENTIFY)
        );
        assert_eq!(
            parse_identify(&json!({"token": 123, "properties": {}})),
            Err(INVALID_TOKEN)
        );
        assert_eq!(
            parse_identify(&json!({"token": "val", "properties": {}})),
            Err(INVALID_IDENTIFY)
        );
        let mut value = identify_data();
        value["token"] = json!("\t \r\n");
        assert_eq!(parse_identify(&value), Err(INVALID_TOKEN));
        value["token"] = json!("é".repeat(128));
        assert!(parse_identify(&value).is_ok());
        value["token"] = json!("é".repeat(129));
        assert_eq!(parse_identify(&value), Err(INVALID_TOKEN));
    }

    #[test]
    fn validates_flags_ignored_events_and_shard_in_upstream_order() {
        let mut value = identify_data();
        value["shard"] = json!([16_384, 16_384]);
        value["ignored_events"] = json!([1]);
        assert_eq!(parse_identify(&value), Err(INVALID_IDENTIFY));
        value["ignored_events"] = json!(vec!["MESSAGE_CREATE"; 257]);
        assert_eq!(parse_identify(&value), Err(INVALID_IDENTIFY));
        value["ignored_events"] = Value::Null;
        value["flags"] = Value::Null;
        assert_eq!(parse_identify(&value), Err(INVALID_IDENTIFY));
        value["flags"] = json!(-1);
        assert_eq!(parse_identify(&value), Err(INVALID_IDENTIFY));
        value["flags"] = json!(30);
        assert_eq!(parse_identify(&value), Err(INVALID_SHARD));
        value["shard"] = json!([16_383, 16_384]);
        assert_eq!(
            parse_identify(&value).unwrap().shard,
            Some((16_383, 16_384))
        );
        value["shard"] = Value::Null;
        assert_eq!(parse_identify(&value).unwrap().shard, None);
    }

    #[test]
    fn presence_overrides_mobile_and_accepts_optional_malformed_values() {
        let mut value = identify_data();
        value["properties"]["mobile"] = json!(true);
        assert!(parse_identify(&value).unwrap().mobile);
        value["presence"] = json!({"status": "idle", "afk": true});
        let parsed = parse_identify(&value).unwrap();
        assert!(!parsed.mobile);
        assert!(parsed.afk);
        assert_eq!(parsed.status, "idle");
        value["presence"] = json!({"status": "offline", "afk": 1, "mobile": true});
        let parsed = parse_identify(&value).unwrap();
        assert!(parsed.mobile);
        assert!(!parsed.afk);
        assert_eq!(parsed.status, "offline");
        value["presence"] = json!({"status": "away", "mobile": "yes"});
        let parsed = parse_identify(&value).unwrap();
        assert!(!parsed.mobile);
        assert_eq!(parsed.status, "online");
        value["presence"] = Value::Null;
        assert!(parse_identify(&value).unwrap().mobile);
    }

    #[test]
    fn resume_shape_accepts_unrecognized_ids_and_negative_sequences() {
        assert_eq!(
            parse_resume(&json!({"token": "x", "session_id": "", "seq": -1})),
            Ok(Resume {
                token: "x",
                session_id: "",
                sequence: -1
            })
        );
        assert_eq!(
            parse_resume(&json!({"token": "", "session_id": "bad id", "seq": 0})),
            Ok(Resume {
                token: "",
                session_id: "bad id",
                sequence: 0
            })
        );
        assert_eq!(
            parse_resume(&json!({"token": "x", "session_id": "x", "seq": 1.0})),
            Err(INVALID_RESUME)
        );
        assert_eq!(parse_resume(&json!({"token": "x"})), Err(INVALID_RESUME));
    }

    #[test]
    fn evaluates_heartbeat_request_and_strict_timeout_boundaries() {
        assert_eq!(HEARTBEAT_CHECK_INTERVAL_MS, 13_750);
        assert_eq!(IDENTIFY_TIMEOUT_MS, 41_250);
        assert_eq!(heartbeat_action(37_124, false), HeartbeatAction::Wait);
        assert_eq!(heartbeat_action(37_125, false), HeartbeatAction::Request);
        assert_eq!(heartbeat_action(45_000, true), HeartbeatAction::Request);
        assert_eq!(heartbeat_action(45_001, true), HeartbeatAction::Close);
        assert_eq!(heartbeat_action(90_000, false), HeartbeatAction::Request);
    }
}
