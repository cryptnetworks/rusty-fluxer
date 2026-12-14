// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{ApiError, field_error, numeric_id};
use crate::local_guilds::{ChannelOverwrite, TextChannelRequest};
use serde_json::{Map, Value, json};

fn object(body: &[u8]) -> Result<Map<String, Value>, ApiError> {
    match serde_json::from_slice(body) {
        Ok(Value::Object(fields)) => Ok(fields),
        _ => Err(ApiError::Form(json!([]))),
    }
}

fn snowflake(value: &Value, field: &str) -> Result<u64, ApiError> {
    if let Some(numeric) = value.as_u64() {
        return numeric_id(&numeric.to_string(), field);
    }
    numeric_id(value.as_str().unwrap_or_default(), field)
}

pub(super) fn text_request(body: &[u8]) -> Result<TextChannelRequest, ApiError> {
    let input = object(body)?;
    if input.get("type").and_then(Value::as_u64) != Some(0) {
        return Err(field_error(
            "type",
            "INVALID_CHANNEL_TYPE",
            "Only ordinary text channels are supported.",
        ));
    }
    let raw_name = input
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let name = raw_name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() || name.encode_utf16().count() > 100 {
        return Err(field_error(
            "name",
            "STRING_LENGTH_INVALID",
            "Must be between 1 and 100 characters.",
        ));
    }
    let topic = match input.get("topic") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) if (1..=1024).contains(&raw.trim().encode_utf16().count()) => {
            Some(raw.trim().to_owned())
        }
        _ => {
            return Err(field_error(
                "topic",
                "STRING_LENGTH_INVALID",
                "Must be between 1 and 1024 characters.",
            ));
        }
    };
    let parent_id = input
        .get("parent_id")
        .filter(|value| !value.is_null())
        .map(|value| snowflake(value, "parent_id"))
        .transpose()?;
    for (field, default) in [
        ("nsfw", json!(false)),
        ("nsfw_override", json!(false)),
        ("content_warning_level", json!(0)),
        ("content_warning_text", Value::Null),
        ("rate_limit_per_user", json!(0)),
        ("default_auto_archive_duration", Value::Null),
        ("default_thread_rate_limit_per_user", json!(0)),
    ] {
        if input
            .get(field)
            .is_some_and(|value| !value.is_null() && *value != default)
        {
            return Err(field_error(
                field,
                "INVALID_VALUE",
                "This option is unavailable for local text-channel administration.",
            ));
        }
    }
    let overwrites = input
        .get("permission_overwrites")
        .map(|value| {
            let rows = value
                .as_array()
                .filter(|rows| rows.len() <= 10000)
                .ok_or_else(|| {
                    field_error(
                        "permission_overwrites",
                        "INVALID_VALUE",
                        "Expected an array of permission overwrites.",
                    )
                })?;
            rows.iter()
                .enumerate()
                .map(|(index, row)| {
                    let prefix = format!("permission_overwrites.{index}.");
                    let id = snowflake(&row["id"], &format!("{prefix}id"))?;
                    parse_overwrite(row, id, &prefix)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    Ok(TextChannelRequest {
        name,
        topic,
        parent_id,
        overwrites,
        rate_limit_per_user: 0,
    })
}

pub(super) fn overwrite_request(body: &[u8], id: u64) -> Result<ChannelOverwrite, ApiError> {
    parse_overwrite(&Value::Object(object(body)?), id, "")
}

fn parse_overwrite(value: &Value, id: u64, prefix: &str) -> Result<ChannelOverwrite, ApiError> {
    let kind = match value["type"].as_u64() {
        Some(kind @ (0 | 1)) => kind as u8,
        _ => {
            return Err(field_error(
                &format!("{prefix}type"),
                "INVALID_VALUE",
                "Expected a role or member overwrite type.",
            ));
        }
    };
    let bits = |field: &str| {
        let value = &value[field];
        if value.is_null() {
            return Ok(0);
        }
        let key = format!("{prefix}{field}");
        let parsed = if let Some(numeric) = value.as_u64() {
            Some(numeric)
        } else {
            value
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or_else(|| {
                    field_error(&key, "INVALID_INTEGER_FORMAT", "Invalid integer format.")
                })?
                .parse::<u64>()
                .ok()
        };
        parsed
            .filter(|bits| *bits <= i64::MAX as u64)
            .ok_or_else(|| {
                field_error(
                    &key,
                    "INTEGER_OUT_OF_INT64_RANGE",
                    "Integer must fit in a signed 64-bit integer.",
                )
            })
    };
    Ok(ChannelOverwrite {
        id,
        kind,
        allow: bits("allow")?,
        deny: bits("deny")?,
    })
}
