// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pinned message-search wire format for a single authorized channel.

use crate::local_auth::{error_json, form_error, normalized};
use axum::{http::StatusCode, response::Response};
use serde_json::{Value, json};

const MAX_HITS: u32 = 25;
const MAX_PAGE: u32 = 400;
const SEARCH_FIELDS: &[&str] = &[
    "content",
    "context_channel_id",
    "context_guild_id",
    "channel_id",
    "channel_ids",
    "scope",
    "sort_by",
    "sort_order",
    "include_nsfw",
    "hits_per_page",
    "page",
];
const INVALID_FORMAT: &str = "The provided value is in an invalid format.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SearchOrder {
    Newest,
    Oldest,
}

#[derive(Debug)]
pub(crate) struct SearchRequest {
    pub(crate) channel_id: u64,
    pub(crate) guild_id: Option<u64>,
    pub(crate) content: String,
    pub(crate) hits_per_page: u32,
    pub(crate) page: u32,
    pub(crate) order: SearchOrder,
}

impl SearchRequest {
    pub(crate) fn parse(body: &[u8]) -> Result<Self, SearchError> {
        let body = if std::str::from_utf8(body)
            .is_ok_and(|body| body.chars().all(javascript_whitespace))
        {
            json!({})
        } else {
            serde_json::from_slice::<Value>(body).map_err(|_| SearchError::invalid("body"))?
        };
        let fields = body
            .as_object()
            .ok_or_else(|| SearchError::invalid("root"))?;
        if fields
            .keys()
            .any(|field| !SEARCH_FIELDS.contains(&field.as_str()))
        {
            return Err(SearchError::Unsupported(
                "This query uses an unsupported message search filter.",
            ));
        }

        let guild_id = fields
            .get("context_guild_id")
            .map(|value| snowflake(value, "context_guild_id"))
            .transpose()?
            .filter(|id| *id != 0);
        let context = fields
            .get("context_channel_id")
            .map(|value| snowflake(value, "context_channel_id"))
            .transpose()?
            .filter(|id| *id != 0);
        let legacy = channel_selection(fields.get("channel_id"), "channel_id")?;
        let explicit = channel_selection(fields.get("channel_ids"), "channel_ids")?.or(legacy);

        match optional_str(fields.get("scope"), "scope")? {
            None | Some("current") => {}
            Some("open_dms" | "all_dms" | "all_guilds" | "all" | "open_dms_and_all_guilds") => {
                return Err(SearchError::Unsupported(
                    "Search is available in a single channel.",
                ));
            }
            Some(_) => return Err(SearchError::invalid("scope")),
        }
        let channel_id = match (guild_id, context, explicit) {
            (Some(_), _, Some(ChannelSelection::One(id))) => id,
            (Some(_), _, _) => {
                return Err(SearchError::Unsupported(
                    "Select exactly one community channel to search.",
                ));
            }
            (None, Some(context), None | Some(ChannelSelection::Empty)) => context,
            (None, Some(context), Some(ChannelSelection::One(id))) if context == id => context,
            (None, Some(_), _) => {
                return Err(SearchError::Unsupported(
                    "Search this channel using its context ID.",
                ));
            }
            (None, None, _) => {
                return Err(SearchError::field(
                    "context",
                    "CONTEXT_CHANNEL_OR_GUILD_ID_REQUIRED",
                    "A context channel or community ID is required.",
                ));
            }
        };

        match optional_str(fields.get("sort_by"), "sort_by")? {
            None | Some("timestamp") => {}
            Some("relevance") => {
                return Err(SearchError::Unsupported(
                    "Message search supports sorting by timestamp.",
                ));
            }
            Some(_) => return Err(SearchError::invalid("sort_by")),
        }
        let order = match optional_str(fields.get("sort_order"), "sort_order")? {
            None | Some("desc") => SearchOrder::Newest,
            Some("asc") => SearchOrder::Oldest,
            Some(_) => return Err(SearchError::invalid("sort_order")),
        };
        match fields.get("include_nsfw") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                return Err(SearchError::Unsupported(
                    "Search is available in ordinary channels.",
                ));
            }
            Some(_) => return Err(SearchError::invalid("include_nsfw")),
        }

        let hits_per_page = bounded_number(
            fields.get("hits_per_page"),
            "hits_per_page",
            MAX_HITS,
            MAX_HITS,
        )?;
        let page = bounded_number(fields.get("page"), "page", MAX_PAGE, 1)?;
        let content = search_text(fields.get("content"))?;
        Ok(Self {
            channel_id,
            guild_id,
            content,
            hits_per_page,
            page,
            order,
        })
    }

    pub(crate) fn offset(&self) -> u32 {
        (self.page - 1) * self.hits_per_page
    }

    pub(crate) fn response(&self, messages: Vec<Value>, channel: Value, total: u32) -> Value {
        let channels = if messages.is_empty() {
            Vec::new()
        } else {
            vec![channel]
        };
        json!({
            "messages": messages,
            "channels": channels,
            "total": total,
            "hits_per_page": self.hits_per_page,
            "page": self.page,
        })
    }
}

#[derive(Debug)]
pub(crate) enum SearchError {
    Form {
        path: String,
        code: &'static str,
        message: &'static str,
    },
    Unsupported(&'static str),
}

impl SearchError {
    fn invalid(path: impl Into<String>) -> Self {
        Self::field(path, "INVALID_FORMAT", INVALID_FORMAT)
    }

    fn field(path: impl Into<String>, code: &'static str, message: &'static str) -> Self {
        Self::Form {
            path: path.into(),
            code,
            message,
        }
    }

    pub(crate) fn channel_outside_guild() -> Self {
        Self::field(
            "channel_ids",
            "ALL_CHANNELS_MUST_BELONG_TO_GUILD",
            "All channels must belong to this community.",
        )
    }

    pub(crate) fn response(self) -> Response {
        match self {
            Self::Form {
                path,
                code,
                message,
            } => form_error(json!([{"path": path, "code": code, "message": message}])),
            Self::Unsupported(message) => error_json(
                StatusCode::NOT_IMPLEMENTED,
                json!({"code": "NOT_IMPLEMENTED", "message": message}),
            ),
        }
    }
}

fn optional_str<'a>(
    value: Option<&'a Value>,
    path: &'static str,
) -> Result<Option<&'a str>, SearchError> {
    value
        .map(|value| value.as_str().ok_or_else(|| SearchError::invalid(path)))
        .transpose()
}

fn bounded_number(
    value: Option<&Value>,
    path: &str,
    max: u32,
    default: u32,
) -> Result<u32, SearchError> {
    let Some(value) = value else {
        return Ok(default);
    };
    let value = value
        .as_f64()
        .filter(|value| value.fract() == 0.0 && (1.0..=f64::from(max)).contains(value))
        .ok_or_else(|| SearchError::invalid(path))?;
    Ok(value as u32)
}

fn search_text(value: Option<&Value>) -> Result<String, SearchError> {
    let raw = optional_str(value, "content")?
        .filter(|raw| !raw.is_empty())
        .ok_or_else(|| SearchError::invalid("content"))?;
    let text = normalized(raw);
    if !(1..=1024).contains(&text.encode_utf16().count()) {
        return Err(SearchError::field(
            "content",
            "STRING_LENGTH_INVALID",
            "String length must be between 1 and 1024 characters.",
        ));
    }
    if text.contains('\0') {
        return Err(SearchError::invalid("content"));
    }
    if text.contains(['"', '“', '”', '„', '‟', '″', '«', '»', '＂']) {
        return Err(SearchError::Unsupported(
            "Exact phrase search is unavailable.",
        ));
    }
    Ok(text
        .split(javascript_whitespace)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" "))
}

fn javascript_whitespace(ch: char) -> bool {
    ch == '\u{feff}' || (ch != '\u{85}' && ch.is_whitespace())
}

#[derive(Clone, Copy)]
enum ChannelSelection {
    Empty,
    One(u64),
    Multiple,
}

fn channel_selection(
    value: Option<&Value>,
    path: &'static str,
) -> Result<Option<ChannelSelection>, SearchError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let rows = value
        .as_array()
        .filter(|rows| rows.len() <= 500)
        .ok_or_else(|| SearchError::invalid(path))?;
    let mut selection = ChannelSelection::Empty;
    for (index, row) in rows.iter().enumerate() {
        let id = snowflake(row, &format!("{path}.{index}"))?;
        selection = if index == 0 {
            ChannelSelection::One(id)
        } else {
            ChannelSelection::Multiple
        };
    }
    Ok(Some(selection))
}

fn snowflake(value: &Value, path: &str) -> Result<u64, SearchError> {
    let format = || SearchError::field(path, "INVALID_SNOWFLAKE_FORMAT", "Invalid snowflake.");
    let range = || SearchError::field(path, "SNOWFLAKE_OUT_OF_RANGE", "Invalid snowflake.");
    let id = match value {
        Value::String(raw) if !raw.is_empty() => {
            let raw = raw.trim_matches(javascript_whitespace);
            if raw != "0"
                && (!raw.starts_with(|ch| matches!(ch, '1'..='9'))
                    || !raw.bytes().all(|byte| byte.is_ascii_digit()))
            {
                return Err(format());
            }
            raw.parse::<u64>().map_err(|_| range())?
        }
        Value::Number(number) => {
            if let Some(id) = number.as_u64() {
                id
            } else {
                // The JSON schema also accepts integral numbers including `1.0`.
                let as_number = number
                    .as_f64()
                    .filter(|number| {
                        number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0
                    })
                    .ok_or_else(|| SearchError::invalid(path))?;
                if as_number < 0.0 {
                    return Err(format());
                }
                as_number as u64
            }
        }
        _ => return Err(SearchError::invalid(path)),
    };
    (id <= i64::MAX as u64).then_some(id).ok_or_else(range)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: Value) -> Result<SearchRequest, SearchError> {
        SearchRequest::parse(body.to_string().as_bytes())
    }

    #[test]
    fn normalizes_plain_channel_content_and_uses_stock_defaults() {
        let search = parse(
            json!({"context_channel_id": "12", "content": " \u{feff}alpha\t  beta\u{202e}\n "}),
        )
        .unwrap();
        assert_eq!(search.channel_id, 12);
        assert_eq!(search.guild_id, None);
        assert_eq!(search.content, "alpha beta");
        assert_eq!(search.order, SearchOrder::Newest);
        assert_eq!(search.hits_per_page, 25);
        assert_eq!(search.page, 1);
        assert_eq!(search.offset(), 0);
    }

    #[test]
    fn stock_explicit_channel_scope_never_broadens_to_the_whole_guild() {
        let body = json!({
            "context_guild_id": "18", "context_channel_id": "12", "channel_ids": ["24"],
            "channel_id": ["12"], "content": "term", "scope": "current", "sort_by": "timestamp",
            "sort_order": "asc", "page": 400, "hits_per_page": 25,
        });
        let search = parse(body.clone()).unwrap();
        assert_eq!(search.guild_id, Some(18));
        assert_eq!(search.channel_id, 24);
        assert_eq!(search.order, SearchOrder::Oldest);
        assert_eq!(search.offset(), 9975);

        let mut legacy = body.clone();
        legacy.as_object_mut().unwrap().remove("channel_ids");
        assert_eq!(parse(legacy).unwrap().channel_id, 12);

        for channels in [json!([]), json!(["12", "24"])] {
            let mut broad = body.clone();
            broad["channel_ids"] = channels;
            assert!(matches!(parse(broad), Err(SearchError::Unsupported(_))));
        }
        assert!(matches!(
            parse(json!({"context_guild_id":"18", "context_channel_id":"12", "content":"term"})),
            Err(SearchError::Unsupported(_))
        ));
    }

    #[test]
    fn refuses_unimplemented_filters_and_invalid_values() {
        let body = json!({"context_channel_id":"12", "content":"term"});
        for (field, value) in [
            ("scope", json!("all_guilds")),
            ("sort_by", json!("relevance")),
            ("author_id", json!(["11"])),
            ("cursor", json!(["opaque"])),
            ("include_nsfw", json!(true)),
            ("content", json!("“exact phrase”")),
        ] {
            let mut attempt = body.clone();
            attempt[field] = value;
            assert!(
                matches!(parse(attempt), Err(SearchError::Unsupported(_))),
                "{field}"
            );
        }
        for (field, value) in [
            ("page", json!(401)),
            ("hits_per_page", json!("25")),
            ("scope", json!("other")),
            ("context_channel_id", json!("012")),
            ("context_channel_id", json!("9223372036854775808")),
            ("content", json!("🙂".repeat(513))),
        ] {
            let mut attempt = body.clone();
            attempt[field] = value;
            let Err(SearchError::Form { path, .. }) = parse(attempt) else {
                panic!("expected form error for {field}");
            };
            assert_eq!(path, field);
        }
    }

    #[test]
    fn response_counts_all_matches_but_includes_channels_only_for_visible_rows() {
        let search = parse(
            json!({"context_channel_id":"12", "content":"term", "hits_per_page": 1, "page": 3}),
        )
        .unwrap();
        let channel = json!({"id":"12", "type":0});
        let row = json!({"id":"14", "channel_id":"12", "content":"term"});
        assert_eq!(
            search.response(vec![row.clone()], channel.clone(), 4),
            json!({
                "messages": [row], "channels": [channel], "total": 4, "hits_per_page": 1, "page": 3,
            })
        );
        assert_eq!(
            search.response(Vec::new(), channel, 2),
            json!({
                "messages": [], "channels": [], "total": 2, "hits_per_page": 1, "page": 3,
            })
        );
    }

    #[tokio::test]
    async fn scope_validation_uses_the_pinned_envelope() {
        let response = SearchError::channel_outside_guild().response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "code": "INVALID_FORM_BODY", "message": "Invalid form body.",
                "errors": [{"path":"channel_ids", "code":"ALL_CHANNELS_MUST_BELONG_TO_GUILD",
                    "message":"All channels must belong to this community."}],
            })
        );
    }
}
