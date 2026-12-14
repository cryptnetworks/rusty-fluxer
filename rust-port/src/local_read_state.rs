// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{ApiError, field_error, record_attempt};
use crate::{
    auth_sessions::token_hash,
    guild_messages::{MessageError, history_minimum},
    local_auth::{
        LocalAuth, empty_response, error_json, request_token, unauthorized, unavailable,
        with_api_headers,
    },
    local_guilds::{GuildError, LocalGuilds, READ_MESSAGE_HISTORY},
    pg_storage::Storage,
    read_state::{self, Ack, Outcome, Scope},
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub(super) struct Admission {
    batches: Mutex<HashMap<u64, VecDeque<Instant>>>,
    workers: Arc<Semaphore>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            batches: Mutex::default(),
            workers: Arc::new(Semaphore::new(4)),
        }
    }
}

enum Route {
    Batch,
    LegacyBatch,
    Single { channel: i64, message: i64 },
}

impl Route {
    fn parse(path: &str) -> Result<Self, ApiError> {
        let path = path.strip_prefix("/v1").unwrap_or(path);
        match path.split('/').collect::<Vec<_>>().as_slice() {
            ["", "read-states", "ack"] => Ok(Self::Batch),
            ["", "read-states", "ack-bulk"] => Ok(Self::LegacyBatch),
            ["", "channels", channel, "messages", message, "ack"] => Ok(Self::Single {
                channel: snowflake(&json!(channel), "channel_id")?,
                message: snowflake(&json!(message), "message_id")?,
            }),
            _ => Err(ApiError::Internal),
        }
    }

    fn entries(&self, body: &[u8]) -> Result<Vec<Ack>, ApiError> {
        let body = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice::<Value>(body).map_err(|_| invalid_format("body"))?
        };
        if let Self::Single { channel, message } = *self {
            let (mentions, manual) = ack_options(&body, "")?;
            return Ok(vec![Ack {
                channel,
                message,
                mentions,
                manual,
            }]);
        }
        let entries = body["read_states"]
            .as_array()
            .filter(|entries| (1..=100).contains(&entries.len()))
            .ok_or_else(|| invalid_format("read_states"))?;
        entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let prefix = format!("read_states.{index}.");
                let channel = snowflake(&entry["channel_id"], &format!("{prefix}channel_id"))?;
                let message = snowflake(&entry["message_id"], &format!("{prefix}message_id"))?;
                let (mentions, manual) = if matches!(self, Self::LegacyBatch) {
                    (0, None)
                } else {
                    ack_options(entry, &prefix)?
                };
                Ok(Ack {
                    channel,
                    message,
                    mentions,
                    manual,
                })
            })
            .collect()
    }
}

fn invalid_format(path: &str) -> ApiError {
    field_error(
        path,
        "INVALID_FORMAT",
        "The provided value is in an invalid format.",
    )
}

fn snowflake(value: &Value, path: &str) -> Result<i64, ApiError> {
    let parsed = match value {
        Value::String(raw) => {
            let raw = raw.trim();
            raw.parse::<i64>().ok().filter(|id| id.to_string() == raw)
        }
        _ => value.as_i64().filter(|id| *id <= 9_007_199_254_740_991),
    };
    parsed
        .filter(|id| *id >= 0)
        .ok_or_else(|| invalid_format(path))
}

fn ack_options(value: &Value, prefix: &str) -> Result<(i32, Option<bool>), ApiError> {
    let fields = value.as_object().ok_or_else(|| invalid_format("body"))?;
    let mentions = fields.get("mention_count").map_or(Ok(0), |value| {
        value
            .as_u64()
            .and_then(|count| i32::try_from(count).ok())
            .ok_or_else(|| invalid_format(&format!("{prefix}mention_count")))
    })?;
    let manual = fields
        .get("manual")
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| invalid_format(&format!("{prefix}manual")))
        })
        .transpose()?;
    Ok((mentions, manual))
}

fn guild_history(catalog: &LocalGuilds, user: u64, channel: u64) -> Option<i64> {
    let access = catalog.channel(user, channel).ok()?;
    if !access.is_text() {
        return None;
    }
    if access.can(READ_MESSAGE_HISTORY) {
        return Some(0);
    }
    history_minimum(Some(access.history_cutoff_ms?)).and_then(|minimum| i64::try_from(minimum).ok())
}

pub(super) async fn request(
    State(auth): State<Arc<LocalAuth>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(token) = request_token(&headers).map(str::to_owned) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let Some(guilds) = &auth.guilds else {
        return with_api_headers(&auth, &headers, unavailable());
    };
    let Ok(permit) = guilds.read_states.workers.clone().try_acquire_owned() else {
        return with_api_headers(&auth, &headers, ApiError::RateLimited(1).response());
    };
    let state = Arc::clone(&auth);
    let response = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        acknowledge(&state, uri.path(), &token, &body).unwrap_or_else(ApiError::response)
    })
    .await
    .unwrap_or_else(|_| unavailable());
    with_api_headers(&auth, &headers, response)
}

fn acknowledge(
    auth: &LocalAuth,
    path: &str,
    token: &str,
    body: &[u8],
) -> Result<Response, ApiError> {
    let guilds = auth.guilds.as_ref().ok_or(ApiError::Internal)?;
    let Storage::Postgres(database) = auth.sessions.backend() else {
        return Err(ApiError::Internal);
    };
    let Some(account) = auth
        .account_for_token(token)
        .map_err(|_| ApiError::Internal)?
    else {
        return Ok(unauthorized());
    };
    if !guilds.has_guild_access(&account) {
        return Err(ApiError::Forbidden(
            "DATE_OF_BIRTH_REQUIRED",
            "Enter your date of birth to continue.",
        ));
    }
    let route = Route::parse(path)?;
    if !matches!(route, Route::Single { .. }) {
        record_attempt(
            &guilds.read_states.batches,
            account.id,
            20,
            Duration::from_secs(10),
        )?;
    }
    let acks = route.entries(body)?;
    // Match Gateway admission order. A committed update either appears in READY
    // or is queued after that snapshot.
    let _guild_writes = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
    let _dm_writes = auth
        .dms
        .as_ref()
        .map(|dms| dms.writes.lock())
        .transpose()
        .map_err(|_| ApiError::Internal)?;
    let catalog = guilds.catalog.read().map_err(|_| ApiError::Internal)?;
    let targets = acks
        .iter()
        .map(|&ack| {
            let channel = ack.channel as u64;
            let scope = if catalog.channel_guild_id(channel).is_some() {
                guild_history(&catalog, account.id, channel).map(|minimum| Scope::Guild { minimum })
            } else {
                auth.dms.as_ref().map(|_| Scope::Direct)
            };
            (ack, scope)
        })
        .collect();
    let Some(outcomes) = read_state::apply(database, account.id, token_hash(token), targets)
        .map_err(|_| ApiError::Internal)?
    else {
        return Ok(unauthorized());
    };
    finish(auth, account.id, route, acks, outcomes)
}

fn finish(
    auth: &LocalAuth,
    user: u64,
    route: Route,
    acks: Vec<Ack>,
    outcomes: Vec<Outcome>,
) -> Result<Response, ApiError> {
    let single = matches!(route, Route::Single { .. });
    let bulk_fast_path = !single
        && acks
            .iter()
            .all(|ack| ack.manual != Some(true) && ack.mentions == 0);
    let mut rows = Vec::new();
    for (ack, outcome) in acks.into_iter().zip(outcomes) {
        match outcome {
            Outcome::Saved(position) => {
                if let Some(sessions) = &auth.gateway_sessions {
                    let manual = if bulk_fast_path { None } else { ack.manual };
                    sessions.publish_private_user(
                        user,
                        Some(ack.channel as u64),
                        "MESSAGE_ACK",
                        &position.event(manual),
                    );
                }
                if matches!(route, Route::Batch) {
                    rows.push(position.wire());
                }
            }
            Outcome::Hidden if single => return Err(GuildError::UnknownChannel.into()),
            Outcome::Missing if single => {
                return Err(MessageError::simple(
                    StatusCode::NOT_FOUND,
                    "UNKNOWN_MESSAGE",
                    "Message wasn't found.",
                )
                .into());
            }
            Outcome::Hidden | Outcome::Missing => {}
        }
    }
    if matches!(route, Route::Batch) {
        Ok(error_json(StatusCode::OK, json!({ "read_states": rows })))
    } else {
        Ok(empty_response())
    }
}

pub(crate) fn ready(auth: &LocalAuth, user: u64) -> io::Result<Option<Vec<Value>>> {
    let (Storage::Postgres(database), Some(guilds)) = (auth.sessions.backend(), &auth.guilds)
    else {
        return Ok(None);
    };
    if !guilds.is_production() {
        return Ok(None);
    }
    let catalog = guilds
        .catalog
        .read()
        .map_err(|_| io::Error::other("Could not read guild access."))?;
    let rows = read_state::load_ready(database, user)?
        .into_iter()
        .filter(|(row, direct_participant)| {
            // Closing the directory entry leaves private history and its read position accessible.
            (*direct_participant && auth.dms.is_some())
                || guild_history(&catalog, user, row.channel as u64).is_some_and(|minimum| {
                    row.message >= minimum || row.message == 0 || row.message == row.channel
                })
        })
        .map(|(row, _)| row.wire())
        .collect();
    Ok(Some(rows))
}
