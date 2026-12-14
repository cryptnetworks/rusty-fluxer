// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{ApiError, field_error, numeric_id, record_attempt};
use crate::{
    auth_sessions::token_hash,
    guild_messages::MessageError,
    local_auth::{
        LocalAuth, empty_response, form_error, request_token, unauthorized, unavailable,
        with_api_headers,
    },
    local_guilds::{ADD_REACTIONS, GuildError},
    pg_storage::Storage,
    reactions::{self, Outcome, Request},
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::Response,
};
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub(super) struct Admission {
    attempts: Mutex<HashMap<u64, VecDeque<Instant>>>,
    workers: Arc<Semaphore>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            attempts: Mutex::default(),
            workers: Arc::new(Semaphore::new(4)),
        }
    }
}

pub(super) async fn request(
    State(auth): State<Arc<LocalAuth>>,
    Path(path): Path<(String, String, String)>,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let Some(token) = request_token(&headers).map(str::to_owned) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let Some(guilds) = &auth.guilds else {
        return with_api_headers(&auth, &headers, unavailable());
    };
    let Ok(permit) = guilds.reactions.workers.clone().try_acquire_owned() else {
        return with_api_headers(&auth, &headers, ApiError::RateLimited(1).response());
    };
    let runtime = Arc::clone(&auth);
    let add = method == Method::PUT;
    let source = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find_map(|(key, value)| (key == "session_id").then(|| value.into_owned()));
    let response = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        change(&runtime, &token, path, source, add).unwrap_or_else(ApiError::response)
    })
    .await
    .unwrap_or_else(|_| unavailable());
    with_api_headers(&auth, &headers, response)
}

fn invalid_emoji() -> ApiError {
    field_error(
        "emoji",
        "NOT_A_VALID_UNICODE_EMOJI",
        "Not a valid Unicode emoji.",
    )
}

fn unknown_message() -> ApiError {
    MessageError::simple(
        StatusCode::NOT_FOUND,
        "UNKNOWN_MESSAGE",
        "Message wasn't found.",
    )
    .into()
}

fn change(
    auth: &LocalAuth,
    token: &str,
    (channel, message, emoji): (String, String, String),
    source_session: Option<String>,
    add: bool,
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
    let user = account.id;
    record_attempt(
        &guilds.reactions.attempts,
        user,
        30,
        Duration::from_secs(10),
    )?;
    let channel = numeric_id(&channel, "channel_id")?;
    let message = numeric_id(&message, "message_id")?;
    let source_session = source_session.as_deref().map(str::trim);
    if source_session.is_some_and(|value| !(1..=64).contains(&value.encode_utf16().count())) {
        return Err(field_error(
            "session_id",
            "INVALID_FORMAT",
            "The provided value is in an invalid format.",
        ));
    }
    if add && !account.has_started_gateway() {
        return Ok(form_error(json!([{
            "path":"emoji", "message":"You must start a session before sending messages.",
            "code":"MUST_START_SESSION_BEFORE_SENDING"
        }])));
    }
    let emoji = percent_encoding::percent_decode_str(emoji.trim())
        .decode_utf8()
        .map_err(|_| invalid_emoji())?
        .into_owned();
    if let Some((_, id)) = emoji.rsplit_once(':')
        && id.parse::<u64>().is_ok()
    {
        return Err(ApiError::Unsupported("Custom reactions are unavailable."));
    }
    if emoji.contains('\0') || !(1..=64).contains(&emoji.encode_utf16().count()) {
        return Err(invalid_emoji());
    }
    let _writes = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
    let catalog = guilds.catalog.read().map_err(|_| ApiError::Internal)?;
    let access = catalog
        .channel(user, channel)
        .map_err(|error| match error {
            GuildError::UnknownGuild | GuildError::MissingPermissions => ApiError::Forbidden(
                "ACCESS_DENIED",
                "You don't have access to this resource or feature.",
            ),
            error => ApiError::from(error),
        })?;
    if !access.is_text() {
        return Err(GuildError::UnknownChannel.into());
    }
    if !access.can_read_message(message) {
        return Err(unknown_message());
    }
    let guild = access.guild_id;
    let selection = Request {
        channel,
        message,
        user,
        session: token_hash(token),
        emoji: emoji.clone(),
        add,
        may_introduce: access.can(ADD_REACTIONS),
    };
    match reactions::apply(database, selection).map_err(|_| ApiError::Internal)? {
        Outcome::Unauthorized => return Ok(unauthorized()),
        Outcome::UnknownMessage => return Err(unknown_message()),
        Outcome::MissingPermission => return Err(GuildError::MissingPermissions.into()),
        Outcome::InvalidEmoji => return Err(invalid_emoji()),
        Outcome::Limit(limit) => {
            return Err(MessageError::simple(
                StatusCode::BAD_REQUEST,
                "MAX_REACTIONS",
                &format!("You can't have more than {limit} reactions."),
            )
            .into());
        }
        Outcome::Unchanged => return Ok(empty_response()),
        Outcome::Changed => {}
    }
    if let Some(sessions) = &auth.gateway_sessions {
        let recipients = catalog
            .visible_members(channel)
            .into_iter()
            .filter(|viewer| {
                catalog
                    .channel(*viewer, channel)
                    .is_ok_and(|access| access.can_read_message(message))
            })
            .collect::<Vec<_>>();
        let mut data = json!({
            "channel_id": channel.to_string(), "message_id": message.to_string(),
            "user_id": user.to_string(), "guild_id": guild.to_string(), "emoji": { "name": emoji }
        });
        if let Ok(member) = catalog.member(user, guild, user) {
            data["member"] = member.clone();
        }
        let event = if add {
            "MESSAGE_REACTION_ADD"
        } else {
            "MESSAGE_REACTION_REMOVE"
        };
        sessions.publish_reaction(channel, &recipients, user, source_session, event, &data);
    }
    Ok(empty_response())
}
