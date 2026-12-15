// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable plain-text messages for imported disposable guilds.

pub(crate) mod pg;

use crate::{attachments::NewAttachment, pg_storage::Storage};
use axum::http::StatusCode;
use chrono::{DateTime, SecondsFormat};
#[cfg(test)]
use redb::Database;
use redb::{
    AccessGuard, ReadOnlyTable, ReadableDatabase, ReadableTable, StorageError, Table,
    TableDefinition, WriteTransaction,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt, io,
    time::{SystemTime, UNIX_EPOCH},
};

type MessageKey = (u64, u64);
type NonceKey<'a> = (u64, &'a str);
type NonceRow = (u64, u64, u64);
type NonceExpiryKey<'a> = (u64, u64, &'a str);

const MESSAGES: TableDefinition<MessageKey, &str> = TableDefinition::new("local_guild_messages");
const CHANNEL_LAST: TableDefinition<u64, u64> = TableDefinition::new("local_guild_channel_last");
const NONCES: TableDefinition<NonceKey<'static>, NonceRow> =
    TableDefinition::new("local_guild_message_nonces");
const NONCE_EXPIRY: TableDefinition<NonceExpiryKey<'static>, ()> =
    TableDefinition::new("local_guild_message_nonce_expiry");
const STATE: TableDefinition<u8, (u64, &[u8; 32])> =
    TableDefinition::new("local_guild_message_state");
const STATE_KEY: u8 = 0;

const NONCE_TTL_MS: u64 = 5 * 60 * 1_000;
const FLUXER_EPOCH_MS: u64 = 1_420_070_400_000;
pub(crate) const SNOWFLAKE_TIME_SHIFT: u32 = 22;
const LOCAL_WORKER_BITS: u64 = 1023 << 12;
const MAX_MESSAGE_ID: u64 = i64::MAX as u64;
const MAX_CONTENT_UTF16: usize = 2_000;
const SUPPRESS_FLAGS: u64 = (1 << 2) | (1 << 12);
const VOICE_MESSAGE: u64 = 1 << 13;

#[derive(Debug)]
pub(crate) enum MessageError {
    Client(StatusCode, Value),
    Storage(io::Error),
}

impl MessageError {
    pub(crate) fn simple(status: StatusCode, code: &str, message: &str) -> Self {
        Self::Client(status, json!({"code":code,"message":message}))
    }

    fn form(errors: Vec<Value>) -> Self {
        Self::Client(
            StatusCode::BAD_REQUEST,
            json!({"code":"INVALID_FORM_BODY","message":"Invalid form body.","errors":errors}),
        )
    }

    fn field(path: &str, code: &str, message: &str) -> Self {
        Self::form(vec![violation(path, code, message)])
    }

    fn unknown() -> Self {
        Self::simple(
            StatusCode::NOT_FOUND,
            "UNKNOWN_MESSAGE",
            "Message wasn't found.",
        )
    }

    fn empty() -> Self {
        Self::simple(
            StatusCode::BAD_REQUEST,
            "CANNOT_SEND_EMPTY_MESSAGE",
            "You can't send an empty message.",
        )
    }

    fn unsupported() -> Self {
        Self::simple(
            StatusCode::NOT_IMPLEMENTED,
            "NOT_IMPLEMENTED",
            "This local preview only supports plain text messages.",
        )
    }

    pub(crate) fn http_status(&self) -> StatusCode {
        match self {
            Self::Client(status, _) => *status,
            Self::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub(crate) fn body(&self) -> Value {
        match self {
            Self::Client(_, body) => body.clone(),
            Self::Storage(_) => json!({
                "code":"INTERNAL_SERVER_ERROR","message":"An internal server error occurred."
            }),
        }
    }
}

impl fmt::Display for MessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(status, body) => write!(formatter, "{status}: {body}"),
            Self::Storage(error) => error.fmt(formatter),
        }
    }
}

impl Error for MessageError {}

impl From<io::Error> for MessageError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

fn violation(path: &str, code: &str, message: &str) -> Value {
    json!({"path":path,"message":message,"code":code})
}

#[derive(Debug)]
pub(crate) struct MessagePage {
    limit: usize,
    before: Option<u64>,
    after: Option<u64>,
    around: Option<u64>,
}

impl MessagePage {
    pub(crate) fn parse(raw_query: Option<&str>) -> Result<Self, MessageError> {
        let mut fields = BTreeMap::new();
        for (key, value) in url::form_urlencoded::parse(raw_query.unwrap_or("").as_bytes()) {
            fields.entry(key).or_insert(value);
        }
        let mut errors = Vec::new();
        let mut limit = 50;
        if let Some(value) = fields.get("limit") {
            match schema_trim(value).parse::<u16>() {
                Ok(value @ 1..=100) => limit = usize::from(value),
                _ => errors.push(violation(
                    "limit",
                    "VALUE_MUST_BE_INTEGER_IN_RANGE",
                    "The value for `limit` must be an integer between 1 and 100.",
                )),
            }
        }
        let mut cursor = |name: &str| {
            let value = schema_trim(fields.get(name)?);
            if !snowflake_syntax(value) {
                errors.push(violation(
                    name,
                    "INVALID_SNOWFLAKE_FORMAT",
                    "Invalid snowflake.",
                ));
                return None;
            }
            let id = value.parse::<i64>().ok().map(|id| id as u64);
            if id.is_none() {
                errors.push(violation(
                    name,
                    "SNOWFLAKE_OUT_OF_RANGE",
                    "Invalid snowflake.",
                ));
            }
            // The pinned controller treats parsed zero as an omitted cursor.
            id.filter(|id| *id != 0)
        };
        let before = cursor("before");
        let after = cursor("after");
        let around = cursor("around");
        if !errors.is_empty() {
            return Err(MessageError::form(errors));
        }
        Ok(Self {
            limit,
            before,
            after,
            around,
        })
    }
}

fn schema_trim(value: &str) -> &str {
    value.trim_matches(|c: char| c == '\u{feff}' || (c != '\u{85}' && c.is_whitespace()))
}

fn snowflake_syntax(value: &str) -> bool {
    value == "0"
        || (value
            .as_bytes()
            .first()
            .is_some_and(|byte| matches!(byte, b'1'..=b'9'))
            && value.bytes().all(|byte| byte.is_ascii_digit()))
}

fn wire_id(value: &Value) -> Option<u64> {
    let value = value.as_str()?;
    snowflake_syntax(value)
        .then(|| value.parse::<i64>().ok())
        .flatten()
        .map(|id| id as u64)
}

pub(crate) fn clock_ms() -> io::Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(elapsed.as_millis()).map_err(io::Error::other)
}

pub(crate) fn timestamp(epoch_ms: u64) -> io::Result<String> {
    let millis = i64::try_from(epoch_ms).map_err(io::Error::other)?;
    DateTime::from_timestamp_millis(millis)
        .map(|date| date.to_rfc3339_opts(SecondsFormat::Millis, true))
        .ok_or_else(|| io::Error::other("timestamp overflow"))
}

pub(crate) fn next_snowflake(now: u64, previous: u64) -> io::Result<u64> {
    // Match the pinned snowflake layout. redb serializes writers and persists the ID high-water mark.
    let elapsed = now
        .checked_sub(FLUXER_EPOCH_MS)
        .filter(|value| *value <= (MAX_MESSAGE_ID >> SNOWFLAKE_TIME_SHIFT))
        .ok_or_else(|| io::Error::other("clock outside the snowflake timestamp range"))?;
    let current = (elapsed << SNOWFLAKE_TIME_SHIFT) | LOCAL_WORKER_BITS;
    let following = previous
        .checked_add(1)
        .filter(|id| *id <= MAX_MESSAGE_ID)
        .ok_or_else(|| io::Error::other("local snowflake ID space exhausted"))?;
    Ok(current.max(following))
}

pub(crate) fn reserve_snowflake(
    write: &WriteTransaction,
    now: u64,
    existing_max: u64,
) -> io::Result<u64> {
    let mut state = write.open_table(STATE).map_err(io::Error::other)?;
    let (previous, digest) = state
        .get(STATE_KEY)
        .map_err(io::Error::other)?
        .map(|row| (row.value().0, *row.value().1))
        .ok_or_else(|| io::Error::other("message database has not been initialized"))?;
    let id = next_snowflake(now, previous.max(existing_max))?;
    state
        .insert(STATE_KEY, (id, &digest))
        .map_err(io::Error::other)?;
    Ok(id)
}

pub(crate) fn message_timestamp_ms(id: u64) -> u64 {
    (id >> SNOWFLAKE_TIME_SHIFT) + FLUXER_EPOCH_MS
}

pub(crate) fn history_minimum(cutoff_ms: Option<i64>) -> Option<u64> {
    let elapsed = cutoff_ms
        .and_then(|ms| u64::try_from(ms).ok())
        .unwrap_or_default()
        .saturating_sub(FLUXER_EPOCH_MS);
    (elapsed <= MAX_MESSAGE_ID >> SNOWFLAKE_TIME_SHIFT).then_some(elapsed << SNOWFLAKE_TIME_SHIFT)
}

#[derive(Debug)]
pub(crate) struct MessageMutation {
    pub(crate) response: Value,
    pub(crate) dispatch: Option<Value>,
}

pub(crate) struct MessageStore<'a> {
    backend: Storage<'a>,
}

impl<'a> MessageStore<'a> {
    #[cfg(test)]
    pub(crate) fn new(database: &'a Database) -> Self {
        Self::with_backend(Storage::Redb(database))
    }

    pub(crate) fn with_backend(backend: Storage<'a>) -> Self {
        Self { backend }
    }

    pub(crate) fn initialize(&self, seed: &[Value]) -> io::Result<()> {
        let mut rows = BTreeMap::new();
        for message in seed {
            let id = wire_id(&message["id"]).filter(|id| *id != 0);
            let channel = wire_id(&message["channel_id"]).filter(|id| *id != 0);
            let (Some(id), Some(channel)) = (id, channel) else {
                return Err(crate::invalid_data(
                    "message seed needs positive string IDs",
                ));
            };
            if !message["content"].is_string()
                || !message["timestamp"].is_string()
                || !message["type"].is_u64()
                || wire_id(&message["author"]["id"]).is_none()
                || message.get("nonce").is_some()
                || ["email", "password", "password_hash", "token"]
                    .iter()
                    .any(|field| message["author"].get(field).is_some())
            {
                return Err(crate::invalid_data(
                    "message seed must contain canonical HTTP history rows",
                ));
            }
            if rows.insert((channel, id), message.to_string()).is_some() {
                return Err(crate::invalid_data(
                    "message seed contains a duplicate channel and ID",
                ));
            }
        }
        let mut digest = Sha256::new();
        for body in rows.values() {
            digest.update((body.len() as u64).to_be_bytes());
            digest.update(body.as_bytes());
        }
        let digest: [u8; 32] = digest.finalize().into();
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return pg::initialize(database, rows, digest),
        };
        let write = database.begin_write().map_err(io::Error::other)?;
        {
            let mut state = write.open_table(STATE).map_err(io::Error::other)?;
            if let Some(previous) = state.get(STATE_KEY).map_err(io::Error::other)? {
                if previous.value().1 != &digest {
                    return Err(crate::invalid_data(
                        "message seed differs from the original import; use a fresh local database",
                    ));
                }
                // A restart must not restore seed messages that were edited or deleted.
                return Ok(());
            }
            let mut messages = write.open_table(MESSAGES).map_err(io::Error::other)?;
            let mut channel_last = write.open_table(CHANNEL_LAST).map_err(io::Error::other)?;
            write.open_table(NONCES).map_err(io::Error::other)?;
            write.open_table(NONCE_EXPIRY).map_err(io::Error::other)?;
            let mut high_water = 0;
            for ((channel, id), body) in rows {
                messages
                    .insert((channel, id), body.as_str())
                    .map_err(io::Error::other)?;
                // BTreeMap visits each channel's messages in ascending ID order.
                channel_last.insert(channel, id).map_err(io::Error::other)?;
                high_water = high_water.max(id);
            }
            state
                .insert(STATE_KEY, (high_water, &digest))
                .map_err(io::Error::other)?;
        }
        write.commit().map_err(io::Error::other)
    }

    pub(crate) fn get(&self, channel: u64, id: u64) -> Result<Value, MessageError> {
        self.get_view(channel, id, None)
    }

    pub(crate) fn get_view(&self, channel: u64, id: u64, viewer: Option<u64>) -> Result<Value, MessageError> {
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return pg::get(database, channel, id, viewer),
        };
        let read = database.begin_read().map_err(io::Error::other)?;
        let messages = read.open_table(MESSAGES).map_err(io::Error::other)?;
        get_message(&messages, channel, id)
    }

    pub(crate) fn last_message(&self, channel: u64) -> io::Result<Option<u64>> {
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return pg::last_message(database, channel),
        };
        let read = database.begin_read().map_err(io::Error::other)?;
        let last = read.open_table(CHANNEL_LAST).map_err(io::Error::other)?;
        Ok(last
            .get(channel)
            .map_err(io::Error::other)?
            .map(|guard| guard.value()))
    }

    pub(crate) fn list(&self, channel: u64, page: MessagePage) -> Result<Vec<Value>, MessageError> {
        self.list_since(channel, page, None)
    }

    pub(crate) fn list_since(
        &self,
        channel: u64,
        page: MessagePage,
        cutoff_ms: Option<i64>,
    ) -> Result<Vec<Value>, MessageError> {
        self.list_view(channel, page, cutoff_ms, None)
    }

    pub(crate) fn list_view(
        &self,
        channel: u64,
        page: MessagePage,
        cutoff_ms: Option<i64>,
        viewer: Option<u64>,
    ) -> Result<Vec<Value>, MessageError> {
        let Some(minimum) = history_minimum(cutoff_ms) else {
            return Ok(Vec::new());
        };
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return pg::list(database, channel, page, minimum, viewer),
        };
        let read = database.begin_read().map_err(io::Error::other)?;
        let messages = read.open_table(MESSAGES).map_err(io::Error::other)?;
        read_page(page, minimum, |window| {
            collect_messages(&messages, channel, window)
        })
    }

    pub(crate) fn search(
        &self,
        search: &crate::message_search::SearchRequest,
        user: u64,
        session: [u8; 32],
        cutoff_ms: Option<i64>,
    ) -> Result<Option<(Vec<Value>, u32)>, MessageError> {
        let Storage::Postgres(database) = self.backend else {
            return Err(MessageError::from(io::Error::other(
                "search needs PostgreSQL",
            )));
        };
        let Some(minimum) = history_minimum(cutoff_ms) else {
            return Ok(Some((Vec::new(), 0)));
        };
        pg::search(database, search, user, session, minimum)
    }

    pub(crate) fn create(
        &self,
        _guild: u64,
        channel: u64,
        author: &Value,
        body: &Value,
    ) -> Result<MessageMutation, MessageError> {
        let request = PlainRequest::parse(body, true)?;
        let (author_id, author) = message_author(author)?;
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => {
                return pg::create(
                    database,
                    channel,
                    author_id,
                    author,
                    request,
                    pg::CreateScope::Guild,
                );
            }
        };
        let write = database.begin_write().map_err(io::Error::other)?;
        let now = clock_ms()?;
        let response;
        {
            let mut messages = write.open_table(MESSAGES).map_err(io::Error::other)?;
            let mut nonces = write.open_table(NONCES).map_err(io::Error::other)?;
            let mut expiration = write.open_table(NONCE_EXPIRY).map_err(io::Error::other)?;
            if let Some(nonce) = &request.nonce {
                prune_nonces(&mut nonces, &mut expiration, now)?;
                let previous = nonces
                    .get((author_id, nonce.as_str()))
                    .map_err(io::Error::other)?
                    .map(|row| row.value());
                if let Some((expires, previous_channel, prior_id)) = previous {
                    if expires > now {
                        if previous_channel != channel {
                            return Err(MessageError::unknown());
                        }
                        if let Some(row) = messages
                            .get((channel, prior_id))
                            .map_err(io::Error::other)?
                        {
                            return Ok(replayed_creation(decode_message(row.value())?, nonce));
                        }
                    }
                    expiration
                        .remove((expires, author_id, nonce.as_str()))
                        .map_err(io::Error::other)?;
                }
            }
            let id = reserve_snowflake(&write, now, 0)?;
            let wire = new_message(channel, id, author, &request)?;
            messages
                .insert((channel, id), wire.to_string().as_str())
                .map_err(io::Error::other)?;
            write
                .open_table(CHANNEL_LAST)
                .map_err(io::Error::other)?
                .insert(channel, id)
                .map_err(io::Error::other)?;
            if let Some(nonce) = request.nonce.as_deref() {
                let expires = now + NONCE_TTL_MS;
                nonces
                    .insert((author_id, nonce), (expires, channel, id))
                    .map_err(io::Error::other)?;
                expiration
                    .insert((expires, author_id, nonce), ())
                    .map_err(io::Error::other)?;
            }
            response = wire;
        }
        write.commit().map_err(io::Error::other)?;
        Ok(created_message(response, request.nonce))
    }

    pub(crate) fn create_attached(
        &self,
        channel: u64,
        author: &Value,
        body: &Value,
        attachments: Vec<NewAttachment>,
        session: [u8; 32],
    ) -> Result<MessageMutation, MessageError> {
        let Storage::Postgres(database) = self.backend else {
            return Err(MessageError::unsupported());
        };
        let request = PlainRequest::parse_with_files(body, true, !attachments.is_empty())?;
        let (author_id, author) = message_author(author)?;
        pg::create(
            database,
            channel,
            author_id,
            author,
            request,
            pg::CreateScope::Attached(attachments, session),
        )
    }

    pub(crate) fn create_direct(
        &self,
        channel: u64,
        author: &Value,
        body: &Value,
        session: [u8; 32],
    ) -> Result<MessageMutation, MessageError> {
        let Storage::Postgres(database) = self.backend else {
            return Err(MessageError::unsupported());
        };
        let request = PlainRequest::parse(body, true)?;
        let (author_id, author) = message_author(author)?;
        pg::create(
            database,
            channel,
            author_id,
            author,
            request,
            pg::CreateScope::Direct(session),
        )
    }

    pub(crate) fn edit(
        &self,
        channel: u64,
        id: u64,
        actor: u64,
        body: &Value,
        project_reactions: bool,
    ) -> Result<MessageMutation, MessageError> {
        let request = PlainRequest::parse(body, false)?;
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return pg::edit(database, channel, id, actor, request, project_reactions),
        };
        let write = database.begin_write().map_err(io::Error::other)?;
        let mut message;
        {
            let mut messages = write.open_table(MESSAGES).map_err(io::Error::other)?;
            message = get_message(&messages, channel, id)?;
            change_message(&mut message, actor, request)?;
            messages
                .insert((channel, id), message.to_string().as_str())
                .map_err(io::Error::other)?;
        }
        write.commit().map_err(io::Error::other)?;
        Ok(edited_message(message))
    }

    pub(crate) fn delete(
        &self,
        channel: u64,
        id: u64,
        actor: u64,
        can_manage: bool,
    ) -> Result<MessageMutation, MessageError> {
        let database = match self.backend {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => {
                return pg::delete(database, channel, id, actor, can_manage);
            }
        };
        let write = database.begin_write().map_err(io::Error::other)?;
        let message;
        {
            let mut messages = write.open_table(MESSAGES).map_err(io::Error::other)?;
            message = get_message(&messages, channel, id)?;
            authorize_message_delete(&message, actor, can_manage)?;
            messages.remove((channel, id)).map_err(io::Error::other)?;
            // Upstream retains the channel's last-message ID when deleting history.
        }
        write.commit().map_err(io::Error::other)?;
        Ok(deleted_message(channel, id, &message))
    }
}

fn new_message(channel: u64, id: u64, author: Value, request: &PlainRequest) -> io::Result<Value> {
    let created_at = timestamp(message_timestamp_ms(id))?;
    Ok(json!({
        "id": id.to_string(), "channel_id": channel.to_string(), "author": author,
        "type": 0, "flags": request.flags.unwrap_or(0), "content": request.content,
        "timestamp": created_at, "edited_timestamp": null,
        "pinned": false, "mention_everyone": false, "tts": false,
        "mentions": [], "mention_roles": [], "embeds": [], "attachments": [], "stickers": []
    }))
}

fn created_message(mut response: Value, nonce: Option<String>) -> MessageMutation {
    if let Some(nonce) = nonce {
        response["nonce"] = Value::String(nonce);
    }
    let mut dispatch = response.clone();
    dispatch["channel_type"] = json!(0);
    MessageMutation {
        response,
        dispatch: Some(dispatch),
    }
}

fn replayed_creation(mut response: Value, nonce: &str) -> MessageMutation {
    response["nonce"] = Value::String(nonce.to_owned());
    MessageMutation {
        response,
        dispatch: None,
    }
}

fn change_message(
    message: &mut Value,
    actor: u64,
    request: PlainRequest,
) -> Result<(), MessageError> {
    let kind = message["type"].as_u64();
    if !matches!(kind, Some(0 | 19)) {
        return Err(MessageError::simple(
            StatusCode::BAD_REQUEST,
            "CANNOT_MODIFY_SYSTEM_WEBHOOK",
            "You can't edit system messages.",
        ));
    }
    if wire_id(&message["author"]["id"]) != Some(actor) {
        return Err(MessageError::simple(
            StatusCode::FORBIDDEN,
            "CANNOT_EDIT_OTHER_USER_MESSAGE",
            "You can't edit another user's message.",
        ));
    }
    if kind != Some(0)
        || [
            "mentions",
            "mention_roles",
            "mention_channels",
            "embeds",
            "attachments",
            "stickers",
        ]
        .iter()
        .any(|name| {
            message[name]
                .as_array()
                .is_some_and(|items| !items.is_empty())
        })
    {
        return Err(MessageError::unsupported());
    }
    if let Some(content) = request.content
        && message["content"] != content
    {
        message["content"] = Value::String(content);
        message["edited_timestamp"] = Value::String(timestamp(clock_ms()?)?);
    }
    if let Some(flags) = request.flags {
        let old_flags = message["flags"].as_u64().unwrap_or_default();
        message["flags"] = json!((old_flags & !SUPPRESS_FLAGS) | flags);
    }
    Ok(())
}

fn edited_message(message: Value) -> MessageMutation {
    MessageMutation {
        dispatch: Some(message.clone()),
        response: message,
    }
}

fn authorize_message_delete(
    message: &Value,
    actor: u64,
    can_manage: bool,
) -> Result<(), MessageError> {
    let deletable = matches!(
        message["type"].as_u64(),
        Some(0 | 6 | 7 | 12 | 18 | 19 | 27..=31)
    );
    if deletable && (can_manage || wire_id(&message["author"]["id"]) == Some(actor)) {
        return Ok(());
    }
    Err(MessageError::simple(
        StatusCode::FORBIDDEN,
        "MISSING_PERMISSIONS",
        "You don't have the permissions required to perform this action.",
    ))
}

fn deleted_message(channel: u64, id: u64, message: &Value) -> MessageMutation {
    MessageMutation {
        response: Value::Null,
        dispatch: Some(json!({
            "channel_id": channel.to_string(), "id": id.to_string(),
            "content": message["content"], "author_id": message["author"]["id"]
        })),
    }
}

fn prune_nonces(
    nonces: &mut Table<'_, NonceKey<'static>, NonceRow>,
    expiration: &mut Table<'_, NonceExpiryKey<'static>, ()>,
    now: u64,
) -> io::Result<()> {
    let mut expired = Vec::new();
    for row in expiration
        .range(..=(now, u64::MAX, ""))
        .map_err(io::Error::other)?
        .take(64)
    {
        let (key, _) = row.map_err(io::Error::other)?;
        let (expires, owner, nonce) = key.value();
        expired.push((expires, owner, nonce.to_owned()));
    }
    for (expires, owner, nonce) in expired {
        nonces
            .remove((owner, nonce.as_str()))
            .map_err(io::Error::other)?;
        expiration
            .remove((expires, owner, nonce.as_str()))
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn decode_message(body: &str) -> Result<Value, MessageError> {
    serde_json::from_str(body)
        .map_err(io::Error::other)
        .map_err(MessageError::from)
}

fn get_message(
    table: &impl ReadableTable<MessageKey, &'static str>,
    channel: u64,
    id: u64,
) -> Result<Value, MessageError> {
    let body = table
        .get((channel, id))
        .map_err(io::Error::other)?
        .ok_or_else(MessageError::unknown)?;
    decode_message(body.value())
}

#[derive(Clone, Copy)]
struct HistoryWindow {
    lower: u64,
    upper: u64,
    limit: usize,
    newest_first: bool,
}

fn history_window(
    after: Option<u64>,
    before: Option<u64>,
    limit: usize,
    minimum: u64,
) -> Option<HistoryWindow> {
    let lower = match after {
        Some(id) => minimum.max(id.checked_add(1)?),
        None => minimum,
    };
    let upper = match before {
        Some(id) => MAX_MESSAGE_ID.min(id.checked_sub(1)?),
        None => MAX_MESSAGE_ID,
    };
    (limit > 0 && lower <= upper).then_some(HistoryWindow {
        lower,
        upper,
        limit,
        newest_first: after.is_none() || before.is_some(),
    })
}

fn read_page(
    page: MessagePage,
    minimum: u64,
    mut read_window: impl FnMut(HistoryWindow) -> Result<Vec<Value>, MessageError>,
) -> Result<Vec<Value>, MessageError> {
    let windows = if let Some(around) = page.around {
        let newer_limit = page.limit / 2;
        let older_limit = page.limit - 1 - newer_limit;
        [
            history_window(Some(around), None, newer_limit, minimum),
            (around >= minimum).then_some(HistoryWindow {
                lower: around,
                upper: around,
                limit: 1,
                newest_first: true,
            }),
            history_window(None, Some(around), older_limit, minimum),
        ]
    } else {
        [
            history_window(page.after, page.before, page.limit, minimum),
            None,
            None,
        ]
    };
    let mut found = Vec::new();
    for window in windows.into_iter().flatten() {
        let mut rows = read_window(window)?;
        if !window.newest_first {
            // Upstream takes the earliest page after the cursor, then returns it newest first.
            rows.reverse();
        }
        found.extend(rows);
    }
    Ok(found)
}

fn collect_messages(
    messages: &ReadOnlyTable<MessageKey, &'static str>,
    channel: u64,
    window: HistoryWindow,
) -> Result<Vec<Value>, MessageError> {
    let range = messages
        .range((channel, window.lower)..=(channel, window.upper))
        .map_err(io::Error::other)?;
    let decode = |row: Result<
        (AccessGuard<'_, MessageKey>, AccessGuard<'_, &'static str>),
        StorageError,
    >| {
        let (_, body) = row.map_err(io::Error::other)?;
        decode_message(body.value())
    };
    if window.newest_first {
        range.rev().take(window.limit).map(decode).collect()
    } else {
        range.take(window.limit).map(decode).collect()
    }
}

fn message_author(author: &Value) -> io::Result<(u64, Value)> {
    let id = wire_id(&author["id"])
        .ok_or_else(|| crate::invalid_data("message author needs a public user ID"))?;
    if !author["username"].is_string() || !author["discriminator"].is_string() {
        return Err(crate::invalid_data(
            "message author needs a username and discriminator",
        ));
    }
    let restricted = author["profile_restricted"] == true;
    let mut public = json!({
        "id": author["id"], "username": author["username"], "discriminator": author["discriminator"],
        "global_name": if restricted { &Value::Null } else { &author["global_name"] },
        "avatar": if restricted { &Value::Null } else { &author["avatar"] },
        "avatar_color": author["avatar_color"],
        "flags": author["flags"].as_u64().unwrap_or_default(),
    });
    if let Some(flags) = author["mention_flags"].as_u64().filter(|value| *value != 0) {
        public["mention_flags"] = json!(flags);
    }
    Ok((id, public))
}

struct PlainRequest {
    content: Option<String>,
    flags: Option<u64>,
    nonce: Option<String>,
}

impl PlainRequest {
    fn parse(body: &Value, create: bool) -> Result<Self, MessageError> {
        Self::parse_with_files(body, create, false)
    }

    fn parse_with_files(
        body: &Value,
        create: bool,
        has_attachments: bool,
    ) -> Result<Self, MessageError> {
        let data = body.as_object().ok_or_else(|| {
            MessageError::field("body", "INVALID_INPUT_TYPE", "Expected an object.")
        })?;
        let mut content = match data.get("content") {
            Some(Value::String(text)) => {
                let normalized = text.replace(['\u{c}', '\u{202e}'], "");
                Some(schema_trim(&normalized).to_owned())
            }
            Some(Value::Null) if !create => Some(String::new()),
            None | Some(Value::Null) => None,
            _ => {
                return Err(MessageError::field(
                    "content",
                    "INVALID_INPUT_TYPE",
                    "Expected a string.",
                ));
            }
        };
        let raw_flags = data
            .get("flags")
            .map(|value| {
                value
                    .as_u64()
                    .filter(|value| *value <= i32::MAX as u64)
                    .ok_or_else(|| {
                        MessageError::field(
                            "flags",
                            "INVALID_INPUT_TYPE",
                            "Expected a nonnegative integer.",
                        )
                    })
            })
            .transpose()?;
        let nonce = if create {
            data.get("nonce").map(parse_nonce).transpose()?
        } else {
            None
        };
        if data.get("tts").is_some_and(|value| value != false)
            || ["embeds", "attachments", "sticker_ids", "message_snapshots"]
                .iter()
                .any(|name| {
                    data.get(*name).is_some_and(|value| {
                        !(value.is_null() || value.as_array().is_some_and(Vec::is_empty))
                    })
                })
            || ["message_reference", "favorite_meme_id"]
                .iter()
                .any(|name| data.get(*name).is_some_and(|value| !value.is_null()))
            || raw_flags.is_some_and(|flags| flags & VOICE_MESSAGE != 0)
        {
            return Err(MessageError::unsupported());
        }
        let has_content = content.as_deref().is_some_and(has_visible_content);
        if !has_content && !has_attachments && (create || raw_flags.is_none()) {
            return Err(MessageError::empty());
        }
        if has_attachments && content.is_none() {
            content = Some(String::new());
        }
        if let Some(text) = &mut content {
            if text.encode_utf16().count() > MAX_CONTENT_UTF16 {
                return Err(MessageError::field(
                    "content",
                    "CONTENT_EXCEEDS_MAX_LENGTH",
                    "Text must not exceed 2,000 characters.",
                ));
            }
            if [
                "<@",
                "<#",
                "<:",
                "<a:",
                "@everyone",
                "@here",
                "http://",
                "https://",
            ]
            .iter()
            .any(|markup| text.contains(markup))
            {
                return Err(MessageError::unsupported());
            }
            if !has_content {
                text.clear();
            }
        }
        Ok(Self {
            content,
            flags: raw_flags.map(|flags| flags & SUPPRESS_FLAGS),
            nonce,
        })
    }
}

fn parse_nonce(value: &Value) -> Result<String, MessageError> {
    let nonce = match value {
        Value::String(text) => {
            let normalized = text.replace(['\u{c}', '\u{202e}'], "");
            schema_trim(&normalized).to_owned()
        }
        value => value
            .as_u64()
            .map(|value| value.to_string())
            .ok_or_else(|| {
                MessageError::field(
                    "nonce",
                    "INVALID_INPUT_TYPE",
                    "Expected a string or nonnegative integer.",
                )
            })?,
    };
    if !(1..=32).contains(&nonce.encode_utf16().count()) {
        return Err(MessageError::field(
            "nonce",
            "STRING_LENGTH_INVALID",
            "Must be between 1 and 32 characters.",
        ));
    }
    Ok(nonce)
}

// Same invisible-content set as the pinned message schema in MessageValidators.ts.
fn has_visible_content(value: &str) -> bool {
    value.chars().any(|c| {
        !(c != '\u{85}' && c.is_whitespace())
            && !matches!(c as u32,
                0x0000 | 0x00ad | 0x034f | 0x061c | 0x115f | 0x1160 | 0x17b4 | 0x17b5
                | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2069 | 0x2800
                | 0x3164 | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xe0100..=0xe01ef)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct DisposableDatabase(PathBuf);

    impl DisposableDatabase {
        fn new() -> Self {
            let mut random = [0; 8];
            getrandom::fill(&mut random).unwrap();
            Self(std::env::temp_dir().join(format!(
                "fluxer-guild-messages-{:016x}.redb",
                u64::from_ne_bytes(random)
            )))
        }

        fn open(&self) -> Database {
            Database::create(&self.0).unwrap()
        }
    }

    impl Drop for DisposableDatabase {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn author() -> Value {
        json!({"id":"51","username":"writer","discriminator":"0000","flags":0})
    }

    fn imported(channel: u64, id: u64, content: &str) -> Value {
        json!({
            "id": id.to_string(), "channel_id": channel.to_string(), "author": author(),
            "content": content, "timestamp": timestamp(message_timestamp_ms(id)).unwrap(),
            "type": 0, "flags": 0, "edited_timestamp": null
        })
    }

    fn ids(rows: Vec<Value>) -> Vec<u64> {
        rows.iter()
            .map(|message| wire_id(&message["id"]).unwrap())
            .collect()
    }

    fn page(query: &str) -> MessagePage {
        MessagePage::parse(Some(query)).unwrap()
    }

    #[test]
    fn respects_pinned_history_windows_and_cutoff() {
        let file = DisposableDatabase::new();
        let database = file.open();
        let store = MessageStore::new(&database);
        let rows: Vec<_> = (11..=15)
            .map(|id| imported(100, id << SNOWFLAKE_TIME_SHIFT, "seed"))
            .collect();
        store.initialize(&rows).unwrap();

        let after = format!("after={}&limit=2", 11 << SNOWFLAKE_TIME_SHIFT);
        let middle = format!(
            "after={}&before={}&limit=2",
            11 << SNOWFLAKE_TIME_SHIFT,
            15 << SNOWFLAKE_TIME_SHIFT,
        );
        let around = format!("around={}&limit=4", 13 << SNOWFLAKE_TIME_SHIFT);
        let as_ids = |times: &[u64]| {
            times
                .iter()
                .map(|relative| relative << SNOWFLAKE_TIME_SHIFT)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(store.list(100, page(&after)).unwrap()),
            as_ids(&[13, 12])
        );
        assert_eq!(
            ids(store.list(100, page(&middle)).unwrap()),
            as_ids(&[14, 13])
        );
        assert_eq!(
            ids(store.list(100, page(&around)).unwrap()),
            as_ids(&[15, 14, 13, 12])
        );
        let cutoff = i64::try_from(FLUXER_EPOCH_MS + 13).unwrap();
        assert_eq!(
            ids(store.list_since(100, page(&after), Some(cutoff)).unwrap()),
            as_ids(&[14, 13])
        );

        let invalid = MessagePage::parse(Some("limit=0&before=0005")).unwrap_err();
        assert_eq!(invalid.http_status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            invalid.body()["errors"][0]["code"],
            "VALUE_MUST_BE_INTEGER_IN_RANGE"
        );
        assert_eq!(
            invalid.body()["errors"][1]["code"],
            "INVALID_SNOWFLAKE_FORMAT"
        );
    }

    #[test]
    fn retry_reopen_edit_and_delete_keep_durable_channel_state() {
        let file = DisposableDatabase::new();
        let seed = [imported(100, 150, "initial")];
        let request = json!({"content":"   plain message   ","nonce":65});
        let id = {
            let database = file.open();
            let store = MessageStore::new(&database);
            store.initialize(&seed).unwrap();
            let created = store.create(200, 100, &author(), &request).unwrap();
            assert_eq!(created.response["content"], "plain message");
            assert_eq!(created.response["nonce"], "65");
            assert_eq!(created.dispatch.unwrap()["channel_type"], 0);
            let id = wire_id(&created.response["id"]).unwrap();
            assert_eq!(store.last_message(100).unwrap(), Some(id));
            assert!(store.get(100, id).unwrap().get("nonce").is_none());
            id
        };
        let database = file.open();
        let store = MessageStore::new(&database);
        store.initialize(&seed).unwrap();
        let retry = store.create(200, 100, &author(), &request).unwrap();
        assert_eq!(wire_id(&retry.response["id"]), Some(id));
        assert!(retry.dispatch.is_none());
        assert_eq!(
            store
                .create(200, 101, &author(), &request)
                .unwrap_err()
                .http_status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            store
                .edit(100, id, 52, &json!({"content":"wrong actor"}), false)
                .unwrap_err()
                .body()["code"],
            "CANNOT_EDIT_OTHER_USER_MESSAGE",
        );
        let edited = store
            .edit(100, id, 51, &json!({"content":"updated"}), false)
            .unwrap();
        assert_eq!(edited.response["content"], "updated");
        assert!(edited.response["edited_timestamp"].is_string());
        let denied = store.delete(100, id, 52, false).unwrap_err();
        assert_eq!(denied.http_status(), StatusCode::FORBIDDEN);
        let removed = store.delete(100, id, 51, false).unwrap();
        assert_eq!(removed.dispatch.unwrap()["content"], "updated");
        store.delete(100, 150, 51, false).unwrap();
        store.initialize(&seed).unwrap();
        assert_eq!(
            store.get(100, 150).unwrap_err().body()["code"],
            "UNKNOWN_MESSAGE"
        );
        assert_eq!(store.last_message(100).unwrap(), Some(id));
    }
}
