// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    auth_sessions::token_hash,
    direct_messages::{self, Command, DirectChannel, DirectError, Relationship, RelationshipEvent},
    guild_messages::{MessageError, MessagePage, MessageStore},
    local_auth::{
        Account, LocalAuth, empty_response, error_json, form_error, preflight, request_token,
        unauthorized, unavailable, with_api_headers,
    },
    pg_storage::{PgStorage, Storage},
    synced_preferences::{
        self, SnapshotError,
        storage::{self as preferences_storage, Preferences, StorageError},
    },
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::Response,
    routing::{get, post},
};
use chrono::{DateTime, SecondsFormat};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) struct DmRuntime {
    pub(crate) writes: Mutex<()>,
    disabled: AtomicU8,
    requests: Mutex<HashMap<u64, VecDeque<Instant>>>,
    settings_requests: Mutex<HashMap<u64, VecDeque<Instant>>>,
}

impl DmRuntime {
    const DIRECT_DISABLED: u8 = 1;
    const FRIENDS_DISABLED: u8 = 2;

    pub(crate) fn new(discovery: &Value) -> Self {
        let policy = &discovery["community"];
        let direct_disabled = policy["direct_messages_disabled"]
            .as_bool()
            .unwrap_or(false);
        let friends_disabled = policy["friends_disabled"]
            .as_bool()
            .unwrap_or(direct_disabled);
        Self {
            writes: Mutex::new(()),
            disabled: AtomicU8::new(Self::policy(direct_disabled, friends_disabled)),
            requests: Mutex::new(HashMap::new()),
            settings_requests: Mutex::new(HashMap::new()),
        }
    }

    fn policy(direct_disabled: bool, friends_disabled: bool) -> u8 {
        (u8::from(direct_disabled) * Self::DIRECT_DISABLED)
            | (u8::from(friends_disabled) * Self::FRIENDS_DISABLED)
    }

    pub(crate) fn set_policy(&self, direct_disabled: bool, friends_disabled: bool) {
        self.disabled.store(
            Self::policy(direct_disabled, friends_disabled),
            Ordering::Release,
        );
    }

    fn direct_enabled(&self) -> bool {
        self.disabled.load(Ordering::Acquire) & Self::DIRECT_DISABLED == 0
    }

    fn limit_requests(&self, account: u64) -> Result<(), DmError> {
        Self::admit(&self.requests, account, 10, Duration::from_secs(60))
    }

    fn admit(
        requests: &Mutex<HashMap<u64, VecDeque<Instant>>>,
        account: u64,
        maximum: usize,
        window: Duration,
    ) -> Result<(), DmError> {
        let mut requests = requests.lock().map_err(|_| DirectError::Database)?;
        let attempts = requests.entry(account).or_default();
        let now = Instant::now();
        while attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= window)
        {
            attempts.pop_front();
        }
        if attempts.len() >= maximum {
            let elapsed = now.duration_since(attempts[0]);
            return Err(DmError::RateLimited((window - elapsed).as_secs() + 1));
        }
        attempts.push_back(now);
        Ok(())
    }
}

pub(crate) fn router(auth: Arc<LocalAuth>) -> Router {
    let mut router = Router::new();
    for prefix in ["", "/v1"] {
        router = router
            .route(
                &format!("{prefix}/users/@me/channels"),
                get(request).post(request).options(preflight),
            )
            .route(
                &format!("{prefix}/users/@me/relationships"),
                get(request).post(request).options(preflight),
            )
            .route(
                &format!("{prefix}/users/@me/relationships/{{peer}}"),
                post(request)
                    .put(request)
                    .delete(request)
                    .options(preflight),
            );
    }
    router
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(auth)
}

pub(crate) fn database(auth: &LocalAuth) -> Result<&PgStorage, DirectError> {
    match auth.sessions.backend() {
        Storage::Postgres(db) => Ok(db),
        Storage::Redb(_) => Err(DirectError::Database),
    }
}

pub(crate) fn channel_value(
    auth: &LocalAuth,
    channel: DirectChannel,
    viewer: u64,
) -> io::Result<Value> {
    let peer = channel
        .peer(viewer)
        .and_then(|peer| auth.public_profile(peer))
        .ok_or_else(|| io::Error::other("Direct channel recipient is unavailable."))?;
    let mut wire = channel_fields(channel);
    wire["recipients"] = json!([peer]);
    Ok(wire)
}

fn group_value(
    auth: &LocalAuth,
    group: &crate::group_dms::Group,
    viewer: u64,
) -> io::Result<Value> {
    if !group.members.contains(&viewer) {
        return Err(io::Error::other("Group unavailable"));
    }
    let recipients = group
        .members
        .iter()
        .filter(|&&id| id != viewer)
        .map(|&id| {
            auth.public_profile(id)
                .ok_or_else(|| io::Error::other("Group recipient unavailable"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(
        json!({
            "id": group.id.to_string(), "type": 3, "owner_id": group.members[0].to_string(),
            "recipients": recipients, "last_message_id": group.last.map(|id|id.to_string()),
            "last_pin_timestamp": null, "icon": null, "name": null, "nsfw": false
        }),
    )
}

pub(crate) fn group_directory(auth: &LocalAuth, viewer: u64) -> io::Result<Vec<Value>> {
    database(auth)
        .and_then(|db| crate::group_dms::list(db, viewer, None))
        .map_err(|_| io::Error::other("Group directory unavailable"))?
        .iter()
        .map(|g| group_value(auth, g, viewer))
        .collect()
}

fn publish_group_message(auth: &LocalAuth, group: &crate::group_dms::Group, mut event: Value) {
    if let Some(gateway) = &auth.gateway_sessions {
        event["channel_type"] = json!(3);
        gateway.publish_direct_message(group.id, &group.members, "MESSAGE_CREATE", &event);
    }
}

fn create_group(
    auth: &LocalAuth,
    account: &Account,
    recipients: &Value,
    digest: [u8; 32],
) -> Result<Response, DmError> {
    let invalid = || {
        DmError::Form(
            "recipients",
            "INVALID_RECIPIENTS",
            "Choose distinct friends for this group.",
        )
    };
    let peers = recipients
        .as_array()
        .filter(|a| (2..50).contains(&a.len()))
        .ok_or_else(invalid)?;
    let mut members = vec![account.id];
    for id in peers {
        members.push(positive_id(id.as_str().ok_or_else(invalid)?, "recipients")?);
    }
    if !crate::group_dms::valid_members(&members) {
        return Err(invalid());
    }
    let profile: Value =
        serde_json::from_slice(&account.private_profile()).map_err(|_| DirectError::Database)?;
    if profile["account_limited"] != false
        || profile["account_tier"] != "verified"
        || profile["bot"] == true
    {
        return Err(DirectError::CannotSend.into());
    }
    let mut profiles = vec![account.public_profile()];
    for &id in &members[1..] {
        let peer = auth.account_by_id(id).ok_or(DirectError::CannotSend)?;
        // This runtime only provisions friends-only recipients. Fail closed for imported policies.
        if settings_value(&peer, None)?["group_dm_add_permission_flags"] != 8 {
            return Err(DirectError::CannotSend.into());
        }
        profiles.push(peer.public_profile());
    }
    let (group, events) = crate::group_dms::create(database(auth)?, members, profiles, digest)?;
    if let Some(gateway) = &auth.gateway_sessions {
        for &user in &group.members {
            gateway.publish_private_user(
                user,
                Some(group.id),
                "CHANNEL_CREATE",
                &group_value(auth, &group, user)?,
            );
        }
        for event in events {
            publish_group_message(auth, &group, event)
        }
    }
    Ok(error_json(
        StatusCode::OK,
        group_value(auth, &group, account.id)?,
    ))
}

fn channel_fields(channel: DirectChannel) -> Value {
    json!({
        "id": channel.id.to_string(),
        "type": 1,
        "last_message_id": channel.last_message.map(|id| id.to_string()),
        "last_pin_timestamp": null,
    })
}

pub(crate) fn relationship_value(auth: &LocalAuth, row: Relationship) -> io::Result<Value> {
    let peer = auth
        .public_profile(row.peer)
        .ok_or_else(|| io::Error::other("Relationship recipient is unavailable."))?;
    let since = DateTime::from_timestamp_millis(row.since_ms)
        .ok_or_else(|| io::Error::other("Relationship timestamp is invalid."))?;
    Ok(json!({
        "id": row.peer.to_string(),
        "type": row.kind as i16,
        "user": peer,
        "since": since.to_rfc3339_opts(SecondsFormat::Millis, true),
        "nickname": null,
        "share_voice_activity": true,
        "friend_shares_voice_activity": true,
    }))
}

pub(crate) fn settings_value(
    account: &Account,
    preferences: Option<&Preferences>,
) -> io::Result<Value> {
    let mut settings = account
        .gateway_ready
        .as_ref()
        .and_then(|ready| ready.get("user_settings"))
        .filter(|settings| settings.is_object())
        .cloned()
        .ok_or_else(|| io::Error::other("Account settings are unavailable."))?;
    if let Some(preferences) = preferences {
        synced_preferences::project(&mut settings, preferences);
    } else {
        settings["friend_source_flags"] = json!(direct_messages::DEFAULT_FRIEND_FLAGS);
    }
    Ok(settings)
}

struct SettingsPatch {
    friend_flags: Option<u8>,
    time_format: Option<u8>,
    snapshot: Option<Result<Vec<u8>, SnapshotError>>,
    base_hash: Option<[u8; 32]>,
}

impl SettingsPatch {
    fn parse(body: &[u8]) -> Result<Self, DmError> {
        let form = object_body(body, false)?;
        let fields = form.as_object().expect("parsed settings object");
        if fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "friend_source_flags" | "time_format" | "synced_preferences" | "synced_preferences_base_hash"
            )
        }) {
            return Err(unsupported(
                "This settings update supports friend request privacy, time format and synced preferences.",
            ));
        }
        let friend_flags = fields
            .get("friend_source_flags")
            .map(|value| {
                value
                    .as_u64()
                    .filter(|flags| *flags <= 7)
                    .map(|flags| flags as u8)
                    .ok_or(DmError::Form(
                        "friend_source_flags",
                        "INVALID_INPUT_TYPE",
                        "Expected friend request flags from 0 to 7.",
                    ))
            })
            .transpose()?;
        let time_format = fields
            .get("time_format")
            .map(|value| match value.as_f64() {
                Some(0.0) => Ok(0),
                Some(1.0) => Ok(1),
                Some(2.0) => Ok(2),
                _ => Err(DmError::Form(
                    "time_format",
                    "INVALID_INPUT_TYPE",
                    "Expected one of [0, 1, 2].",
                )),
            })
            .transpose()?;
        let base_hash = fields
            .get("synced_preferences_base_hash")
            .map(|value| {
                value
                    .as_str()
                    .and_then(synced_preferences::parse_base_hash)
                    .ok_or(DmError::Form(
                        "synced_preferences_base_hash",
                        "INVALID_FORMAT",
                        "Expected a lowercase SHA-256 digest.",
                    ))
            })
            .transpose()?;
        let snapshot = match fields.get("synced_preferences") {
            None => None,
            Some(Value::Null) => Some(Ok(Vec::new())),
            Some(Value::String(encoded)) => {
                synced_preferences::validate_encoding(encoded).map_err(snapshot_error)?;
                Some(synced_preferences::canonical_snapshot(encoded))
            }
            Some(_) => {
                return Err(DmError::Form(
                    "synced_preferences",
                    "INVALID_INPUT_TYPE",
                    "Expected a string.",
                ));
            }
        };
        Ok(Self {
            friend_flags,
            time_format,
            snapshot,
            base_hash,
        })
    }
}

fn snapshot_error(error: SnapshotError) -> DmError {
    let (code, message) = match error {
        SnapshotError::EncodedLength => (
            "CONTENT_EXCEEDS_MAX_LENGTH",
            "Content exceeds the maximum length of 699052 characters.",
        ),
        SnapshotError::TooLarge => ("TOO_LARGE", "synced_preferences exceeds 524288 bytes"),
        SnapshotError::InvalidFormat => ("INVALID_FORMAT", "Invalid synced preferences encoding."),
    };
    DmError::Form("synced_preferences", code, message)
}

fn preferences_error(error: StorageError) -> DmError {
    match error {
        StorageError::Unauthorized => DirectError::Unauthorized.into(),
        StorageError::Conflict => DmError::Core(
            StatusCode::CONFLICT,
            "SYNCED_PREFERENCES_CONFLICT",
            "Your preferences changed on another device. Try again.",
        ),
        StorageError::Snapshot(error) => snapshot_error(error),
        StorageError::Database => DirectError::Database.into(),
    }
}

#[derive(Debug)]
enum DmError {
    Core(StatusCode, &'static str, &'static str),
    Form(&'static str, &'static str, &'static str),
    Direct(DirectError),
    Message(MessageError),
    RateLimited(u64),
}

impl From<DirectError> for DmError {
    fn from(error: DirectError) -> Self {
        Self::Direct(error)
    }
}

impl From<io::Error> for DmError {
    fn from(_: io::Error) -> Self {
        Self::Direct(DirectError::Database)
    }
}

impl From<MessageError> for DmError {
    fn from(error: MessageError) -> Self {
        Self::Message(error)
    }
}

impl DmError {
    fn response(self) -> Response {
        use DirectError as D;
        use StatusCode as S;
        let (status, code, message) = match self {
            Self::Core(status, code, message) => (status, code, message),
            Self::Form(path, code, message) => {
                return form_error(json!([{"path": path, "code": code, "message": message}]));
            }
            Self::Message(error) => return error_json(error.http_status(), error.body()),
            Self::Direct(D::Unauthorized) => return unauthorized(),
            Self::Direct(D::Database) => return unavailable(),
            Self::Direct(D::UnknownUser) => (S::NOT_FOUND, "UNKNOWN_USER", "User wasn't found."),
            Self::Direct(D::FriendRequestBlocked) => (
                S::BAD_REQUEST,
                "FRIEND_REQUEST_BLOCKED",
                "User does not accept friend requests at this time.",
            ),
            Self::Direct(D::RequestToBlocked) => (
                S::BAD_REQUEST,
                "CANNOT_SEND_FRIEND_REQUEST_TO_BLOCKED_USER",
                "You can't send a friend request to a blocked user.",
            ),
            Self::Direct(D::AlreadyFriends) => (
                S::BAD_REQUEST,
                "ALREADY_FRIENDS",
                "You're already friends with this user.",
            ),
            Self::Direct(D::CannotSend) => (
                S::BAD_REQUEST,
                "CANNOT_SEND_MESSAGES_TO_USER",
                "You can't send messages to this user.",
            ),
            Self::Direct(D::RelationshipLimit) => (
                S::BAD_REQUEST,
                "MAX_RELATIONSHIPS",
                "Too many relationships.",
            ),
            Self::Direct(D::ChannelLimit) => (
                S::BAD_REQUEST,
                "MAX_PRIVATE_CHANNELS",
                "Too many private channels are open.",
            ),
            Self::RateLimited(retry) => {
                let mut response = error_json(
                    S::TOO_MANY_REQUESTS,
                    json!({
                        "code":"RATE_LIMITED", "message":"You're being rate limited.", "retry_after":retry, "global":false
                    }),
                );
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(retry));
                return response;
            }
        };
        error_json(status, json!({"code": code, "message": message}))
    }
}

fn unsupported(message: &'static str) -> DmError {
    DmError::Core(StatusCode::NOT_IMPLEMENTED, "NOT_IMPLEMENTED", message)
}

fn unknown_channel() -> DmError {
    DmError::Core(
        StatusCode::NOT_FOUND,
        "UNKNOWN_CHANNEL",
        "Channel wasn't found.",
    )
}

fn direct_disabled() -> DmError {
    DmError::Core(
        StatusCode::BAD_REQUEST,
        "DIRECT_MESSAGES_DISABLED",
        "Direct messages are disabled on this instance.",
    )
}

fn require_chat_profile(auth: &LocalAuth, account: &Account) -> Result<(), DmError> {
    if auth
        .guilds
        .as_ref()
        .is_some_and(|guilds| !guilds.has_guild_access(account))
    {
        return Err(DmError::Core(
            StatusCode::FORBIDDEN,
            "DATE_OF_BIRTH_REQUIRED",
            "Enter your date of birth to continue.",
        ));
    }
    Ok(())
}

fn positive_id(value: &str, field: &'static str) -> Result<u64, DmError> {
    value
        .parse::<u64>()
        .ok()
        .filter(|id| *id > 0 && *id <= i64::MAX as u64 && id.to_string() == value)
        .ok_or(DmError::Form(
            field,
            "INVALID_SNOWFLAKE",
            "Invalid snowflake.",
        ))
}

fn object_body(body: &[u8], allow_empty: bool) -> Result<Value, DmError> {
    if allow_empty && body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(Value::is_object)
        .ok_or(DmError::Form(
            "body",
            "INVALID_INPUT_TYPE",
            "Expected an object.",
        ))
}

pub(crate) async fn request(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let Some(digest) = request_token(&headers).map(token_hash) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let state = Arc::clone(&auth);
    let response = tokio::task::spawn_blocking(move || {
        let account = match state.gateway_account(&digest) {
            Ok(Some(account)) => account,
            Ok(None) => return unauthorized(),
            Err(_) => return unavailable(),
        };
        handle(&state, &account, &uri, &method, &body, digest).unwrap_or_else(DmError::response)
    })
    .await
    .unwrap_or_else(|_| unavailable());
    with_api_headers(&auth, &headers, response)
}

fn handle(
    auth: &LocalAuth,
    account: &Account,
    uri: &Uri,
    method: &Method,
    body: &[u8],
    digest: [u8; 32],
) -> Result<Response, DmError> {
    let runtime = auth.dms.as_ref().ok_or(DirectError::Database)?;
    let database = database(auth)?;
    let path = uri.path().strip_prefix("/v1/").unwrap_or(&uri.path()[1..]);
    let parts: Vec<_> = path.split('/').collect();
    let result = match (method, parts.as_slice()) {
        (&Method::GET, ["users", "@me", "channels"]) => {
            let mut channels = direct_messages::channels(database, account.id)?
                .into_iter()
                .map(|row| channel_value(auth, row, account.id))
                .collect::<io::Result<Vec<_>>>()?;
            channels.extend(group_directory(auth, account.id)?);
            json!(channels)
        }
        (&Method::GET, ["users", "@me", "relationships"]) => {
            let relationships = direct_messages::relationships(database, account.id)?
                .into_iter()
                .map(|row| relationship_value(auth, row))
                .collect::<io::Result<Vec<_>>>()?;
            json!(relationships)
        }
        (&Method::PATCH, ["users", "@me", "settings"]) => {
            DmRuntime::admit(
                &runtime.settings_requests,
                account.id,
                20,
                Duration::from_secs(10),
            )?;
            let patch = SettingsPatch::parse(body)?;
            let mut wire = settings_value(account, None)?;
            let _writes = runtime.writes.lock().map_err(|_| DirectError::Database)?;
            let preferences = preferences_storage::update(
                database,
                account.id,
                digest,
                patch.friend_flags,
                patch.snapshot,
                patch.base_hash,
                patch.time_format,
            )
            .map_err(preferences_error)?;
            synced_preferences::project(&mut wire, &preferences);
            if let Some(gateway) = &auth.gateway_sessions {
                gateway.publish_private_user(account.id, None, "USER_SETTINGS_UPDATE", &wire);
            }
            wire
        }
        (&Method::POST, ["users", "@me", "channels"]) => {
            let _writes = runtime.writes.lock().map_err(|_| DirectError::Database)?;
            if !runtime.direct_enabled() {
                return Err(direct_disabled());
            }
            require_chat_profile(auth, account)?;
            let form = object_body(body, false)?;
            if let Some(recipients) = form.get("recipients") {
                return create_group(auth, account, recipients, digest);
            }
            let raw_id = form["recipient_id"].as_str().ok_or(DmError::Form(
                "recipient_id",
                "INVALID_SNOWFLAKE",
                "Invalid snowflake.",
            ))?;
            let peer = positive_id(raw_id, "recipient_id")?;
            if peer == account.id {
                return Err(DmError::Form(
                    "recipient_id",
                    "CANNOT_DM_YOURSELF",
                    "You can't DM yourself.",
                ));
            }
            if auth.public_profile(peer).is_none() {
                return Err(DirectError::UnknownUser.into());
            }
            let row = direct_messages::open(database, account.id, peer, digest)?;
            let wire = channel_value(auth, row, account.id)?;
            if let Some(gateway) = &auth.gateway_sessions {
                gateway.publish_private_user(account.id, Some(row.id), "CHANNEL_CREATE", &wire);
            }
            wire
        }
        (&Method::POST, ["users", "@me", "relationships"]) => {
            runtime.limit_requests(account.id)?;
            let peer = find_by_tag(auth, &object_body(body, false)?)?;
            return relationship_change(
                auth,
                account,
                peer,
                digest,
                Command::Request { by_username: true },
            );
        }
        (method, ["users", "@me", "relationships", peer]) => {
            let peer = positive_id(peer, "user_id")?;
            let command = match *method {
                Method::POST => {
                    runtime.limit_requests(account.id)?;
                    let form = object_body(body, true)?;
                    if form["staff_force_accept"] == true {
                        return Err(unsupported("Forced friendship is unavailable."));
                    }
                    Command::Request { by_username: false }
                }
                Method::PUT => match object_body(body, true)?.get("type") {
                    None => Command::Accept,
                    Some(kind) if kind == 2 => Command::Block,
                    Some(kind) if kind == 1 => Command::Accept,
                    Some(_) => {
                        return Err(DmError::Form(
                            "type",
                            "INVALID_INPUT_TYPE",
                            "Expected a supported relationship type.",
                        ));
                    }
                },
                Method::DELETE => Command::Remove,
                _ => return Err(unsupported("This relationship operation is unavailable.")),
            };
            return relationship_change(auth, account, peer, digest, command);
        }
        _ => return Err(unsupported("This direct message operation is unavailable.")),
    };
    Ok(error_json(StatusCode::OK, result))
}

fn find_by_tag(auth: &LocalAuth, form: &Value) -> Result<u64, DmError> {
    let username = form["username"]
        .as_str()
        .filter(|s| {
            (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
        .ok_or(DmError::Form(
            "username",
            "INVALID_INPUT_TYPE",
            "Expected a username.",
        ))?;
    let mut supported_tag = true;
    if let Some(value) = form.get("discriminator") {
        let discriminator = value
            .as_str()
            .filter(|s| s.len() == 4 && s.bytes().all(|c| c.is_ascii_digit()))
            .ok_or(DmError::Form(
                "discriminator",
                "INVALID_DISCRIMINATOR",
                "Invalid discriminator.",
            ))?;
        supported_tag = discriminator == "0000";
    }
    auth.account_id_by_username(username)
        .filter(|_| supported_tag)
        .ok_or(DmError::Core(
            StatusCode::BAD_REQUEST,
            "NO_USERS_WITH_FLUXERTAG_EXIST",
            "There are too many users with this username.",
        ))
}

fn notify_relationship(
    auth: &LocalAuth,
    user: u64,
    notice: Option<RelationshipEvent>,
) -> io::Result<()> {
    let (Some(gateway), Some(notice)) = (&auth.gateway_sessions, notice) else {
        return Ok(());
    };
    let (event, wire) = match notice {
        RelationshipEvent::Add(row) => ("RELATIONSHIP_ADD", relationship_value(auth, row)?),
        RelationshipEvent::Update(row) => ("RELATIONSHIP_UPDATE", relationship_value(auth, row)?),
        RelationshipEvent::Remove(id) => ("RELATIONSHIP_REMOVE", json!({"id": id.to_string()})),
    };
    gateway.publish_private_user(user, None, event, &wire);
    Ok(())
}

fn relationship_change(
    auth: &LocalAuth,
    account: &Account,
    peer: u64,
    digest: [u8; 32],
    command: Command,
) -> Result<Response, DmError> {
    let runtime = auth.dms.as_ref().ok_or(DirectError::Database)?;
    let requesting = matches!(command, Command::Request { .. });
    let _writes = runtime.writes.lock().map_err(|_| DirectError::Database)?;
    let disabled = runtime.disabled.load(Ordering::Acquire);
    if disabled & DmRuntime::FRIENDS_DISABLED != 0
        && (requesting || matches!(command, Command::Accept))
    {
        return Err(DmError::Core(
            StatusCode::BAD_REQUEST,
            "FRIENDS_DISABLED",
            "Friend requests are disabled on this instance.",
        ));
    }
    if requesting || matches!(command, Command::Accept) {
        require_chat_profile(auth, account)?;
    }
    if account.id == peer && requesting {
        return Err(DmError::Core(
            StatusCode::BAD_REQUEST,
            "CANNOT_SEND_FRIEND_REQUEST_TO_SELF",
            "You can't send a friend request to yourself.",
        ));
    }
    if account.id == peer || auth.public_profile(peer).is_none() {
        return Err(DirectError::UnknownUser.into());
    }
    let change = direct_messages::change_relationship(
        database(auth)?,
        account.id,
        peer,
        digest,
        command,
        disabled & DmRuntime::DIRECT_DISABLED == 0,
    )?;
    notify_relationship(auth, account.id, change.actor_event)?;
    notify_relationship(auth, peer, change.peer_event)?;
    if let Some((channel, opened)) = change.opened_channel {
        notify_new_openings(auth, channel, opened)?;
    }
    change
        .response
        .map(|row| relationship_value(auth, row).map(|wire| error_json(StatusCode::OK, wire)))
        .transpose()
        .map(|response| response.unwrap_or_else(empty_response))
        .map_err(Into::into)
}

fn notify_new_openings(
    auth: &LocalAuth,
    channel: DirectChannel,
    opened: [bool; 2],
) -> io::Result<()> {
    if let Some(gateway) = &auth.gateway_sessions {
        for (user, opened) in channel.participants.into_iter().zip(opened) {
            if opened {
                let wire = channel_value(auth, channel, user)?;
                gateway.publish_private_user(user, Some(channel.id), "CHANNEL_CREATE", &wire);
            }
        }
    }
    Ok(())
}

pub(crate) fn channel_request(
    auth: &LocalAuth,
    account: &Account,
    uri: &Uri,
    method: &Method,
    body: &[u8],
    parts: &[&str],
    digest: [u8; 32],
) -> Response {
    handle_channel(auth, account, uri, method, body, parts, digest)
        .unwrap_or_else(DmError::response)
}

fn handle_channel(
    auth: &LocalAuth,
    account: &Account,
    uri: &Uri,
    method: &Method,
    body: &[u8],
    parts: &[&str],
    digest: [u8; 32],
) -> Result<Response, DmError> {
    let runtime = auth.dms.as_ref().ok_or(DirectError::Database)?;
    let channel = positive_id(parts[1], "channel_id")?;
    let database = database(auth)?;
    let _writes = if *method == Method::GET {
        None
    } else {
        Some(runtime.writes.lock().map_err(|_| DirectError::Database)?)
    };
    if *method == Method::DELETE && matches!(parts, ["channels", _]) {
        if url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()).any(
            |(key, value)| {
                key == "delete_messages" && matches!(value.trim(), "true" | "True" | "1")
            },
        ) {
            return Err(unsupported(
                "Deleting messages while closing a direct message is unavailable.",
            ));
        }
        let row = direct_messages::close(database, account.id, channel, digest)?
            .ok_or_else(unknown_channel)?;
        if let Some(gateway) = &auth.gateway_sessions {
            gateway.publish_private_user(
                account.id,
                Some(channel),
                "CHANNEL_DELETE",
                &channel_fields(row),
            );
        }
        return Ok(empty_response());
    }
    let mut direct = direct_messages::channel(database, account.id, channel)?;
    let group = if direct.is_none() {
        Some(
            crate::group_dms::list(database, account.id, Some(channel))?
                .pop()
                .ok_or_else(unknown_channel)?,
        )
    } else {
        None
    };
    let store = MessageStore::with_backend(auth.sessions.backend());
    let data = match (method, parts) {
        (&Method::GET, ["channels", _]) => match direct {
            Some(row) => channel_value(auth, row, account.id)?,
            None => group_value(
                auth,
                group.as_ref().ok_or_else(unknown_channel)?,
                account.id,
            )?,
        },
        (&Method::GET, ["channels", _, "messages"]) => {
            json!(
                store
                    .list(channel, MessagePage::parse(uri.query())?)?
                    .into_iter()
                    .map(direct_messages::project_message)
                    .collect::<Vec<_>>()
            )
        }
        (&Method::GET, ["channels", _, "messages", message]) => direct_messages::project_message(
            store.get(channel, positive_id(message, "message_id")?)?,
        ),
        (&Method::POST, ["channels", _, "messages"]) => {
            if !runtime.direct_enabled() {
                return Err(direct_disabled());
            }
            let created = store.create_direct(
                channel,
                &account.public_profile(),
                &object_body(body, false)?,
                digest,
            )?;
            if let Some(payload) = created.dispatch {
                let mut payload = direct_messages::project_message(payload);
                if let Some(group) = group {
                    publish_group_message(auth, &group, payload);
                } else if let Some(mut direct) = direct.take() {
                    direct.last_message = payload["id"].as_str().and_then(|id| id.parse().ok());
                    notify_new_openings(auth, direct, direct.open.map(|open| !open))?;
                    if let Some(gateway) = &auth.gateway_sessions {
                        payload["channel_type"] = json!(1);
                        gateway.publish_direct_message(
                            channel,
                            &direct.participants,
                            "MESSAGE_CREATE",
                            &payload,
                        );
                    }
                }
            }
            direct_messages::project_message(created.response)
        }
        _ => {
            return Err(unsupported(
                "This direct message channel operation is unavailable.",
            ));
        }
    };
    Ok(error_json(StatusCode::OK, data))
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    #[test]
    fn settings_patch_distinguishes_omitting_replacing_and_clearing_the_snapshot() {
        let omitted = SettingsPatch::parse(br#"{"friend_source_flags":3}"#).unwrap();
        assert_eq!(omitted.friend_flags, Some(3));
        assert!(omitted.snapshot.is_none());
        let replacement = SettingsPatch::parse(br#"{"synced_preferences":"kAUB"}"#).unwrap();
        assert_eq!(replacement.snapshot, Some(Ok(vec![0x90, 0x05, 0x01])));
        let clear = SettingsPatch::parse(br#"{"synced_preferences":null}"#).unwrap();
        assert_eq!(clear.snapshot, Some(Ok(Vec::new())));
    }

    #[test]
    fn time_format_matches_pinned_numeric_enum_and_omission() {
        for (body, expected) in [
            (r#"{"time_format":0}"#, Some(0)),
            (r#"{"time_format":1.0}"#, Some(1)),
            (r#"{"time_format":2}"#, Some(2)),
            (r#"{"friend_source_flags":0}"#, None),
        ] {
            let patch = SettingsPatch::parse(body.as_bytes()).unwrap();
            assert_eq!(patch.time_format, expected);
            assert!(patch.snapshot.is_none());
        }
        for value in ["null", "true", r#""2""#, "-1", "3", "1.5"] {
            let body = format!(r#"{{"time_format":{value}}}"#);
            assert!(matches!(
                SettingsPatch::parse(body.as_bytes()),
                Err(DmError::Form("time_format", "INVALID_INPUT_TYPE", _)),
            ));
        }
    }

    #[test]
    fn settings_patch_keeps_decoded_format_errors_for_the_cas_check() {
        let patch =
            SettingsPatch::parse(br#"{"synced_preferences":"/w==","friend_source_flags":0}"#)
                .unwrap();
        assert_eq!(patch.snapshot, Some(Err(SnapshotError::InvalidFormat)));
        assert_eq!(patch.friend_flags, Some(0));
        assert!(matches!(
            SettingsPatch::parse(br#"{"synced_preferences":"?"}"#),
            Err(DmError::Form("synced_preferences", "INVALID_FORMAT", _)),
        ));
    }
}
