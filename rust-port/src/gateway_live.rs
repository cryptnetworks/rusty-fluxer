// SPDX-License-Identifier: AGPL-3.0-or-later

//! Single-process Gateway for the loopback authentication profiles.

use crate::{
    auth_sessions::token_hash,
    gateway_handshake::{
        self, Close, HEARTBEAT_CHECK_INTERVAL_MS, HeartbeatAction, IDENTIFY_TIMEOUT_MS, Identify,
    },
    gateway_negotiation::{self, Compression, InvalidApiVersion},
    gateway_payload::{
        self, DEFAULT_HEARTBEAT_INTERVAL_MS, HeartbeatSequence, IncomingFrame, MAX_PAYLOAD_SIZE,
        Opcode,
    },
    gateway_sessions::{
        Attachment, GatewaySessions, INVALID_SEQUENCE, Presence, SESSION_START_FAILED, Signal,
    },
    guild_messages::MessageStore,
    invalid_data,
    local_auth::LocalAuth,
    local_guild_api::{GuildRuntime, refresh_channels},
    local_guilds::{LocalGuilds, VIEW_CHANNEL_MEMBERS},
    pg_storage::Storage,
    synced_preferences::{self, storage::Preferences},
};
use axum::{
    Extension, Router,
    extract::{
        ConnectInfo, RawQuery, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, Utf8Bytes, WebSocket, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::SinkExt as _;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::pending,
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use zstd_stream::{Compressor, CompressorConfig, Decompressor, StreamError};

const FLUXER_ZSTD_LEVEL: i32 = 3;
const FLUXER_ZSTD_WINDOW_LOG: u32 = 14;
const FLUXER_ZSTD_DECODE_WINDOW_LOG: u32 = 21;
const SOCKETS: usize = 256;
const FRAMES_PER_WINDOW: usize = 600;
const FRAME_WINDOW: Duration = Duration::from_secs(60);
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const CONN_REPLACED: Close = Close {
    code: 4000,
    reason: "Session drain requested; reconnect to continue",
};
const NOT_AUTHENTICATED: Close = Close {
    code: 4003,
    reason: "Not authenticated",
};
const ALREADY_AUTHENTICATED: Close = Close {
    code: 4005,
    reason: "Already authenticated",
};
const INVALID_PRESENCE: Close = Close {
    code: 4002,
    reason: "Invalid presence payload",
};
const UNKNOWN_OPCODE: Close = Close {
    code: 4001,
    reason: "Unknown opcode",
};
const RATE_LIMITED: Close = Close {
    code: 4008,
    reason: "Rate limited",
};

struct Gateway {
    auth: Arc<LocalAuth>,
    sessions: Arc<GatewaySessions>,
    slots: Arc<Semaphore>,
}

impl Presence {
    fn parse(data: &Value) -> Result<Self, Close> {
        let status = match data.get("status").ok_or(INVALID_PRESENCE)?.as_str() {
            None | Some("" | "online") => "online",
            Some("dnd") => "dnd",
            Some("idle") => "idle",
            Some("invisible" | "offline") => "invisible",
            _ => return Err(INVALID_PRESENCE),
        };
        Ok(Self {
            status,
            afk: data["afk"] == true,
            mobile: data["mobile"] == true,
        })
    }
}

pub(crate) fn router(auth: Arc<LocalAuth>, sessions: Arc<GatewaySessions>) -> Router {
    Router::new()
        .route("/gateway", get(upgrade))
        .with_state(Arc::new(Gateway {
            auth,
            sessions,
            slots: Arc::new(Semaphore::new(SOCKETS)),
        }))
}

/// Preserves the API's account fields. The local guild catalog supplies authorized guild data.
pub(crate) fn prepare_ready(ready: &Value, profile: &Value, has_guilds: bool) -> io::Result<Value> {
    let mut fields = ready
        .as_object()
        .cloned()
        .ok_or_else(|| invalid_data("gateway_ready must be a pinned session RPC data object"))?;
    for key in ["user_settings", "notes"] {
        if fields.get(key).and_then(Value::as_object).is_none() {
            return Err(invalid_data(format!(
                "gateway_ready requires the object {key}"
            )));
        }
    }
    for key in [
        "guilds",
        "relationships",
        "private_channels",
        "read_states",
        "user_guild_settings",
        "favorite_memes",
        "pinned_dms",
        "webauthn_credentials",
        "rtc_regions",
    ] {
        if fields.get(key).and_then(Value::as_array).is_none() {
            return Err(invalid_data(format!(
                "gateway_ready requires the array {key}"
            )));
        }
    }
    if (!has_guilds && !fields["guilds"].as_array().is_some_and(Vec::is_empty))
        || !fields["relationships"]
            .as_array()
            .is_some_and(Vec::is_empty)
    {
        return Err(invalid_data(
            "local Gateway requires a guild catalog for memberships and cannot import relationships",
        ));
    }
    if fields.get("country_code").and_then(Value::as_str).is_none()
        || !fields
            .get("geoip_country_code")
            .is_some_and(|code| code.is_null() || code.is_string())
    {
        return Err(invalid_data(
            "gateway_ready requires country_code and geoip_country_code",
        ));
    }
    for key in [
        "token",
        "password",
        "password_hash",
        "device_proof",
        "auth_session_id_hash",
        "session_id",
        "shard",
        "_timings",
        "_timings_gw",
        "stage_channels",
        "stage_channels_everyone",
    ] {
        fields.remove(key);
    }
    fields.insert("user".into(), profile.clone());
    Ok(Value::Object(fields))
}

async fn upgrade(
    State(gateway): State<Arc<Gateway>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    websocket: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if !peer.is_some_and(|Extension(ConnectInfo(peer))| peer.ip().is_loopback()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match websocket {
        Ok(websocket) => websocket
            .max_frame_size(MAX_PAYLOAD_SIZE)
            .max_message_size(MAX_PAYLOAD_SIZE)
            .on_upgrade(move |socket| serve(socket, gateway, query)),
        Err(error) => {
            let websocket_header = header_has_token(&headers, header::UPGRADE, "websocket");
            let connection_header = header_has_token(&headers, header::CONNECTION, "upgrade");
            if websocket_header && connection_header {
                return error.into_response();
            }
            (
                StatusCode::UPGRADE_REQUIRED,
                [
                    (header::UPGRADE, "websocket"),
                    (header::CONNECTION, "Upgrade"),
                ],
            )
                .into_response()
        }
    }
}

fn header_has_token(headers: &HeaderMap, key: header::HeaderName, token: &str) -> bool {
    headers.get_all(key).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case(token))
        })
    })
}

enum Wire {
    Plain,
    Zstd(Compressor, Decompressor),
}

impl Wire {
    fn new(compression: Compression) -> Result<Self, StreamError> {
        match compression {
            Compression::None => Ok(Self::Plain),
            Compression::ZstdStream => Ok(Self::Zstd(
                Compressor::new(CompressorConfig {
                    level: FLUXER_ZSTD_LEVEL,
                    window_log: FLUXER_ZSTD_WINDOW_LOG,
                    max_block_size: MAX_PAYLOAD_SIZE as u32,
                })?,
                Decompressor::new(FLUXER_ZSTD_DECODE_WINDOW_LOG)?,
            )),
        }
    }

    fn decode(&mut self, bytes: &[u8]) -> Result<IncomingFrame, Close> {
        if bytes.len() > MAX_PAYLOAD_SIZE {
            return Err(Close {
                code: 4002,
                reason: "Payload too large",
            });
        }
        let decoded;
        let bytes = match self {
            Self::Plain => bytes,
            Self::Zstd(_, decoder) => {
                decoded = decoder
                    .decompress(bytes, MAX_PAYLOAD_SIZE)
                    .map_err(|error| Close {
                        code: 4002,
                        reason: if error == StreamError::TooLarge {
                            "Payload too large"
                        } else {
                            "Decompression failed"
                        },
                    })?;
                &decoded
            }
        };
        gateway_payload::decode(bytes).map_err(|error| Close {
            code: gateway_payload::DecodeError::CLOSE_CODE,
            reason: error.close_reason(),
        })
    }

    async fn send(&mut self, socket: &mut WebSocket, json: Utf8Bytes) -> Result<(), Close> {
        let message = match self {
            Self::Plain => Message::Text(json),
            Self::Zstd(encoder, _) => Message::Binary(
                encoder
                    .compress(json.as_bytes())
                    .map_err(|_| Close {
                        code: 4002,
                        reason: "Compression failed",
                    })?
                    .into(),
            ),
        };
        timeout(SEND_TIMEOUT, socket.send(message))
            .await
            .map_err(|_| SESSION_START_FAILED)?
            .map_err(|_| SESSION_START_FAILED)
    }
}

async fn serve(mut socket: WebSocket, gateway: Arc<Gateway>, query: Option<String>) {
    if let Err(close) = run(&mut socket, &gateway, query.as_deref()).await {
        let _ = timeout(
            SEND_TIMEOUT,
            socket.send(Message::Close(Some(CloseFrame {
                code: close.code,
                reason: close.reason.into(),
            }))),
        )
        .await;
    }
}

async fn run(socket: &mut WebSocket, gateway: &Gateway, query: Option<&str>) -> Result<(), Close> {
    let negotiated = gateway_negotiation::negotiate(query).map_err(|_| Close {
        code: InvalidApiVersion::CLOSE_CODE,
        reason: InvalidApiVersion::CLOSE_REASON,
    })?;
    let _slot = Arc::clone(&gateway.slots)
        .try_acquire_owned()
        .map_err(|_| Close {
            code: 4008,
            reason: "Too many connections",
        })?;
    let mut wire = Wire::new(negotiated.compression).map_err(|_| SESSION_START_FAILED)?;
    wire.send(
        socket,
        gateway_payload::encode_hello(DEFAULT_HEARTBEAT_INTERVAL_MS).into(),
    )
    .await?;
    let mut active: Option<Attachment> = None;
    let mut replay = VecDeque::new();
    let mut last_ack = Instant::now();
    let mut identify_deadline = Some(last_ack + Duration::from_millis(IDENTIFY_TIMEOUT_MS));
    let mut waiting_for_ack = false;
    let mut frames = VecDeque::new();
    let heartbeat_period = Duration::from_millis(HEARTBEAT_CHECK_INTERVAL_MS);
    let mut ticks = interval_at(last_ack + heartbeat_period, heartbeat_period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        let caught_up = replay.is_empty();
        tokio::select! {
            output = session_output(&mut active, caught_up) => {
                match output {
                    SessionOutput::Dispatch(frame) => wire.send(socket, frame).await?,
                    SessionOutput::Signal(Signal::Revoked) => {
                        active = None;
                        replay.clear();
                        wire.send(socket, gateway_payload::encode_invalid_session(false).into()).await?;
                    }
                    SessionOutput::Signal(Signal::Reconnect) => {
                        wire.send(socket, gateway_payload::encode_reconnect().into()).await?;
                        return Err(CONN_REPLACED);
                    }
                }
            }
            frame = async { replay.pop_front().expect("replay frame") }, if !replay.is_empty() => {
                wire.send(socket, frame).await?;
            }
            _ = ticks.tick() => {
                let now = Instant::now();
                if identify_deadline.is_some_and(|deadline| now >= deadline) { return Err(NOT_AUTHENTICATED); }
                let age = now.duration_since(last_ack).as_millis() as u64;
                match gateway_handshake::heartbeat_action(age, waiting_for_ack) {
                    HeartbeatAction::Wait => {}
                    HeartbeatAction::Request => {
                        waiting_for_ack = true;
                        wire.send(socket, gateway_payload::encode_heartbeat_request().into()).await?;
                    }
                    HeartbeatAction::Close => return Err(Close { code: 4009, reason: "Heartbeat timeout" }),
                }
            }
            message = socket.recv(), if replay.is_empty() => {
                let frame = match message {
                    Some(Ok(Message::Text(text))) => wire.decode(text.as_bytes())?,
                    Some(Ok(Message::Binary(bytes))) => wire.decode(&bytes)?,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(close))) => {
                        if close.is_some_and(|frame| matches!(frame.code, 1000 | 1001))
                            && let Some(session) = &active
                        {
                            session.close_cleanly();
                        }
                        let _ = timeout(SEND_TIMEOUT, socket.flush()).await;
                        return Ok(());
                    }
                    None => return Ok(()),
                    Some(Err(error)) => {
                        if matches!(error.into_inner().downcast_ref::<tungstenite::Error>(), Some(tungstenite::Error::Capacity(_))) {
                            return Err(Close { code: 1009, reason: "Message too big" });
                        }
                        return Ok(());
                    }
                };
                let now = Instant::now();
                while frames.front().is_some_and(|arrived| now.duration_since(*arrived) >= FRAME_WINDOW) {
                    frames.pop_front();
                }
                if frames.len() >= FRAMES_PER_WINDOW { return Err(RATE_LIMITED); }
                frames.push_back(now);
                match frame.opcode {
                    Opcode::Heartbeat => {
                        match frame.heartbeat_sequence() {
                            Some(HeartbeatSequence::Missing) => return Err(UNKNOWN_OPCODE),
                            Some(HeartbeatSequence::Invalid) if active.is_some() => return Err(INVALID_SEQUENCE),
                            Some(HeartbeatSequence::Number(sequence)) => {
                                if let Some(session) = &active {
                                    session.acknowledge(sequence);
                                }
                            }
                            _ => {}
                        }
                        wire.send(socket, gateway_payload::encode_heartbeat_ack().into()).await?;
                        last_ack = Instant::now();
                        waiting_for_ack = false;
                    }
                    Opcode::Identify if active.is_none() && frame.data.is_some() => {
                        let identify = gateway_handshake::parse_identify(frame.data.as_ref().expect("checked above"))?;
                        let digest = token_hash(identify.token);
                        let (session, ready) = start_session(gateway, &identify, digest).await?;
                        active = Some(session);
                        wire.send(socket, gateway_payload::encode_dispatch(1, "READY", &ready).into()).await?;
                        identify_deadline = None;
                    }
                    Opcode::PresenceUpdate if active.is_some() && frame.data.is_some() => {
                        let presence = Presence::parse(frame.data.as_ref().expect("checked above"))?;
                        if let Some(session) = &active {
                            session.update_presence(presence);
                        }
                    }
                    Opcode::LazyRequest | Opcode::RequestGuildCounts | Opcode::RequestChannelMemberCounts
                    | Opcode::RequestGuildMembers
                        if active.is_some() && frame.data.is_some() && gateway.auth.guilds.is_some() => {
                        let session = active.as_ref().expect("checked above");
                        if session.guild_access {
                            guild_storage_work(&gateway.auth, || {
                                guild_request(gateway, session, frame.opcode,
                                    frame.data.as_ref().expect("checked above"))
                            })?;
                        }
                    }
                    Opcode::Resume if active.is_none() && frame.data.is_some() => {
                        identify_deadline = None;
                        let resume = gateway_handshake::parse_resume(frame.data.as_ref().expect("checked above"))?;
                        let resumed = {
                            let _catalog = gateway.auth.guilds.as_ref()
                                .map(|guilds| guilds.catalog.read())
                                .transpose().map_err(|_| SESSION_START_FAILED)?;
                            gateway.sessions.resume(resume)?
                        };
                        match resumed {
                            Some((session, frames)) => {
                                active = Some(session);
                                replay = frames.into();
                                last_ack = Instant::now();
                                waiting_for_ack = false;
                            }
                            None => wire.send(socket, gateway_payload::encode_invalid_session(false).into()).await?,
                        }
                    }
                    Opcode::Identify | Opcode::Resume => return Err(ALREADY_AUTHENTICATED),
                    _ if frame.data.is_some() && active.is_none() => return Err(NOT_AUTHENTICATED),
                    _ => return Err(UNKNOWN_OPCODE),
                }
            }
        }
    }
}

fn guild_storage_work<T>(
    auth: &LocalAuth,
    run: impl FnOnce() -> Result<T, Close>,
) -> Result<T, Close> {
    if let Storage::Postgres(storage) = auth.sessions.backend() {
        if !storage.available() {
            return Err(SESSION_START_FAILED);
        }
        if tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread
        {
            return tokio::task::block_in_place(run);
        }
    }
    run()
}

fn guild_ready(
    auth: &LocalAuth,
    guilds: &GuildRuntime,
    user: u64,
) -> Result<(Vec<Value>, Vec<Value>), Close> {
    let store = MessageStore::with_backend(auth.sessions.backend());
    let catalog = guilds.catalog.read().map_err(|_| SESSION_START_FAILED)?;
    let (mut ready, users) = catalog.ready_projection(user);
    for guild in &mut ready {
        if let Some(channels) = guild.get_mut("channels") {
            refresh_channels(&store, channels).map_err(|_| SESSION_START_FAILED)?;
        }
    }
    Ok((ready, users))
}

fn guild_request(
    gateway: &Gateway,
    session: &Attachment,
    opcode: Opcode,
    data: &Value,
) -> Result<(), Close> {
    let catalog = gateway
        .auth
        .guilds
        .as_ref()
        .expect("checked above")
        .catalog
        .read()
        .map_err(|_| SESSION_START_FAILED)?;
    match opcode {
        Opcode::LazyRequest => {
            if let Some(subscriptions) = data["subscriptions"].as_object() {
                let store = MessageStore::with_backend(gateway.auth.sessions.backend());
                for (id, request) in subscriptions {
                    if request["sync"] == true
                        && let Ok(id) = id.parse()
                        && let Ok(mut guild) = catalog.sync_projection(session.user_id, id)
                    {
                        if let Some(channels) = guild.get_mut("channels") {
                            refresh_channels(&store, channels).map_err(|_| SESSION_START_FAILED)?;
                        }
                        let members = catalog
                            .member_ids(session.user_id, id)
                            .map_err(|_| SESSION_START_FAILED)?;
                        guild["online_count"] = json!(gateway.sessions.online_count(&members));
                        session.send("GUILD_SYNC", &guild);
                    }
                }
            }
        }
        Opcode::RequestGuildCounts => {
            let counts = requested_ids(&data["guild_ids"])
                .into_iter()
                .take(25)
                .filter_map(|id| {
                    let members = catalog.member_ids(session.user_id, id).ok()?;
                    Some(
                        json!({"guild_id":id.to_string(),"member_count":members.len(),
                        "online_count":gateway.sessions.online_count(&members)}),
                    )
                })
                .collect();
            session.send("GUILD_COUNTS_UPDATE", &count_payload(counts, data));
        }
        Opcode::RequestChannelMemberCounts => {
            let selected = snowflake(&data["guild_id"]);
            let mut requested = requested_ids(&data["channel_ids"]);
            if data["channel_ids"].as_array().is_none()
                && let Some(channel) = snowflake(&data["channel_id"])
            {
                requested.insert(channel);
            }
            let counts = requested.into_iter().take(25).filter_map(|id| {
                let view = catalog.channel(session.user_id, id).ok()?;
                if Some(view.guild_id) != selected || !view.can(VIEW_CHANNEL_MEMBERS) {
                    return None;
                }
                let members = catalog.visible_members(id);
                Some(json!({"guild_id":view.guild_id.to_string(),"channel_id":id.to_string(),
                    "member_count":members.len(),"online_count":gateway.sessions.online_count(&members)}))
            }).collect();
            session.send("CHANNEL_MEMBER_COUNTS_UPDATE", &count_payload(counts, data));
        }
        Opcode::RequestGuildMembers => guild_members(&catalog, session, data),
        _ => unreachable!("checked guild opcode"),
    }
    Ok(())
}

fn guild_members(catalog: &LocalGuilds, session: &Attachment, data: &Value) {
    let mut selected = requested_ids(&data["guild_ids"]);
    if selected.is_empty()
        && let Some(guild) = snowflake(&data["guild_id"])
    {
        selected.insert(guild);
    }
    if selected.is_empty()
        || data["user_ids"]
            .as_array()
            .is_some_and(|users| users.len() > 100)
    {
        return;
    }
    let users = requested_ids(&data["user_ids"]);
    let query = data["query"].as_str().unwrap_or("").to_lowercase();
    let requested_limit = data["limit"].as_u64().unwrap_or(0).min(100) as usize;
    let full = query.is_empty() && requested_limit == 0 && users.is_empty();
    let limit = match (full, requested_limit) {
        (true, _) => 100_000,
        (false, 0) => 25,
        (false, limit) => limit,
    };
    let nonce = data["nonce"]
        .as_str()
        .filter(|text| selected.len() == 1 && text.len() <= 32);
    for guild in selected.into_iter().take(25) {
        let Ok(mut ids) = catalog.member_ids(session.user_id, guild) else {
            continue;
        };
        if full && !catalog.can_list_all_members(session.user_id, guild) {
            continue;
        }
        if !users.is_empty() {
            ids.retain(|id| users.contains(id));
        }
        let members: Vec<_> = ids
            .into_iter()
            .filter_map(|id| {
                catalog
                    .member_chunk_projection(session.user_id, guild, id)
                    .ok()
            })
            .filter(|member| {
                query.is_empty()
                    || !users.is_empty()
                    || [
                        &member["nick"],
                        &member["user"]["username"],
                        &member["user"]["global_name"],
                    ]
                    .into_iter()
                    .filter_map(Value::as_str)
                    .any(|name| name.to_lowercase().starts_with(&query))
            })
            .take(if users.is_empty() { limit } else { users.len() })
            .collect();
        // Empty successful searches have one empty chunk in the pinned protocol.
        let chunks = members.len().div_ceil(1000).max(1);
        for index in 0..chunks {
            let start = index * 1000;
            let rows = &members[start..(start + 1000).min(members.len())];
            let mut packet = json!({"guild_id":guild.to_string(), "members":rows,
                "chunk_count":chunks, "chunk_index":index});
            if let Some(nonce) = nonce {
                packet["nonce"] = json!(nonce);
            }
            session.send("GUILD_MEMBERS_CHUNK", &packet);
        }
    }
}

fn snowflake(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str()?.parse().ok())
        .filter(|id| *id > 0 && *id <= i64::MAX as u64)
}

fn requested_ids(value: &Value) -> BTreeSet<u64> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(snowflake)
        .collect()
}

fn count_payload(counts: Vec<Value>, source: &Value) -> Value {
    let mut payload = json!({"counts": counts});
    if let Some(nonce) = source["nonce"]
        .as_str()
        .filter(|nonce| (1..=64).contains(&nonce.len()))
    {
        payload["nonce"] = json!(nonce);
    }
    payload
}

enum SessionOutput {
    Dispatch(Utf8Bytes),
    Signal(Signal),
}

async fn session_output(active: &mut Option<Attachment>, caught_up: bool) -> SessionOutput {
    let Some(session) = active else {
        return pending().await;
    };
    tokio::select! {
        biased;
        signal = &mut session.signal => SessionOutput::Signal(signal.unwrap_or(Signal::Revoked)),
        frame = session.dispatch.recv(), if caught_up => {
            frame.map_or(SessionOutput::Signal(Signal::Revoked), SessionOutput::Dispatch)
        }
    }
}

async fn start_session(
    gateway: &Gateway,
    identify: &Identify<'_>,
    digest: [u8; 32],
) -> Result<(Attachment, Value), Close> {
    let auth = Arc::clone(&gateway.auth);
    let sessions = Arc::clone(&gateway.sessions);
    let presence = Presence {
        status: identify.status,
        afk: identify.afk,
        mobile: identify.mobile,
    };
    let shard = identify.shard;
    tokio::task::spawn_blocking(move || {
        // Subscriptions and their first snapshot share the mutation guards. A write
        // either appears in READY or queues behind it on the admitted session.
        let _guild_writes = auth
            .guilds
            .as_ref()
            .map(|guilds| guilds.writes.lock())
            .transpose()
            .map_err(|_| SESSION_START_FAILED)?;
        let _dm_writes = auth
            .dms
            .as_ref()
            .map(|dms| dms.writes.lock())
            .transpose()
            .map_err(|_| SESSION_START_FAILED)?;
        let (session, account, rows) = sessions.start(&auth, digest, presence)?;
        let seed = account
            .gateway_ready
            .as_ref()
            .expect("session account has READY");
        let mut ready = build_ready(seed, shard, &session.id, digest, rows);
        let profile = serde_json::from_slice(&account.private_profile()).map_err(|_| {
            session.close_cleanly();
            SESSION_START_FAILED
        })?;
        ready["user"] = profile;
        if let Some(guilds) = &auth.guilds
            && session.guild_access
        {
            match guild_ready(&auth, guilds, account.id) {
                Ok((own_guilds, users)) => {
                    ready["guilds"] = json!(own_guilds);
                    ready["users"] = json!(users);
                }
                Err(error) => {
                    session.close_cleanly();
                    return Err(error);
                }
            }
        }
        let direct = auth.dm_ready(account.id).and_then(|snapshot| {
            snapshot
                .map(|(channels, relationships)| {
                    auth.dm_preferences(account.id)
                        .map(|preferences| (channels, relationships, preferences))
                })
                .transpose()
        });
        match direct {
            Ok(Some((channels, relationships, preferences))) => {
                project_direct_ready(&mut ready, channels, relationships, preferences.as_ref());
            }
            Ok(None) => {}
            Err(_) => {
                session.close_cleanly();
                return Err(SESSION_START_FAILED);
            }
        }
        if session.guild_access {
            match crate::local_guild_api::read_states::ready(&auth, account.id) {
                Ok(Some(rows)) => ready["read_states"] = json!(rows),
                Ok(None) => {}
                Err(_) => {
                    session.close_cleanly();
                    return Err(SESSION_START_FAILED);
                }
            }
        }
        Ok((session, ready))
    })
    .await
    .map_err(|_| SESSION_START_FAILED)?
}

fn project_direct_ready(
    ready: &mut Value,
    channels: Vec<Value>,
    mut relationships: Vec<Value>,
    preferences: Option<&Preferences>,
) {
    let relationship_users = relationships
        .iter_mut()
        .filter_map(|row| row.as_object_mut()?.remove("user"));
    let channel_users = channels
        .iter()
        .filter_map(|channel| channel["recipients"].as_array())
        .flatten()
        .cloned();
    let existing = ready["users"].take();
    let guild_users = match existing {
        Value::Array(users) => users,
        _ => Vec::new(),
    };
    // The pinned Gateway places partial relationship profiles only in users,
    // preserves recipients in private_channels, and prefers guild user data.
    let users: BTreeMap<u64, _> = relationship_users
        .chain(channel_users)
        .chain(guild_users)
        .filter_map(|profile| Some((profile["id"].as_str()?.parse().ok()?, profile)))
        .collect();
    ready["users"] = Value::Array(users.into_values().collect());
    ready["relationships"] = Value::Array(relationships);
    ready["private_channels"] = Value::Array(channels);
    if let Some(preferences) = preferences {
        synced_preferences::project(&mut ready["user_settings"], preferences);
    }
}

fn build_ready(
    seed: &Value,
    shard: Option<(u64, u64)>,
    session_id: &str,
    digest: [u8; 32],
    rows: Value,
) -> Value {
    let mut ready = seed.clone();
    ready["sessions"] = rows;
    ready["presences"] = json!([]);
    ready["users"] = json!([]);
    ready["version"] = json!(1);
    ready["auth_session_id_hash"] = json!(URL_SAFE_NO_PAD.encode(digest));
    ready["session_id"] = json!(session_id);
    if let Some((index, total)) = shard {
        ready["shard"] = json!([index, total]);
    }
    ready
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_ready_deduplicates_profiles_and_preserves_viewer_specific_channels() {
        let mut ready = json!({
            "users": [{"id": "20", "username": "guild-member"}],
            "user_settings": {"friend_source_flags": 3, "status": "online"},
        });
        let channel = json!({
            "id": "99", "type": 1, "recipients": [{"id": "20", "username": "dm-member"}]
        });
        let relationships = vec![
            json!({"id": "20", "type": 1, "user": {"id": "20", "username": "friend"}}),
            json!({"id": "21", "type": 3, "user": {"id": "21", "username": "requester"}}),
        ];

        let storage_settings = Preferences {
            friend_flags: 0,
            time_format: 2,
            snapshot: Some(vec![0x90, 0x05, 0x01]),
        };
        project_direct_ready(
            &mut ready,
            vec![channel.clone()],
            relationships,
            Some(&storage_settings),
        );

        assert_eq!(ready["private_channels"], json!([channel]));
        assert_eq!(
            ready["relationships"],
            json!([{"id": "20", "type": 1}, {"id": "21", "type": 3}])
        );
        assert_eq!(
            ready["users"],
            json!([{"id": "20", "username": "guild-member"}, {"id": "21", "username": "requester"}]),
        );
        assert_eq!(
            ready["user_settings"],
            json!({"friend_source_flags": 0, "time_format": 2, "status": "online", "synced_preferences": "kAUB"})
        );
    }
}
