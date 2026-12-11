// SPDX-License-Identifier: AGPL-3.0-or-later

//! Single-process Gateway bootstrap for disposable, imported local accounts.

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
    invalid_data,
    local_auth::LocalAuth,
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
use std::{collections::VecDeque, future::pending, io, net::SocketAddr, sync::Arc, time::Duration};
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

/// Preserves the API's READY seed for a locally imported, guildless account.
pub(crate) fn prepare_ready(ready: &Value, profile: &Value) -> io::Result<Value> {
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
    if !fields["guilds"].as_array().is_some_and(Vec::is_empty)
        || !fields["relationships"]
            .as_array()
            .is_some_and(Vec::is_empty)
    {
        return Err(invalid_data(
            "local Gateway only accepts accounts without guild memberships or relationships",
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
        tokio::select! {
            signal = session_signal(&mut active) => {
                active = None;
                replay.clear();
                match signal {
                    Signal::Revoked => wire.send(socket, gateway_payload::encode_invalid_session(false).into()).await?,
                    Signal::Replaced => {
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
                        let (session, account, rows) = start_session(gateway, &identify, digest).await?;
                        let seed = account.gateway_ready.as_ref().expect("session account has READY");
                        let ready = build_ready(seed, &identify, &session.id, digest, rows);
                        active = Some(session);
                        wire.send(socket, gateway_payload::encode_dispatch(1, "READY", &ready).into()).await?;
                        identify_deadline = None;
                    }
                    Opcode::PresenceUpdate if active.is_some() && frame.data.is_some() => {
                        let presence = Presence::parse(frame.data.as_ref().expect("checked above"))?;
                        if let Some(frame) = active.as_ref().and_then(|session| session.update_presence(presence)) {
                            wire.send(socket, frame).await?;
                        }
                    }
                    Opcode::Resume if active.is_none() && frame.data.is_some() => {
                        identify_deadline = None;
                        let resume = gateway_handshake::parse_resume(frame.data.as_ref().expect("checked above"))?;
                        match gateway.sessions.resume(resume)? {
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

async fn session_signal(active: &mut Option<Attachment>) -> Signal {
    match active {
        Some(session) => (&mut session.signal).await.unwrap_or(Signal::Revoked),
        None => pending().await,
    }
}

async fn start_session(
    gateway: &Gateway,
    identify: &Identify<'_>,
    digest: [u8; 32],
) -> Result<(Attachment, Arc<crate::local_auth::Account>, Value), Close> {
    let auth = Arc::clone(&gateway.auth);
    let sessions = Arc::clone(&gateway.sessions);
    let presence = Presence {
        status: identify.status,
        afk: identify.afk,
        mobile: identify.mobile,
    };
    tokio::task::spawn_blocking(move || sessions.start(&auth, digest, presence))
        .await
        .map_err(|_| SESSION_START_FAILED)?
}

fn build_ready(
    seed: &Value,
    identify: &Identify<'_>,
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
    if let Some((index, total)) = identify.shard {
        ready["shard"] = json!([index, total]);
    }
    ready
}
