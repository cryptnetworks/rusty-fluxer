// SPDX-License-Identifier: AGPL-3.0-or-later

use argon2::{Algorithm, Argon2, Params, Version, password_hash::PasswordHasher as _};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fluxer_rust_port::local_auth;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{env, fs, future::Future, net::SocketAddr, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{
        Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
    },
};
use zstd_stream::{Compressor, CompressorConfig, Decompressor};

const TIMEOUT: Duration = Duration::from_secs(10);
const PASSWORD: &str = "disposable-live-gateway-password";
const USER_ID: &str = "9007199254740993";
const USERNAME: &str = "gatewaytester";
const OUTSIDER_ID: &str = "9007199254740995";
const OUTSIDER_NAME: &str = "sessionoutsider";
const INVALID_TOKEN: &str = "flx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PLAIN: &str = "/gateway?v=1&encoding=json";
const COMPRESSED: &str = "/gateway?v=1&encoding=json&compress=zstd-stream&stream=1";
const UPSTREAM_COMPRESSED: &str = "/?v=1&encoding=json&compress=zstd-stream&stream=1";
const READY_FIELDS: &[&str] = &[
    "user_settings",
    "user_guild_settings",
    "notes",
    "read_states",
    "guilds",
    "private_channels",
    "relationships",
    "favorite_memes",
    "pinned_dms",
    "country_code",
    "geoip_country_code",
    "rtc_regions",
    "webauthn_credentials",
];

async fn step<T>(future: impl Future<Output = T>) -> T {
    timeout(TIMEOUT, future)
        .await
        .expect("loopback Gateway step timed out")
}

struct TestServer {
    address: SocketAddr,
    directory: PathBuf,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        let phc = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(1024, 1, 1, None).unwrap(),
        )
        .hash_password_with_salt(PASSWORD.as_bytes(), b"gateway-fixture-test")
        .unwrap()
        .to_string();
        let mut accounts = json!([{
            "password_hash": phc,
            "gateway_ready": {
                "user_settings": {}, "notes": {}, "guilds": [], "relationships": [],
                "private_channels": [], "read_states": [], "user_guild_settings": [],
                "favorite_memes": [], "pinned_dms": [], "webauthn_credentials": [],
                "country_code": "US", "geoip_country_code": null,
                "rtc_regions": [{"id": "automatic", "name": "Automatic", "emoji": "🌐"}],
            },
            "profile": {
                "id": USER_ID, "username": USERNAME, "discriminator": "0000", "global_name": null,
                "avatar": null, "avatar_color": null, "flags": 0, "mfa_enabled": false,
                "has_password": true, "verified": true, "email": null
            },
        }]);
        let mut outsider = accounts[0].clone();
        outsider["profile"]["id"] = json!(OUTSIDER_ID);
        outsider["profile"]["username"] = json!(OUTSIDER_NAME);
        accounts.as_array_mut().unwrap().push(outsider);
        let discovery = json!({
            "features": {"self_hosted": true, "account_identity": "username", "emails_enabled": false},
            "captcha": {"provider": "none"},
            "sso": {"enabled": false, "enforced": false},
            "endpoints": {"webapp": "http://127.0.0.1"},
        });
        Self::start_with(&accounts, &discovery).await
    }

    async fn start_with(accounts: &Value, discovery: &Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let directory = env::temp_dir().join(format!(
            "fluxer-live-gateway-{:016x}",
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&directory).unwrap();
        let app = local_auth::router(
            accounts.to_string().as_bytes(),
            discovery.to_string().as_bytes(),
            &directory.join("sessions.redb"),
            None,
        )
        .unwrap();
        let (shutdown, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        });
        Self {
            address,
            directory,
            shutdown: Some(shutdown),
            task,
        }
    }

    async fn http(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, Vec<u8>) {
        local_http(self.address, method, path, token, body).await
    }

    async fn login(&self) -> String {
        self.login_as(USERNAME, PASSWORD, USER_ID).await
    }

    async fn login_as(&self, identifier: &str, password: &str, expected_user: &str) -> String {
        local_login(self.address, identifier, password, expected_user).await
    }

    async fn finish(mut self) {
        self.shutdown.take().unwrap().send(()).unwrap();
        step(&mut self.task).await.unwrap();
    }
}

async fn local_http(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, Vec<u8>) {
    assert!(address.ip().is_loopback());
    let auth = token.map_or_else(String::new, |token| format!("Authorization: {token}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nX-Forwarded-For: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth}\r\n{body}",
        body.len(),
    );
    let response = step(async {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        socket
            .take(102_400)
            .read_to_end(&mut response)
            .await
            .unwrap();
        response
    })
    .await;
    let body_start = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let headers = std::str::from_utf8(&response[..body_start]).unwrap();
    let status = headers
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, response[body_start + 4..].to_vec())
}

async fn local_login(
    address: SocketAddr,
    identifier: &str,
    password: &str,
    expected_user: &str,
) -> String {
    let login = json!({"login": identifier, "password": password}).to_string();
    let (status, body) = local_http(address, "POST", "/v1/auth/login", None, &login).await;
    assert_eq!(status, 200, "disposable HTTP login rejected");
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["user_id"], expected_user);
    response["token"]
        .as_str()
        .expect("login response should contain a token")
        .to_owned()
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if !self.task.is_finished() {
            self.task.abort();
        }
        let _ = fs::remove_file(self.directory.join("sessions.redb"));
        let _ = fs::remove_dir(&self.directory);
    }
}

struct Zstd {
    encode: Compressor,
    decode: Decompressor,
}

impl Zstd {
    fn new() -> Self {
        Self {
            encode: Compressor::new(CompressorConfig {
                level: 3,
                window_log: 14,
                max_block_size: 16_384,
            })
            .unwrap(),
            decode: Decompressor::new(21).unwrap(),
        }
    }
}

struct Connection {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    zstd: Option<Zstd>,
}

impl Connection {
    async fn open(server: &TestServer, endpoint: &str) -> Self {
        Self::open_at(server.address, endpoint).await
    }

    async fn open_at(address: SocketAddr, endpoint: &str) -> Self {
        assert!(address.ip().is_loopback());
        let (socket, handshake) = step(connect_async(format!("ws://{}{}", address, endpoint)))
            .await
            .unwrap();
        assert_eq!(handshake.status().as_u16(), 101);
        Self {
            socket,
            zstd: endpoint.contains("compress=zstd-stream").then(Zstd::new),
        }
    }

    async fn next(&mut self) -> Message {
        step(self.socket.next())
            .await
            .expect("Gateway closed without a frame")
            .unwrap()
    }

    async fn input(&mut self, json: Value) {
        let text = json.to_string();
        let frame = match self.zstd.as_mut() {
            Some(zstd) => Message::Binary(zstd.encode.compress(text.as_bytes()).unwrap().into()),
            None => Message::Text(text.into()),
        };
        step(self.socket.send(frame)).await.unwrap();
    }

    async fn output(&mut self) -> Value {
        let frame = self.next().await;
        match (frame, self.zstd.as_mut()) {
            (Message::Text(text), None) => serde_json::from_str(text.as_str()).unwrap(),
            (Message::Binary(bytes), Some(zstd)) => {
                let decoded = zstd.decode.decompress(&bytes, 16_384).unwrap();
                serde_json::from_slice(&decoded).unwrap()
            }
            (frame, _) => panic!("unexpected Gateway frame type: {}", frame_type(&frame)),
        }
    }

    async fn expect_close(&mut self, code: u16) {
        let message = self.next().await;
        let Message::Close(Some(frame)) = message else {
            panic!(
                "expected a Gateway close frame, received {}",
                frame_type(&message)
            );
        };
        assert_eq!(u16::from(frame.code), code);
    }

    async fn hello(&mut self) {
        assert_eq!(
            self.output().await,
            json!({"op": 10, "d": {"heartbeat_interval": 41_250}})
        );
    }

    async fn identify(&mut self, token: &str) {
        self.input(json!({"op": 2, "d": {
            "token": token, "flags": 0,
            "properties": {"os": "windows", "browser": "Chrome", "device": "Chrome"}
        }}))
        .await;
    }

    async fn ready(&mut self, token: &str) -> String {
        let state = self.receive_ready(token).await;
        assert_eq!(state["user"]["id"], USER_ID);
        assert_eq!(state["user"]["username"], USERNAME);
        assert_eq!(state["guilds"], json!([]));
        assert_eq!(state["relationships"], json!([]));
        assert_eq!(state["rtc_regions"][0]["id"], "automatic");
        state["session_id"].as_str().unwrap().to_owned()
    }

    async fn receive_ready(&mut self, token: &str) -> Value {
        let event = self.output().await;
        assert_eq!(event["op"], 0);
        assert_eq!(event["t"], "READY");
        assert_eq!(event["s"], 1);
        let state = &event["d"];
        assert_eq!(state["version"], 1);
        assert_eq!(
            state["auth_session_id_hash"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
        );
        assert!(state.get("token").is_none() && state["user"].get("password_hash").is_none());
        let session_id = state["session_id"].as_str().unwrap();
        assert!(
            session_id.len() == 32
                && session_id
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase())
        );
        state.clone()
    }

    async fn heartbeat(&mut self) {
        self.heartbeat_at(1).await;
    }

    async fn heartbeat_at(&mut self, sequence: i64) {
        self.input(json!({"op": 1, "d": sequence})).await;
        assert_eq!(self.output().await, json!({"op": 11}));
    }

    async fn resume(&mut self, token: &str, session_id: &str, sequence: i64) {
        self.input(json!({"op": 6, "d": {
            "token": token, "session_id": session_id, "seq": sequence
        }}))
        .await;
    }

    async fn set_presence(&mut self, status: &str, afk: bool, mobile: bool) -> Value {
        self.input(json!({"op": 3, "d": {"status": status, "afk": afk, "mobile": mobile}}))
            .await;
        let event = self.output().await;
        assert_eq!(event["op"], 0);
        assert_eq!(event["t"], "SESSIONS_REPLACE");
        assert_eq!(event["d"][0]["status"], status);
        event
    }

    async fn disconnect(mut self) {
        step(self.socket.close(None)).await.unwrap();
    }

    async fn disconnect_normally(mut self) {
        step(self.socket.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        })))
        .await
        .unwrap();
        self.expect_close(1000).await;
    }
}

fn frame_type(frame: &Message) -> &'static str {
    match frame {
        Message::Text(_) => "text",
        Message::Binary(_) => "binary",
        Message::Ping(_) => "ping",
        Message::Pong(_) => "pong",
        Message::Close(_) => "close",
        Message::Frame(_) => "raw frame",
    }
}

fn sequence(frame: &Value) -> i64 {
    frame["s"].as_i64().expect("Gateway dispatch sequence")
}

fn check_resumed(frame: &Value, expected_sequence: i64) {
    assert_eq!(frame["op"], 0);
    assert_eq!(frame["t"], "RESUMED");
    assert_eq!(sequence(frame), expected_sequence);
    let data = frame["d"].as_object().expect("RESUMED data object");
    assert!(data.keys().all(|field| field == "_timings_gw"));
}

fn normalize_presence_session_id(mut frame: Value, session_id: &str) -> Value {
    for row in frame["d"].as_array_mut().expect("SESSIONS_REPLACE rows") {
        if row["session_id"] == session_id {
            row["session_id"] = json!("<socket-session>");
        }
    }
    frame
}

async fn exercise_retained_presence(
    mut first: Connection,
    address: SocketAddr,
    endpoint: &str,
    token: &str,
    session_id: &str,
) -> (Connection, [Value; 2]) {
    first.heartbeat().await;
    let pivot = first.set_presence("idle", false, false).await;
    let acknowledged = sequence(&pivot);
    first.heartbeat_at(acknowledged).await;
    let before = [
        first.set_presence("dnd", true, true).await,
        first.set_presence("online", false, false).await,
    ];
    assert!(acknowledged < sequence(&before[0]));
    assert!(sequence(&before[0]) < sequence(&before[1]));
    // Simulate network loss. An explicit 1000 close would discard the session.
    drop(first);

    let mut resumed = Connection::open_at(address, endpoint).await;
    resumed.hello().await;
    resumed.resume(token, session_id, acknowledged).await;
    for expected in &before {
        assert_eq!(
            &resumed.output().await,
            expected,
            "replayed dispatch differs from its original delivery"
        );
    }
    check_resumed(&resumed.output().await, sequence(&before[1]));
    (
        resumed,
        before.map(|frame| normalize_presence_session_id(frame, session_id)),
    )
}

async fn reject_resume(
    address: SocketAddr,
    endpoint: &str,
    token: &str,
    session_id: &str,
    sequence: i64,
    close: u16,
) {
    let mut invalid = Connection::open_at(address, endpoint).await;
    invalid.hello().await;
    invalid.resume(token, session_id, sequence).await;
    invalid.expect_close(close).await;
}

async fn exercise_takeover_and_normal_close(
    mut previous: Connection,
    address: SocketAddr,
    endpoint: &str,
    token: &str,
    session_id: &str,
    latest: i64,
) {
    let mut replacement = Connection::open_at(address, endpoint).await;
    replacement.hello().await;
    replacement.resume(token, session_id, latest).await;
    check_resumed(&replacement.output().await, latest);
    assert_eq!(previous.output().await, json!({"op": 7}));
    previous.expect_close(4000).await;
    drop(previous);
    replacement.heartbeat_at(latest).await;
    replacement.disconnect_normally().await;

    let mut gone = Connection::open_at(address, endpoint).await;
    gone.hello().await;
    gone.resume(token, session_id, latest).await;
    assert_eq!(gone.output().await, json!({"op": 9, "d": false}));
    gone.identify(token).await;
    let fresh = gone.receive_ready(token).await;
    assert_ne!(fresh["session_id"].as_str(), Some(session_id));
    gone.disconnect_normally().await;
}

#[tokio::test]
async fn live_plain_gateway_checks_the_shared_http_session_and_revocation() {
    let server = TestServer::start().await;
    let mut unsupported = Connection::open(&server, "/gateway?v=2&encoding=json").await;
    unsupported.expect_close(4012).await;
    drop(unsupported);

    let mut rejected = Connection::open(&server, PLAIN).await;
    rejected.hello().await;
    rejected.identify(INVALID_TOKEN).await;
    rejected.expect_close(4004).await;
    drop(rejected);

    let token = server.login().await;
    let mut live = Connection::open(&server, PLAIN).await;
    live.hello().await;
    live.identify(&token).await;
    live.ready(&token).await;
    live.heartbeat().await;

    let independent_token = server.login().await;
    let mut independent = Connection::open(&server, PLAIN).await;
    independent.hello().await;
    independent.identify(&independent_token).await;
    independent.ready(&independent_token).await;

    assert_eq!(
        server
            .http("POST", "/v1/auth/logout", Some(&token), "")
            .await
            .0,
        204
    );
    assert_eq!(
        server
            .http("GET", "/v1/users/@me", Some(&token), "")
            .await
            .0,
        401
    );
    assert_eq!(live.output().await, json!({"op": 9, "d": false}));
    drop(live);
    independent.heartbeat().await;
    assert_eq!(
        server
            .http("GET", "/v1/users/@me", Some(&independent_token), "")
            .await
            .0,
        200
    );
    independent.disconnect().await;

    let mut revoked = Connection::open(&server, PLAIN).await;
    revoked.hello().await;
    revoked.identify(&token).await;
    revoked.expect_close(4004).await;
    drop(revoked);
    server.finish().await;
}

#[tokio::test]
async fn live_password_confirmed_logout_revokes_only_the_selected_owned_device() {
    let server = TestServer::start().await;
    let caller = server.login().await;
    let selected = server.login().await;
    let outsider = server.login_as(OUTSIDER_NAME, PASSWORD, OUTSIDER_ID).await;
    let mut gateway = Connection::open(&server, PLAIN).await;
    gateway.hello().await;
    gateway.identify(&selected).await;
    gateway.ready(&selected).await;

    let selection = [
        URL_SAFE_NO_PAD.encode(Sha256::digest(selected.as_bytes())),
        URL_SAFE_NO_PAD.encode(Sha256::digest(outsider.as_bytes())),
        URL_SAFE_NO_PAD.encode([1_u8; 32]),
    ];
    let path = "/v1/auth/sessions/logout";
    let no_proof = json!({"session_id_hashes": selection}).to_string();
    let (status, challenge) = server.http("POST", path, Some(&caller), &no_proof).await;
    assert_eq!(status, 403);
    assert_eq!(
        serde_json::from_slice::<Value>(&challenge).unwrap()["code"],
        "SUDO_MODE_REQUIRED"
    );
    let body = json!({"session_id_hashes": selection, "password": PASSWORD}).to_string();
    let (status, response) = server.http("POST", path, Some(&caller), &body).await;
    assert_eq!(status, 204);
    assert!(response.is_empty());
    assert_eq!(gateway.output().await, json!({"op": 9, "d": false}));
    drop(gateway);
    for (token, status) in [(&selected, 401), (&caller, 200), (&outsider, 200)] {
        assert_eq!(server.http("GET", "/v1/users/@me", Some(token), "").await.0, status);
    }
    assert_eq!(server.http("POST", path, Some(&caller), &body).await.0, 204);
    server.finish().await;
}

#[tokio::test]
async fn live_zstd_gateway_replays_unacknowledged_dispatches_before_resumed() {
    let server = TestServer::start().await;
    let token = server.login().await;
    let mut initial = Connection::open(&server, COMPRESSED).await;
    initial.hello().await;
    initial.identify(&token).await;
    let session_id = initial.ready(&token).await;
    let (mut resumed, replay) =
        exercise_retained_presence(initial, server.address, COMPRESSED, &token, &session_id).await;
    assert_eq!(
        replay[0],
        json!({"op":0,"t":"SESSIONS_REPLACE","s":3,"d":[
            {"session_id":"all","status":"dnd","afk":true,"mobile":false},
            {"session_id":"<socket-session>","status":"dnd","afk":true,"mobile":true},
        ]})
    );
    let latest = sequence(&replay[1]);
    assert_eq!(latest, 4);
    // A heartbeat ahead of the current sequence acknowledges only what exists.
    resumed.heartbeat_at(latest + 99).await;
    // A late heartbeat receives an ACK without rewinding the replay floor.
    resumed.heartbeat_at(latest - 1).await;
    drop(resumed);
    reject_resume(
        server.address,
        COMPRESSED,
        &token,
        &session_id,
        latest - 1,
        4007,
    )
    .await;
    reject_resume(server.address, PLAIN, &token, &session_id, latest + 1, 4007).await;

    let mut plain = Connection::open(&server, PLAIN).await;
    plain.hello().await;
    plain.resume(&token, &session_id, latest).await;
    check_resumed(&plain.output().await, latest);
    plain.heartbeat_at(latest).await;
    let live_event = plain.set_presence("idle", false, false).await;
    assert_eq!(sequence(&live_event), latest + 1);
    assert_eq!(live_event["d"][1]["session_id"], session_id);
    plain.disconnect().await;
    server.finish().await;
}

#[tokio::test]
async fn live_resume_checks_credentials_and_replaces_only_the_previous_gateway_socket() {
    let server = TestServer::start().await;
    let token = server.login().await;
    let other_token = server.login().await;
    let mut previous = Connection::open(&server, PLAIN).await;
    previous.hello().await;
    previous.identify(&token).await;
    let session_id = previous.ready(&token).await;
    previous.heartbeat().await;
    reject_resume(server.address, PLAIN, &other_token, &session_id, 1, 4004).await;
    previous.heartbeat().await;

    exercise_takeover_and_normal_close(
        previous,
        server.address,
        COMPRESSED,
        &token,
        &session_id,
        1,
    )
    .await;
    server.finish().await;
}

#[tokio::test]
async fn live_logout_discards_resume_state_for_a_disconnected_gateway_socket() {
    let server = TestServer::start().await;
    let token = server.login().await;
    let mut original = Connection::open(&server, COMPRESSED).await;
    original.hello().await;
    original.identify(&token).await;
    let session_id = original.ready(&token).await;
    original.heartbeat().await;
    drop(original);

    assert_eq!(
        server
            .http("POST", "/v1/auth/logout", Some(&token), "")
            .await
            .0,
        204
    );
    let mut revoked = Connection::open(&server, COMPRESSED).await;
    revoked.hello().await;
    revoked.resume(&token, &session_id, 1).await;
    assert_eq!(revoked.output().await, json!({"op": 9, "d": false}));
    revoked.identify(&token).await;
    revoked.expect_close(4004).await;
    drop(revoked);
    server.finish().await;
}

#[tokio::test]
#[ignore = "requires a disposable capture from the pinned reference launcher"]
async fn live_zstd_gateway_preserves_the_pinned_http_session_rpc_capture() {
    let scratch = PathBuf::from(
        env::var_os("FLUXER_GATEWAY_REFERENCE_SCRATCH")
            .expect("set FLUXER_GATEWAY_REFERENCE_SCRATCH to the reference scratch directory"),
    );
    let seed: Value = serde_json::from_slice(
        &fs::read(scratch.join("reference-seed.json")).expect("read the disposable reference seed"),
    )
    .expect("parse the disposable reference seed");
    let discovery: Value = serde_json::from_slice(
        &fs::read(scratch.join("reference-discovery.json")).expect("read the reference discovery"),
    )
    .expect("parse the reference discovery");
    let profile = &seed["profile"];
    let upstream = &seed["gateway_ready"];
    let accounts = json!([{
        "profile": profile,
        "password_hash": seed["password_hash"],
        "gateway_ready": upstream,
    }]);
    let server = TestServer::start_with(&accounts, &discovery).await;
    let token = server
        .login_as(
            seed["login"].as_str().expect("reference seed login"),
            seed["password"].as_str().expect("reference seed password"),
            profile["id"].as_str().expect("reference user ID"),
        )
        .await;

    let mut wire = Connection::open(&server, COMPRESSED).await;
    wire.hello().await;
    wire.identify(&token).await;
    let ready = wire.receive_ready(&token).await;
    assert!(
        ready["user"] == *profile,
        "READY user differs from the reference HTTP profile"
    );
    for &field in READY_FIELDS {
        let source = upstream
            .get(field)
            .unwrap_or_else(|| panic!("reference capture omitted READY {field}"));
        assert!(
            ready.get(field) == Some(source),
            "READY {field} differs from the reference session RPC"
        );
    }
    let candidate_session = ready["session_id"]
        .as_str()
        .expect("candidate Gateway session ID");
    let (mut wire, candidate_replay) =
        exercise_retained_presence(wire, server.address, COMPRESSED, &token, candidate_session)
            .await;
    wire.heartbeat_at(sequence(&candidate_replay[1])).await;
    wire.disconnect().await;
    server.finish().await;

    match (
        env::var_os("FLUXER_UPSTREAM_HTTP_PORT"),
        env::var_os("FLUXER_UPSTREAM_GATEWAY_PORT"),
    ) {
        (Some(http), Some(gateway)) => {
            let http = loopback_address(&http);
            let gateway = loopback_address(&gateway);
            compare_running_gateway(http, gateway, &seed, &ready, &candidate_replay).await;
        }
        (None, None) => {}
        _ => panic!("set both upstream loopback ports for a live Gateway comparison"),
    }
}

fn loopback_address(port: &std::ffi::OsStr) -> SocketAddr {
    let port = port
        .to_str()
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .expect("upstream environment values must be numeric loopback listener ports");
    SocketAddr::from(([127, 0, 0, 1], port))
}

async fn compare_running_gateway(
    http: SocketAddr,
    gateway: SocketAddr,
    seed: &Value,
    candidate: &Value,
    candidate_replay: &[Value; 2],
) {
    let user_id = seed["profile"]["id"].as_str().expect("reference user ID");
    let token = local_login(
        http,
        seed["login"].as_str().expect("reference seed login"),
        seed["password"].as_str().expect("reference seed password"),
        user_id,
    )
    .await;
    let mut upstream = Connection::open_at(gateway, UPSTREAM_COMPRESSED).await;
    upstream.hello().await;
    upstream.identify(&token).await;
    let ready = upstream.receive_ready(&token).await;
    for &field in READY_FIELDS
        .iter()
        .chain(["user", "users", "presences"].iter())
    {
        assert!(
            ready.get(field) == candidate.get(field),
            "live upstream READY {field} differs from the Rust Gateway"
        );
    }
    let session_id = ready["session_id"]
        .as_str()
        .expect("reference Gateway session ID");
    let (mut upstream, replay) =
        exercise_retained_presence(upstream, gateway, UPSTREAM_COMPRESSED, &token, session_id)
            .await;
    assert_eq!(
        &replay, candidate_replay,
        "live upstream replay differs from the Rust Gateway"
    );
    let latest = sequence(&replay[1]);
    upstream.heartbeat_at(latest).await;
    reject_resume(
        gateway,
        UPSTREAM_COMPRESSED,
        &token,
        session_id,
        latest - 1,
        4007,
    )
    .await;
    reject_resume(
        gateway,
        UPSTREAM_COMPRESSED,
        &token,
        session_id,
        latest + 1,
        4007,
    )
    .await;
    reject_resume(
        gateway,
        UPSTREAM_COMPRESSED,
        INVALID_TOKEN,
        session_id,
        latest,
        4004,
    )
    .await;

    exercise_takeover_and_normal_close(
        upstream,
        gateway,
        UPSTREAM_COMPRESSED,
        &token,
        session_id,
        latest,
    )
    .await;
    assert_eq!(
        local_http(http, "POST", "/v1/auth/logout", Some(&token), "")
            .await
            .0,
        204
    );
    let mut revoked = Connection::open_at(gateway, UPSTREAM_COMPRESSED).await;
    revoked.hello().await;
    revoked.identify(&token).await;
    revoked.expect_close(4004).await;
    println!(
        "Compared live pinned Gateway HELLO, READY, ACK, replay, RESUMED, takeover, termination and rejected credentials"
    );
}
