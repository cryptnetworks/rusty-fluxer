// SPDX-License-Identifier: AGPL-3.0-or-later

use argon2::{Algorithm, Argon2, Params, Version, password_hash::PasswordHasher as _};
use fluxer_rust_port::local_auth;
use futures_util::{SinkExt as _, StreamExt as _};
use perm_core::Permissions;
use serde_json::{Value, json};
use std::{env, fs, net::SocketAddr, path::PathBuf, time::Duration};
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

const PASSWORD: &str = "synthetic-guild-regression-password";
const GUILD: &str = "10";
const CHANNEL: &str = "100";
const HISTORY: &str = "/v1/channels/100/messages";
const JOINED_AT: &str = "2026-01-01T00:00:00.000Z";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct TestFiles(PathBuf);

impl TestFiles {
    fn new() -> Self {
        let path = env::temp_dir().join(format!(
            "fluxer-live-guild-{:016x}",
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("sessions.redb"));
        let _ = fs::remove_dir(&self.0);
    }
}

struct TestServer {
    address: SocketAddr,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl TestServer {
    async fn start(files: &TestFiles, accounts: &Value, discovery: &Value, world: &Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = local_auth::router_with_guilds(
            accounts.to_string().as_bytes(),
            discovery.to_string().as_bytes(),
            &files.0.join("sessions.redb"),
            None,
            Some(world.to_string().as_bytes()),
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
            shutdown,
            task,
        }
    }

    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        self.task.await.unwrap();
    }
}

fn partial(id: &str, username: &str) -> Value {
    json!({
        "id":id, "username":username, "discriminator":"0000", "global_name":null,
        "avatar":null, "avatar_color":null, "flags":0,
    })
}

fn fixture() -> (Value, Value, Value) {
    let hash = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(1024, 1, 1, None).unwrap(),
    )
    .hash_password_with_salt(PASSWORD.as_bytes(), b"fixture-guild-test")
    .unwrap()
    .to_string();
    let accounts: Vec<_> = [("1", "owner"), ("2", "member"), ("3", "outsider")]
        .into_iter()
        .map(|(id, name)| {
            let mut profile = partial(id, name);
            profile["mfa_enabled"] = json!(false);
            profile["has_password"] = json!(true);
            profile["verified"] = json!(true);
            profile["email"] = Value::Null;
            json!({
                "profile":profile, "password_hash":hash,
                "gateway_ready":{
                    "user_settings":{}, "notes":{}, "guilds":[], "relationships":[],
                    "private_channels":[], "read_states":[], "user_guild_settings":[],
                    "favorite_memes":[], "pinned_dms":[], "webauthn_credentials":[],
                    "country_code":"US", "geoip_country_code":null, "rtc_regions":[],
                }
            })
        })
        .collect();
    let discovery = json!({
        "features":{"self_hosted":true,"account_identity":"username","emails_enabled":false},
        "captcha":{"provider":"none"},"sso":{"enabled":false,"enforced":false},
        "endpoints":{"webapp":"http://127.0.0.1"},
    });
    let permissions =
        Permissions::VIEW_CHANNEL | Permissions::SEND_MESSAGES | Permissions::READ_MESSAGE_HISTORY;
    let guild = json!({"id":GUILD, "owner_id":"1", "name":"Disposable guild"});
    let roles = json!([{"id":GUILD, "permissions":permissions.bits().to_string()}]);
    let channel = json!({
        "id":CHANNEL, "guild_id":GUILD, "type":0, "name":"general",
        "permission_overwrites":[], "last_message_id":"101",
    });
    let members = json!([
        {"user":partial("1","owner"), "roles":[], "joined_at":JOINED_AT, "nick":null},
        {"user":partial("2","member"), "roles":[], "joined_at":JOINED_AT, "nick":null},
    ]);
    let ready = json!({
        "id":GUILD, "properties":guild, "channels":[channel], "roles":roles, "members":members,
        "emojis":[], "stickers":[], "member_count":2, "online_count":0,
        "presences":[], "voice_states":[], "threads":[], "joined_at":JOINED_AT,
    });
    let world = json!({
        "guilds":[{
            "guild":guild, "roles":roles, "channels":[channel], "members":members,
            "listings":{"1":guild,"2":guild}, "ready":{"1":ready,"2":ready}
        }],
        "messages":[{
            "id":"101","channel_id":CHANNEL,"author":partial("1","owner"),
            "content":"Imported history","type":0,"flags":0,
            "timestamp":"2015-01-01T00:00:00.000Z","edited_timestamp":null,
            "pinned":false,"mention_everyone":false,"tts":false,"mentions":[],
            "mention_roles":[],"embeds":[],"attachments":[],"stickers":[],
        }],
    });
    (json!(accounts), discovery, world)
}

async fn http(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    data: Option<Value>,
) -> (u16, Value) {
    let body = data.map_or_else(String::new, |data| data.to_string());
    let authorization =
        token.map_or_else(String::new, |token| format!("Authorization: {token}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n{authorization}\r\n{body}",
        body.len()
    );
    let mut connection = TcpStream::connect(address).await.unwrap();
    connection.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    connection.read_to_end(&mut bytes).await.unwrap();
    let separator = bytes
        .windows(4)
        .position(|pair| pair == b"\r\n\r\n")
        .unwrap();
    let headers = std::str::from_utf8(&bytes[..separator]).unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = &bytes[separator + 4..];
    (
        status,
        if body.is_empty() {
            Value::Null
        } else if headers.lines().any(|header| {
            header
                .to_ascii_lowercase()
                .starts_with("content-type: text/plain")
        }) {
            Value::String(std::str::from_utf8(body).unwrap().to_owned())
        } else {
            serde_json::from_slice(body).unwrap()
        },
    )
}

async fn login(address: SocketAddr, username: &str, user_id: &str) -> String {
    let (status, body) = http(
        address,
        "POST",
        "/v1/auth/login",
        None,
        Some(json!({"login":username,"password":PASSWORD})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["user_id"], user_id);
    body["token"].as_str().unwrap().to_owned()
}

async fn receive(socket: &mut Socket) -> Value {
    let packet = socket.next().await.unwrap().unwrap();
    let Message::Text(packet) = packet else {
        panic!("expected a JSON Gateway frame")
    };
    serde_json::from_str(packet.as_str()).unwrap()
}

async fn send(socket: &mut Socket, packet: Value) {
    socket
        .send(Message::Text(packet.to_string().into()))
        .await
        .unwrap();
}

async fn connect(address: SocketAddr) -> Socket {
    let (mut socket, upgrade) = connect_async(format!("ws://{address}/gateway?v=1&encoding=json"))
        .await
        .unwrap();
    assert_eq!(upgrade.status().as_u16(), 101);
    assert_eq!(
        receive(&mut socket).await,
        json!({"op":10,"d":{"heartbeat_interval":41_250}}),
    );
    socket
}

async fn identify(address: SocketAddr, token: &str, user_id: &str) -> (Socket, Value) {
    let mut socket = connect(address).await;
    send(
        &mut socket,
        json!({"op":2,"d":{"token":token,"flags":0,
        "properties":{"os":"windows","browser":"Chrome","device":"Chrome"}}}),
    )
    .await;
    let ready = receive(&mut socket).await;
    assert_eq!(ready["t"], "READY");
    assert_eq!(ready["s"], 1);
    assert_eq!(ready["d"]["user"]["id"], user_id);
    (socket, ready["d"].clone())
}

async fn dispatch(socket: &mut Socket, event: &str) -> Value {
    let packet = timeout(Duration::from_secs(2), receive(socket))
        .await
        .expect("expected Gateway dispatch before deadline");
    assert_eq!(packet["t"], event);
    packet["d"].clone()
}

#[tokio::test]
async fn private_channel_role_grant_loss_and_restart_apply_to_http_and_gateway() {
    let files = TestFiles::new();
    let (accounts, discovery, mut world) = fixture();
    let guild = &mut world["guilds"][0];
    guild["roles"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"11","permissions":"0"}));
    guild["members"][1]["roles"] = json!(["11"]);
    let server = TestServer::start(&files, &accounts, &discovery, &world).await;
    let address = server.address;
    let owner = login(address, "owner", "1").await;
    let member = login(address, "member", "2").await;
    let outsider = login(address, "outsider", "3").await;
    let (mut owner_ws, _) = identify(address, &owner, "1").await;
    let (mut member_ws, _) = identify(address, &member, "2").await;
    let (mut outsider_ws, _) = identify(address, &outsider, "3").await;
    let view = Permissions::VIEW_CHANNEL.bits().to_string();
    let guild_channels = "/v1/guilds/10/channels";
    let form = json!({"type":0, "name":"Private room", "permission_overwrites":[
        {"id":GUILD, "type":0, "allow":"0", "deny":view}
    ]});
    assert_eq!(
        http(address, "POST", guild_channels, None, Some(form.clone()))
            .await
            .0,
        401
    );
    assert_eq!(
        http(
            address,
            "POST",
            guild_channels,
            Some(&member),
            Some(form.clone())
        )
        .await
        .0,
        403
    );
    let (status, created) = http(address, "POST", guild_channels, Some(&owner), Some(form)).await;
    assert_eq!(status, 200, "{created}");
    let channel = created["id"].as_str().unwrap();
    assert_eq!(dispatch(&mut owner_ws, "CHANNEL_CREATE").await, created);
    let path = format!("/v1/channels/{channel}");
    let messages = format!("{path}/messages");
    let role = format!("{path}/permissions/11");
    let post = Some(json!({"content":"disposable private message"}));
    let unknown = json!({"code":"UNKNOWN_CHANNEL","message":"Channel wasn't found."});
    assert_eq!(
        http(address, "GET", &path, Some(&member), None).await,
        (404, unknown.clone())
    );
    assert_eq!(
        http(address, "GET", &messages, Some(&member), None).await,
        (404, unknown.clone())
    );
    assert_eq!(
        http(address, "POST", &messages, Some(&member), post.clone()).await,
        (404, unknown.clone())
    );
    let (_, list) = http(address, "GET", guild_channels, Some(&member), None).await;
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != channel)
    );
    assert_eq!(
        http(address, "GET", &path, Some(&outsider), None).await.0,
        403
    );
    assert_eq!(
        http(address, "POST", &messages, Some(&owner), post.clone())
            .await
            .0,
        200
    );
    let first_message = dispatch(&mut owner_ws, "MESSAGE_CREATE").await;
    assert_eq!(first_message["channel_id"], channel);
    assert!(
        timeout(Duration::from_millis(70), member_ws.next())
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(70), outsider_ws.next())
            .await
            .is_err()
    );

    let allow = json!({"type":0,"allow":view,"deny":"0"});
    assert_eq!(
        http(address, "PUT", &role, Some(&member), Some(allow.clone()))
            .await
            .0,
        403
    );
    assert_eq!(
        http(address, "PUT", &role, Some(&owner), Some(allow))
            .await
            .0,
        204
    );
    let current = dispatch(&mut owner_ws, "CHANNEL_UPDATE").await;
    assert_eq!(current["last_message_id"], first_message["id"]);
    assert_eq!(dispatch(&mut member_ws, "CHANNEL_CREATE").await, current);
    assert_eq!(dispatch(&mut member_ws, "CHANNEL_UPDATE").await, current);
    let (status, history) = http(address, "GET", &messages, Some(&member), None).await;
    assert_eq!(status, 200);
    assert_eq!(history[0]["content"], "disposable private message");
    assert_eq!(
        http(address, "POST", &messages, Some(&member), post.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        dispatch(&mut owner_ws, "MESSAGE_CREATE").await,
        dispatch(&mut member_ws, "MESSAGE_CREATE").await
    );

    let (detached, ready) = identify(address, &member, "2").await;
    disconnect(detached, CloseCode::Away).await;
    assert_eq!(
        http(address, "POST", &messages, Some(&owner), post.clone())
            .await
            .0,
        200
    );
    dispatch(&mut owner_ws, "MESSAGE_CREATE").await;
    dispatch(&mut member_ws, "MESSAGE_CREATE").await;
    assert_eq!(
        http(address, "DELETE", &role, Some(&owner), None).await.0,
        204
    );
    dispatch(&mut owner_ws, "CHANNEL_UPDATE").await;
    assert_eq!(
        dispatch(&mut member_ws, "CHANNEL_DELETE").await,
        json!({"id":channel,"guild_id":GUILD})
    );
    let mut resume = connect(address).await;
    send(
        &mut resume,
        json!({"op":6,"d":{"token":member,"session_id":ready["session_id"],"seq":1}}),
    )
    .await;
    assert_eq!(
        timeout(Duration::from_secs(2), receive(&mut resume))
            .await
            .unwrap(),
        json!({"op":9,"d":false})
    );
    assert_eq!(
        http(address, "GET", &messages, Some(&member), None).await,
        (404, unknown.clone())
    );
    assert_eq!(
        http(address, "POST", &messages, Some(&owner), post).await.0,
        200
    );
    dispatch(&mut owner_ws, "MESSAGE_CREATE").await;
    assert!(
        timeout(Duration::from_millis(70), member_ws.next())
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(70), outsider_ws.next())
            .await
            .is_err()
    );
    for socket in [owner_ws, member_ws, outsider_ws, resume] {
        disconnect(socket, CloseCode::Normal).await;
    }
    server.stop().await;

    let restarted = TestServer::start(&files, &accounts, &discovery, &world).await;
    assert_eq!(
        http(restarted.address, "GET", &path, Some(&owner), None)
            .await
            .0,
        200
    );
    assert_eq!(
        http(restarted.address, "GET", &path, Some(&member), None).await,
        (404, unknown)
    );
    restarted.stop().await;
}

#[tokio::test]
async fn stopped_backup_preserves_history_and_token_revocation() {
    let original = TestFiles::new();
    let copy = TestFiles::new();
    let (accounts, discovery, world) = fixture();
    let server = TestServer::start(&original, &accounts, &discovery, &world).await;
    let user = login(server.address, "owner", "1").await;
    let revoked = login(server.address, "owner", "1").await;
    let (mut socket, _) = identify(server.address, &user, "1").await;
    let send_message = |content: &str| Some(json!({"content":content}));
    assert_eq!(
        http(
            server.address,
            "POST",
            HISTORY,
            Some(&user),
            send_message("Before backup")
        )
        .await
        .0,
        200
    );
    let checkpoint = dispatch(&mut socket, "MESSAGE_CREATE").await;
    assert_eq!(checkpoint["content"], "Before backup");
    assert_eq!(
        http(
            server.address,
            "POST",
            HISTORY,
            Some(&user),
            send_message(&"a".repeat(16 * 1024))
        )
        .await
        .0,
        413
    );
    let (status, history) = http(server.address, "GET", HISTORY, Some(&user), None).await;
    assert_eq!(status, 200);
    assert_eq!(history.as_array().unwrap().len(), 2);
    assert_eq!(history[0]["id"], checkpoint["id"]);
    assert_eq!(
        http(
            server.address,
            "POST",
            "/v1/auth/logout",
            Some(&revoked),
            None
        )
        .await
        .0,
        204
    );
    disconnect(socket, CloseCode::Normal).await;
    server.stop().await;
    fs::copy(
        original.0.join("sessions.redb"),
        copy.0.join("sessions.redb"),
    )
    .unwrap();

    let original_server = TestServer::start(&original, &accounts, &discovery, &world).await;
    assert_eq!(
        http(
            original_server.address,
            "POST",
            HISTORY,
            Some(&user),
            send_message("After backup")
        )
        .await
        .0,
        200
    );
    let (status, history) = http(original_server.address, "GET", HISTORY, Some(&user), None).await;
    assert_eq!(status, 200);
    assert_eq!(history[0]["content"], "After backup");
    original_server.stop().await;

    let restored = TestServer::start(&copy, &accounts, &discovery, &world).await;
    let (status, history) = http(restored.address, "GET", HISTORY, Some(&user), None).await;
    assert_eq!(status, 200);
    assert_eq!(history.as_array().unwrap().len(), 2);
    assert_eq!(history[0]["id"], checkpoint["id"]);
    assert_eq!(
        http(restored.address, "GET", HISTORY, Some(&revoked), None)
            .await
            .0,
        401
    );
    assert_eq!(
        http(restored.address, "GET", HISTORY, None, None).await.0,
        401
    );
    restored.stop().await;
}

async fn disconnect(mut socket: Socket, code: CloseCode) {
    socket
        .close(Some(CloseFrame {
            code,
            reason: "".into(),
        }))
        .await
        .unwrap();
    let event = socket.next().await.unwrap().unwrap();
    assert!(matches!(event, Message::Close(Some(frame)) if frame.code == code));
}

#[tokio::test]
async fn populated_guild_checks_channel_permissions_and_replays_missed_messages() {
    timeout(Duration::from_secs(10), exercise())
        .await
        .expect("local guild workflow timed out");
}

async fn exercise() {
    let files = TestFiles::new();
    let (accounts, discovery, world) = fixture();
    let server = TestServer::start(&files, &accounts, &discovery, &world).await;
    let address = server.address;

    let owner = login(address, "owner", "1").await;
    let member = login(address, "member", "2").await;
    let outsider = login(address, "outsider", "3").await;
    let posting = json!({"content":"First live message","nonce":"message-one"});
    let (status, rejected) = http(
        address,
        "POST",
        HISTORY,
        Some(&owner),
        Some(posting.clone()),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(
        rejected["errors"][0]["code"],
        "MUST_START_SESSION_BEFORE_SENDING"
    );

    let (mut sender, owner_ready) = identify(address, &owner, "1").await;
    assert_eq!(owner_ready["guilds"][0]["channels"][0]["id"], CHANNEL);
    let (mut receiver, member_ready) = identify(address, &member, "2").await;
    assert_eq!(member_ready["guilds"][0]["id"], GUILD);
    let session_id = member_ready["session_id"].as_str().unwrap();
    let (mut excluded, outsider_ready) = identify(address, &outsider, "3").await;
    assert_eq!(outsider_ready["guilds"], json!([]));

    let (status, guilds) = http(address, "GET", "/v1/users/@me/guilds", Some(&member), None).await;
    assert_eq!(status, 200);
    assert_eq!(guilds[0]["id"], GUILD);
    let (status, channels) = http(
        address,
        "GET",
        "/v1/guilds/10/channels",
        Some(&member),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(channels[0]["id"], CHANNEL);
    let (status, history) = http(address, "GET", HISTORY, Some(&member), None).await;
    assert_eq!(status, 200);
    assert_eq!(history[0]["content"], "Imported history");
    for (method, body) in [("GET", None), ("POST", Some(posting.clone()))] {
        let (status, error) = http(address, method, HISTORY, Some(&outsider), body).await;
        assert_eq!(status, 403);
        assert_eq!(error["code"], "MISSING_PERMISSIONS");
    }

    let (status, message) = http(address, "POST", HISTORY, Some(&owner), Some(posting)).await;
    assert_eq!(status, 200);
    let message_path = format!("{HISTORY}/{}", message["id"].as_str().unwrap());
    let live = receive(&mut receiver).await;
    assert_eq!(live["t"], "MESSAGE_CREATE");
    assert_eq!(live["s"], 2);
    assert_eq!(live["d"]["id"], message["id"]);
    assert_eq!(live["d"]["guild_id"], GUILD);
    assert_eq!(live["d"]["channel_type"], 0);
    assert_eq!(live["d"]["nonce"], "message-one");
    assert_eq!(live["d"]["member"]["joined_at"], JOINED_AT);
    assert_eq!(receive(&mut sender).await, live);
    send(&mut receiver, json!({"op":1,"d":2})).await;
    assert_eq!(receive(&mut receiver).await, json!({"op":11}));
    disconnect(receiver, CloseCode::Library(4000)).await;

    let (status, denied) = http(
        address,
        "PATCH",
        &message_path,
        Some(&member),
        Some(json!({"content":"Forbidden edit"})),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(denied["code"], "CANNOT_EDIT_OTHER_USER_MESSAGE");
    let (status, edited) = http(
        address,
        "PATCH",
        &message_path,
        Some(&owner),
        Some(json!({"content":"Edited during disconnect"})),
    )
    .await;
    assert_eq!(status, 200);
    assert!(edited["edited_timestamp"].is_string());
    let update = receive(&mut sender).await;
    assert_eq!(update["t"], "MESSAGE_UPDATE");
    assert_eq!(update["d"]["content"], edited["content"]);
    assert_eq!(
        http(address, "DELETE", &message_path, Some(&owner), None)
            .await
            .0,
        204
    );
    let deletion = receive(&mut sender).await;
    assert_eq!(deletion["t"], "MESSAGE_DELETE");
    assert_eq!(deletion["d"]["id"], message["id"]);
    disconnect(sender, CloseCode::Normal).await;

    let (status, second) = http(
        address,
        "POST",
        HISTORY,
        Some(&owner),
        Some(json!({"content":"Sent after disconnect"})),
    )
    .await;
    assert_eq!(status, 200);
    let mut resumed = connect(address).await;
    send(
        &mut resumed,
        json!({"op":6,"d":{"token":member,"session_id":session_id,"seq":2}}),
    )
    .await;
    assert_eq!(receive(&mut resumed).await, update);
    assert_eq!(receive(&mut resumed).await, deletion);
    let replayed_create = receive(&mut resumed).await;
    assert_eq!(replayed_create["t"], "MESSAGE_CREATE");
    assert_eq!(replayed_create["s"], 5);
    assert_eq!(replayed_create["d"]["id"], second["id"]);
    assert_eq!(
        receive(&mut resumed).await,
        json!({"op":0,"t":"RESUMED","s":5,"d":{}})
    );

    let (status, found) = http(address, "GET", HISTORY, Some(&member), None).await;
    assert_eq!(status, 200);
    assert_eq!(found[0]["id"], second["id"]);
    assert_eq!(found[1]["id"], "101");
    assert_eq!(found.as_array().unwrap().len(), 2);
    assert_eq!(
        http(address, "GET", &message_path, Some(&member), None)
            .await
            .0,
        404
    );

    let preload = json!({"op":8,"d":{
        "guild_id":GUILD,"user_ids":["1"],"presences":true,"nonce":"member-preload",
    }});
    send(&mut resumed, preload.clone()).await;
    let chunk = receive(&mut resumed).await;
    assert_eq!(chunk["op"], 0);
    assert_eq!(chunk["t"], "GUILD_MEMBERS_CHUNK");
    assert_eq!(chunk["d"]["guild_id"], GUILD);
    assert_eq!(chunk["d"]["nonce"], "member-preload");
    assert_eq!(chunk["d"]["chunk_index"], 0);
    assert_eq!(chunk["d"]["chunk_count"], 1);
    assert_eq!(
        chunk["d"]["members"],
        json!([world["guilds"][0]["members"][0]])
    );

    send(&mut excluded, preload).await;
    send(&mut excluded, json!({"op":1,"d":1})).await;
    assert_eq!(receive(&mut excluded).await, json!({"op":11}));
    assert!(
        timeout(Duration::from_millis(100), excluded.next())
            .await
            .is_err()
    );
    disconnect(excluded, CloseCode::Normal).await;
    disconnect(resumed, CloseCode::Normal).await;
    server.stop().await;
}

#[tokio::test]
async fn gateway_send_admission_survives_reopen_and_token_rotation() {
    timeout(
        Duration::from_secs(10),
        exercise_durable_gateway_admission(),
    )
    .await
    .expect("durable Gateway admission workflow timed out");
}

async fn exercise_durable_gateway_admission() {
    let files = TestFiles::new();
    let (accounts, discovery, world) = fixture();
    let server = TestServer::start(&files, &accounts, &discovery, &world).await;
    let owner = login(server.address, "owner", "1").await;
    let posting = json!({"content":"Posted without re-identifying after restart"});
    let (status, denied) = http(
        server.address,
        "POST",
        HISTORY,
        Some(&owner),
        Some(posting.clone()),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(
        denied["errors"][0]["code"],
        "MUST_START_SESSION_BEFORE_SENDING"
    );

    let (socket, ready) = identify(server.address, &owner, "1").await;
    assert_eq!(ready["user"]["flags"], 0);
    disconnect(socket, CloseCode::Normal).await;
    assert_eq!(
        http(
            server.address,
            "POST",
            "/v1/auth/logout",
            Some(&owner),
            None
        )
        .await
        .0,
        204
    );
    server.stop().await;

    let reopened = TestServer::start(&files, &accounts, &discovery, &world).await;
    let fresh_owner = login(reopened.address, "owner", "1").await;
    assert_ne!(owner, fresh_owner);
    let (status, message) = http(
        reopened.address,
        "POST",
        HISTORY,
        Some(&fresh_owner),
        Some(posting.clone()),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(message["content"], posting["content"]);
    let (status, profile) = http(
        reopened.address,
        "GET",
        "/v1/users/@me",
        Some(&fresh_owner),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(profile["flags"], 0);

    let member = login(reopened.address, "member", "2").await;
    let (status, denied) = http(
        reopened.address,
        "POST",
        HISTORY,
        Some(&member),
        Some(posting),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(
        denied["errors"][0]["code"],
        "MUST_START_SESSION_BEFORE_SENDING"
    );
    reopened.stop().await;
}
