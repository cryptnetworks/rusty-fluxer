// SPDX-License-Identifier: AGPL-3.0-or-later

//! Password sign-in and current-user reads for a disposable self-hosted instance.

use crate::{
    add_api_headers,
    auth_sessions::{SessionMetadata, SessionStore, StoredSession, session_token, token_hash},
    gateway_live,
    gateway_sessions::GatewaySessions,
    invalid_data, json_response,
    session_client_info::{mask_ip, parse_reported_client_os, session_client_info},
};
use argon2::{
    Argon2,
    password_hash::{PasswordVerifier, phc::PasswordHash},
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, State, rejection::BytesRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use url::Url;

const DUMMY_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$fT6tGpAyxFiz+n1RbkRqWQ$v05UT17QGeqhsgRjcVjIWcGw6gUDYeCcAA8FiZ63MtA";
const LOCAL_LOGIN_WINDOW: Duration = Duration::from_secs(15 * 60);
const LOCAL_LOGIN_ATTEMPTS: usize = 20;
const PASSWORD_WORKERS: usize = 2;

pub(crate) struct Account {
    id: u64,
    discriminator: u16,
    password_hash: String,
    profile: Bytes,
    partial_profile: Value,
    pub(crate) gateway_ready: Option<Value>,
}

pub(crate) struct LocalAuth {
    accounts: HashMap<String, Arc<Account>>,
    accounts_by_id: HashMap<u64, Arc<Account>>,
    sessions: SessionStore,
    attempts: Mutex<VecDeque<Instant>>,
    password_workers: Arc<Semaphore>,
    version: HeaderValue,
    origins: Vec<String>,
    primary_host: Option<String>,
    product_name: String,
    loopback_test_location: Option<Value>,
    pub(crate) gateway_sessions: Option<Arc<GatewaySessions>>,
}

impl LocalAuth {
    pub(crate) fn gateway_account(&self, digest: &[u8; 32]) -> io::Result<Option<Arc<Account>>> {
        Ok(self
            .sessions
            .resolve_hash(digest)?
            .and_then(|id| self.accounts_by_id.get(&id).cloned()))
    }
}

/// Adds opt-in password and session routes for imported disposable accounts.
/// The host serving these routes must bind a loopback address.
pub fn router(
    accounts_json: &[u8],
    discovery_json: &[u8],
    session_path: &Path,
    loopback_test_location: Option<&str>,
) -> io::Result<Router> {
    let discovery: Value = serde_json::from_slice(discovery_json)?;
    if discovery["features"]["self_hosted"] != true
        || discovery["features"]["account_identity"] != "username"
        || discovery["features"]["emails_enabled"] != false
        || discovery["captcha"]["provider"] != "none"
        || discovery["sso"]["enabled"] != false
        || discovery["sso"]["enforced"] != false
    {
        return Err(invalid_data(
            "local authentication requires username self-hosting with email, CAPTCHA, and SSO disabled",
        ));
    }

    let accounts: Value = serde_json::from_slice(accounts_json)?;
    let accounts = accounts
        .as_array()
        .filter(|array| !array.is_empty())
        .ok_or_else(|| invalid_data("local account file must be a nonempty JSON array"))?;
    let mut by_username = HashMap::with_capacity(accounts.len());
    let mut by_id = HashMap::with_capacity(accounts.len());
    for item in accounts {
        let profile = &item["profile"];
        let id = profile["id"]
            .as_str()
            .and_then(|id| {
                id.parse::<i64>()
                    .ok()
                    .filter(|parsed| *parsed > 0 && parsed.to_string() == id)
            })
            .ok_or_else(|| invalid_data("account profile needs a positive snowflake string"))?
            as u64;
        let username = profile["username"]
            .as_str()
            .filter(|name| valid_username(name))
            .ok_or_else(|| invalid_data("account profile has an invalid username"))?;
        let discriminator = profile["discriminator"]
            .as_str()
            .filter(|value| value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| invalid_data("account profile has an invalid discriminator"))?;
        if profile["mfa_enabled"] != false
            || profile["has_password"] != true
            || profile["bot"] == true
            || profile["system"] == true
            || ["password", "password_hash", "token"]
                .iter()
                .any(|name| profile.get(name).is_some())
        {
            return Err(invalid_data(
                "account profile must describe a local password account without MFA or embedded credentials",
            ));
        }
        let password_hash = item["password_hash"]
            .as_str()
            .filter(|hash| supported_hash(hash))
            .ok_or_else(|| {
                invalid_data("account password_hash is not a supported Argon2id PHC string")
            })?;
        let account = Arc::new(Account {
            id,
            discriminator,
            password_hash: password_hash.to_owned(),
            profile: serde_json::to_vec(profile)?.into(),
            partial_profile: partial_profile(profile),
            gateway_ready: item
                .get("gateway_ready")
                .map(|ready| gateway_live::prepare_ready(ready, profile))
                .transpose()?,
        });
        if by_username
            .insert(username.to_ascii_lowercase(), account.clone())
            .is_some()
            || by_id.insert(id, account).is_some()
        {
            return Err(invalid_data(
                "local account file contains duplicate usernames or IDs",
            ));
        }
    }

    let endpoint = |key: &str| {
        discovery["endpoints"][key]
            .as_str()
            .and_then(|url| Url::parse(url).ok())
    };
    let origins = [endpoint("webapp"), endpoint("marketing")]
        .into_iter()
        .flatten()
        .map(|url| url.origin().ascii_serialization())
        .collect();
    let primary_host = endpoint("webapp").and_then(|url| url.host_str().map(str::to_owned));
    let version = HeaderValue::from_str(discovery["version"].as_str().unwrap_or("dev"))
        .map_err(|_| invalid_data("discovery version is invalid as a response header"))?;
    let enable_gateway = by_id
        .values()
        .any(|account| account.gateway_ready.is_some());
    let auth = Arc::new(LocalAuth {
        accounts: by_username,
        accounts_by_id: by_id,
        sessions: SessionStore::open(session_path)?,
        attempts: Mutex::new(VecDeque::new()),
        password_workers: Arc::new(Semaphore::new(PASSWORD_WORKERS)),
        version,
        origins,
        primary_host,
        product_name: discovery["app_public"]["branding"]["product_name"].as_str().unwrap_or("Fluxer").to_owned(),
        loopback_test_location: loopback_test_location.map(|location| {
            let mut parts = location.splitn(3, ',').map(str::trim).map(|part| (!part.is_empty()).then_some(part));
            json!({"city": parts.next().flatten(), "region": parts.next().flatten(), "country": parts.next().flatten()})
        }),
        gateway_sessions: enable_gateway.then(|| Arc::new(GatewaySessions::default())),
    });

    let login_route = post(login).options(preflight);
    let me_route = get(current_user).options(preflight);
    let logout_route = post(logout).options(preflight);
    let sessions_route = get(list_sessions).options(preflight);
    let http = Router::new()
        .route("/auth/login", login_route.clone())
        .route("/v1/auth/login", login_route)
        .route("/users/@me", me_route.clone())
        .route("/v1/users/@me", me_route)
        .route("/auth/logout", logout_route.clone())
        .route("/v1/auth/logout", logout_route)
        .route("/auth/sessions", sessions_route.clone())
        .route("/v1/auth/sessions", sessions_route)
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Arc::clone(&auth));
    Ok(match &auth.gateway_sessions {
        Some(sessions) => http.merge(gateway_live::router(
            Arc::clone(&auth),
            Arc::clone(sessions),
        )),
        None => http,
    })
}

fn supported_hash(hash: &str) -> bool {
    let prefix = "$argon2id$v=19$";
    let Some((parameters, _)) = hash
        .strip_prefix(prefix)
        .and_then(|hash| hash.split_once('$'))
    else {
        return false;
    };
    let mut pairs = parameters.split(',');
    for (name, max) in [("m=", 131_072), ("t=", 10), ("p=", 8)] {
        let value = pairs
            .next()
            .and_then(|pair| pair.strip_prefix(name))
            .and_then(|value| value.parse::<u32>().ok());
        if !value.is_some_and(|value| (1..=max).contains(&value)) {
            return false;
        }
    }
    pairs.next().is_none() && PasswordHash::new(hash).is_ok()
}

fn valid_username(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn partial_profile(profile: &Value) -> Value {
    Value::Object(
        [
            "id",
            "username",
            "discriminator",
            "global_name",
            "avatar",
            "avatar_color",
            "flags",
            "mention_flags",
        ]
        .into_iter()
        .filter_map(|key| {
            profile.get(key).map(|value| {
                let hide = profile["profile_restricted"] == true
                    && matches!(key, "global_name" | "avatar");
                (
                    key.to_owned(),
                    if hide { Value::Null } else { value.clone() },
                )
            })
        })
        .collect(),
    )
}

fn normalized(value: &str) -> String {
    value
        .replace(['\u{c}', '\u{202e}'], "")
        .trim_matches(|ch: char| ch == '\u{feff}' || (ch != '\u{85}' && ch.is_whitespace()))
        .to_owned()
}

fn lookup_account(auth: &LocalAuth, field: &str, input: &str) -> Option<Arc<Account>> {
    let mut input = input;
    if field == "email"
        && let Some((local, host)) = input.split_once('@')
    {
        let host = host.trim_end_matches('.');
        if !auth
            .primary_host
            .as_deref()
            .is_some_and(|primary| primary.trim_end_matches('.').eq_ignore_ascii_case(host))
        {
            return None;
        }
        input = local;
    }
    let (name, discriminator) = match input.split_once('#') {
        Some((name, tag))
            if (1..=4).contains(&tag.len()) && tag.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            (name, Some(tag.parse::<u16>().ok()?))
        }
        Some(_) => return None,
        None => (input, None),
    };
    if !valid_username(name) {
        return None;
    }
    let account = auth.accounts.get(&name.to_ascii_lowercase())?;
    discriminator
        .is_none_or(|tag| tag == account.discriminator)
        .then(|| Arc::clone(account))
}

async fn login(
    State(auth): State<Arc<LocalAuth>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let response = match body {
        Ok(body) => {
            let user_agent = get_text_header(&headers, header::USER_AGENT.as_str());
            let reported_os = parse_reported_client_os(
                user_agent,
                get_text_header(&headers, "x-fluxer-client-properties"),
            );
            let peer_ip = peer.map(|Extension(ConnectInfo(address))| address.ip());
            perform_login(
                Arc::clone(&auth),
                &body,
                SessionMetadata {
                    last_used_ms: 0,
                    peer_ip,
                    user_agent: user_agent.map(str::to_owned),
                    reported_os,
                },
            )
            .await
        }
        Err(error) => failure(
            error.status(),
            "REQUEST_ENTITY_TOO_LARGE",
            "Request body is too large.",
        ),
    };
    with_api_headers(&auth, &headers, response)
}

fn get_text_header<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers
        .get(key)?
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn timestamp_ms() -> io::Result<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(duration.as_millis()).map_err(io::Error::other)
}

async fn perform_login(
    auth: Arc<LocalAuth>,
    body: &[u8],
    mut metadata: SessionMetadata,
) -> Response {
    let Ok(Value::Object(data)) = serde_json::from_slice(body) else {
        return form_error(json!([]));
    };
    let field = if data.contains_key("email") {
        "email"
    } else {
        "login"
    };
    let login = data
        .get(field)
        .and_then(Value::as_str)
        .map(normalized)
        .unwrap_or_default();
    let password = data
        .get("password")
        .and_then(Value::as_str)
        .map(normalized)
        .unwrap_or_default();
    if login.is_empty()
        || login.encode_utf16().count() > 320
        || !(8..=256).contains(&password.encode_utf16().count())
    {
        return form_error(json!([]));
    }
    if data.get("invite_code").is_some_and(|value| {
        !value.is_null() && value.as_str().is_none_or(|value| !value.is_empty())
    }) {
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "NOT_IMPLEMENTED",
            "Invite acceptance is unavailable.",
        );
    }
    let Ok(permit) = Arc::clone(&auth.password_workers).try_acquire_owned() else {
        return unavailable();
    };
    if let Some(retry) = mark_attempt(&auth) {
        let mut response = error_json(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "code": "RATE_LIMITED", "message": "You're being rate limited.", "global": false, "retry_after": retry,
            }),
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry));
        return response;
    }
    let account = lookup_account(&auth, field, &login);
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let phc = account
            .as_ref()
            .map_or(DUMMY_HASH, |account| account.password_hash.as_str());
        let verified = PasswordHash::new(phc).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        });
        if let (true, Some(account)) = (verified, account) {
            metadata.last_used_ms = timestamp_ms()?;
            let token = auth.sessions.issue_with_metadata(account.id, Some(&metadata))?;
            return Ok::<_, io::Error>(Some((account, token)));
        }
        Ok(None)
    })
    .await
    {
        Ok(Ok(Some((account, token)))) => auth_json(
            json!({"user_id": account.id.to_string(), "token": token, "user": account.partial_profile})
                .to_string()
                .into(),
        ),
        Ok(Ok(None)) => {
            let issue = |path| json!({"path": path, "code": "INVALID_LOGIN_OR_PASSWORD", "message": "Invalid username or password."});
            form_error(json!([issue(field), issue("password")]))
        }
        _ => unavailable(),
    }
}

fn mark_attempt(auth: &LocalAuth) -> Option<u64> {
    let mut attempts = auth
        .attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    while attempts
        .front()
        .is_some_and(|first| now.duration_since(*first) >= LOCAL_LOGIN_WINDOW)
    {
        attempts.pop_front();
    }
    if attempts.len() >= LOCAL_LOGIN_ATTEMPTS {
        return attempts
            .front()
            .map(|first| (LOCAL_LOGIN_WINDOW - now.duration_since(*first)).as_secs() + 1);
    }
    attempts.push_back(now);
    None
}

async fn current_user(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    let response =
        authenticated_response(Arc::clone(&auth), &headers, SessionAction::Profile).await;
    with_api_headers(&auth, &headers, response)
}

async fn logout(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    let response = authenticated_response(Arc::clone(&auth), &headers, SessionAction::Logout).await;
    with_api_headers(&auth, &headers, response)
}

async fn list_sessions(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    let response = authenticated_response(Arc::clone(&auth), &headers, SessionAction::List).await;
    with_api_headers(&auth, &headers, response)
}

enum SessionAction {
    Profile,
    List,
    Logout,
}

async fn authenticated_response(
    auth: Arc<LocalAuth>,
    headers: &HeaderMap,
    requested: SessionAction,
) -> Response {
    let mut field = headers.get_all(header::AUTHORIZATION).iter();
    let token = field
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(session_token);
    let Some(token) = token.filter(|_| field.next().is_none()).map(str::to_owned) else {
        return unauthorized();
    };
    tokio::task::spawn_blocking(move || {
        let action = || -> io::Result<Response> {
            let Some(id) = auth.sessions.resolve(&token)? else {
                return Ok(unauthorized());
            };
            let Some(account) = auth.accounts_by_id.get(&id) else {
                return Ok(unauthorized());
            };
            match requested {
                SessionAction::Profile => {
                    record_session_touch(&auth, &token);
                    Ok(auth_json(account.profile.clone()))
                }
                SessionAction::List => {
                    record_session_touch(&auth, &token);
                    let current = token_hash(&token);
                    let rows: Vec<_> = auth
                        .sessions
                        .list(id)?
                        .into_iter()
                        .map(|row| session_response(&auth, row, &current))
                        .collect();
                    Ok(auth_json(serde_json::to_vec(&rows)?.into()))
                }
                SessionAction::Logout if auth.sessions.revoke(&token)? => {
                    if let Some(sessions) = &auth.gateway_sessions {
                        sessions.revoke(&token_hash(&token));
                    }
                    Ok(empty_response())
                }
                SessionAction::Logout => Ok(unauthorized()),
            }
        };
        action().unwrap_or_else(|_| unavailable())
    })
    .await
    .unwrap_or_else(|_| unavailable())
}

fn record_session_touch(auth: &LocalAuth, token: &str) {
    if let Err(error) = timestamp_ms().and_then(|timestamp| auth.sessions.touch(token, timestamp)) {
        eprintln!("could not update approximate session activity: {error}");
    }
}

fn session_response(auth: &LocalAuth, session: StoredSession, current: &[u8; 32]) -> Value {
    let metadata = session.metadata.as_ref();
    let peer = metadata.and_then(|metadata| metadata.peer_ip);
    let test_location = peer
        .filter(|ip| ip.is_loopback())
        .and(auth.loopback_test_location.clone());
    let client = session_client_info(
        metadata.and_then(|metadata| metadata.user_agent.as_deref()),
        metadata.and_then(|metadata| metadata.reported_os.as_deref()),
        &auth.product_name,
        test_location,
    );
    let timestamp = metadata
        .and_then(|metadata| i64::try_from(metadata.last_used_ms).ok())
        .and_then(DateTime::from_timestamp_millis)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true));
    json!({
        "id_hash": URL_SAFE_NO_PAD.encode(session.hash),
        "client_info": client,
        "masked_ip": peer.map(mask_ip),
        "approx_last_used_at": timestamp,
        "current": session.hash == *current,
    })
}

fn empty_response() -> Response {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(axum::body::Body::empty())
        .expect("static status")
}

async fn preflight(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    let mut response = empty_response();
    for (name, value) in [
        (
            header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, HEAD, PUT, PATCH, POST, DELETE, OPTIONS",
        ),
        (
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "Content-Type, Authorization, X-Requested-With, Accept-Language, X-Request-ID, If-None-Match, X-Audit-Log-Reason, X-Captcha-Id, X-Captcha-Token, X-Fluxer-Capabilities, X-Fluxer-Features, X-Fluxer-Platform, X-Fluxer-Sudo-Mode-JWT",
        ),
        (header::ACCESS_CONTROL_MAX_AGE, "86400"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    with_api_headers(&auth, &headers, response)
}

fn with_api_headers(auth: &LocalAuth, request: &HeaderMap, mut response: Response) -> Response {
    let headers = response.headers_mut();
    add_api_headers(headers, auth.version.clone());
    for (header, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        (
            "strict-transport-security",
            "max-age=31536000; includeSubDomains; preload",
        ),
        (
            "permissions-policy",
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
        ),
        (
            "content-security-policy",
            "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(header, HeaderValue::from_static(value));
    }
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("X-Fluxer-Version, ETag"),
    );
    if let Some(origin) = request.get(header::ORIGIN)
        && origin
            .to_str()
            .is_ok_and(|origin| auth.origins.iter().any(|allowed| allowed == origin))
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
    response
}

fn form_error(issues: Value) -> Response {
    error_json(
        StatusCode::BAD_REQUEST,
        json!({"code": "INVALID_FORM_BODY", "message": "Invalid form body.", "errors": issues}),
    )
}

fn error_json(status: StatusCode, value: Value) -> Response {
    let mut response = auth_json(value.to_string().into());
    *response.status_mut() = status;
    response
}

fn auth_json(body: Bytes) -> Response {
    let mut response = json_response(body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn failure(status: StatusCode, code: &str, message: &str) -> Response {
    error_json(status, json!({"code": code, "message": message}))
}

fn unauthorized() -> Response {
    failure(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized.")
}

fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_UNAVAILABLE",
        "Service unavailable.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Params, Version, password_hash::PasswordHasher as _};
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request},
    };
    use tower::ServiceExt as _;

    const PASSWORD: &str = "disposable-rust-test-password";

    fn discovery() -> Value {
        json!({
            "features": {"self_hosted": true, "account_identity": "username", "emails_enabled": false},
            "captcha": {"provider": "none"},
            "sso": {"enabled": false, "enforced": false},
            "endpoints": {"webapp": "http://127.0.0.1:8088"},
        })
    }

    fn accounts() -> Value {
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(1024, 1, 1, None).unwrap(),
        );
        let phc = argon
            .hash_password_with_salt(PASSWORD.as_bytes(), b"test-salt-auth")
            .unwrap()
            .to_string();
        json!([{
            "password_hash": phc,
            "profile": {
                "id": "9007199254740993", "username": "paritytester", "discriminator": "0000",
                "mfa_enabled": false, "has_password": true, "email": null, "flags": 0,
            },
        }])
    }

    async fn request(
        app: &Router,
        method: Method,
        path: &str,
        auth: Option<&str>,
        body: Body,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = auth {
            builder = builder.header(header::AUTHORIZATION, token);
        }
        app.clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn login_issues_a_private_session_and_logout_revokes_it() {
        let nonce = getrandom::u64().unwrap();
        let database =
            std::env::temp_dir().join(format!("fluxer-local-auth-test-{nonce:016x}.redb"));
        let app = router(
            accounts().to_string().as_bytes(),
            discovery().to_string().as_bytes(),
            &database,
            None,
        )
        .unwrap();
        let login = request(
            &app,
            Method::POST,
            "/v1/auth/login",
            None,
            Body::from(json!({"login": "ParityTester", "password": PASSWORD}).to_string()),
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let response: Value =
            serde_json::from_slice(&to_bytes(login.into_body(), 10_000).await.unwrap()).unwrap();
        let token = response["token"].as_str().unwrap();
        assert_eq!(response["user_id"], "9007199254740993");
        assert_eq!(response["user"]["id"], response["user_id"]);
        assert!(response["user"].get("email").is_none());
        let auth = format!("Bearer {token}");
        let profile = request(&app, Method::GET, "/users/@me", Some(&auth), Body::empty()).await;
        assert_eq!(profile.status(), StatusCode::OK);
        let profile: Value =
            serde_json::from_slice(&to_bytes(profile.into_body(), 10_000).await.unwrap()).unwrap();
        assert!(profile.get("email").unwrap().is_null());
        assert!(profile.get("password_hash").is_none());
        let sessions = request(
            &app,
            Method::GET,
            "/v1/auth/sessions",
            Some(&auth),
            Body::empty(),
        )
        .await;
        let sessions: Value =
            serde_json::from_slice(&to_bytes(sessions.into_body(), 10_000).await.unwrap()).unwrap();
        assert_eq!(sessions.as_array().unwrap().len(), 1);
        assert_eq!(
            sessions[0]["id_hash"],
            URL_SAFE_NO_PAD.encode(token_hash(token))
        );
        assert_eq!(sessions[0]["current"], true);
        assert!(sessions[0]["approx_last_used_at"].is_string());
        let revoked = request(
            &app,
            Method::POST,
            "/auth/logout",
            Some(token),
            Body::empty(),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        let logged_out = request(
            &app,
            Method::GET,
            "/v1/users/@me",
            Some(&auth),
            Body::empty(),
        )
        .await;
        assert_eq!(logged_out.status(), StatusCode::UNAUTHORIZED);
        drop(app);
        std::fs::remove_file(database).unwrap();
    }

    #[test]
    fn refuses_discovery_that_requires_captcha_or_sso() {
        let mut discovery = discovery();
        discovery["captcha"]["provider"] = json!("altcha");
        let accounts = accounts().to_string();
        let database = Path::new("unused-sessions.redb");
        assert!(
            router(
                accounts.as_bytes(),
                discovery.to_string().as_bytes(),
                database,
                None,
            )
            .is_err()
        );
        discovery["captcha"]["provider"] = json!("none");
        discovery["sso"]["enabled"] = json!(true);
        assert!(
            router(
                accounts.as_bytes(),
                discovery.to_string().as_bytes(),
                database,
                None,
            )
            .is_err()
        );
    }
}
