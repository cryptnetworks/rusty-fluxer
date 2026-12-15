// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stock self-hosted setup. Only the private operator listener can issue a challenge.

mod registration;

pub(crate) fn normalize_registration_email(value: &str) -> Option<String> {
    registration::email(Some(value)).ok()
}

pub(crate) use registration::valid_password as valid_registration_password;

use crate::{
    invalid_data,
    local_auth::{
        LocalAuth, auth_json, empty_response, error_json, form_error, preflight, request_token,
        unauthorized, unavailable, with_api_headers,
    },
    operator::secrets::{
        BROWSER_BOOTSTRAP_PREFIX, SecretDigest, issued_secret, matches_digest, parse_digest,
    },
    pg_storage::PgStorage,
    wizard_config,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::{get, post, put},
};
use postgres::{GenericClient, Transaction};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use url::{Position, Url};

const TOKEN_ATTEMPTS: usize = 10;
const TOKEN_WINDOW: Duration = Duration::from_secs(600);

pub struct BrowserSetup {
    database: PgStorage,
    base: Value,
    origin: String,
    authority: String,
    view: RwLock<View>,
    changes: Mutex<()>,
    attempts: Mutex<VecDeque<Instant>>,
    registrations: Mutex<VecDeque<Instant>>,
    request_workers: Arc<Semaphore>,
}

struct View {
    row: SetupRow,
    document: Bytes,
}

struct SetupRow {
    mode: String,
    owner: Option<i64>,
    configured: bool,
    operator_exists: bool,
    config: Option<Value>,
}

impl SetupRow {
    fn configured(&self) -> bool {
        self.configured || self.operator_exists && self.owner.is_none()
    }

    fn lock_reason(&self) -> Option<&'static str> {
        if self.configured() {
            return Some("setup_configured");
        }
        self.owner.map(|_| "admin_exists")
    }
}

impl BrowserSetup {
    pub fn open(database: PgStorage, base: &[u8]) -> io::Result<Self> {
        let base: Value = serde_json::from_slice(base)?;
        let url = base["endpoints"]["webapp"]
            .as_str()
            .and_then(|value| Url::parse(value).ok())
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
            .ok_or_else(|| invalid_data("Browser setup requires a canonical web origin"))?;
        let row = database.call(read_row)?;
        let document = discovery(&base, &row)?;
        Ok(Self {
            database,
            base,
            origin: url.origin().ascii_serialization(),
            authority: url[Position::BeforeHost..Position::AfterPort].to_owned(),
            view: RwLock::new(View { row, document }),
            changes: Mutex::new(()),
            attempts: Mutex::new(VecDeque::new()),
            registrations: Mutex::new(VecDeque::new()),
            request_workers: Arc::new(Semaphore::new(4)),
        })
    }

    pub fn document(&self) -> io::Result<Bytes> {
        Ok(self
            .view
            .read()
            .map_err(|_| operation_failed())?
            .document
            .clone())
    }

    pub(crate) fn owner(&self) -> Option<u64> {
        self.view
            .read()
            .ok()?
            .row
            .owner
            .and_then(|id| u64::try_from(id).ok())
    }

    pub(crate) fn username_mode(&self) -> bool {
        self.view
            .read()
            .is_ok_and(|view| view.row.mode == "username")
    }

    pub(crate) fn allows_host(&self, headers: &HeaderMap) -> bool {
        one_header(headers, header::HOST)
            .is_some_and(|host| host.eq_ignore_ascii_case(&self.authority))
            && (!headers.contains_key(header::ORIGIN)
                || one_header(headers, header::ORIGIN) == Some(self.origin.as_str()))
    }

    pub(crate) fn allows_origin(&self, headers: &HeaderMap) -> bool {
        self.allows_host(headers)
            && one_header(headers, header::ORIGIN) == Some(self.origin.as_str())
    }

    pub(crate) fn can_issue(&self) -> io::Result<bool> {
        let view = self.view.read().map_err(|_| operation_failed())?;
        Ok(view.row.lock_reason().is_none())
    }

    pub(crate) fn issue(&self) -> io::Result<Option<String>> {
        let (token, digest) = issued_secret(BROWSER_BOOTSTRAP_PREFIX)?;
        let issued = self.database.call(move |client| {
            let mut tx = client.transaction().map_err(|_| operation_failed())?;
            tx.query_one("SELECT singleton FROM rusty_fluxer_browser_setup WHERE singleton FOR UPDATE", &[])
                .map_err(|_| operation_failed())?;
            if read_row(&mut tx)?.lock_reason().is_some() {
                return Ok(false);
            }
            let written = tx.execute(
                "UPDATE rusty_fluxer_browser_setup SET token_digest = $1, token_expires_at = clock_timestamp() + INTERVAL '10 minutes'
                 WHERE singleton AND (token_expires_at IS NULL OR token_expires_at <= clock_timestamp())",
                &[&digest.as_slice()],
            ).map_err(|_| operation_failed())?;
            if written == 1 {
                tx.execute("INSERT INTO rusty_fluxer_operator_audit (event) VALUES ('bootstrap_issued')", &[])
                    .map_err(|_| operation_failed())?;
            }
            tx.commit().map_err(|_| operation_failed())?;
            Ok::<_, io::Error>(written == 1)
        })?;
        Ok(issued.then_some(token))
    }

    fn publish(&self, row: SetupRow) -> io::Result<()> {
        let document = discovery(&self.base, &row)?;
        *self.view.write().map_err(|_| operation_failed())? = View { row, document };
        Ok(())
    }

    fn config(&self, row: &SetupRow) -> Value {
        config(&self.base, row)
    }

    fn check_attempts(&self, failed: bool) -> Result<(), SetupError> {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().map_err(|_| operation_failed())?;
        attempts.retain(|previous| now.duration_since(*previous) < TOKEN_WINDOW);
        if attempts.len() >= TOKEN_ATTEMPTS {
            let retry = attempts.front().map_or(1, |oldest| {
                (TOKEN_WINDOW - now.duration_since(*oldest)).as_secs() + 1
            });
            return Err(SetupError::RateLimited(retry));
        }
        if failed {
            attempts.push_back(now);
        }
        Ok(())
    }

    fn record_registration(&self) -> Result<(), SetupError> {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut registrations = self.registrations.lock().map_err(|_| operation_failed())?;
        registrations.retain(|previous| now.duration_since(*previous) < window);
        if registrations.len() >= 6 {
            let retry = registrations.front().map_or(1, |oldest| {
                (window - now.duration_since(*oldest)).as_secs() + 1
            });
            return Err(SetupError::RateLimited(retry));
        }
        registrations.push_back(now);
        Ok(())
    }
}

fn config(base: &Value, row: &SetupRow) -> Value {
    let mut config = row
        .config
        .clone()
        .unwrap_or_else(|| wizard_config::defaults(base));
    config["app_public"]["setup"]["configured"] = json!(row.configured());
    config["account_identity"] = json!({
        "mode": row.mode, "tag_style": "none", "locked": row.lock_reason().is_some(), "lock_reason": row.lock_reason(),
    });
    config["integrations"]["email"]["delivery_state"] = json!(email_delivery_state(row));
    config
}

fn email_delivery_state(row: &SetupRow) -> &'static str {
    if row.mode == "username" {
        "off_username_mode"
    } else {
        "off_disabled"
    }
}

fn discovery(base: &Value, row: &SetupRow) -> io::Result<Bytes> {
    let mut document = base.clone();
    if row.config.is_some() {
        wizard_config::apply_discovery(&mut document, &config(base, row));
    }
    // The stock setup form shares the public registration gate. The write
    // remains token-only until a first owner exists, and closed until Finish.
    if !row.configured() {
        document["registration"]["mode"] = json!("open");
    }
    document["features"]["account_identity"] = json!(row.mode);
    document["features"]["tag_style"] = json!("none");
    document["features"]["identifier_first"] = json!(false);
    document["features"]["email_codes"] = json!(false);
    document["features"]["email_delivery_state"] = json!(email_delivery_state(row));
    let setup = document["app_public"]["setup"]
        .as_object_mut()
        .ok_or_else(|| invalid_data("Missing discovery setup"))?;
    setup.insert("configured".into(), json!(row.configured()));
    for optional in [
        "account_identity_locked",
        "account_identity_lock_reason",
        "setup_token_required",
    ] {
        setup.remove(optional);
    }
    if !row.configured() {
        setup.insert("account_identity_locked".into(), json!(row.owner.is_some()));
        setup.insert("setup_token_required".into(), json!(row.owner.is_none()));
        setup.insert(
            "account_identity_lock_reason".into(),
            json!(row.lock_reason()),
        );
    }
    Ok(serde_json::to_vec(&document)?.into())
}

fn read_row(client: &mut impl GenericClient) -> io::Result<SetupRow> {
    let row = client
        .query_one(
            "SELECT mode, owner_account_id, configured, settings,
                EXISTS (SELECT FROM rusty_fluxer_operator_owner WHERE singleton)
         FROM rusty_fluxer_browser_setup WHERE singleton",
            &[],
        )
        .map_err(|_| operation_failed())?;
    Ok(SetupRow {
        mode: row.try_get(0).map_err(|_| operation_failed())?,
        owner: row.try_get(1).map_err(|_| operation_failed())?,
        configured: row.try_get(2).map_err(|_| operation_failed())?,
        config: row.try_get(3).map_err(|_| operation_failed())?,
        operator_exists: row.try_get(4).map_err(|_| operation_failed())?,
    })
}

fn read_challenge(
    tx: &mut Transaction<'_>,
    setup: &BrowserSetup,
    presented: Option<&str>,
) -> Result<SecretDigest, SetupError> {
    let Some(token) = presented.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(SetupError::Field(
            "setup_token",
            "SETUP_TOKEN_REQUIRED",
            "A setup token is required.",
        ));
    };
    setup.check_attempts(false)?;
    let expected: Option<Vec<u8>> = tx
        .query_one(
            "SELECT CASE WHEN token_expires_at > clock_timestamp() THEN token_digest ELSE NULL END
         FROM rusty_fluxer_browser_setup WHERE singleton FOR UPDATE",
            &[],
        )
        .and_then(|row| row.try_get(0))
        .map_err(|_| operation_failed())?;
    if let Some(provided) = parse_digest(token, BROWSER_BOOTSTRAP_PREFIX)
        && expected.is_some_and(|expected| matches_digest(&expected, &provided))
    {
        return Ok(provided);
    }
    setup.check_attempts(true)?;
    Err(SetupError::Field(
        "setup_token",
        "SETUP_TOKEN_INVALID",
        "The setup token is invalid.",
    ))
}

pub(crate) fn router(auth: Arc<LocalAuth>) -> Router {
    let mut routes = Router::new();
    for prefix in ["", "/v1"] {
        routes = routes
            .route(
                &format!("{prefix}/instance/setup/token-checks"),
                post(check_token).options(preflight),
            )
            .route(
                &format!("{prefix}/instance/setup/account-identity"),
                put(select_identity).options(preflight),
            )
            .route(
                &format!("{prefix}/auth/register"),
                post(registration::register).options(preflight),
            )
            .route(
                &format!("{prefix}/auth/username-availability"),
                get(registration::available).options(preflight),
            )
            .route(
                &format!("{prefix}/admin/instance/config"),
                get(read_config).patch(write_config).options(preflight),
            );
    }
    routes
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(auth)
}

async fn check_token(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(&auth, &headers, true, move |_, setup| {
        let data = object(&body)?;
        let token = token(&data, true)?;
        let _guard = setup.changes.lock().map_err(|_| operation_failed())?;
        let store = Arc::clone(setup);
        setup.database.call(move |client| {
            let mut tx = client.transaction().map_err(|_| operation_failed())?;
            if read_row(&mut tx)?.lock_reason().is_none() {
                read_challenge(&mut tx, &store, token.as_deref())?;
            }
            Ok(empty_response())
        })
    })
    .await
}

async fn select_identity(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(&auth, &headers, true, move |_, setup| {
        let data = object(&body)?;
        let mode = data["mode"]
            .as_str()
            .filter(|mode| matches!(*mode, "email" | "username"))
            .ok_or(SetupError::Field(
                "mode",
                "INVALID_FORMAT",
                "Choose a sign-in method.",
            ))?
            .to_owned();
        let style = match data.get("tag_style") {
            None => "none",
            Some(style) => style
                .as_str()
                .filter(|style| matches!(*style, "none" | "random"))
                .ok_or(SetupError::Field(
                    "tag_style",
                    "INVALID_FORMAT",
                    "Choose a username policy.",
                ))?,
        }
        .to_owned();
        let token = token(&data, false)?;
        let _guard = setup.changes.lock().map_err(|_| operation_failed())?;
        let store = Arc::clone(setup);
        let row = setup.database.call(move |client| {
            let mut tx = client.transaction().map_err(|_| operation_failed())?;
            let row = read_row(&mut tx)?;
            if row.lock_reason().is_none() {
                read_challenge(&mut tx, &store, token.as_deref())?;
            }
            if mode == "username" && style == "random" {
                return Err(SetupError::Field(
                    "tag_style",
                    "TAG_STYLE_REQUIRES_EMAIL_SIGN_IN",
                    "Shared usernames require email sign-in.",
                ));
            }
            if row.lock_reason().is_some() {
                return Err(SetupError::Locked);
            }
            if style == "random" {
                return Err(SetupError::Unsupported(
                    "Shared usernames with numeric tags are unavailable.",
                ));
            }
            tx.execute(
                "UPDATE rusty_fluxer_browser_setup SET mode = $1 WHERE singleton",
                &[&mode],
            )
            .map_err(|_| operation_failed())?;
            let row = read_row(&mut tx)?;
            tx.commit().map_err(|_| operation_failed())?;
            Ok::<_, SetupError>(row)
        })?;
        let response = response(json!({"mode": row.mode, "tag_style": "none"}))?;
        setup.publish(row)?;
        Ok(response)
    })
    .await
}

async fn read_config(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    let identity = request_token(&headers).map(str::to_owned);
    run(&auth, &headers, false, move |auth, setup| {
        let id = authenticate(auth, identity.as_deref())?;
        let view = setup.view.read().map_err(|_| operation_failed())?;
        if view.row.owner != Some(id) {
            return Err(SetupError::Forbidden);
        }
        response(setup.config(&view.row))
    })
    .await
}

async fn write_config(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let identity = request_token(&headers).map(str::to_owned);
    run(&auth, &headers, true, move |auth, setup| {
        let id = authenticate(auth, identity.as_deref())?;
        let data = object(&body)?;
        let _guard = setup.changes.lock().map_err(|_| operation_failed())?;
        let auth_digest = crate::auth_sessions::token_hash(identity.as_deref().ok_or(SetupError::Unauthorized)?);
        let store = Arc::clone(setup);
        let attachments = auth.attachments.is_some();
        let row = setup.database.call(move |client| {
            let mut tx = client.transaction().map_err(|_| operation_failed())?;
            let row = read_row(&mut tx)?;
            if row.owner != Some(id) { return Err(SetupError::Forbidden); }
            if !token_active(&mut tx, id, auth_digest)? { return Err(SetupError::Unauthorized); }
            if row.configured { return Err(SetupError::Locked); }
            let next = wizard_config::patch(store.config(&row), data, attachments)
                .map_err(|response| SetupError::Response(Box::new(response)))?;
            let configured = next["app_public"]["setup"]["configured"] == true;
            let needs_kit = configured && row.mode == "username" && tx.query_opt(
                "SELECT 1 FROM rusty_fluxer_user_recovery_kits WHERE account_id = $1", &[&id],
            ).map_err(|_| operation_failed())?.is_none();
            if needs_kit {
                return Err(SetupError::Field("app_public.setup.configured", "INVALID_FORMAT", "Create and save a recovery kit before finishing setup."));
            }
            tx.execute("UPDATE rusty_fluxer_browser_setup SET configured = $1, settings = $2 WHERE singleton", &[&configured, &next])
                .map_err(|_| operation_failed())?;
            let row = read_row(&mut tx)?;
            tx.commit().map_err(|_| operation_failed())?;
            Ok::<_, SetupError>(row)
        })?;
        let config = setup.config(&row);
        if let Some(dms) = &auth.dms {
            dms.set_policy(config["policy"]["direct_messages_disabled"] == true, config["policy"]["friends_disabled"] == true);
        }
        setup.publish(row)?;
        response(config)
    }).await
}

fn authenticate(auth: &LocalAuth, token: Option<&str>) -> Result<i64, SetupError> {
    let token = token.ok_or(SetupError::Unauthorized)?;
    let account = auth
        .account_for_token(token)?
        .ok_or(SetupError::Unauthorized)?;
    i64::try_from(account.id).map_err(|_| operation_failed().into())
}

fn token_active(tx: &mut Transaction<'_>, id: i64, digest: SecretDigest) -> io::Result<bool> {
    tx.query_opt("SELECT 1 FROM rusty_fluxer_auth_sessions WHERE token_hash = $1 AND user_id = $2::bigint::numeric FOR KEY SHARE",
        &[&digest.as_slice(), &id]).map(|row| row.is_some()).map_err(|_| operation_failed())
}

async fn run(
    auth: &Arc<LocalAuth>,
    headers: &HeaderMap,
    write: bool,
    action: impl FnOnce(&Arc<LocalAuth>, &Arc<BrowserSetup>) -> Result<Response, SetupError>
    + Send
    + 'static,
) -> Response {
    let Some(setup) = &auth.browser_setup else {
        return unavailable();
    };
    let origin_allowed = if write {
        setup.allows_origin(headers)
    } else {
        setup.allows_host(headers)
    };
    if !origin_allowed {
        return with_api_headers(auth, headers, SetupError::Forbidden.response());
    }
    let Ok(permit) = setup.request_workers.clone().try_acquire_owned() else {
        return with_api_headers(auth, headers, SetupError::RateLimited(1).response());
    };
    let runtime = Arc::clone(auth);
    let setup = Arc::clone(setup);
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        action(&runtime, &setup)
    })
    .await;
    let mut res = match result {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => error.response(),
        Err(_) => unavailable(),
    };
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("constant header"),
    );
    with_api_headers(auth, headers, res)
}

fn one_header(headers: &HeaderMap, key: header::HeaderName) -> Option<&str> {
    let values = headers.get_all(key);
    let mut iter = values.iter();
    let value = iter.next()?.to_str().ok()?;
    iter.next().is_none().then_some(value)
}

fn response(body: Value) -> Result<Response, SetupError> {
    Ok(auth_json(
        serde_json::to_vec(&body)
            .map_err(|_| operation_failed())?
            .into(),
    ))
}

fn object(body: &[u8]) -> Result<Value, SetupError> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(Value::is_object)
        .ok_or(SetupError::Invalid)
}

fn token(data: &Value, required: bool) -> Result<Option<String>, SetupError> {
    let Some(value) = data.get("setup_token").filter(|value| !value.is_null()) else {
        return if required {
            Err(SetupError::Field(
                "setup_token",
                "SETUP_TOKEN_REQUIRED",
                "A setup token is required.",
            ))
        } else {
            Ok(None)
        };
    };
    let value = value
        .as_str()
        .filter(|value| (1..=256).contains(&value.encode_utf16().count()))
        .ok_or(SetupError::Field(
            "setup_token",
            "INVALID_FORMAT",
            "The setup token is invalid.",
        ))?;
    Ok(Some(value.to_owned()))
}

fn operation_failed() -> io::Error {
    io::Error::other("Browser setup database or state operation failed")
}

enum SetupError {
    Invalid,
    Field(&'static str, &'static str, &'static str),
    Locked,
    Forbidden,
    Unauthorized,
    RateLimited(u64),
    Unsupported(&'static str),
    Unavailable,
    Response(Box<Response>),
}

impl From<io::Error> for SetupError {
    fn from(_: io::Error) -> Self {
        Self::Unavailable
    }
}

impl SetupError {
    fn response(self) -> Response {
        match self {
            Self::Invalid => form_error(json!([])),
            Self::Field(path, code, message) => {
                form_error(json!([{ "path": path, "code": code, "message": message }]))
            }
            Self::Locked => error_json(
                StatusCode::CONFLICT,
                json!({"code":"ACCOUNT_IDENTITY_LOCKED", "message":"The sign-in method is locked."}),
            ),
            Self::Forbidden => error_json(
                StatusCode::FORBIDDEN,
                json!({"code":"ACCESS_DENIED", "message":"You don't have access to this resource or feature."}),
            ),
            Self::Unauthorized => unauthorized(),
            Self::RateLimited(retry) => {
                let mut response = error_json(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({"code":"RATE_LIMITED", "message":"You're being rate limited.", "global":false, "retry_after":retry}),
                );
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, retry.into());
                response
            }
            Self::Unsupported(message) => error_json(
                StatusCode::NOT_IMPLEMENTED,
                json!({"code":"NOT_IMPLEMENTED", "message":message}),
            ),
            Self::Unavailable => unavailable(),
            Self::Response(response) => *response,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SetupRow, discovery};
    use serde_json::{Value, json};

    #[test]
    fn stock_registration_form_opens_during_setup_without_changing_closed_policy() {
        let base = json!({
            "registration": {"mode":"closed"}, "features":{}, "app_public":{"setup":{}}
        });
        let row = SetupRow {
            mode: "username".into(),
            owner: None,
            configured: false,
            operator_exists: false,
            config: None,
        };
        let fresh: Value = serde_json::from_slice(&discovery(&base, &row).unwrap()).unwrap();
        assert_eq!(fresh["registration"]["mode"], "open");
        assert_eq!(fresh["app_public"]["setup"]["setup_token_required"], true);
        let finished = SetupRow {
            configured: true,
            ..row
        };
        let finished: Value =
            serde_json::from_slice(&discovery(&base, &finished).unwrap()).unwrap();
        assert_eq!(finished["registration"]["mode"], "closed");
        assert!(
            finished["app_public"]["setup"]
                .get("setup_token_required")
                .is_none()
        );
    }
}
