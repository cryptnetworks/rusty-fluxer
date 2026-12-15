// SPDX-License-Identifier: AGPL-3.0-or-later

//! Username sign-in and session reads for provisioned or disposable self-hosted accounts.

use crate::{
    add_api_headers,
    attachments::{self, AttachmentConfig, AttachmentRuntime},
    auth_sessions::{SessionMetadata, SessionStore, StoredSession, session_token, token_hash},
    browser_setup::{self, BrowserSetup},
    direct_messages, gateway_live,
    gateway_sessions::GatewaySessions,
    invalid_data, json_response,
    local_dm_api::{self, DmRuntime},
    local_guild_api::{self, GuildRuntime},
    ordinary_accounts::{self, OrdinaryAccount},
    pg_storage::Storage,
    session_client_info::{mask_ip, parse_reported_client_os, session_client_info},
    synced_preferences::storage::{self as preferences_storage, Preferences},
    user_connections,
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
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use url::Url;

mod mailbox_verify;
mod ordinary_client;
mod session_logout;
mod profile_save;
mod report_intake;

const DUMMY_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$fT6tGpAyxFiz+n1RbkRqWQ$v05UT17QGeqhsgRjcVjIWcGw6gUDYeCcAA8FiZ63MtA";
const LOCAL_LOGIN_WINDOW: Duration = Duration::from_secs(15 * 60);
const LOCAL_LOGIN_ATTEMPTS: usize = 20;
const PASSWORD_WORKERS: usize = 2;
const HAS_SESSION_STARTED: u64 = 1 << 39;

pub(crate) struct Account {
    pub(crate) id: u64,
    discriminator: u16,
    pub(crate) password_hash: RwLock<String>,
    profile: RwLock<ProfileSnapshot>,
    profile_writes: Mutex<VecDeque<Instant>>,
    report_attempts: Mutex<VecDeque<Instant>>,
    started_gateway: AtomicBool,
    pub(crate) gateway_ready: Option<Value>,
}

struct ProfileSnapshot {
    private: Bytes,
    public: Value,
}

impl ProfileSnapshot {
    fn new(profile: &Value) -> io::Result<Self> {
        Ok(Self {
            private: serde_json::to_vec(profile)?.into(),
            public: partial_profile(profile),
        })
    }
}

impl Account {
    pub(crate) fn public_profile(&self) -> Value {
        self.profile.read().unwrap_or_else(std::sync::PoisonError::into_inner).public.clone()
    }

    pub(crate) fn private_profile(&self) -> Bytes {
        self.profile.read().unwrap_or_else(std::sync::PoisonError::into_inner).private.clone()
    }

    pub(crate) fn has_started_gateway(&self) -> bool {
        self.started_gateway.load(Ordering::Relaxed)
    }

    fn mark_gateway_started(&self) {
        self.started_gateway.store(true, Ordering::Relaxed);
    }
}

pub(crate) struct LocalAuth {
    accounts: RwLock<AccountDirectory>,
    pub(crate) sessions: SessionStore,
    pub(crate) guilds: Option<GuildRuntime>,
    pub(crate) attachments: Option<Arc<AttachmentRuntime>>,
    pub(crate) dms: Option<DmRuntime>,
    pub(crate) guild_create_access: bool,
    pub(crate) single_community: bool,
    attempts: Mutex<VecDeque<Instant>>,
    verification_attempts: Mutex<VecDeque<Instant>>,
    session_logout_attempts: Mutex<VecDeque<(Instant, u64)>>,
    pub(crate) password_workers: Arc<Semaphore>,
    pub(crate) credential_writes: Mutex<()>,
    pub(crate) browser_setup: Option<Arc<BrowserSetup>>,
    version: HeaderValue,
    origins: Vec<String>,
    primary_host: Option<String>,
    product_name: String,
    loopback_test_location: Option<Value>,
    persist_gateway_started: bool,
    pub(crate) gateway_sessions: Option<Arc<GatewaySessions>>,
}

impl LocalAuth {
    pub(crate) fn gateway_account(&self, digest: &[u8; 32]) -> io::Result<Option<Arc<Account>>> {
        Ok(self
            .sessions
            .resolve_hash(digest)?
            .and_then(|id| self.account_by_id(id)))
    }

    pub(crate) fn mark_gateway_started(
        &self,
        account: &Account,
        digest: &[u8; 32],
    ) -> io::Result<bool> {
        if !account.has_started_gateway() {
            if self.persist_gateway_started
                && !self.sessions.mark_gateway_started(account.id, digest)?
            {
                return Ok(false);
            }
            account.mark_gateway_started();
        }
        Ok(true)
    }

    pub(crate) fn account_for_token(&self, token: &str) -> io::Result<Option<Arc<Account>>> {
        Ok(self
            .sessions
            .resolve(token)?
            .and_then(|id| self.account_by_id(id)))
    }

    pub(crate) fn account_id_by_username(&self, username: &str) -> Option<u64> {
        self.accounts
            .read()
            .ok()?
            .by_username
            .get(&username.to_ascii_lowercase())
            .map(|account| account.id)
    }

    pub(crate) fn account_by_id(&self, id: u64) -> Option<Arc<Account>> {
        self.accounts.read().ok()?.by_id.get(&id).cloned()
    }

    pub(crate) fn public_profile(&self, user: u64) -> Option<Value> {
        self.account_by_id(user)
            .map(|account| account.public_profile())
    }

    pub(crate) fn publish_account(
        &self,
        row: OrdinaryAccount,
        collect_birth_date: bool,
        owner: bool,
    ) -> io::Result<Arc<Account>> {
        let account = ordinary_client::provisioned_account(&row, collect_birth_date, owner)?;
        self.accounts
            .write()
            .map_err(|_| io::Error::other("Account directory is unavailable"))?
            .insert(&row.username, row.email.as_deref(), account)
    }

    pub(crate) fn update_password_cache(&self, id: u64, hash: String) -> io::Result<()> {
        let account = self
            .account_by_id(id)
            .ok_or_else(|| invalid_data("Account is unavailable"))?;
        *account
            .password_hash
            .write()
            .map_err(|_| io::Error::other("Account credentials are unavailable"))? = hash;
        Ok(())
    }

    pub(crate) fn dm_preferences(&self, user: u64) -> io::Result<Option<Preferences>> {
        self.dms
            .as_ref()
            .map(|_| {
                let db = local_dm_api::database(self)
                    .map_err(|_| io::Error::other("Could not load account preferences."))?;
                preferences_storage::load(db, user)
                    .map_err(|_| io::Error::other("Could not load account preferences."))
            })
            .transpose()
    }

    pub(crate) fn dm_ready(&self, user: u64) -> io::Result<Option<(Vec<Value>, Vec<Value>)>> {
        if self.dms.is_none() {
            return Ok(None);
        }
        let (channels, relationships) = local_dm_api::database(self)
            .and_then(|db| direct_messages::ready(db, user))
            .map_err(|_| io::Error::other("Could not load private account conversations."))?;
        let mut channels = channels
            .into_iter()
            .map(|row| local_dm_api::channel_value(self, row, user))
            .collect::<io::Result<Vec<_>>>()?;
        channels.extend(local_dm_api::group_directory(self, user)?);
        let relationships = relationships
            .into_iter()
            .map(|row| local_dm_api::relationship_value(self, row))
            .collect::<io::Result<_>>()?;
        Ok(Some((channels, relationships)))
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
    router_with_guilds(
        accounts_json,
        discovery_json,
        session_path,
        loopback_test_location,
        None,
    )
}

pub fn router_with_guilds(
    accounts_json: &[u8],
    discovery_json: &[u8],
    session_path: &Path,
    loopback_test_location: Option<&str>,
    guilds_json: Option<&[u8]>,
) -> io::Result<Router> {
    router_with_store(
        AccountSource::Fixtures(accounts_json, false),
        discovery_json,
        || SessionStore::open(session_path),
        loopback_test_location,
        guilds_json,
        None,
        None,
    )
}

/// Load operator-provisioned accounts for an isolated username-mode installation.
/// The synchronous database reads must run off the async executor.
/// Explicit disposable fixtures use a separate database with no provisioned accounts.
pub fn router_with_postgres(
    accounts_json: Option<&[u8]>,
    discovery_json: &[u8],
    database: crate::pg_storage::PgStorage,
    guilds_json: Option<&[u8]>,
) -> io::Result<Router> {
    router_with_postgres_attachments(accounts_json, discovery_json, database, guilds_json, None)
}

/// Load the PostgreSQL application's private attachment store when explicitly configured.
pub fn router_with_postgres_attachments(
    accounts_json: Option<&[u8]>,
    discovery_json: &[u8],
    database: crate::pg_storage::PgStorage,
    guilds_json: Option<&[u8]>,
    attachment_config: Option<AttachmentConfig>,
) -> io::Result<Router> {
    router_with_postgres_browser(
        accounts_json,
        discovery_json,
        database,
        guilds_json,
        attachment_config,
        None,
    )
}

pub fn router_with_postgres_browser(
    accounts_json: Option<&[u8]>,
    discovery_json: &[u8],
    database: crate::pg_storage::PgStorage,
    guilds_json: Option<&[u8]>,
    attachment_config: Option<AttachmentConfig>,
    browser_setup: Option<Arc<BrowserSetup>>,
) -> io::Result<Router> {
    let provisioned = ordinary_accounts::load(&database)?;
    let source = match (accounts_json, guilds_json) {
        (None, None) => AccountSource::Provisioned(provisioned),
        (accounts, _) if provisioned.is_empty() => {
            AccountSource::Fixtures(accounts.unwrap_or(b"[]"), true)
        }
        _ => {
            return Err(invalid_data(
                "private test fixtures cannot share a database with provisioned accounts",
            ));
        }
    };
    router_with_store(
        source,
        discovery_json,
        || Ok(SessionStore::from_postgres(database)),
        None,
        guilds_json,
        attachment_config,
        browser_setup,
    )
}

enum AccountSource<'a> {
    Fixtures(&'a [u8], bool),
    Provisioned(Vec<OrdinaryAccount>),
}

struct AccountDirectory {
    by_username: HashMap<String, Arc<Account>>,
    by_id: HashMap<u64, Arc<Account>>,
    by_email: HashMap<String, Arc<Account>>,
}

impl AccountDirectory {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            by_username: HashMap::with_capacity(capacity),
            by_id: HashMap::with_capacity(capacity),
            by_email: HashMap::new(),
        }
    }

    fn insert(
        &mut self,
        username: &str,
        email: Option<&str>,
        account: Account,
    ) -> io::Result<Arc<Account>> {
        let username = username.to_ascii_lowercase();
        if self.by_username.contains_key(&username)
            || self.by_id.contains_key(&account.id)
            || email.is_some_and(|email| self.by_email.contains_key(email))
        {
            return Err(invalid_data("duplicate account identity"));
        }
        let account = Arc::new(account);
        self.by_username.insert(username, Arc::clone(&account));
        self.by_id.insert(account.id, Arc::clone(&account));
        if let Some(email) = email {
            self.by_email.insert(email.to_owned(), Arc::clone(&account));
        }
        Ok(account)
    }
}

fn router_with_store(
    source: AccountSource<'_>,
    discovery_json: &[u8],
    open_sessions: impl FnOnce() -> io::Result<SessionStore>,
    loopback_test_location: Option<&str>,
    guilds_json: Option<&[u8]>,
    attachment_config: Option<AttachmentConfig>,
    browser_setup: Option<Arc<BrowserSetup>>,
) -> io::Result<Router> {
    let discovery: Value = serde_json::from_slice(discovery_json)?;
    if discovery["features"]["self_hosted"] != true
        || (discovery["features"]["account_identity"] != "username" && browser_setup.is_none())
        || discovery["features"]["emails_enabled"] != false
        || discovery["captcha"]["provider"] != "none"
        || discovery["sso"]["enabled"] != false
        || discovery["sso"]["enforced"] != false
    {
        return Err(invalid_data(
            "local authentication requires username self-hosting with email, CAPTCHA, and SSO disabled",
        ));
    }

    let (directory, provisioned) = match source {
        AccountSource::Fixtures(accounts, allow_empty) => (
            fixture_accounts(accounts, allow_empty, guilds_json.is_some())?,
            false,
        ),
        AccountSource::Provisioned(accounts) => (
            ordinary_client::account_directory(
                accounts,
                &discovery,
                browser_setup.as_ref().and_then(|setup| setup.owner()),
            )?,
            true,
        ),
    };
    let by_id = &directory.by_id;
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
    let enable_gateway = browser_setup.is_some()
        || by_id
            .values()
            .any(|account| account.gateway_ready.is_some());
    let sessions = open_sessions()?;
    let storage = sessions.backend();
    for account in by_id.values() {
        let source=account.password_hash.read()
            .map_err(|_|io::Error::other("Account credentials are unavailable"))?.clone();
        if let Some(upgraded)=crate::password_upgrades::restore(storage,account.id,&source)? {
            *account.password_hash.write().map_err(|_|io::Error::other("Account credentials are unavailable"))?=upgraded;
        }
    }
    let enable_dms = provisioned && matches!(storage, Storage::Postgres(_));
    let attachments = match (attachment_config, storage) {
        (Some(config), Storage::Postgres(database)) if provisioned => Some(
            AttachmentRuntime::open(config, &discovery, database.clone())?,
        ),
        (Some(_), _) => {
            return Err(invalid_data(
                "attachments require the provisioned PostgreSQL application",
            ));
        }
        (None, _) => None,
    };
    let guilds = if provisioned && matches!(storage, Storage::Postgres(_)) {
        Some(GuildRuntime::load_production(storage, by_id)?)
    } else {
        guilds_json
            .map(|json| GuildRuntime::load(json, storage))
            .transpose()?
    };
    let persist_gateway_started = provisioned || guilds.is_some();
    if guilds.is_some() || provisioned && enable_gateway {
        for id in sessions.gateway_started_users()? {
            if let Some(account) = by_id.get(&id) {
                account.mark_gateway_started();
            }
        }
    }
    let auth = Arc::new(LocalAuth {
        accounts: RwLock::new(directory),
        sessions,
        guilds,
        attachments,
        dms: enable_dms.then(|| DmRuntime::new(&discovery)),
        guild_create_access: discovery["community"]["guild_create_access"].as_bool().unwrap_or(true),
        single_community: discovery["community"]["single_community"].as_bool().unwrap_or(false),
        attempts: Mutex::new(VecDeque::new()),
        verification_attempts: Mutex::new(VecDeque::new()),
        session_logout_attempts: Mutex::new(VecDeque::new()),
        password_workers: Arc::new(Semaphore::new(PASSWORD_WORKERS)),
        credential_writes: Mutex::new(()),
        browser_setup,
        version,
        origins,
        primary_host,
        product_name: discovery["app_public"]["branding"]["product_name"].as_str().unwrap_or("Fluxer").to_owned(),
        loopback_test_location: loopback_test_location.map(|location| {
            let mut parts = location.splitn(3, ',').map(str::trim).map(|part| (!part.is_empty()).then_some(part));
            json!({"city": parts.next().flatten(), "region": parts.next().flatten(), "country": parts.next().flatten()})
        }),
        persist_gateway_started,
        gateway_sessions: enable_gateway.then(|| Arc::new(GatewaySessions::default())),
    });

    let login_route = post(login).options(preflight);
    let mut me_route = get(current_user).options(preflight);
    if matches!(auth.sessions.backend(), Storage::Postgres(_)) {
        me_route = me_route.patch(profile_save::save);
    }
    let logout_route = post(logout).options(preflight);
    let sessions_route = get(list_sessions).options(preflight);
    let session_logout_route = post(session_logout::logout_selected).options(preflight);
    let http = Router::new()
        .route("/auth/login", login_route.clone())
        .route("/v1/auth/login", login_route)
        .route("/users/@me", me_route.clone())
        .route("/v1/users/@me", me_route)
        .route("/auth/logout", logout_route.clone())
        .route("/v1/auth/logout", logout_route)
        .route("/auth/sessions", sessions_route.clone())
        .route("/v1/auth/sessions", sessions_route);
    let http = if matches!(auth.sessions.backend(), Storage::Postgres(_)) {
        let connections_route = get(list_connections).options(preflight);
        http.route("/users/@me/connections", connections_route.clone())
            .route("/v1/users/@me/connections", connections_route)
    } else {
        http
    };
    let http = if provisioned && auth.browser_setup.is_some()
        && std::env::var_os("FLUXER_MAILBOX_DIRECTORY").is_some()
    {
        crate::mailbox::folder()?;
        let verify = post(mailbox_verify::verify).options(preflight);
        http.route("/auth/verify", verify.clone()).route("/v1/auth/verify", verify)
    } else { http };
    let http = http
        .route("/auth/sessions/logout", session_logout_route.clone())
        .route("/v1/auth/sessions/logout", session_logout_route)
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Arc::clone(&auth));
    let mut app = http;
    if provisioned {
        app = app.merge(ordinary_client::router(Arc::clone(&auth)));
    }
    if auth.browser_setup.is_some() {
        app = app.merge(browser_setup::router(Arc::clone(&auth)));
        app = app.merge(crate::recovery_kit::router(Arc::clone(&auth)));
    }
    if auth.dms.is_some() {
        app = app.merge(local_dm_api::router(Arc::clone(&auth)));
    }
    if auth.guilds.is_some() {
        app = app.merge(local_guild_api::router(Arc::clone(&auth)));
    }
    if auth.attachments.is_some() {
        app = app.merge(attachments::router(Arc::clone(&auth)));
    }
    Ok(match &auth.gateway_sessions {
        Some(sessions) => app.merge(gateway_live::router(
            Arc::clone(&auth),
            Arc::clone(sessions),
        )),
        None => app,
    })
}

fn fixture_accounts(
    accounts_json: &[u8],
    allow_empty: bool,
    has_guilds: bool,
) -> io::Result<AccountDirectory> {
    let accounts: Value = serde_json::from_slice(accounts_json)?;
    let accounts = accounts
        .as_array()
        .filter(|array| allow_empty || !array.is_empty())
        .ok_or_else(|| invalid_data("local account file must be a nonempty JSON array"))?;
    let mut directory = AccountDirectory::with_capacity(accounts.len());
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
        let account = Account {
            id,
            discriminator,
            password_hash: RwLock::new(password_hash.to_owned()),
            profile: RwLock::new(ProfileSnapshot::new(profile)?),
            profile_writes: Mutex::new(VecDeque::new()),
            report_attempts: Mutex::new(VecDeque::new()),
            started_gateway: AtomicBool::new(
                profile["flags"].as_u64().unwrap_or_default() & HAS_SESSION_STARTED != 0,
            ),
            gateway_ready: item
                .get("gateway_ready")
                .map(|ready| gateway_live::prepare_ready(ready, profile, has_guilds))
                .transpose()?,
        };
        directory.insert(username, None, account)?;
    }
    Ok(directory)
}

fn supported_hash(hash: &str) -> bool {
    crate::passwords::supported(hash)
}

pub(crate) fn valid_username(value: &str) -> bool {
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

pub(crate) fn normalized(value: &str) -> String {
    value
        .replace(['\u{c}', '\u{202e}'], "")
        .trim_matches(|ch: char| ch == '\u{feff}' || (ch != '\u{85}' && ch.is_whitespace()))
        .to_owned()
}

fn lookup_account(auth: &LocalAuth, field: &str, input: &str) -> Option<Arc<Account>> {
    let directory = auth.accounts.read().ok()?;
    if auth
        .browser_setup
        .as_ref()
        .is_some_and(|setup| !setup.username_mode())
    {
        return directory.by_email.get(&input.to_ascii_lowercase()).cloned();
    }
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
    let account = directory.by_username.get(&name.to_ascii_lowercase())?;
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
        let phc = account.as_ref()
            .and_then(|account| account.password_hash.read().ok().map(|hash| hash.clone()));
        let verified = match (&account,&phc) {
            (Some(_),Some(phc)) => crate::passwords::verify_and_rehash(phc,password.as_bytes())?,
            _ => { crate::passwords::verify(DUMMY_HASH,password.as_bytes()); None }
        };
        if let (Some(verified), Some(account)) = (verified, account) {
            let _changes = auth.credential_writes.lock()
                .map_err(|_| io::Error::other("Account credentials are unavailable"))?;
            if phc.as_ref().is_none_or(|previous| account.password_hash.read().map_or(true, |hash| *hash != *previous)) {
                return Ok(None);
            }
            if let Some(replacement)=verified.replacement {
                if !crate::password_upgrades::replace(auth.sessions.backend(),account.id,
                    phc.as_deref().ok_or_else(||io::Error::other("Account credentials are unavailable"))?,&replacement)? {
                    return Ok(None);
                }
                *account.password_hash.write().map_err(|_|io::Error::other("Account credentials are unavailable"))?=replacement;
            }
            metadata.last_used_ms = timestamp_ms()?;
            let token = auth.sessions.issue_with_metadata(account.id, Some(&metadata))?;
            return Ok::<_, io::Error>(Some((account, token)));
        }
        Ok(None)
    })
    .await
    {
        Ok(Ok(Some((account, token)))) => auth_json(
            json!({"user_id": account.id.to_string(), "token": token, "user": account.public_profile()})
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
    mark_budget(&auth.attempts)
}

fn mark_budget(queue: &Mutex<VecDeque<Instant>>) -> Option<u64> {
    let mut attempts = queue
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

async fn list_connections(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    let response =
        authenticated_response(Arc::clone(&auth), &headers, SessionAction::Connections).await;
    with_api_headers(&auth, &headers, response)
}

enum SessionAction {
    Profile,
    List,
    Connections,
    Logout,
    Ordinary(ordinary_client::Read),
}

async fn authenticated_response(
    auth: Arc<LocalAuth>,
    headers: &HeaderMap,
    requested: SessionAction,
) -> Response {
    let Some(token) = request_token(headers).map(str::to_owned) else {
        return unauthorized();
    };
    tokio::task::spawn_blocking(move || {
        let action = || -> io::Result<Response> {
            let Some(id) = auth.sessions.resolve(&token)? else {
                return Ok(unauthorized());
            };
            let Some(account) = auth.account_by_id(id) else {
                return Ok(unauthorized());
            };
            match requested {
                SessionAction::Profile => {
                    record_session_touch(&auth, &token);
                    Ok(auth_json(account.private_profile()))
                }
                SessionAction::Ordinary(read) => {
                    record_session_touch(&auth, &token);
                    Ok(read.response(&auth, &account))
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
                SessionAction::Connections => {
                    let Storage::Postgres(db) = auth.sessions.backend() else {
                        return Ok(unavailable());
                    };
                    record_session_touch(&auth, &token);
                    let rows = user_connections::list(db, id)?;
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

pub(crate) fn request_token(headers: &HeaderMap) -> Option<&str> {
    let mut field = headers.get_all(header::AUTHORIZATION).iter();
    let value = field.next()?.to_str().ok()?;
    session_token(value).filter(|_| field.next().is_none())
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

pub(crate) fn empty_response() -> Response {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(axum::body::Body::empty())
        .expect("static status")
}

pub(crate) async fn preflight(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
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

pub(crate) fn with_api_headers(
    auth: &LocalAuth,
    request: &HeaderMap,
    mut response: Response,
) -> Response {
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

pub(crate) fn form_error(issues: Value) -> Response {
    error_json(
        StatusCode::BAD_REQUEST,
        json!({"code": "INVALID_FORM_BODY", "message": "Invalid form body.", "errors": issues}),
    )
}

pub(crate) fn error_json(status: StatusCode, value: Value) -> Response {
    let mut response = auth_json(value.to_string().into());
    *response.status_mut() = status;
    response
}

pub(crate) fn auth_json(body: Bytes) -> Response {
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

pub(crate) fn unauthorized() -> Response {
    failure(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized.")
}

pub(crate) fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_UNAVAILABLE",
        "Service unavailable.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, Params, Version, password_hash::PasswordHasher as _};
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

    #[tokio::test]
    async fn provisioned_password_adapter_authenticates_only_its_ordinary_account() {
        let nonce = getrandom::u64().unwrap();
        let database =
            std::env::temp_dir().join(format!("fluxer-ordinary-auth-test-{nonce:016x}.redb"));
        let imported = accounts();
        let app = router_with_store(
            AccountSource::Provisioned(vec![OrdinaryAccount {
                id: 9_007_199_254_740_993,
                username: "provisioned".to_owned(),
                password_phc: imported[0]["password_hash"].as_str().unwrap().to_owned(),
                email: None,
                global_name: None,
                bio: None,
                pronouns: None,
                accent_color: None,
                birth_date: None,
                theme: None,
            }]),
            discovery().to_string().as_bytes(),
            || SessionStore::open(&database),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let login = request(
            &app,
            Method::POST,
            "/v1/auth/login",
            None,
            Body::from(json!({"login": "Provisioned", "password": PASSWORD}).to_string()),
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let login: Value =
            serde_json::from_slice(&to_bytes(login.into_body(), 10_000).await.unwrap()).unwrap();
        assert_eq!(login["user_id"], "9007199254740993");
        let token = login["token"].as_str().unwrap();
        for (method, path, request_body, status, expected) in [
            (
                Method::GET,
                "/users/@me/channels",
                "",
                StatusCode::OK,
                json!([]),
            ),
            (
                Method::POST,
                "/users/@me/preload-messages",
                r#"{"channels":[]}"#,
                StatusCode::OK,
                json!({}),
            ),
            (
                Method::POST,
                "/v1/users/@me/channels/messages/preload",
                r#"{"channels":["42",43]}"#,
                StatusCode::OK,
                json!({"42":null,"43":null}),
            ),
        ] {
            let response = request(&app, method, path, Some(token), Body::from(request_body)).await;
            assert_eq!(response.status(), status);
            let payload: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 10_000).await.unwrap())
                    .unwrap();
            assert_eq!(payload, expected);
        }
        let me = request(&app, Method::GET, "/users/@me", Some(token), Body::empty()).await;
        let profile: Value =
            serde_json::from_slice(&to_bytes(me.into_body(), 10_000).await.unwrap()).unwrap();
        assert_eq!(profile["username"], "provisioned");
        assert_eq!(profile["is_staff"], false);
        assert_eq!(profile["acls"], json!([]));
        assert_eq!(profile["nsfw_allowed"], false);
        assert_eq!(profile["mature_content_unlocked"], false);
        assert!(profile.get("password_phc").is_none());
        let settings = request(
            &app,
            Method::GET,
            "/v1/users/@me/settings",
            Some(token),
            Body::empty(),
        )
        .await;
        assert_eq!(settings.status(), StatusCode::OK);
        let settings: Value =
            serde_json::from_slice(&to_bytes(settings.into_body(), 10_000).await.unwrap()).unwrap();
        assert_eq!(settings["default_guilds_restricted"], true);
        assert_eq!(settings["sensitive_content_friend_dm_filter"], 1);
        let missing = request(
            &app,
            Method::GET,
            "/users/@me/channels",
            None,
            Body::empty(),
        )
        .await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let missing = request(
            &app,
            Method::POST,
            "/v1/auth/login",
            None,
            Body::from(json!({"login": "paritytester", "password": PASSWORD}).to_string()),
        )
        .await;
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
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
    #[tokio::test]
    async fn verified_legacy_login_rehashes_without_reset_and_survives_reopen() {
        let mut nonce=[0u8;16];getrandom::fill(&mut nonce).unwrap();
        let path=std::env::temp_dir().join(format!("rusty-legacy-login-{:032x}.redb",u128::from_ne_bytes(nonce)));
        let fixture=accounts().to_string();
        let source_hash=serde_json::from_str::<Value>(&fixture).unwrap()[0]["password_hash"].as_str().unwrap().to_owned();
        let disc=discovery().to_string();
        {
            let app=router(fixture.as_bytes(),disc.as_bytes(),&path,None).unwrap();
            let denied=request(&app,Method::POST,"/v1/auth/login",None,
                Body::from(json!({"login":"paritytester","password":"incorrect synthetic password"}).to_string())).await;
            assert_eq!(denied.status(),StatusCode::BAD_REQUEST);
        }
        {
            let store=SessionStore::open(&path).unwrap();
            assert!(crate::password_upgrades::restore(store.backend(),9007199254740993,&source_hash).unwrap().is_none());
        }
        let token;
        {
            let app=router(fixture.as_bytes(),disc.as_bytes(),&path,None).unwrap();
            let logged=request(&app,Method::POST,"/v1/auth/login",None,
                Body::from(json!({"login":"paritytester","password":PASSWORD}).to_string())).await;
            assert_eq!(logged.status(),StatusCode::OK);
            let body:Value=serde_json::from_slice(&to_bytes(logged.into_body(),10000).await.unwrap()).unwrap();
            token=body["token"].as_str().unwrap().to_owned();
        }
        {
            let store=SessionStore::open(&path).unwrap();
            let upgraded=crate::password_upgrades::restore(store.backend(),9007199254740993,&source_hash).unwrap().unwrap();
            assert!(crate::passwords::verify_and_rehash(&upgraded,PASSWORD.as_bytes()).unwrap().unwrap().replacement.is_none());
        }
        {
            let app=router(fixture.as_bytes(),disc.as_bytes(),&path,None).unwrap();
            assert_eq!(request(&app,Method::GET,"/v1/users/@me",Some(&token),Body::empty()).await.status(),StatusCode::OK);
            let logged=request(&app,Method::POST,"/v1/auth/login",None,
                Body::from(json!({"login":"paritytester","password":PASSWORD}).to_string())).await;
            assert_eq!(logged.status(),StatusCode::OK);
        }
        std::fs::remove_file(path).unwrap();
    }

}
