// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    attachments::{NewAttachment, project_message, upload},
    auth_sessions::token_hash,
    guild_messages::{
        MessageError, MessageMutation, MessagePage, MessageStore,
    },
    invalid_data,
    local_auth::{
        Account, LocalAuth, empty_response, error_json, form_error, normalized, preflight,
        request_token, unauthorized, unavailable, with_api_headers,
    },
    local_guilds::{
        ATTACH_FILES, CatalogChangeError, ChannelChange, ChannelWriteError, GuildError, GuildOverviewUpdate,
        LocalGuilds, MANAGE_MESSAGES, PRODUCTION_GUILD_LIMIT, READ_MESSAGE_HISTORY, SEND_MESSAGES,
    },
    message_search::{SearchError, SearchRequest},
    pg_storage::Storage,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware,
    response::Response,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

#[path = "local_channel_admin.rs"]
mod channel_admin;
#[path = "local_read_state.rs"]
pub(crate) mod read_states;
#[path = "local_reactions.rs"]
mod reactions;

const GUILD_CREATE_WINDOW: Duration = Duration::from_secs(60);
const GUILD_CREATE_ATTEMPTS: usize = 10;
const MESSAGE_SEARCH_WINDOW: Duration = Duration::from_secs(10);
const MESSAGE_SEARCH_ATTEMPTS: usize = 20;
// These four bits are reserved for threads in the pinned ThreadPermissionUtils.ts.
const THREAD_PERMISSION_BITS: u64 = (1 << 34) | (1 << 35) | (1 << 36) | (1 << 38);

pub(crate) struct GuildRuntime {
    pub(crate) catalog: RwLock<LocalGuilds>,
    // Acquire before the catalog and Gateway registry whenever admission or a write needs both.
    pub(crate) writes: Mutex<()>,
    create_attempts: Option<Mutex<HashMap<u64, VecDeque<Instant>>>>,
    search: SearchAdmission,
    read_states: read_states::Admission,
    reactions: reactions::Admission,
}

struct SearchAdmission {
    attempts: Mutex<HashMap<u64, VecDeque<Instant>>>,
    concurrent: Arc<Semaphore>,
}

impl Default for SearchAdmission {
    fn default() -> Self {
        Self {
            attempts: Mutex::new(HashMap::new()),
            concurrent: Arc::new(Semaphore::new(2)),
        }
    }
}

impl GuildRuntime {
    pub(crate) fn load(source: &[u8], storage: Storage<'_>) -> io::Result<Self> {
        let seed: Value = serde_json::from_slice(source)?;
        let catalog = LocalGuilds::load(&seed, storage)?;
        let history = seed["messages"]
            .as_array()
            .ok_or_else(|| invalid_data("local guild seed needs a messages array"))?;
        MessageStore::with_backend(storage).initialize(history)?;
        Ok(Self {
            catalog: RwLock::new(catalog),
            writes: Mutex::new(()),
            create_attempts: None,
            search: SearchAdmission::default(),
            read_states: read_states::Admission::default(),
            reactions: reactions::Admission::default(),
        })
    }

    pub(crate) fn load_production(
        storage: Storage<'_>,
        accounts: &HashMap<u64, Arc<Account>>,
    ) -> io::Result<Self> {
        let catalog = LocalGuilds::load_production(storage, accounts)?;
        MessageStore::with_backend(storage).initialize(&[])?;
        Ok(Self {
            catalog: RwLock::new(catalog),
            writes: Mutex::new(()),
            create_attempts: Some(Mutex::new(HashMap::new())),
            search: SearchAdmission::default(),
            read_states: read_states::Admission::default(),
            reactions: reactions::Admission::default(),
        })
    }

    pub(crate) fn has_guild_access(&self, account: &Account) -> bool {
        !self.is_production()
            || account
                .gateway_ready
                .as_ref()
                .is_some_and(|ready| ready["user"]["date_of_birth_required"] == false)
    }

    fn is_production(&self) -> bool {
        self.create_attempts.is_some()
    }

    fn record_create_attempt(&self, account: u64) -> Result<(), ApiError> {
        let attempts = self.create_attempts.as_ref().ok_or(ApiError::Internal)?;
        record_attempt(
            attempts,
            account,
            GUILD_CREATE_ATTEMPTS,
            GUILD_CREATE_WINDOW,
        )
    }
}

fn record_attempt(
    buckets: &Mutex<HashMap<u64, VecDeque<Instant>>>,
    account: u64,
    limit: usize,
    window: Duration,
) -> Result<(), ApiError> {
    let mut buckets = buckets.lock().map_err(|_| ApiError::Internal)?;
    let attempts = buckets.entry(account).or_default();
    let now = Instant::now();
    while attempts
        .front()
        .is_some_and(|at| now.duration_since(*at) >= window)
    {
        attempts.pop_front();
    }
    if attempts.len() >= limit {
        let elapsed = now.duration_since(*attempts.front().expect("attempt bucket is full"));
        return Err(ApiError::RateLimited((window - elapsed).as_secs() + 1));
    }
    attempts.push_back(now);
    Ok(())
}

pub(crate) fn router(auth: Arc<LocalAuth>) -> Router {
    let mut router = Router::new();
    let can_create = auth
        .guilds
        .as_ref()
        .is_some_and(|guilds| guilds.is_production());
    for prefix in ["", "/v1"] {
        let postgres = matches!(auth.sessions.backend(), Storage::Postgres(_));
        if postgres {
            router = router.route(
                &format!("{prefix}/search/messages"),
                post(search_request).options(preflight),
            );
        }
        if postgres && can_create {
            router = router.route(
                &format!("{prefix}/channels/{{channel}}/messages/{{message}}/reactions/{{emoji}}/@me"),
                axum::routing::put(reactions::request).delete(reactions::request).options(preflight),
            );
            for path in [
                "/read-states/ack",
                "/read-states/ack-bulk",
                "/channels/{channel}/messages/{message}/ack",
            ] {
                router = router.route(
                    &format!("{prefix}{path}"),
                    post(read_states::request).options(preflight),
                );
            }
        }
        if can_create {
            router = router.route(
                &format!("{prefix}/guilds"),
                post(request).options(preflight),
            );
        }
        for path in [
            "/users/@me/guilds",
            "/guilds/{guild}/roles",
            "/guilds/{guild}/members/{member}",
        ] {
            router = router.route(&format!("{prefix}{path}"), get(request).options(preflight));
        }
        let guild = get(request).options(preflight);
        let guild = if postgres && can_create {
            guild.patch(request)
        } else {
            guild
        };
        router = router.route(&format!("{prefix}/guilds/{{guild}}"), guild);
        let channel = get(request).options(preflight);
        let channel = if auth.dms.is_some() {
            channel.delete(request)
        } else {
            channel
        };
        router = router.route(&format!("{prefix}/channels/{{channel}}"), channel);
        let mut messages = get(request).post(request).options(preflight);
        if auth.attachments.is_some() {
            messages = messages.route_layer(middleware::from_fn_with_state(
                Arc::clone(&auth),
                upload::intercept,
            ));
        }
        router = router
            .route(
                &format!("{prefix}/guilds/{{guild}}/channels"),
                get(request).post(request).options(preflight),
            )
            .route(
                &format!("{prefix}/channels/{{channel}}/permissions/{{target}}"),
                axum::routing::put(request)
                    .delete(request)
                    .options(preflight),
            )
            .route(&format!("{prefix}/channels/{{channel}}/messages"), messages)
            .route(
                &format!("{prefix}/channels/{{channel}}/messages/{{message}}"),
                get(request)
                    .patch(request)
                    .delete(request)
                    .options(preflight),
            );
    }
    router
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(auth)
}

async fn search_request(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(session) = request_token(&headers).map(token_hash) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let Some(guilds) = &auth.guilds else {
        return with_api_headers(&auth, &headers, unavailable());
    };
    let Ok(permit) = guilds.search.concurrent.clone().try_acquire_owned() else {
        return with_api_headers(&auth, &headers, ApiError::RateLimited(1).response());
    };
    let state = Arc::clone(&auth);
    let response = tokio::task::spawn_blocking(move || {
        // The worker retains the permit if the client drops the HTTP request.
        let _permit = permit;
        search_channel_messages(&state, session, &body).unwrap_or_else(ApiError::response)
    })
    .await
    .unwrap_or_else(|_| unavailable());
    with_api_headers(&auth, &headers, response)
}

fn search_channel_messages(
    auth: &LocalAuth,
    session: [u8; 32],
    body: &[u8],
) -> Result<Response, ApiError> {
    let guilds = auth.guilds.as_ref().ok_or(ApiError::Internal)?;
    let Some(account) = auth
        .gateway_account(&session)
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
    record_attempt(
        &guilds.search.attempts,
        account.id,
        MESSAGE_SEARCH_ATTEMPTS,
        MESSAGE_SEARCH_WINDOW,
    )?;
    let search = match SearchRequest::parse(body) {
        Ok(search) => search,
        Err(error) => return Ok(error.response()),
    };
    let catalog = guilds.catalog.read().map_err(|_| ApiError::Internal)?;
    if let Some(guild) = search.guild_id {
        catalog
            .member(account.id, guild, account.id)
            .map_err(|_| GuildError::UnknownGuild)?;
        if catalog.channel_guild_id(search.channel_id) != Some(guild) {
            return Ok(SearchError::channel_outside_guild().response());
        }
    }
    let access = catalog
        .channel(account.id, search.channel_id)
        .map_err(|error| {
            if search.guild_id.is_some() {
                return ApiError::from(GuildError::MissingPermissions);
            }
            if let Some(guild) = catalog.channel_guild_id(search.channel_id)
                && catalog.member(account.id, guild, account.id).is_err()
            {
                return ApiError::Forbidden(
                    "ACCESS_DENIED",
                    "You don't have access to this resource or feature.",
                );
            }
            ApiError::from(error)
        })?;
    if !access.is_text() {
        return Err(GuildError::UnknownChannel.into());
    }
    let cutoff = if access.can(READ_MESSAGE_HISTORY) {
        None
    } else if search.guild_id.is_some() {
        return Err(GuildError::MissingPermissions.into());
    } else if let Some(cutoff) = access.history_cutoff_ms {
        Some(cutoff)
    } else {
        return Ok(error_json(
            StatusCode::OK,
            search.response(Vec::new(), Value::Null, 0),
        ));
    };

    // Keep the catalog read guard through the database read so role updates cannot
    // change visibility in between. The SQL also verifies the live session.
    let store = MessageStore::with_backend(auth.sessions.backend());
    let Some((mut messages, total)) = store.search(&search, account.id, session, cutoff)? else {
        return Ok(unauthorized());
    };
    for message in &mut messages {
        if let Some(fields) = message.as_object_mut() {
            fields.remove("referenced_message");
        }
        project_message(auth.attachments.as_deref(), message);
    }
    let channel = if messages.is_empty() {
        Value::Null
    } else {
        let mut channel = access.wire.clone();
        refresh_channel(&store, &mut channel, search.channel_id).map_err(|_| ApiError::Internal)?;
        channel
    };
    Ok(error_json(
        StatusCode::OK,
        search.response(messages, channel, total),
    ))
}

async fn request(
    State(auth): State<Arc<LocalAuth>>,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(token) = request_token(&headers).map(str::to_owned) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let thread_capable = uri.path().ends_with("/roles") && advertises_channel_threads(&headers);
    let state = Arc::clone(&auth);
    let response = tokio::task::spawn_blocking(move || {
        let account = match state.account_for_token(&token) {
            Ok(Some(account)) => account,
            Ok(None) => return unauthorized(),
            Err(_) => return unavailable(),
        };
        handle(
            &state,
            &account,
            &uri,
            &method,
            &body,
            thread_capable,
            token_hash(&token),
        )
        .unwrap_or_else(ApiError::response)
    })
    .await
    .unwrap_or_else(|_| unavailable());
    with_api_headers(&auth, &headers, response)
}

fn advertises_channel_threads(headers: &HeaderMap) -> bool {
    let mut features = HashSet::new();
    let values = headers.get_all("x-fluxer-features");
    for value in &values {
        let Ok(value) = value.to_str() else { continue };
        for name in value.split(',').map(str::trim) {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                continue;
            }
            if name.eq_ignore_ascii_case("channel_threads") {
                return true;
            }
            features.insert(name.to_ascii_lowercase());
            if features.len() == 64 {
                return false;
            }
        }
    }
    false
}

fn mask_role_thread_permissions(roles: &mut [Value]) {
    for role in roles {
        if let Some(bits) = role["permissions"]
            .as_str()
            .and_then(|raw| raw.parse::<u64>().ok())
            && bits & THREAD_PERMISSION_BITS != 0
        {
            role["permissions"] = json!((bits & !THREAD_PERMISSION_BITS).to_string());
        }
    }
}

enum ApiError {
    Guild(GuildError),
    Message(MessageError),
    Form(Value),
    BadRequest(&'static str, &'static str),
    Forbidden(&'static str, &'static str),
    Unsupported(&'static str),
    GuildQuota,
    RateLimited(u64),
    Internal,
}

impl From<GuildError> for ApiError {
    fn from(value: GuildError) -> Self {
        Self::Guild(value)
    }
}

impl From<MessageError> for ApiError {
    fn from(value: MessageError) -> Self {
        Self::Message(value)
    }
}

impl From<ChannelWriteError> for ApiError {
    fn from(value: ChannelWriteError) -> Self {
        match value {
            ChannelWriteError::Guild(error) => Self::Guild(error),
            ChannelWriteError::InvalidRole { id, index } => {
                let field = index.map_or_else(
                    || "overwrite_id".to_owned(),
                    |index| format!("permission_overwrites.{index}.id"),
                );
                field_error(
                    &field,
                    "INVALID_ROLE_ID",
                    &format!("Invalid role ID: {id}."),
                )
            }
            ChannelWriteError::InvalidParent { category_required } => {
                let (code, message) = if category_required {
                    ("PARENT_MUST_BE_CATEGORY", "Parent must be a category.")
                } else {
                    ("INVALID_PARENT_CHANNEL", "Invalid parent channel.")
                };
                field_error("parent_id", code, message)
            }
            ChannelWriteError::MaxChannels { within_category } => {
                let (code, message) = if within_category {
                    (
                        "MAX_CATEGORY_CHANNELS",
                        "You can't have more than 50 category channels.",
                    )
                } else {
                    (
                        "MAX_GUILD_CHANNELS",
                        "You can't have more than 500 community channels.",
                    )
                };
                Self::BadRequest(code, message)
            }
            ChannelWriteError::Internal => Self::Internal,
        }
    }
}

impl ApiError {
    fn response(self) -> Response {
        use GuildError::{MissingPermissions, UnknownChannel, UnknownGuild, UnknownGuildMember};
        let (status, code, text) = match self {
            Self::Guild(MissingPermissions) => (
                StatusCode::FORBIDDEN,
                "MISSING_PERMISSIONS",
                "You don't have the permissions required to perform this action.",
            ),
            Self::Guild(UnknownChannel) => (
                StatusCode::NOT_FOUND,
                "UNKNOWN_CHANNEL",
                "Channel wasn't found.",
            ),
            Self::Guild(UnknownGuild) => (
                StatusCode::NOT_FOUND,
                "UNKNOWN_GUILD",
                "Community wasn't found.",
            ),
            Self::Guild(UnknownGuildMember) => (
                StatusCode::NOT_FOUND,
                "UNKNOWN_MEMBER",
                "Member wasn't found in this community.",
            ),
            Self::Form(issues) => return form_error(issues),
            Self::BadRequest(code, message) => (StatusCode::BAD_REQUEST, code, message),
            Self::Forbidden(code, message) => (StatusCode::FORBIDDEN, code, message),
            Self::Unsupported(message) => (StatusCode::NOT_IMPLEMENTED, "NOT_IMPLEMENTED", message),
            Self::GuildQuota => {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "code": "MAX_GUILDS",
                        "message": format!("You can't have more than {PRODUCTION_GUILD_LIMIT} communities."),
                    }),
                );
            }
            Self::RateLimited(retry) => {
                let mut response = error_json(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "code": "RATE_LIMITED", "message": "You're being rate limited.",
                        "global": false, "retry_after": retry,
                    }),
                );
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(retry));
                return response;
            }
            Self::Message(error) => return error_json(error.http_status(), error.body()),
            Self::Internal => return unavailable(),
        };
        error_json(status, json!({"code":code,"message":text}))
    }
}

fn numeric_id(raw: &str, field: &str) -> Result<u64, ApiError> {
    raw.parse::<u64>()
        .ok()
        .filter(|id| *id > 0 && *id <= i64::MAX as u64 && id.to_string() == raw)
        .ok_or_else(|| field_error(field, "INVALID_SNOWFLAKE", "Invalid snowflake."))
}

fn field_error(path: &str, code: &str, message: &str) -> ApiError {
    ApiError::Form(json!([{"path":path,"code":code,"message":message}]))
}

fn handle(
    auth: &LocalAuth,
    account: &Account,
    uri: &Uri,
    method: &Method,
    body: &[u8],
    thread_capable: bool,
    session: [u8; 32],
) -> Result<Response, ApiError> {
    let guilds = auth.guilds.as_ref().ok_or(ApiError::Internal)?;
    if !guilds.has_guild_access(account) {
        return Err(ApiError::Forbidden(
            "DATE_OF_BIRTH_REQUIRED",
            "Enter your date of birth to continue.",
        ));
    }
    let store = MessageStore::with_backend(auth.sessions.backend());
    let path = uri.path().strip_prefix("/v1/").unwrap_or(&uri.path()[1..]);
    let parts: Vec<_> = path.split('/').collect();
    if auth.dms.is_some()
        && matches!(
            parts.as_slice(),
            ["channels", _] | ["channels", _, "messages"] | ["channels", _, "messages", _]
        )
    {
        let channel = numeric_id(parts[1], "channel_id")?;
        let guild_channel = guilds
            .catalog
            .read()
            .map_err(|_| ApiError::Internal)?
            .channel_guild_id(channel)
            .is_some();
        if !guild_channel {
            return Ok(crate::local_dm_api::channel_request(
                auth, account, uri, method, body, &parts, session,
            ));
        }
        if *method == Method::DELETE && matches!(parts.as_slice(), ["channels", _]) {
            let mut response = empty_response();
            *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET,HEAD,OPTIONS"));
            return Ok(response);
        }
    }
    let user = account.id;
    if matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    ) {
        match parts.as_slice() {
            ["guilds"] if *method == Method::POST => {
                return create_guild(auth, guilds, account, body);
            }
            ["guilds", guild] if *method == Method::PATCH => {
                let guild = numeric_id(guild, "guild_id")?;
                let update = guild_overview_request(body)?;
                let _writes = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
                let mut catalog = guilds.catalog.write().map_err(|_| ApiError::Internal)?;
                let (wire, members) = catalog
                    .update_overview_production_guild(auth.sessions.backend(), user, guild, update)
                    .map_err(|error| match error {
                        CatalogChangeError::Denied => ApiError::Guild(GuildError::MissingPermissions),
                        CatalogChangeError::Guild(error) => ApiError::Guild(error),
                        _ => ApiError::Internal,
                    })?;
                if let Some(sessions) = &auth.gateway_sessions {
                    sessions.publish_guild_update(&members, &wire);
                }
                // Return the same authorized, current channel projection as GET.
                let mut response = catalog.guild(user, guild)?;
                refresh_channels(&store, &mut response["channels"])
                    .map_err(|_| ApiError::Internal)?;
                return Ok(error_json(StatusCode::OK, response));
            }
            ["guilds", guild, "channels"] if *method == Method::POST => {
                let guild = numeric_id(guild, "guild_id")?;
                let input = channel_admin::text_request(body)?;
                let _writes = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
                let mut catalog = guilds.catalog.write().map_err(|_| ApiError::Internal)?;
                let change =
                    catalog.create_text_channel(auth.sessions.backend(), user, guild, input)?;
                publish_channel_change(auth, &change, true);
                return Ok(error_json(StatusCode::OK, change.wire));
            }
            ["channels", channel, "permissions", target] => {
                let channel = numeric_id(channel, "channel_id")?;
                let target = numeric_id(target, "overwrite_id")?;
                let input = (*method == Method::PUT)
                    .then(|| channel_admin::overwrite_request(body, target))
                    .transpose()?;
                let _writes = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
                let mut catalog = guilds.catalog.write().map_err(|_| ApiError::Internal)?;
                let last_message = store
                    .last_message(channel)
                    .map_err(|_| ApiError::Internal)?;
                let mut change = catalog.change_overwrite(
                    auth.sessions.backend(),
                    user,
                    channel,
                    target,
                    input,
                )?;
                apply_last_message(&mut change.wire, last_message);
                publish_channel_change(auth, &change, false);
                return Ok(empty_response());
            }
            ["channels", channel, "messages"] => {
                return mutate(
                    auth,
                    guilds,
                    &store,
                    account,
                    Mutation {
                        channel: numeric_id(channel, "channel_id")?,
                        message: None,
                        method,
                        body,
                    },
                );
            }
            ["channels", channel, "messages", message] => {
                return mutate(
                    auth,
                    guilds,
                    &store,
                    account,
                    Mutation {
                        channel: numeric_id(channel, "channel_id")?,
                        message: Some(numeric_id(message, "message_id")?),
                        method,
                        body,
                    },
                );
            }
            _ => return Err(ApiError::Internal),
        }
    }
    let catalog = guilds.catalog.read().map_err(|_| ApiError::Internal)?;
    let mut rows = match parts.as_slice() {
        ["users", "@me", "guilds"] => json!(catalog.guilds(user)),
        ["guilds", guild] => {
            let mut guild = catalog.guild(user, numeric_id(guild, "guild_id")?)?;
            refresh_channels(&store, &mut guild["channels"]).map_err(|_| ApiError::Internal)?;
            guild
        }
        ["guilds", guild, "channels"] => {
            let rows = catalog
                .channels(user, numeric_id(guild, "guild_id")?)
                .map_err(|error| match error {
                    GuildError::MissingPermissions if guilds.is_production() => {
                        GuildError::UnknownGuild
                    }
                    error => error,
                })?;
            let mut channels = json!(rows);
            refresh_channels(&store, &mut channels).map_err(|_| ApiError::Internal)?;
            channels
        }
        ["guilds", guild, "roles"] => {
            let mut roles = catalog.roles(user, numeric_id(guild, "guild_id")?)?;
            if guilds.is_production() && !thread_capable {
                mask_role_thread_permissions(&mut roles);
            }
            json!(roles)
        }
        ["guilds", guild, "members", member] => {
            let target = if *member == "@me" {
                user
            } else {
                numeric_id(member, "user_id")?
            };
            catalog
                .member(user, numeric_id(guild, "guild_id")?, target)?
                .clone()
        }
        ["channels", id] => {
            let channel = numeric_id(id, "channel_id")?;
            let mut wire = catalog.channel(user, channel)?.wire.clone();
            refresh_channel(&store, &mut wire, channel).map_err(|_| ApiError::Internal)?;
            wire
        }
        ["channels", channel, "messages"] => {
            let channel = numeric_id(channel, "channel_id")?;
            let access = catalog.channel(user, channel)?;
            if !access.is_text() {
                return Err(GuildError::UnknownChannel.into());
            }
            let page = MessagePage::parse(uri.query())?;
            let viewer = guilds.is_production().then_some(user);
            if access.can(READ_MESSAGE_HISTORY) {
                json!(store.list_view(channel, page, None, viewer)?)
            } else if let Some(cutoff) = access.history_cutoff_ms {
                json!(store.list_view(channel, page, Some(cutoff), viewer)?)
            } else {
                json!([])
            }
        }
        ["channels", channel, "messages", message] => {
            let channel = numeric_id(channel, "channel_id")?;
            let access = catalog.channel(user, channel)?;
            let message = numeric_id(message, "message_id")?;
            if !access.is_text() {
                return Err(GuildError::UnknownChannel.into());
            }
            if !access.can_read_message(message) {
                return Ok(error_json(
                    StatusCode::NOT_FOUND,
                    json!({"code":"UNKNOWN_MESSAGE","message":"Message wasn't found."}),
                ));
            }
            store.get_view(channel, message, guilds.is_production().then_some(user))?
        }
        _ => return Err(ApiError::Internal),
    };
    if parts.get(2) == Some(&"messages") {
        project_message(auth.attachments.as_deref(), &mut rows);
    }
    Ok(error_json(StatusCode::OK, rows))
}

fn create_guild(
    auth: &LocalAuth,
    guilds: &GuildRuntime,
    account: &Account,
    body: &[u8],
) -> Result<Response, ApiError> {
    const CREATE_DENIED: ApiError = ApiError::Forbidden(
        "GUILD_CREATION_PERMISSION_REQUIRED",
        "You don't have permission to create communities on this instance. Contact your instance administrator to request access.",
    );
    guilds.record_create_attempt(account.id)?;
    let (name, empty_features) = guild_create_request(body)?;
    if auth.single_community {
        return Err(ApiError::BadRequest(
            "SINGLE_COMMUNITY_CANNOT_CREATE_GUILDS",
            "This instance is a single community, so additional communities cannot be created.",
        ));
    }
    if !auth.guild_create_access {
        return Err(CREATE_DENIED);
    }
    let _writes = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
    let mut catalog = guilds.catalog.write().map_err(|_| ApiError::Internal)?;
    let change = catalog
        .create_production_guild(auth.sessions.backend(), account, &name, empty_features)
        .map_err(|error| match error {
            CatalogChangeError::Denied => CREATE_DENIED,
            CatalogChangeError::Quota => ApiError::GuildQuota,
            CatalogChangeError::Guild(error) => ApiError::Guild(error),
            CatalogChangeError::Unavailable => ApiError::Internal,
        })?;
    if let Some(sessions) = &auth.gateway_sessions {
        sessions.publish_guild_create(account.id, &change.event);
    }
    Ok(error_json(StatusCode::OK, change.guild))
}

fn guild_overview_request(body: &[u8]) -> Result<GuildOverviewUpdate, ApiError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| ApiError::Form(json!([])))?;
    if let Some(fields) = value.as_object()
        && let Some(flags) = fields.get("system_channel_flags")
    {
        if fields.len() != 1 {
            return Err(ApiError::Unsupported("Only one supported community setting can be updated."));
        }
        let flags = flags.as_u64().filter(|flags| *flags <= 1).ok_or_else(|| {
            field_error("system_channel_flags", "INVALID_FORMAT", "The provided value is in an invalid format.")
        })?;
        return Ok(GuildOverviewUpdate::SystemChannelFlags(flags as i32));
    }
    guild_rename_request(body).map(GuildOverviewUpdate::Name)
}

fn guild_rename_request(body: &[u8]) -> Result<String, ApiError> {
    let body: Value = serde_json::from_slice(body).map_err(|_| ApiError::Form(json!([])))?;
    let fields = body.as_object().ok_or_else(|| {
        field_error("root", "INVALID_FORMAT", "The provided value is in an invalid format.")
    })?;
    if fields.keys().any(|field| field != "name") {
        return Err(ApiError::Unsupported("Only the community name can be updated."));
    }
    assert_guild_name(fields.get("name"))
}

fn guild_create_request(body: &[u8]) -> Result<(String, bool), ApiError> {
    let invalid_format = |path| {
        field_error(
            path,
            "INVALID_FORMAT",
            "The provided value is in an invalid format.",
        )
    };
    let body = serde_json::from_slice::<Value>(body).map_err(|_| ApiError::Form(json!([])))?;
    let Value::Object(body) = body else {
        return Err(invalid_format("root"));
    };
    let name = assert_guild_name(body.get("name"))?;
    if let Some(icon) = body.get("icon")
        && !icon.is_null()
        && icon.as_str() != Some("")
    {
        if !icon.is_string() {
            return Err(invalid_format("icon"));
        }
        return Err(ApiError::Unsupported("Community icons are unavailable."));
    }
    if let Some(template) = body.get("template") {
        if template.as_object().is_none_or(serde_json::Map::is_empty) {
            return Err(invalid_format("template"));
        }
        return Err(ApiError::Unsupported(
            "Community templates are unavailable.",
        ));
    }
    let empty_features = body
        .get("empty_features")
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| invalid_format("empty_features"))
        })
        .transpose()?
        .unwrap_or(false);
    Ok((name, empty_features))
}

fn assert_guild_name(field: Option<&Value>) -> Result<String, ApiError> {
    let name = field
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(normalized)
        .ok_or_else(|| {
            field_error("name", "INVALID_FORMAT", "The provided value is in an invalid format.")
        })?;
    if !(1..=100).contains(&name.encode_utf16().count()) {
        return Err(field_error(
            "name",
            "STRING_LENGTH_INVALID",
            "String length must be between 1 and 100 characters.",
        ));
    }
    Ok(name)
}

pub(crate) fn refresh_channels(store: &MessageStore<'_>, channels: &mut Value) -> io::Result<()> {
    if let Some(channels) = channels.as_array_mut() {
        for wire in channels {
            if let Some(id) = wire["id"].as_str().and_then(|id| id.parse().ok()) {
                refresh_channel(store, wire, id)?;
            }
        }
    }
    Ok(())
}

fn refresh_channel(store: &MessageStore<'_>, wire: &mut Value, channel: u64) -> io::Result<()> {
    apply_last_message(wire, store.last_message(channel)?);
    Ok(())
}

fn apply_last_message(wire: &mut Value, last_message: Option<u64>) {
    let imported = wire["last_message_id"]
        .as_str()
        .and_then(|id| id.parse::<u64>().ok());
    // A deleted message can leave a high-water mark that no longer exists in retained history.
    if let Some(latest) = last_message.filter(|latest| Some(*latest) > imported) {
        wire["last_message_id"] = json!(latest.to_string());
    }
}

struct Mutation<'a> {
    channel: u64,
    message: Option<u64>,
    method: &'a Method,
    body: &'a [u8],
}

fn mutate(
    auth: &LocalAuth,
    guilds: &GuildRuntime,
    store: &MessageStore<'_>,
    account: &Account,
    request: Mutation<'_>,
) -> Result<Response, ApiError> {
    let Mutation {
        channel,
        message,
        method,
        body,
    } = request;
    // Serialize message permission checks, durable updates, and fanout with channel administration.
    let _guard = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
    let catalog = guilds.catalog.read().map_err(|_| ApiError::Internal)?;
    let access = catalog.channel(account.id, channel)?;
    if !access.is_text() {
        return Err(GuildError::UnknownChannel.into());
    }
    let parse_body =
        || serde_json::from_slice::<Value>(body).map_err(|_| ApiError::Form(json!([])));
    let (event, mutation) = match (method, message) {
        (&Method::POST, None) => {
            if !account.has_started_gateway() {
                return Err(ApiError::Form(json!([{
                    "path":"content", "message":"You must start a session before sending messages.",
                    "code":"MUST_START_SESSION_BEFORE_SENDING"
                }])));
            }
            if !access.can(SEND_MESSAGES) {
                return Err(GuildError::MissingPermissions.into());
            }
            (
                "MESSAGE_CREATE",
                store.create(
                    access.guild_id,
                    channel,
                    &account.public_profile(),
                    &parse_body()?,
                )?,
            )
        }
        (&Method::PATCH, Some(id)) => (
            "MESSAGE_UPDATE",
            store.edit(channel, id, account.id, &parse_body()?, guilds.is_production())?,
        ),
        (&Method::DELETE, Some(id)) => (
            "MESSAGE_DELETE",
            store.delete(channel, id, account.id, access.can(MANAGE_MESSAGES))?,
        ),
        _ => return Err(ApiError::Internal),
    };
    Ok(present_message_mutation(
        auth,
        &catalog,
        channel,
        access.guild_id,
        event,
        mutation,
    ))
}

fn present_message_mutation(
    auth: &LocalAuth,
    catalog: &LocalGuilds,
    channel: u64,
    guild: u64,
    event: &str,
    MessageMutation {
        mut response,
        dispatch,
    }: MessageMutation,
) -> Response {
    project_message(auth.attachments.as_deref(), &mut response);
    if let (Some(sessions), Some(mut payload)) = (&auth.gateway_sessions, dispatch) {
        project_message(auth.attachments.as_deref(), &mut payload);
        payload["guild_id"] = json!(guild.to_string());
        let author = payload
            .get("author_id")
            .unwrap_or(&payload["author"]["id"])
            .as_str()
            .and_then(|id| id.parse().ok());
        if let Some(member) = author.and_then(|id| catalog.member_event(guild, id)) {
            payload["member"] = member;
        }
        sessions.publish_channel(channel, &catalog.visible_members(channel), event, &payload);
    }
    if event == "MESSAGE_DELETE" {
        empty_response()
    } else {
        error_json(StatusCode::OK, response)
    }
}

pub(crate) fn authorize_attachment_upload(
    auth: &LocalAuth,
    session: &[u8; 32],
    channel: u64,
) -> Result<(), Response> {
    let guilds = auth.guilds.as_ref().ok_or_else(unavailable)?;
    let account = auth
        .gateway_account(session)
        .map_err(|_| unavailable())?
        .ok_or_else(unauthorized)?;
    let catalog = guilds.catalog.read().map_err(|_| unavailable())?;
    upload_channel(guilds, &catalog, &account, channel)
        .map(|_| ())
        .map_err(ApiError::response)
}

fn upload_channel(
    guilds: &GuildRuntime,
    catalog: &LocalGuilds,
    account: &Account,
    channel: u64,
) -> Result<u64, ApiError> {
    if !guilds.has_guild_access(account) {
        return Err(ApiError::Forbidden(
            "DATE_OF_BIRTH_REQUIRED",
            "Enter your date of birth to continue.",
        ));
    }
    let missing = || {
        ApiError::Forbidden(
            "ACCESS_DENIED",
            "You don't have access to this resource or feature.",
        )
    };
    let access = catalog
        .channel(account.id, channel)
        .map_err(|error| match error {
            GuildError::MissingPermissions => missing(),
            other => ApiError::Guild(other),
        })?;
    if !access.is_text() {
        return Err(GuildError::UnknownChannel.into());
    }
    if !access.can(SEND_MESSAGES | ATTACH_FILES) {
        return Err(missing());
    }
    if !account.has_started_gateway() {
        return Err(field_error(
            "content",
            "MUST_START_SESSION_BEFORE_SENDING",
            "You must start a session before sending messages.",
        ));
    }
    Ok(access.guild_id)
}

pub(crate) enum AttachmentCommit {
    Stored(Response),
    Unused(Response),
    Indeterminate(Response),
}

pub(crate) fn commit_attachment_message(
    auth: &LocalAuth,
    session: [u8; 32],
    channel: u64,
    body: &Value,
    files: Vec<NewAttachment>,
) -> AttachmentCommit {
    let attempt = || {
        let guilds = auth.guilds.as_ref().ok_or(ApiError::Internal)?;
        let _guard = guilds.writes.lock().map_err(|_| ApiError::Internal)?;
        let Some(account) = auth
            .gateway_account(&session)
            .map_err(|_| ApiError::Internal)?
        else {
            return Ok(AttachmentCommit::Unused(unauthorized()));
        };
        let catalog = guilds.catalog.read().map_err(|_| ApiError::Internal)?;
        let guild = upload_channel(guilds, &catalog, &account, channel)?;
        let store = MessageStore::with_backend(auth.sessions.backend());
        let mutation =
            store.create_attached(channel, &account.public_profile(), body, files, session)?;
        let persisted = mutation.dispatch.is_some();
        let response =
            present_message_mutation(auth, &catalog, channel, guild, "MESSAGE_CREATE", mutation);
        Ok(if persisted {
            AttachmentCommit::Stored(response)
        } else {
            AttachmentCommit::Unused(response)
        })
    };
    match attempt() {
        Ok(commit) => commit,
        Err(error @ ApiError::Message(MessageError::Storage(_))) => {
            AttachmentCommit::Indeterminate(error.response())
        }
        Err(error) => AttachmentCommit::Unused(error.response()),
    }
}

fn publish_channel_change(auth: &LocalAuth, change: &ChannelChange, created: bool) {
    if let Some(sessions) = &auth.gateway_sessions {
        sessions.publish_channel_change(change, created);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_capability_requires_an_exact_supported_feature() {
        let mut headers = HeaderMap::new();
        assert!(!advertises_channel_threads(&headers));
        headers.insert(
            "x-fluxer-features",
            HeaderValue::from_static("invalid-feature,channel_threads_v2,stage_channels"),
        );
        assert!(!advertises_channel_threads(&headers));
        headers.append(
            "x-fluxer-features",
            HeaderValue::from_static("  Channel_Threads , view_channel_members_permission "),
        );
        assert!(advertises_channel_threads(&headers));

        let capped = (0..64)
            .map(|number| format!("feature_{number},"))
            .collect::<String>();
        headers.insert(
            "x-fluxer-features",
            (capped + "channel_threads").parse().unwrap(),
        );
        assert!(!advertises_channel_threads(&headers));
    }

    #[test]
    fn legacy_role_views_hide_only_thread_permission_bits() {
        let mut roles = [
            json!({"name":"@everyone","permissions":"18014918304714305"}),
            json!({"name":"moderator","permissions":((1_u64 << 53) | (1 << 34)).to_string()}),
        ];
        mask_role_thread_permissions(&mut roles);
        assert_eq!(
            roles[0],
            json!({"name":"@everyone","permissions":"18014540347592257"})
        );
        assert_eq!(roles[1]["permissions"], (1_u64 << 53).to_string());
    }

    #[test]
    fn stock_guild_create_accepts_null_icon_and_rejects_unsupported_assets() {
        assert_eq!(
            guild_create_request(br#"{"name":"  Community  ","icon":null}"#).ok(),
            Some(("Community".to_owned(), false))
        );
        assert_eq!(
            guild_create_request(br#"{"name":"Community","icon":""}"#).ok(),
            Some(("Community".to_owned(), false))
        );
        assert!(matches!(
            guild_create_request(br#"{"name":"Community","icon":"data:image/png;base64,cG4="}"#),
            Err(ApiError::Unsupported(_))
        ));
        assert!(matches!(
            guild_create_request(br#"{"name":"Community","template":{"name":"Other"}}"#),
            Err(ApiError::Unsupported(_))
        ));
        assert!(matches!(
            guild_create_request(br#"{"name":"","icon":null}"#),
            Err(ApiError::Form(_))
        ));
        let long = json!({"name": "🔧".repeat(51)}).to_string();
        assert!(matches!(
            guild_create_request(long.as_bytes()),
            Err(ApiError::Form(_))
        ));
    }

    #[test]
    fn guild_overview_join_message_toggle_is_typed_and_keeps_name_support() {
        for flags in [0, 1] {
            let body = json!({"system_channel_flags": flags}).to_string();
            assert_eq!(guild_overview_request(body.as_bytes()).ok(),
                       Some(GuildOverviewUpdate::SystemChannelFlags(flags)));
        }
        assert_eq!(guild_overview_request(br#"{"name":" New name "}"#).ok(),
                   Some(GuildOverviewUpdate::Name("New name".into())));
        assert!(matches!(guild_overview_request(br#"{"system_channel_flags":true}"#),
                         Err(ApiError::Form(_))));
        assert!(matches!(guild_overview_request(br#"{"name":"New name","system_channel_flags":1}"#),
                         Err(ApiError::Unsupported(_))));
    }

    #[test]
    fn guild_name_update_accepts_only_a_valid_name() {
        assert_eq!(guild_rename_request(br#"{"name":" New name "}"#).ok().as_deref(), Some("New name"));
        assert!(matches!(guild_rename_request(br#"{"name":"New name","afk_timeout":300}"#), Err(ApiError::Unsupported(_))));
        assert!(matches!(guild_rename_request(br#"{"name":" "}"#), Err(ApiError::Form(_))));
        assert!(matches!(guild_rename_request(br#"{"name":123}"#), Err(ApiError::Form(_))));
    }

    #[test]
    fn invalid_guild_create_field_types_use_the_pinned_format_error() {
        for (body, field) in [
            ("[]", "root"),
            (r#"{"name":4}"#, "name"),
            (r#"{"name":""}"#, "name"),
            (r#"{"name":"Community","icon":false}"#, "icon"),
            (r#"{"name":"Community","template":{}}"#, "template"),
            (
                r#"{"name":"Community","empty_features":"true"}"#,
                "empty_features",
            ),
        ] {
            let Err(ApiError::Form(issues)) = guild_create_request(body.as_bytes()) else {
                panic!("expected a form error for {field}");
            };
            assert_eq!(
                issues,
                json!([{
                    "path": field, "code": "INVALID_FORMAT",
                    "message": "The provided value is in an invalid format."
                }])
            );
        }
    }
}
