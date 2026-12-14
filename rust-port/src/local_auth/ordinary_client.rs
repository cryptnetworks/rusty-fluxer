// SPDX-License-Identifier: AGPL-3.0-or-later

//! Profiles and private client preloads for provisioned accounts.

use super::{
    Account, AccountDirectory, LocalAuth, SessionAction, auth_json, authenticated_response,
    form_error, gateway_live, invalid_data, ordinary_accounts::OrdinaryAccount,
    preflight, ProfileSnapshot, supported_hash, unavailable, valid_username, with_api_headers,
};
use crate::{
    direct_messages::{self, DEFAULT_FRIEND_FLAGS},
    local_dm_api,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use serde_json::{Map, Value, json};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, RwLock, atomic::AtomicBool},
};

pub(super) fn account_directory(
    rows: Vec<OrdinaryAccount>,
    discovery: &Value,
    owner: Option<u64>,
) -> io::Result<AccountDirectory> {
    if discovery["features"]
        .get("tag_style")
        .is_some_and(|style| style != "none")
    {
        return Err(invalid_data(
            "provisioned accounts require usernames without tags",
        ));
    }
    let collect_birth_date = discovery["app_public"]["registration"]["collect_date_of_birth"]
        .as_bool()
        .unwrap_or(false);
    let mut directory = AccountDirectory::with_capacity(rows.len());
    for row in rows {
        let account = provisioned_account(&row, collect_birth_date, owner == Some(row.id))?;
        directory.insert(&row.username, row.email.as_deref(), account)?;
    }
    Ok(directory)
}

pub(super) fn provisioned_account(
    row: &OrdinaryAccount,
    collect_birth_date: bool,
    owner: bool,
) -> io::Result<Account> {
    if row.id == 0
        || row.id > i64::MAX as u64
        || !valid_username(&row.username)
        || !supported_hash(&row.password_phc)
    {
        return Err(invalid_data("invalid provisioned account record"));
    }
    let mut profile = private_profile(
        row.id,
        &row.username,
        collect_birth_date && row.birth_date.is_none(),
    );
    profile["email"] = json!(row.email);
    profile["global_name"] = json!(row.global_name);
    profile["bio"] = json!(row.bio);
    profile["pronouns"] = json!(row.pronouns);
    profile["accent_color"] = json!(row.accent_color);
    if owner {
        profile["acls"] = json!(["*"]);
    }
    let mut settings = default_settings();
    if let Some(theme) = &row.theme {
        settings["theme"] = json!(theme);
    }
    let ready = gateway_live::prepare_ready(&empty_ready(&settings), &profile, false)?;
    Ok(Account {
        id: row.id,
        discriminator: 0,
        password_hash: RwLock::new(row.password_phc.clone()),
        profile: RwLock::new(ProfileSnapshot::new(&profile)?),
        profile_writes: Mutex::new(VecDeque::new()),
        report_attempts: Mutex::new(VecDeque::new()),
        started_gateway: AtomicBool::new(false),
        gateway_ready: Some(ready),
    })
}

fn private_profile(id: u64, username: &str, collect_birth_date: bool) -> Value {
    // UserMappers.mapUserToPrivateResponse with username-mode credential verification.
    let profile = json!({
        "id": id.to_string(), "username": username, "discriminator": "0000",
        "global_name": null, "avatar": null, "avatar_color": null, "flags": 0,
        "bio": null, "pronouns": null, "accent_color": null,
        "timezone": null, "timezone_privacy_flags": 1, "banner": null, "banner_color": null,
        "profile_restricted": false,
    });
    let account = json!({
        "is_staff": false, "acls": [], "traits": [], "email": null, "email_bounced": false,
        "has_verified_phone": false, "mfa_enabled": false, "authenticator_types": [],
        "verified": true, "password_last_changed_at": null, "required_actions": [],
        "account_limited": false, "claimed": true, "account_tier": "verified",
        "verification_need": null, "has_password": true, "terms_agreed_at": null,
        "privacy_agreed_at": null, "pending_bulk_message_deletion": null,
    });
    let privacy = json!({
        "nsfw_allowed": false, "mature_content_unlocked": false,
        "date_of_birth_required": collect_birth_date, "date_of_birth_skippable": false,
        "has_age_range": false, "last_voice_activity_sharing_change_at": null,
    });
    let premium = json!({
        "premium_type": 0, "premium_since": null, "premium_until": null,
        "premium_will_cancel": false, "premium_billing_cycle": null,
        "premium_lifetime_sequence": null, "premium_grace_ends_at": null,
        "premium_discriminator": false, "hidden_profile_badges": [],
        "premium_badge_hidden": false, "premium_badge_masked": false,
        "premium_badge_timestamp_hidden": false, "premium_badge_sequence_hidden": false,
        "premium_purchase_disabled": false, "premium_enabled_override": false,
        "premium_perks_disabled": false,
        "has_dismissed_premium_onboarding": false, "has_ever_purchased": false,
        "has_unread_gift_inventory": false, "unread_gift_inventory_count": 0,
    });
    combine_objects([profile, account, privacy, premium])
}

fn default_settings() -> Value {
    // UserSettings.getDefaultUserSettings for an account without verified adult age.
    let display = json!({
        "status": "online", "status_resets_at": null, "status_resets_to": null,
        "theme": "dark", "locale": "en-US", "regional_format": null,
        "inline_attachment_media": true, "inline_embed_media": true, "gif_auto_play": true,
        "render_embeds": true, "render_reactions": true, "animate_emoji": true,
        "animate_stickers": 0, "render_spoilers": 1, "message_display_compact": false,
    });
    let preferences = json!({
        "custom_status": null, "afk_timeout": 600, "time_format": 0, "timestamp_format": 0,
        "developer_mode": false, "default_hide_muted_channels": false,
        "guild_folders": [{"id": -1, "name": null, "color": null, "flags": 0, "icon": "folder", "guild_ids": []}],
        "synced_preferences": "",
    });
    let privacy = json!({
        "restricted_guilds": [], "bot_restricted_guilds": [],
        "default_guilds_restricted": true, "bot_default_guilds_restricted": false,
        "friend_source_flags": DEFAULT_FRIEND_FLAGS, "trusted_domains": [],
        "incoming_call_flags": 8, "group_dm_add_permission_flags": 8,
        "sensitive_content_friend_dm_filter": 1,
        "sensitive_content_non_friend_dm_filter": 2, "sensitive_content_guild_filter": 1,
        "allow_mature_content_on_ios": false, "staff_dm_access_user_ids": [],
        "profile_privacy": 0, "default_share_voice_activity": true,
        "privacy_setup_version": 0, "privacy_setup_completed_at": null,
    });
    combine_objects([display, preferences, privacy])
}

fn combine_objects<const N: usize>(groups: [Value; N]) -> Value {
    let mut merged = Map::new();
    for group in groups {
        let Value::Object(fields) = group else {
            unreachable!("fixed account fields are JSON objects");
        };
        merged.extend(fields);
    }
    Value::Object(merged)
}

fn empty_ready(settings: &Value) -> Value {
    json!({
        "user_settings": settings, "user_guild_settings": [], "notes": {}, "read_states": [],
        "guilds": [], "private_channels": [], "relationships": [], "favorite_memes": [],
        "pinned_dms": [], "country_code": "US", "geoip_country_code": null,
        "rtc_regions": [{"id": "automatic", "name": "Automatic", "emoji": "🌐"}],
        "webauthn_credentials": [], "visit_guild_ids": [], "operator_visit_guild_ids": []
    })
}

pub(super) fn router(auth: Arc<LocalAuth>) -> Router {
    let mut app = Router::new();
    for prefix in ["", "/v1"] {
        if auth.browser_setup.is_some() && std::env::var_os("FLUXER_STOCK_ADMIN_SECRET_FILE").is_some() && std::env::var("FLUXER_PROFILE_REPORTS").as_deref() == Ok("1") {
            app = app.route(&format!("{prefix}/reports/flows/user"), get(super::report_intake::flow).options(preflight))
                .route(&format!("{prefix}/reports/flows/user/submissions"), post(super::report_intake::submit).options(preflight));
        }
        if auth.browser_setup.is_some() && std::env::var_os("FLUXER_STOCK_ADMIN_SECRET_FILE").is_some() && std::env::var("FLUXER_MESSAGE_REPORTS").as_deref() == Ok("1") {
            app = app.route(&format!("{prefix}/reports/flows/message"), get(super::report_intake::flow).options(preflight))
                .route(&format!("{prefix}/reports/flows/message/submissions"), post(super::report_intake::submit).options(preflight));
        }
        let mut settings = get(settings).options(preflight);
        if auth.dms.is_some() {
            settings = settings
                .patch(local_dm_api::request)
                .layer(DefaultBodyLimit::max(
                    crate::synced_preferences::MAX_REQUEST_BYTES,
                ));
        } else {
            app = app.route(
                &format!("{prefix}/users/@me/channels"),
                get(channels).options(preflight),
            );
        }
        app = app.route(&format!("{prefix}/users/@me/settings"), settings);
        for path in [
            "/users/@me/preload-messages",
            "/users/@me/channels/messages/preload",
        ] {
            app = app.route(&format!("{prefix}{path}"), post(preload).options(preflight));
        }
    }
    app.layer(DefaultBodyLimit::max(16 * 1024)).with_state(auth)
}

pub(super) enum Read {
    Settings,
    EmptyChannels,
    Preload(Bytes),
}

impl Read {
    pub(super) fn response(self, auth: &LocalAuth, account: &Account) -> Response {
        match self {
            Self::Settings => auth
                .dm_preferences(account.id)
                .and_then(|preferences| local_dm_api::settings_value(account, preferences.as_ref()))
                .map(|settings| auth_json(settings.to_string().into()))
                .unwrap_or_else(|_| unavailable()),
            Self::EmptyChannels => auth_json(Bytes::from_static(b"[]")),
            Self::Preload(body) => private_preload(auth, account.id, &body),
        }
    }
}

async fn read(auth: Arc<LocalAuth>, headers: HeaderMap, action: Read) -> Response {
    let response =
        authenticated_response(Arc::clone(&auth), &headers, SessionAction::Ordinary(action)).await;
    with_api_headers(&auth, &headers, response)
}

async fn settings(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    read(auth, headers, Read::Settings).await
}

async fn channels(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    read(auth, headers, Read::EmptyChannels).await
}

async fn preload(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap, body: Bytes) -> Response {
    read(auth, headers, Read::Preload(body)).await
}

fn private_preload(auth: &LocalAuth, viewer: u64, body: &[u8]) -> Response {
    let Some(channels) = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|mut value| {
            value
                .get_mut("channels")
                .map(Value::take)
                .and_then(|value| match value {
                    Value::Array(channels) => Some(channels),
                    _ => None,
                })
        })
    else {
        return form_error(json!([]));
    };
    if channels.len() > 100 {
        return form_error(json!([{
            "path": "channels", "code": "CANNOT_PRELOAD_MORE_THAN_100_CHANNELS",
            "message": "Cannot preload more than 100 channels."
        }]));
    }
    let mut ids = Vec::with_capacity(channels.len());
    for (index, channel) in channels.iter().enumerate() {
        let Some(id) = channel
            .as_str()
            .and_then(snowflake)
            .or_else(|| channel.as_i64().filter(|id| *id >= 0))
        else {
            return invalid_id(&format!("channels.{index}"));
        };
        ids.push(id);
    }
    if auth.dms.is_none() {
        let rows: Map<_, _> = ids.iter().map(|id| (id.to_string(), Value::Null)).collect();
        return auth_json(Value::Object(rows).to_string().into());
    }
    local_dm_api::database(auth)
        .and_then(|db| direct_messages::preload(db, viewer, ids))
        .and_then(|rows| {
            serde_json::to_vec(&rows).map_err(|_| direct_messages::DirectError::Database)
        })
        .map(|body| auth_json(body.into()))
        .unwrap_or_else(|_| unavailable())
}

fn snowflake(value: &str) -> Option<i64> {
    value
        .parse::<i64>()
        .ok()
        .filter(|id| *id >= 0 && id.to_string() == value)
}

fn invalid_id(field: &str) -> Response {
    form_error(
        json!([{"path": field, "code": "INVALID_SNOWFLAKE", "message": "Invalid snowflake."}]),
    )
}
