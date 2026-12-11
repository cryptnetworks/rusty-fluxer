// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::local_auth::{error_json, form_error};
use axum::{http::StatusCode, response::Response};
use serde_json::{Map, Value, json};

pub(crate) fn defaults(discovery: &Value) -> Value {
    let direct_disabled = discovery["community"]["direct_messages_disabled"]
        .as_bool()
        .unwrap_or(false);
    let friends_disabled = discovery["community"]["friends_disabled"]
        .as_bool()
        .unwrap_or(direct_disabled);
    let configured = discovery["app_public"]["setup"]["configured"] == true;
    let branding = &discovery["app_public"]["branding"];
    let legal = &discovery["app_public"]["legal"];
    let sections = [
        (
            "sso",
            json!({
                "enabled": false, "enforced": false, "display_name": null, "button_label": null,
                "issuer": null, "authorization_url": null, "token_url": null, "userinfo_url": null,
                "jwks_url": null, "client_id": null, "client_secret_set": false, "scope": null,
                "allowed_domains": [], "auto_provision": false, "username_from_provider": false,
                "redirect_uri": discovery["sso"]["redirect_uri"].as_str(), "groups_claim": null,
                "group_role_mappings": [],
            }),
        ),
        (
            "gateway_rollout",
            json!({
                "session_rollout_percentage": 100, "session_rollout_mode": "modulo",
                "guild_rollout_percentage": 100, "rpc_request_timeout_ms": 10000,
                "max_concurrent_session_starts": 512, "max_concurrent_guild_starts": 256,
                "gateway_dispatch_relay_shards": 32, "gateway_dispatch_relay_max_queue": 50000,
                "voice_e2ee_scope": "guild_feature_only",
            }),
        ),
        (
            "push_relay",
            json!({
                "relay_consent_accepted": false, "relay_consent_accepted_at": null,
                "relay_consent_accepted_by": null,
            }),
        ),
        (
            "domain_migration",
            json!({
                "enabled": false, "config_version": 0, "rollout_basis_points": 0,
                "rollout_country_codes": [], "rollout_salt": "domain-migration-v1",
                "included_user_ids": [], "included_guild_ids": [], "include_premium_users": false,
                "excluded_user_ids": [], "anonymous_rollout_basis_points": 0,
                "standalone_forwarding": false,
            }),
        ),
        (
            "voice_p2p",
            json!({
                "enabled": false, "config_version": 0, "rollout_basis_points": 0,
                "rollout_country_codes": [], "rollout_salt": "voice-p2p-v1", "included_user_ids": [],
                "included_guild_ids": [], "include_premium_users": false, "excluded_user_ids": [],
                "max_participants": 2,
            }),
        ),
        (
            "captcha",
            json!({"provider": "none", "cost": 5000, "max_counter": 1000, "enabled": false}),
        ),
        (
            "auth",
            json!({
                "identifier_first": "off",
                "instant_accounts": {"enabled": false, "pow_escalation_per_hour": 2000},
                "instant_account_availability": "disabled",
            }),
        ),
        (
            "accounts",
            json!({
                "date_of_birth": "off", "minimum_age": 13, "interaction_tier": "legacy",
                "verification_basis": "local_credential", "guild_join_gate": "off",
                "unclaimed_account_cleanup": {"mode": "off", "inactive_days": 30, "on_last_session_end": "off"},
                "dob_missing_cleanup": {"mode": "off", "inactive_days": 30},
                "inactivity_deletion": {"mode": "off", "inactive_days": 365, "warning_lead_days": 30},
            }),
        ),
        (
            "guild_visits",
            json!({
                "enabled": false, "user_basis_points": 0, "user_salt": "guild-visits-user-v1",
                "included_user_ids": [], "excluded_user_ids": [],
            }),
        ),
        (
            "stage_channels",
            json!({
                "enabled": false, "everyone": false, "shards_enabled": false, "max_participants": 50000,
                "guild_audience_max": 100000, "max_speakers": 50, "request_queue_max": 1000,
                "origin_audience": 500, "shard_size": 1000, "join_rate": 1000, "join_hold_ms": 3000,
                "shard_join_rate": 250, "token_batch_ms": 25, "token_batch_size": 200,
                "persist_flush_ms": 1000, "confirm_flush_ms": 250, "counts_ms": 2000,
                "counts_large_ms": 10000, "audience_list_ms": 1000, "moderator_coalesce_ms": 500,
                "auto_close_ms": 300000, "moderator_grace_ms": 60000, "watch_coalesce_ms": 1000,
            }),
        ),
        (
            "experiment_delivery",
            json!({"poll_interval_seconds": 300, "poll_jitter_percent": 15}),
        ),
        (
            "registration",
            json!({
                "mode": "closed", "admin_registration_urls_enabled": false,
                "allowed_email_domains": [], "urls": [],
            }),
        ),
        ("self_hosted", json!(true)),
        (
            "account_identity",
            json!({
                "mode": "username", "tag_style": "none", "locked": configured,
                "lock_reason": if configured { Some("setup_configured") } else { None },
            }),
        ),
        (
            "app_public",
            json!({
                "branding": {
                    "product_name": branding["product_name"].as_str().unwrap_or("Rusty Fluxer"),
                    "theme_color": branding["theme_color"].as_str(),
                    "icon_url": branding["icon_url"].as_str(), "symbol_url": branding["symbol_url"].as_str(),
                    "logo_url": branding["logo_url"].as_str(), "wordmark_url": branding["wordmark_url"].as_str(),
                    "favicon_url": branding["favicon_url"].as_str(), "favicon_dark_url": branding["favicon_dark_url"].as_str(),
                    "status_page_url": branding["status_page_url"].as_str(),
                    "status_page_incident_history_url": branding["status_page_incident_history_url"].as_str(),
                    "premium_product_name": branding["premium_product_name"].as_str().unwrap_or("Fluxer Plutonium"),
                    "premium_info_url": null, "sign_in_backdrop_url": null, "premium_page_color": null,
                    "premium_showcase_expressions_url": null, "premium_showcase_profile_url": null,
                    "premium_showcase_stream_url": null, "premium_showcase_upload_url": null, "custom_css": null,
                    "upload_limit_message": null, "trusted_domains": [],
                },
                "setup": {"configured": configured},
                "legal": {
                    "terms_url": legal["terms_url"].as_str(), "privacy_url": legal["privacy_url"].as_str(),
                    "guidelines_url": legal["guidelines_url"].as_str(),
                },
                "registration": {"collect_date_of_birth": false},
            }),
        ),
        (
            "policy",
            json!({
                "single_community_enabled": false, "single_community_guild_id": null,
                "direct_messages_disabled": direct_disabled, "direct_messages_locked": false,
                "friends_disabled": friends_disabled, "personal_notes_enabled": false,
                "guild_create_access": true, "premium_mode": "mirror",
                "services": {"gif_enabled": null, "youtube_enabled": null, "bluesky_enabled": null},
                "services_resolved": {"gif_enabled": false, "youtube_enabled": false, "bluesky_enabled": false},
                "services_available": {"gif": false, "youtube": false, "bluesky": false},
            }),
        ),
        (
            "integrations",
            json!({
                "gif": {"klipy_api_key_set": false, "effective_available": false},
                "youtube": {"api_key_set": false, "effective_available": false},
                "email": {
                    "delivery": null, "effective_delivery": "off", "delivery_state": "off_username_mode",
                    "enabled": null, "effective_enabled": false, "provider": null, "effective_provider": "none",
                    "from_email": null, "from_name": null,
                    "smtp": {
                        "host": null, "port": null, "username": null, "password_set": false,
                        "tls_mode": null, "effective_tls_mode": null,
                    },
                    "disable_new_ip_authorization": false, "effective_disable_new_ip_authorization": false,
                },
                "bluesky": {
                    "enabled": null, "effective_enabled": false, "client_name": null, "client_uri": null,
                    "logo_uri": null, "tos_uri": null, "policy_uri": null, "key_count": 0,
                },
                "connection_providers": [],
            }),
        ),
        (
            "media",
            json!({
                "attachment_decay": {
                    "enabled": null, "min_size_mb": null, "max_size_mb": null, "max_eligible_size_mb": null,
                    "min_lifetime_days": null, "max_lifetime_days": null, "curve": null,
                    "renew_threshold_days": null, "renew_window_days": null,
                    "effective": {
                        "enabled": false, "min_size_mb": 5, "max_size_mb": 500, "max_eligible_size_mb": 500,
                        "min_lifetime_days": 14, "max_lifetime_days": 1095, "curve": 0.5,
                        "renew_threshold_days": 30, "renew_window_days": 30,
                    },
                },
                "proxy_attachments_through_api": discovery["features"]["proxy_attachments_through_api"] == true,
            }),
        ),
        (
            "billing",
            json!({
                "enabled": null, "effective_enabled": false, "stripe_secret_key_set": false,
                "stripe_webhook_secret_set": false, "stripe_secret_key_stored": false,
                "stripe_webhook_secret_stored": false, "automatic_tax": null, "tax_id_collection": null,
                "terms_consent_required": null, "billing_emails": null, "effective_automatic_tax": false,
                "effective_tax_id_collection": false, "effective_terms_consent_required": false,
                "effective_billing_emails": false, "default_currency": null, "prices": null,
                "country_currencies": null, "legacy_prices": null, "gift_max_quantity": null,
                "effective_gift_max_quantity": 1, "payment_methods": null, "checkout_notices": null,
                "adaptive_pricing": null, "seller_line": null, "lifetime_gift_codes": null,
                "effective_default_currency": null, "effective_adaptive_pricing": null,
                "effective_seller_line": null, "effective_lifetime_gift_codes": false,
                "billing_active": false, "stripe_serviceable": false, "webhook_url": "",
            }),
        ),
        ("distribution_pricing", json!({"rules": []})),
        ("notice", json!(null)),
        ("warnings", json!([])),
    ];
    Value::Object(
        sections
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

pub(crate) fn apply_discovery(discovery: &mut Value, config: &Value) {
    for key in ["product_name", "theme_color"] {
        discovery["app_public"]["branding"][key] = config["app_public"]["branding"][key].clone();
    }
    discovery["app_public"]["setup"]["configured"] =
        config["app_public"]["setup"]["configured"].clone();
    discovery["registration"]["mode"] = config["registration"]["mode"].clone();
    for key in [
        "direct_messages_disabled",
        "friends_disabled",
        "personal_notes_enabled",
    ] {
        discovery["community"][key] = config["policy"][key].clone();
    }
}

#[derive(Debug)]
enum ConfigError {
    Invalid(&'static str),
    ProductNameTooLong,
    Unsupported,
}

impl ConfigError {
    fn response(self) -> Response {
        match self {
            Self::Invalid(path) => form_error(json!([{
                "path": path, "code": "INVALID_FORMAT",
                "message": "The provided value is in an invalid format.",
            }])),
            Self::ProductNameTooLong => form_error(json!([{
                "path": "app_public.branding.product_name", "code": "CONTENT_EXCEEDS_MAX_LENGTH",
                "message": "Text must not exceed 80 characters.",
            }])),
            Self::Unsupported => error_json(
                StatusCode::NOT_IMPLEMENTED,
                json!({
                    "code": "NOT_IMPLEMENTED",
                    "message": "This setup setting is unavailable in this build.",
                }),
            ),
        }
    }
}

fn boolean(input: &Value, path: &'static str) -> Result<bool, ConfigError> {
    input.as_bool().ok_or(ConfigError::Invalid(path))
}

fn section<'a>(
    value: &'a Value,
    path: &'static str,
) -> Result<&'a Map<String, Value>, ConfigError> {
    value.as_object().ok_or(ConfigError::Invalid(path))
}

fn require_disabled(input: &Value, path: &'static str) -> Result<(), ConfigError> {
    if boolean(input, path)? {
        return Err(ConfigError::Unsupported);
    }
    Ok(())
}

fn theme_color(input: &Value) -> Result<Value, ConfigError> {
    if input.is_null() {
        return Ok(Value::Null);
    }
    const PATH: &str = "app_public.branding.theme_color";
    let input = input.as_str().ok_or(ConfigError::Invalid(PATH))?.trim();
    let digits = input.strip_prefix('#').unwrap_or(input);
    if input.is_empty() {
        return Ok(Value::Null);
    }
    if !matches!(digits.len(), 3 | 6) || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ConfigError::Invalid(PATH));
    }
    let mut color = String::with_capacity(7);
    color.push('#');
    for byte in digits.bytes() {
        let digit = char::from(byte.to_ascii_lowercase());
        color.push(digit);
        if digits.len() == 3 {
            color.push(digit);
        }
    }
    Ok(if color == "#000000" {
        Value::Null
    } else {
        json!(color)
    })
}

fn app_public(current: &mut Value, input: &Value) -> Result<(), ConfigError> {
    for (key, value) in section(input, "app_public")? {
        if value.is_null() {
            continue;
        }
        match key.as_str() {
            "setup" => {
                for (key, value) in section(value, "app_public.setup")? {
                    if key != "configured" || !boolean(value, "app_public.setup.configured")? {
                        return Err(ConfigError::Unsupported);
                    }
                    current["setup"]["configured"] = json!(true);
                }
            }
            "branding" => {
                for (key, value) in section(value, "app_public.branding")? {
                    match key.as_str() {
                        "product_name" => {
                            const PATH: &str = "app_public.branding.product_name";
                            let name = value.as_str().ok_or(ConfigError::Invalid(PATH))?.trim();
                            if name.is_empty() || name.chars().any(char::is_control) {
                                return Err(ConfigError::Invalid(PATH));
                            }
                            if name.encode_utf16().count() > 80 {
                                return Err(ConfigError::ProductNameTooLong);
                            }
                            current["branding"]["product_name"] = json!(name);
                        }
                        "theme_color" => current["branding"]["theme_color"] = theme_color(value)?,
                        _ => return Err(ConfigError::Unsupported),
                    }
                }
            }
            _ => return Err(ConfigError::Unsupported),
        }
    }
    Ok(())
}

fn registration(current: &mut Value, input: &Value) -> Result<(), ConfigError> {
    for (key, value) in section(input, "registration")? {
        match key.as_str() {
            "mode" => match value.as_str() {
                Some("open" | "closed") => current["mode"] = value.clone(),
                Some("approval") => return Err(ConfigError::Unsupported),
                _ => return Err(ConfigError::Invalid("registration.mode")),
            },
            "admin_registration_urls_enabled" => {
                require_disabled(value, "registration.admin_registration_urls_enabled")?;
            }
            "allowed_email_domains" if value.as_array().is_some_and(Vec::is_empty) => {}
            _ => return Err(ConfigError::Unsupported),
        }
    }
    Ok(())
}

fn policy(current: &mut Value, input: &Value) -> Result<(), ConfigError> {
    for (key, value) in section(input, "policy")? {
        match key.as_str() {
            "single_community_enabled" => {
                require_disabled(value, "policy.single_community_enabled")?
            }
            "personal_notes_enabled" => require_disabled(value, "policy.personal_notes_enabled")?,
            "direct_messages_disabled" => {
                let disabled = boolean(value, "policy.direct_messages_disabled")?;
                current["direct_messages_disabled"] = json!(disabled);
                current["friends_disabled"] = json!(disabled);
            }
            _ => return Err(ConfigError::Unsupported),
        }
    }
    Ok(())
}

fn media(current: &mut Value, input: &Value, attachments_enabled: bool) -> Result<(), ConfigError> {
    for (key, value) in section(input, "media")? {
        match key.as_str() {
            "attachment_decay" if value.is_null() => {}
            "attachment_decay" => {
                for (key, value) in section(value, "media.attachment_decay")? {
                    if key != "enabled" {
                        return Err(ConfigError::Unsupported);
                    }
                    if !value.is_null() {
                        require_disabled(value, "media.attachment_decay.enabled")?;
                    }
                    current["attachment_decay"]["enabled"] = value.clone();
                }
            }
            "proxy_attachments_through_api"
                if boolean(value, "media.proxy_attachments_through_api")?
                    == attachments_enabled => {}
            _ => return Err(ConfigError::Unsupported),
        }
    }
    Ok(())
}

pub(crate) fn patch(
    mut current: Value,
    request: Value,
    attachments_enabled: bool,
) -> Result<Value, Response> {
    let apply = || -> Result<Value, ConfigError> {
        for (key, value) in section(&request, "root")? {
            if value.is_null() {
                continue;
            }
            match key.as_str() {
                "app_public" => app_public(&mut current["app_public"], value)?,
                "registration" => registration(&mut current["registration"], value)?,
                "policy" => policy(&mut current["policy"], value)?,
                "media" => media(&mut current["media"], value, attachments_enabled)?,
                "push_relay" => {
                    for (key, value) in section(value, "push_relay")? {
                        if key != "relay_consent_accepted" {
                            return Err(ConfigError::Unsupported);
                        }
                        require_disabled(value, "push_relay.relay_consent_accepted")?;
                    }
                }
                _ => return Err(ConfigError::Unsupported),
            }
        }
        current["media"]["proxy_attachments_through_api"] = json!(attachments_enabled);
        Ok(current)
    };
    apply().map_err(ConfigError::response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_stock_setup_fields_and_projects_only_runtime_values() {
        let mut discovery = json!({
            "endpoints": {"webapp": "http://127.0.0.1:18084"},
            "features": {"proxy_attachments_through_api": true},
            "app_public": {"branding": {"product_name": "Previous"}, "setup": {"setup_token_required": true}},
        });
        let config = patch(defaults(&discovery), json!({
            "app_public": {"branding": {"product_name": " Fixture ", "theme_color": "AbC"}, "setup": {"configured": true}},
            "registration": {"mode": "open"},
            "policy": {"single_community_enabled": false, "direct_messages_disabled": true},
            "media": {"attachment_decay": {"enabled": false}},
        }), true).unwrap();
        apply_discovery(&mut discovery, &config);
        assert_eq!(
            discovery["app_public"]["branding"]["product_name"],
            "Fixture"
        );
        assert_eq!(
            discovery["app_public"]["branding"]["theme_color"],
            "#aabbcc"
        );
        assert_eq!(discovery["registration"]["mode"], "open");
        assert_eq!(discovery["community"]["friends_disabled"], true);
        assert_eq!(discovery["app_public"]["setup"]["configured"], true);
        assert_eq!(
            discovery["app_public"]["setup"]["setup_token_required"],
            true
        );
        assert_eq!(discovery["features"]["proxy_attachments_through_api"], true);
        assert_eq!(
            config["media"]["attachment_decay"]["effective"]["enabled"],
            false
        );
    }

    #[test]
    fn rejects_unavailable_choices_and_invalid_fields() {
        let original = defaults(&json!({}));
        for request in [
            json!({"registration": {"mode": "approval"}}),
            json!({"policy": {"personal_notes_enabled": true}}),
            json!({"policy": {"single_community_enabled": true}}),
            json!({"media": {"attachment_decay": {"enabled": true}}}),
            json!({"push_relay": {"relay_consent_accepted": true}}),
            json!({"app_public": {"setup": {"configured": false}}}),
        ] {
            assert_eq!(
                patch(original.clone(), request, false)
                    .unwrap_err()
                    .status(),
                501
            );
        }
        for request in [
            json!({"app_public": {"branding": {"product_name": " "}}}),
            json!({"app_public": {"branding": {"theme_color": "orange"}}}),
            json!({"policy": {"direct_messages_disabled": "yes"}}),
        ] {
            assert_eq!(
                patch(original.clone(), request, false)
                    .unwrap_err()
                    .status(),
                400
            );
        }
        assert_eq!(theme_color(&json!("#000")).unwrap(), Value::Null);
    }
}
