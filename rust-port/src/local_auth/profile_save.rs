// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded text updates for the stock global My Profile save form.

use super::{
    LocalAuth, ProfileSnapshot, auth_json, error_json, form_error, normalized, request_token,
    unauthorized, unavailable, with_api_headers,
};
use crate::pg_storage::Storage;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use std::{io, sync::Arc, time::{Duration, Instant}};

const TEXT_FIELDS: [(&str, usize); 3] = [("global_name", 32), ("bio", 320), ("pronouns", 40)];
const BIO_WINDOW: Duration = Duration::from_secs(30 * 60);

pub(super) async fn save(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let response = process(Arc::clone(&auth), &headers, body).await;
    with_api_headers(&auth, &headers, response)
}

async fn process(auth: Arc<LocalAuth>, headers: &HeaderMap, body: Bytes) -> Response {
    let Some(token) = request_token(headers).map(str::to_owned) else {
        return unauthorized();
    };
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().is_some_and(|origin| {
        origins.next().is_some()
            || !origin.to_str().is_ok_and(|origin| auth.origins.iter().any(|allowed| allowed == origin))
    }) {
        return denied();
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next());
    if !content_type.is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json")) {
        return invalid("body");
    }
    tokio::task::spawn_blocking(move || update(&auth, &token, &body).unwrap_or_else(|_| unavailable()))
        .await
        .unwrap_or_else(|_| unavailable())
}

fn denied() -> Response {
    error_json(
        StatusCode::FORBIDDEN,
        json!({"code": "ACCESS_DENIED", "message": "You don't have access to this resource or feature."}),
    )
}

fn invalid(field: &str) -> Response {
    form_error(json!([{
        "path": field, "code": "INVALID_PROFILE_FIELD",
        "message": "This profile value is not supported or is out of range."
    }]))
}

fn merge(current: &Value, body: &Value) -> Result<Value, &'static str> {
    let mut profile = current.clone();
    for (key, value) in body.as_object().ok_or("body")? {
        if let Some(&(field, max)) = TEXT_FIELDS.iter().find(|(field, _)| *field == key) {
            let normalized = match value {
                Value::Null => Value::Null,
                Value::String(input) => {
                    let text = normalized(input);
                    if text.is_empty()
                        || text.encode_utf16().count() > max
                        || text.chars().any(|ch| ch.is_control() && !(field == "bio" && matches!(ch, '\n' | '\r' | '\t')))
                    {
                        return Err(field);
                    }
                    Value::String(text)
                }
                _ => return Err(field),
            };
            profile[field] = normalized;
        } else {
            match key.as_str() {
                "accent_color" if value.is_null() || value.as_u64().is_some_and(|n| n <= 0xff_ffff) => {
                    profile[key] = value.clone();
                }
                "accent_color" => return Err("accent_color"),
                "timezone" if value == &current["timezone"] => {}
                "timezone_privacy_flags" if value == &current["timezone_privacy_flags"] => {}
                "hidden_profile_badges" if value == &current["hidden_profile_badges"] => {}
                "premium_badge_masked" if value == &current["premium_badge_masked"] => {}
                "premium_badge_timestamp_hidden" if value == &current["premium_badge_timestamp_hidden"] => {}
                "timezone" => return Err("timezone"),
                "timezone_privacy_flags" => return Err("timezone_privacy_flags"),
                "hidden_profile_badges" => return Err("hidden_profile_badges"),
                "premium_badge_masked" => return Err("premium_badge_masked"),
                "premium_badge_timestamp_hidden" => return Err("premium_badge_timestamp_hidden"),
                "avatar" => return Err("avatar"),
                "banner" => return Err("banner"),
                _ => return Err("body"),
            }
        }
    }
    Ok(profile)
}

fn update(auth: &LocalAuth, token: &str, body: &[u8]) -> io::Result<Response> {
    let Some(account) = auth.account_for_token(token)? else {
        return Ok(unauthorized());
    };
    let Storage::Postgres(database) = auth.sessions.backend() else {
        return Ok(denied());
    };
    let mut activity = account.profile_writes.lock()
        .map_err(|_| io::Error::other("Could not obtain the account profile write guard."))?;
    let current: Value = serde_json::from_slice(&account.private_profile())?;
    if current["verified"] != true || current["claimed"] != true || current["account_limited"] == true
        || current["profile_restricted"] == true
    {
        return Ok(denied());
    }
    let input: Value = match serde_json::from_slice(body) {
        Ok(input) => input,
        Err(_) => return Ok(invalid("body")),
    };
    let updated = match merge(&current, &input) {
        Ok(updated) => updated,
        Err(field) => return Ok(invalid(field)),
    };
    if updated == current {
        return Ok(auth_json(account.private_profile()));
    }

    let bio_changed = current["bio"] != updated["bio"];
    let now = Instant::now();
    if bio_changed {
        activity.retain(|time| now.duration_since(*time) < BIO_WINDOW);
        if activity.len() >= 25 {
            return Ok(error_json(StatusCode::TOO_MANY_REQUESTS, json!({
                "code": "RATE_LIMITED", "message": "Too many biography changes. Try again later."
            })));
        }
    }

    let snapshot = ProfileSnapshot::new(&updated)?;
    let response = snapshot.private.clone();
    let account_id = account.id;
    let id = i64::try_from(account_id).map_err(|_| io::Error::other("Invalid sequential account id."))?;
    let text = |field: &str| updated[field].as_str().map(str::to_owned);
    let (global_name, bio, pronouns) = (text("global_name"), text("bio"), text("pronouns"));
    let accent_color = updated["accent_color"].as_i64().map(|value| value as i32);
    let written = database.call(move |client| {
        client.execute(
            "UPDATE rusty_fluxer_ordinary_accounts
             SET global_name = $2, bio = $3, pronouns = $4, accent_color = $5
             WHERE account_id = $1",
            &[&id, &global_name, &bio, &pronouns, &accent_color],
        )
        .map_err(|_| io::Error::other("Account profile update failed."))
    })?;
    if written != 1 {
        return Ok(denied());
    }
    *account.profile.write().map_err(|_| io::Error::other("Account profile cache unavailable."))? = snapshot;
    if bio_changed {
        activity.push_back(now);
    }
    if let Some(gateway) = &auth.gateway_sessions {
        gateway.publish_private_user(account_id, None, "USER_UPDATE", &updated);
    }
    Ok(auth_json(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Value {
        json!({"global_name": null, "bio": null, "pronouns": null, "accent_color": null, "timezone": null,
            "timezone_privacy_flags": 1, "premium_badge_masked": false, "premium_badge_timestamp_hidden": false,
            "hidden_profile_badges": [], "id": "45", "account_limited": false})
    }

    #[test]
    fn stock_save_preserves_identity_and_supports_text_and_pinned_noops() {
        let original = defaults();
        let updated = merge(&original, &json!({
            "global_name": " Fixture Name ", "bio": "A synthetic biography.", "pronouns": "they/them",
            "accent_color": 0x123456, "timezone": null, "timezone_privacy_flags": 1,
            "premium_badge_masked": false, "premium_badge_timestamp_hidden": false, "hidden_profile_badges": [],
        })).unwrap();
        assert_eq!(updated["global_name"], "Fixture Name");
        assert_eq!(updated["bio"], "A synthetic biography.");
        assert_eq!(updated["pronouns"], "they/them");
        assert_eq!(updated["accent_color"], 0x123456);
        assert_eq!(updated["id"], original["id"]);
        assert_eq!(updated["account_limited"], original["account_limited"]);
        assert!(merge(&updated, &json!({"bio": null})).unwrap()["bio"].is_null());
    }

    #[test]
    fn supported_fields_are_bounded_and_unsupported_edits_are_explicit() {
        let original = defaults();
        for (input, field) in [
            (json!({"bio": "x".repeat(321)}), "bio"),
            (json!({"global_name": "🌱".repeat(17)}), "global_name"),
            (json!({"pronouns": 1}), "pronouns"),
            (json!({"accent_color": 0x1_00_00_00}), "accent_color"),
            (json!({"timezone": "UTC"}), "timezone"),
            (json!({"premium_badge_masked": true}), "premium_badge_masked"),
            (json!({"banner": null}), "banner"),
        ] {
            assert_eq!(merge(&original, &input), Err(field));
        }
    }
}
