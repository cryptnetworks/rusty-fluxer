// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    Arc, Argon2, Bytes, BytesRejection, Duration, HeaderMap, LocalAuth, PasswordHash,
    PasswordVerifier, Response, State, StatusCode, URL_SAFE_NO_PAD, Value, empty_response, failure,
    form_error, header, io, json, normalized, request_token, token_hash, unauthorized, unavailable,
    with_api_headers,
};
use crate::recovery_kit::{check_bucket, limited, sudo_required};
use base64::Engine as _;

const WINDOW: Duration = Duration::from_secs(10);
const REQUESTS_PER_USER: usize = 20;
const MAX_PENDING_ATTEMPTS: usize = 512;
const MAX_SELECTED: usize = 100;

pub(super) async fn logout_selected(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let response = run(&auth, &headers, body).await;
    with_api_headers(&auth, &headers, response)
}

async fn run(
    auth: &Arc<LocalAuth>,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Some(token) = request_token(headers).map(str::to_owned) else {
        return unauthorized();
    };
    let origin_allowed = match &auth.browser_setup {
        Some(setup) => setup.allows_origin(headers),
        None => {
            let mut values = headers.get_all(header::ORIGIN).iter();
            values.next().is_none_or(|value| {
                values.next().is_none()
                    && value
                        .to_str()
                        .is_ok_and(|value| auth.origins.iter().any(|origin| origin == value))
            })
        }
    };
    if !origin_allowed {
        return failure(
            StatusCode::FORBIDDEN,
            "ACCESS_DENIED",
            "You don't have access to this resource or feature.",
        );
    }
    let auth = Arc::clone(auth);
    tokio::task::spawn_blocking(move || -> io::Result<Response> {
        let Some(account) = auth.account_for_token(&token)? else {
            return Ok(unauthorized());
        };
        if let Some(setup) = &auth.browser_setup
            && (!setup.username_mode() || setup.owner() == Some(account.id))
        {
            // The upstream privileged flow can also revoke admin API grants.
            // Do not substitute the ordinary password-only operation for it.
            return Ok(failure(StatusCode::NOT_IMPLEMENTED, "NOT_IMPLEMENTED",
                "Session selection is unavailable for this account."));
        }
        if let Some(seconds) = check_bucket(&auth.session_logout_attempts, account.id,
            WINDOW, MAX_PENDING_ATTEMPTS, REQUESTS_PER_USER)? {
            return Ok(limited(seconds));
        }
        let body = match body {
            Ok(body) => body,
            Err(error) => return Ok(failure(error.status(), "REQUEST_ENTITY_TOO_LARGE",
                "Request body is too large.")),
        };
        let Ok(Value::Object(body)) = serde_json::from_slice(&body) else {
            return Ok(form_error(json!([])));
        };
        let Some(hashes) = body.get("session_id_hashes").and_then(Value::as_array)
            .filter(|hashes| hashes.len() <= MAX_SELECTED && hashes.iter().all(Value::is_string))
        else {
            return Ok(form_error(json!([])));
        };
        let Some(password) = body.get("password") else {
            return Ok(sudo_required());
        };
        if body.contains_key("mfa_method") {
            return Ok(sudo_required());
        }
        let Some(password) = password.as_str().map(normalized)
            .filter(|password| (8..=256).contains(&password.encode_utf16().count()))
        else {
            return Ok(form_error(json!([])));
        };
        let Ok(_permit) = auth.password_workers.try_acquire() else {
            return Ok(unavailable());
        };
        let _changes = auth.credential_writes.lock()
            .map_err(|_| io::Error::other("Account credentials are unavailable"))?;
        let hash = account.password_hash.read()
            .map_err(|_| io::Error::other("Account credentials are unavailable"))?;
        if !PasswordHash::new(&*hash).is_ok_and(|hash| {
            Argon2::default().verify_password(password.as_bytes(), &hash).is_ok()
        }) {
            return Ok(form_error(json!([{"path":"password","code":"INVALID_PASSWORD","message":"Invalid password."}])));
        }
        let targets = hashes.iter().filter_map(|value| {
            let value = value.as_str().filter(|value| value.len() == 43)?;
            URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()
        }).collect();
        let Some(removed) = auth.sessions.revoke_selected(account.id, token_hash(&token), targets)? else {
            return Ok(unauthorized());
        };
        if let Some(sessions) = &auth.gateway_sessions {
            for hash in removed {
                sessions.revoke(&hash);
            }
        }
        Ok(empty_response())
    }).await.ok().and_then(Result::ok).unwrap_or_else(unavailable)
}
