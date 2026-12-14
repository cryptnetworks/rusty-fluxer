// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{ACCESS_PREFIX, ACCESS_SECONDS, AdminState, CLIENT_ID, Failure, response, run};
use crate::{
    auth_sessions::{session_token, token_hash},
    operator::{
        secrets::{issued_secret, matches_digest, parse_digest},
        single_header,
    },
};
use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use serde_json::{Value, json};
use std::collections::HashMap;

const CODE_PREFIX: &str = "rf_admin_code_";

pub(super) fn routes() -> Router<AdminState> {
    Router::new()
        .route("/oauth2/applications/{id}/public", get(application))
        .route("/oauth2/authorize/consent", post(consent))
        .route("/oauth2/token", post(exchange))
        .route("/oauth2/token/revoke", post(revoke))
}

async fn application(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    if id != CLIENT_ID {
        return Err(Failure::api(StatusCode::NOT_FOUND, "UNKNOWN_APPLICATION", "Unknown application"));
    }
    let callback = state.callback.to_string();
    let user = match app_session(&headers) {
        Some(hash) => run(state, move |db| {
            let row = db.query_opt(
                "SELECT account.account_id, account.username, account.global_name
                 FROM rusty_fluxer_auth_sessions AS source_session
                 JOIN rusty_fluxer_ordinary_accounts AS account ON account.account_id = source_session.user_id
                 WHERE source_session.token_hash = $1",
                &[&&hash[..]],
            )?;
            Ok(row.map(|row| json!({
                "id": row.get::<_, i64>(0).to_string(),
                "username": row.get::<_, String>(1),
                "global_name": row.get::<_, Option<String>>(2),
                "discriminator": "0000",
                "avatar": null,
                "verified": true,
                "claimed": true,
            })))
        }).await?,
        None => None,
    };
    Ok(response(json!({
        "id": CLIENT_ID,
        "name": "Fluxer Admin",
        "icon": null,
        "description": null,
        "redirect_uris": [callback],
        "scopes": [],
        "bot_public": false,
        "bot": null,
        "current_user": user,
    })))
}

async fn consent(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    if !state.origin.permits_submit(&headers) {
        return Err(Failure::api(StatusCode::FORBIDDEN, "MISSING_PERMISSIONS", "Invalid request origin"));
    }
    let hash = app_session(&headers).ok_or_else(unauthorized)?;
    let invalid = || Failure::api(StatusCode::BAD_REQUEST, "INVALID_FORM_BODY", "Invalid authorization request");
    if !content_type(&headers, "application/json") {
        return Err(invalid());
    }
    let request = serde_json::from_slice::<Value>(&body).map_err(|_| invalid())?;
    let value = |key: &str| request.get(key).and_then(Value::as_str);
    let challenge = value("code_challenge").filter(|value| valid_challenge(value)).ok_or_else(invalid)?;
    let oauth_state = value("state").filter(|value| !value.is_empty() && value.len() <= 512).ok_or_else(invalid)?;
    let mut scopes = value("scope").unwrap_or_default().split_ascii_whitespace();
    let scope = (scopes.next(), scopes.next(), scopes.next());
    if value("client_id") != Some(CLIENT_ID)
        || value("response_type") != Some("code")
        || value("redirect_uri") != Some(state.callback.as_str())
        || value("code_challenge_method") != Some("S256")
        || !matches!(scope, (Some("identify"), None | Some("email"), None)
            | (Some("email"), Some("identify"), None))
    {
        return Err(invalid());
    }

    let challenge = challenge.to_owned();
    let mut redirect = state.callback.clone();
    let callback = redirect.to_string();
    let (code, digest) = issued_secret(CODE_PREFIX)?;
    let granted = run(state, move |db| {
        let row = db.query_opt(
            "WITH actor AS (
                SELECT source_session.token_hash, admin_role.account_id IS NOT NULL AS can_authorize
                FROM rusty_fluxer_auth_sessions AS source_session
                LEFT JOIN rusty_fluxer_stock_admin_roles AS admin_role ON admin_role.account_id = source_session.user_id
                WHERE source_session.token_hash = $1
             ), recorded AS (
                INSERT INTO rusty_fluxer_stock_admin_grants
                    (session_hash, code_hash, code_challenge, code_redirect_uri, code_expires_at)
                SELECT token_hash, $2, $3, $4, clock_timestamp() + interval '10 minutes'
                FROM actor WHERE can_authorize
                ON CONFLICT (session_hash) DO UPDATE SET code_hash = EXCLUDED.code_hash,
                    code_challenge = EXCLUDED.code_challenge, code_redirect_uri = EXCLUDED.code_redirect_uri,
                    code_expires_at = EXCLUDED.code_expires_at
             )
             SELECT can_authorize FROM actor",
            &[&&hash[..], &&digest[..], &challenge, &callback],
        )?;
        Ok(row.map(|row| row.get::<_, bool>(0)))
    }).await?;
    match granted {
        None => Err(unauthorized()),
        Some(false) => Err(Failure::api(StatusCode::FORBIDDEN, "MISSING_PERMISSIONS", "Missing permissions")),
        Some(true) => {
            redirect.query_pairs_mut().append_pair("code", &code).append_pair("state", oauth_state);
            Ok(response(json!({"redirect_to": redirect.to_string()})))
        }
    }
}

async fn exchange(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let fields = form(&headers, &body)?;
    let field = |name: &str| fields.get(name).map(String::as_str);
    if headers.contains_key(header::AUTHORIZATION)
        || !authenticated_client(&state, field("client_id"), field("client_secret"))
    {
        return Err(Failure::oauth(StatusCode::UNAUTHORIZED, "invalid_client"));
    }
    if field("grant_type") != Some("authorization_code") {
        return Err(Failure::oauth(StatusCode::BAD_REQUEST, "unsupported_grant_type"));
    }
    let invalid = || Failure::oauth(StatusCode::BAD_REQUEST, "invalid_grant");
    if field("redirect_uri") != Some(state.callback.as_str()) {
        return Err(invalid());
    }
    let code = field("code").and_then(|value| parse_digest(value, CODE_PREFIX)).ok_or_else(invalid)?;
    let challenge = field("code_verifier").and_then(pkce_challenge).ok_or_else(invalid)?;
    let callback = state.callback.to_string();
    let (token, digest) = issued_secret(ACCESS_PREFIX)?;
    let updated = run(state, move |db| {
        Ok(db.execute(
            "UPDATE rusty_fluxer_stock_admin_grants AS grants
             SET code_hash = NULL, code_challenge = NULL, code_redirect_uri = NULL, code_expires_at = NULL,
                 access_hash = $1, access_expires_at = clock_timestamp() + $4::integer * interval '1 second'
             FROM rusty_fluxer_auth_sessions AS source_session
             JOIN rusty_fluxer_stock_admin_roles AS admin_role ON admin_role.account_id = source_session.user_id
             WHERE grants.session_hash = source_session.token_hash AND grants.code_hash = $2
                 AND grants.code_expires_at > clock_timestamp() AND grants.code_challenge = $3
                 AND grants.code_redirect_uri = $5",
            &[&&digest[..], &&code[..], &challenge, &ACCESS_SECONDS, &callback],
        )?)
    }).await?;
    if updated != 1 {
        return Err(invalid());
    }
    // This local admin grant identifies the actor without exposing their email.
    Ok(response(json!({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": ACCESS_SECONDS,
        "scope": "identify",
    })))
}

async fn revoke(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, Failure> {
    let fields = form(&headers, &body)?;
    let credentials = single_header(&headers, header::AUTHORIZATION)
        .and_then(|header| header.strip_prefix("Basic "))
        .filter(|value| value.len() <= 256)
        .and_then(|value| STANDARD.decode(value).ok());
    let client = credentials.as_deref()
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.split_once(':'));
    if !client.is_some_and(|(id, secret)| authenticated_client(&state, Some(id), Some(secret))) {
        return Err(Failure::oauth(StatusCode::UNAUTHORIZED, "invalid_client"));
    }
    let token = fields.get("token").ok_or_else(|| Failure::oauth(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if let Some(hash) = parse_digest(token, ACCESS_PREFIX) {
        // Revocation is idempotent and never reads actor data, even if the role was just removed.
        run(state, move |db| {
            db.execute(
                "UPDATE rusty_fluxer_stock_admin_grants SET access_hash = NULL, access_expires_at = NULL
                 WHERE access_hash = $1",
                &[&&hash[..]],
            )?;
            Ok(())
        }).await?;
    }
    Ok(StatusCode::OK)
}

fn authenticated_client(state: &AdminState, id: Option<&str>, secret: Option<&str>) -> bool {
    id == Some(CLIENT_ID) && secret.is_some_and(|secret| {
        (43..=128).contains(&secret.len())
            && matches_digest(&state.client_secret_hash, &token_hash(secret))
    })
}

fn app_session(headers: &HeaderMap) -> Option<[u8; 32]> {
    single_header(headers, header::AUTHORIZATION).and_then(session_token).map(token_hash)
}

fn unauthorized() -> Failure {
    Failure::api(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized")
}

fn content_type(headers: &HeaderMap, expected: &str) -> bool {
    single_header(headers, header::CONTENT_TYPE)
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

fn form(headers: &HeaderMap, body: &[u8]) -> Result<HashMap<String, String>, Failure> {
    let invalid = || Failure::oauth(StatusCode::BAD_REQUEST, "invalid_request");
    if !content_type(headers, "application/x-www-form-urlencoded") {
        return Err(invalid());
    }
    let mut fields = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        if fields.insert(key.into_owned(), value.into_owned()).is_some() {
            return Err(invalid());
        }
    }
    Ok(fields)
}

fn valid_challenge(value: &str) -> bool {
    value.len() == 43 && URL_SAFE_NO_PAD.decode(value).is_ok_and(|bytes| bytes.len() == 32)
}

fn pkce_challenge(verifier: &str) -> Option<String> {
    if !(43..=128).contains(&verifier.len())
        || !verifier.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    {
        return None;
    }
    Some(URL_SAFE_NO_PAD.encode(token_hash(verifier)))
}

#[cfg(test)]
mod tests {
    use super::{pkce_challenge, valid_challenge};

    #[test]
    fn s256_challenge_requires_an_rfc_7636_verifier() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_challenge(verifier).as_deref(), Some(expected));
        assert!(valid_challenge(expected));
        assert!(!valid_challenge(verifier.trim_end_matches('k')));
        assert!(pkce_challenge("invalid shorter verifier").is_none());
    }
}
