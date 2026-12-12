// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    auth_sessions::{generate_token, token_hash},
    browser_setup::valid_registration_password,
    local_auth::{
        Account, LocalAuth, error_json, form_error, normalized, preflight, request_token,
        unauthorized, unavailable, with_api_headers,
    },
    operator::secrets::password_hash,
    pg_storage::{PgStorage, Storage},
};
use argon2::{
    Argon2,
    password_hash::{PasswordVerifier, phc::PasswordHash},
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State, rejection::BytesRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use ctutils::CtEq;
use postgres::GenericClient;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// Wire encoding from the pinned upstream RecoveryKeyUtils.ts. The digest is
// calculated over the 32 ASCII symbols without separators.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const EMPTY_KEY_DIGEST: [u8; 32] = [0; 32];
const TIMESTAMP_SQL: &str =
    "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')";
const RECOVER_WINDOW: Duration = Duration::from_secs(30 * 60);
const CREATE_WINDOW: Duration = Duration::from_secs(60);
type ValidSession<'a> = (&'a str, Arc<Account>);
type SessionDigest = [u8; 32];

#[derive(Default)]
struct Attempts {
    recover: Mutex<VecDeque<(Instant, String)>>,
    create: Mutex<VecDeque<(Instant, u64)>>,
}

struct Reset {
    created_at: String,
    revoked: Vec<SessionDigest>,
}

pub(crate) fn router(auth: Arc<LocalAuth>) -> Router {
    Router::new()
        .route(
            "/v1/users/@me/recovery-kit",
            get(status).post(create).options(preflight),
        )
        .route("/v1/auth/recover", post(recover).options(preflight))
        .layer(DefaultBodyLimit::max(4096))
        .layer(Extension(Arc::new(Attempts::default())))
        .with_state(auth)
}

fn issue_key() -> io::Result<(String, [u8; 32])> {
    let mut entropy = [0_u8; 20];
    getrandom::fill(&mut entropy)
        .map_err(|_| io::Error::other("Could not generate a recovery key"))?;
    let symbols = encode_key(entropy);
    let digest = Sha256::digest(symbols).into();
    let mut formatted = String::with_capacity(39);
    for (index, symbol) in symbols.into_iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            formatted.push('-');
        }
        formatted.push(char::from(symbol));
    }
    Ok((formatted, digest))
}

fn encode_key(entropy: [u8; 20]) -> [u8; 32] {
    let mut output = [0_u8; 32];
    let mut cursor = 0;
    for bytes in entropy.as_chunks::<5>().0 {
        let mut buffer = 0_u64;
        for byte in bytes {
            buffer = (buffer << 8) | u64::from(*byte);
        }
        for index in (0..8).rev() {
            output[cursor] = ALPHABET[((buffer >> (index * 5)) & 31) as usize];
            cursor += 1;
        }
    }
    output
}

fn key_digest(presented: &str) -> Option<[u8; 32]> {
    let mut normalized = [0_u8; 32];
    let mut symbols = 0;
    for character in presented.chars() {
        if (character.is_whitespace() && character != '\u{85}')
            || matches!(
                character,
                '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{feff}'
            )
        {
            continue;
        }
        let mut uppercase = character.to_uppercase();
        let symbol = match uppercase.next()? {
            'O' => b'0',
            'I' | 'L' => b'1',
            ascii if ascii.is_ascii() => ascii as u8,
            _ => return None,
        };
        if uppercase.next().is_some() || !ALPHABET.contains(&symbol) || symbols == normalized.len()
        {
            return None;
        }
        normalized[symbols] = symbol;
        symbols += 1;
    }
    (symbols == normalized.len()).then(|| Sha256::digest(normalized).into())
}

fn login_name(input: &str) -> Option<String> {
    let name = match input.trim().split_once('#') {
        Some((name, tag))
            if (1..=4).contains(&tag.len()) && tag.bytes().all(|byte| byte == b'0') =>
        {
            name
        }
        Some(_) => return None,
        None => input.trim(),
    };
    ((1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then(|| name.to_ascii_lowercase())
}

fn verify_password(phc: &str, password: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

fn normalize_password(password: &str) -> Option<String> {
    let password = normalized(password);
    valid_registration_password(&password).then_some(password)
}

fn forbidden_origin() -> Response {
    error_json(
        StatusCode::FORBIDDEN,
        json!({"code":"ACCESS_DENIED","message":"You don't have access to this resource or feature."}),
    )
}

fn username_only() -> Response {
    error_json(
        StatusCode::BAD_REQUEST,
        json!({"code":"USERNAME_SIGN_IN_ONLY","message":"This is only available on instances that use username sign-in."}),
    )
}

fn local_response(auth: &LocalAuth, headers: &HeaderMap, response: Response) -> Response {
    let mut response = with_api_headers(auth, headers, response);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn validation(path: &str, code: &str, message: &str) -> Response {
    form_error(json!([{"path":path,"code":code,"message":message}]))
}

fn password_length() -> Response {
    validation(
        "password",
        "PASSWORD_LENGTH_INVALID",
        "Password must be between 8 and 256 characters.",
    )
}

fn invalid_key() -> Response {
    validation(
        "recovery_key",
        "INVALID_RECOVERY_KEY",
        "Invalid recovery key.",
    )
}

pub(crate) fn sudo_required() -> Response {
    error_json(
        StatusCode::FORBIDDEN,
        json!({"code":"SUDO_MODE_REQUIRED","message":"Sudo mode is required.","has_mfa":false,
            "methods":{"totp":false,"webauthn":false,"backup_codes":false,"email_code":false,"password":true,"sso_reauth":false}}),
    )
}

pub(crate) fn limited(seconds: u64) -> Response {
    let mut response = error_json(
        StatusCode::TOO_MANY_REQUESTS,
        json!({"code":"RATE_LIMITED","message":"You're being rate limited.","global":false,"retry_after":seconds}),
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

fn body_json(body: Result<Bytes, BytesRejection>) -> Result<Value, StatusCode> {
    let body = body.map_err(|error| error.status())?;
    match serde_json::from_slice(&body) {
        Ok(value @ Value::Object(_)) => Ok(value),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn body_error(status: StatusCode) -> Response {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        error_json(
            status,
            json!({"code":"REQUEST_ENTITY_TOO_LARGE","message":"Request body is too large."}),
        )
    } else {
        form_error(json!([]))
    }
}

pub(crate) fn check_bucket<T: PartialEq>(
    queue: &Mutex<VecDeque<(Instant, T)>>,
    key: T,
    window: Duration,
    total_limit: usize,
    key_limit: usize,
) -> io::Result<Option<u64>> {
    let mut queue = queue
        .lock()
        .map_err(|_| io::Error::other("Authentication limiter is unavailable"))?;
    let now = Instant::now();
    while queue
        .front()
        .is_some_and(|(at, _)| now.duration_since(*at) >= window)
    {
        queue.pop_front();
    }
    let first = if queue.len() >= total_limit {
        queue.front()
    } else {
        let mut matching = queue.iter().filter(|(_, prior)| *prior == key);
        let first = matching.next();
        if matching.count() + usize::from(first.is_some()) >= key_limit {
            first
        } else {
            None
        }
    };
    if let Some((at, _)) = first {
        return Ok(Some((window - now.duration_since(*at)).as_secs() + 1));
    }
    queue.push_back((now, key));
    Ok(None)
}

async fn handle(
    auth: Arc<LocalAuth>,
    headers: HeaderMap,
    method: Method,
    authenticated: bool,
    operation: impl FnOnce(&LocalAuth, &PgStorage, Option<ValidSession<'_>>) -> io::Result<Response>
    + Send
    + 'static,
) -> Response {
    let Some(setup) = &auth.browser_setup else {
        return local_response(&auth, &headers, unavailable());
    };
    let token = request_token(&headers).map(str::to_owned);
    if authenticated && token.is_none() {
        return local_response(&auth, &headers, unauthorized());
    }
    let origin_allowed = if method == Method::GET {
        setup.allows_host(&headers)
    } else {
        setup.allows_origin(&headers)
    };
    if !origin_allowed {
        return local_response(&auth, &headers, forbidden_origin());
    }
    let runtime = Arc::clone(&auth);
    let result = tokio::task::spawn_blocking(move || {
        let authenticated_session = if authenticated {
            let Some(token) = token.as_deref() else {
                return Ok(unauthorized());
            };
            let Some(account) = runtime.account_for_token(token)? else {
                return Ok(unauthorized());
            };
            Some((token, account))
        } else {
            None
        };
        if !runtime
            .browser_setup
            .as_ref()
            .is_some_and(|setup| setup.username_mode())
        {
            return Ok(username_only());
        }
        let Storage::Postgres(database) = runtime.sessions.backend() else {
            return Ok(unavailable());
        };
        operation(&runtime, database, authenticated_session)
    })
    .await;
    local_response(
        &auth,
        &headers,
        result.ok().and_then(Result::ok).unwrap_or_else(unavailable),
    )
}

async fn status(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap) -> Response {
    handle(auth, headers, Method::GET, true, |_, database, session| {
        let Some((_, account)) = session else {
            return Ok(unauthorized());
        };
        let id = i64::try_from(account.id).map_err(io::Error::other)?;
        let created_at: Option<String> = database.call(move |client| {
            let sql = format!(
                "SELECT {TIMESTAMP_SQL} FROM rusty_fluxer_user_recovery_kits WHERE account_id = $1"
            );
            client
                .query_opt(&sql, &[&id])
                .map_err(io::Error::other)?
                .map(|row| row.try_get(0).map_err(io::Error::other))
                .transpose()
        })?;
        Ok(error_json(
            StatusCode::OK,
            json!({"has_recovery_kit":created_at.is_some(),"created_at":created_at}),
        ))
    })
    .await
}

async fn create(
    State(auth): State<Arc<LocalAuth>>,
    Extension(attempts): Extension<Arc<Attempts>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    handle(auth, headers, Method::POST, true, move |runtime, database, session| {
        let Some((token, account)) = session else { return Ok(unauthorized()); };
        let body = match body_json(body) {
            Ok(body) => body,
            Err(status) => return Ok(body_error(status)),
        };
        let Some(proof) = body.get("password") else { return Ok(sudo_required()); };
        let Some(password) = proof.as_str().and_then(normalize_password) else {
            return Ok(password_length());
        };
        if let Some(retry) = check_bucket(&attempts.create, account.id, CREATE_WINDOW, 60, 6)? {
            return Ok(limited(retry));
        }
        let Ok(_permit) = runtime.password_workers.try_acquire() else { return Ok(unavailable()); };
        let _credentials = runtime.credential_writes.lock().map_err(|_| io::Error::other("Credential lock poisoned"))?;
        let current_phc = account.password_hash.read().map_err(|_| io::Error::other("Password lock poisoned"))?;
        if !verify_password(&current_phc, &password) {
            return Ok(validation("password", "INVALID_PASSWORD", "Invalid password."));
        }
        let id = i64::try_from(account.id).map_err(io::Error::other)?;
        let session = token_hash(token);
        let (formatted, key) = issue_key()?;
        let created: Option<String> = database.call(move |client| -> io::Result<_> {
            let mut tx = client.transaction().map_err(io::Error::other)?;
            if tx.query_opt(
                "SELECT 1 FROM rusty_fluxer_auth_sessions WHERE user_id = $1::bigint::numeric
                 AND token_hash = $2 FOR KEY SHARE",
                &[&id, &session.as_slice()],
            ).map_err(io::Error::other)?.is_none() {
                return Ok(None);
            }
            let sql = format!(
                "INSERT INTO rusty_fluxer_user_recovery_kits (account_id, secret_hash)
                 VALUES ($1, $2) ON CONFLICT (account_id) DO UPDATE
                 SET secret_hash = EXCLUDED.secret_hash, created_at = clock_timestamp() RETURNING {TIMESTAMP_SQL}"
            );
            let created = tx.query_one(&sql, &[&id, &key.as_slice()])
                .and_then(|row| row.try_get(0)).map_err(io::Error::other)?;
            tx.commit().map_err(io::Error::other)?;
            Ok(Some(created))
        })?;
        let Some(created_at) = created else { return Ok(unauthorized()); };
        Ok(error_json(StatusCode::OK, json!({"recovery_key":formatted,"created_at":created_at})))
    }).await
}

fn read_key(client: &mut impl GenericClient, id: i64, lock: bool) -> io::Result<Option<[u8; 32]>> {
    let sql = if lock {
        "SELECT secret_hash FROM rusty_fluxer_user_recovery_kits WHERE account_id = $1 FOR UPDATE"
    } else {
        "SELECT secret_hash FROM rusty_fluxer_user_recovery_kits WHERE account_id = $1"
    };
    client
        .query_opt(sql, &[&id])
        .map_err(io::Error::other)?
        .map(|row| {
            let digest: Vec<u8> = row.try_get(0).map_err(io::Error::other)?;
            digest
                .try_into()
                .map_err(|_| io::Error::other("Invalid stored recovery digest"))
        })
        .transpose()
}

fn key_matches(presented: Option<[u8; 32]>, stored: Option<[u8; 32]>) -> bool {
    let equal = bool::from(
        presented
            .unwrap_or(EMPTY_KEY_DIGEST)
            .ct_eq(&stored.unwrap_or(EMPTY_KEY_DIGEST)),
    );
    presented.is_some() && stored.is_some() && equal
}

async fn recover(
    State(auth): State<Arc<LocalAuth>>,
    Extension(attempts): Extension<Arc<Attempts>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    handle(auth, headers, Method::POST, false, move |runtime, database, _| {
        let body = match body_json(body) {
            Ok(body) => body,
            Err(status) => return Ok(body_error(status)),
        };
        let Some(login) = body["login"].as_str().filter(|value| (1..=320).contains(&value.encode_utf16().count())) else {
            return Ok(validation("login", "INVALID_FORMAT", "Enter your username."));
        };
        let Some(presented) = body["recovery_key"].as_str().filter(|value| (1..=128).contains(&value.encode_utf16().count())) else {
            return Ok(invalid_key());
        };
        let Some(password) = body["password"].as_str().and_then(normalize_password) else {
            return Ok(password_length());
        };
        let username = login_name(login);
        if let Some(retry) = check_bucket(&attempts.recover, username.clone().unwrap_or_default(), RECOVER_WINDOW, 10, 5)? {
            return Ok(limited(retry));
        }
        let user = username.as_deref().and_then(|name| runtime.account_id_by_username(name));
        let id = user.and_then(|id| i64::try_from(id).ok()).unwrap_or_default();
        let digest = key_digest(presented);
        let stored = database.call(move |client| read_key(client, id, false))?;
        if !key_matches(digest, stored) {
            return Ok(invalid_key());
        }
        let Some(account) = user.and_then(|id| runtime.account_by_id(id)) else { return Ok(invalid_key()); };
        let Ok(_permit) = runtime.password_workers.try_acquire() else { return Ok(unavailable()); };
        let _credentials = runtime.credential_writes.lock().map_err(|_| io::Error::other("Credential lock poisoned"))?;
        let new_phc = password_hash(password.as_bytes())?;
        let (key, replacement) = issue_key()?;
        let session = generate_token()?;
        let session_hash = token_hash(&session);
        let phc = new_phc.clone();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_millis().to_string();
        let result: Option<Reset> = database.call(move |client| -> io::Result<_> {
            let mut tx = client.transaction().map_err(io::Error::other)?;
            let account_present = tx.query_opt(
                "SELECT 1 FROM rusty_fluxer_ordinary_accounts WHERE account_id = $1 FOR UPDATE",
                &[&id],
            ).map_err(io::Error::other)?.is_some();
            if !account_present || !key_matches(digest, read_key(&mut tx, id, true)?) {
                return Ok(None);
            }
            let sql = format!("UPDATE rusty_fluxer_user_recovery_kits SET secret_hash = $2,
                created_at = clock_timestamp() WHERE account_id = $1 RETURNING {TIMESTAMP_SQL}");
            let created_at = tx.query_one(&sql, &[&id, &replacement.as_slice()])
                .and_then(|row| row.try_get(0)).map_err(io::Error::other)?;
            tx.execute("UPDATE rusty_fluxer_ordinary_accounts SET password_phc = $2 WHERE account_id = $1",
                &[&id, &phc]).map_err(io::Error::other)?;
            // Only a browser first owner is linked to the separate private operator login.
            tx.query_one("SELECT rusty_fluxer_recover_operator($1, $2)", &[&id, &phc]).map_err(io::Error::other)?;
            let revoked = tx.query("DELETE FROM rusty_fluxer_auth_sessions
                WHERE user_id = $1::bigint::numeric RETURNING token_hash", &[&id]).map_err(io::Error::other)?
                .into_iter().map(|row| {
                    let hash: Vec<u8> = row.try_get(0).map_err(io::Error::other)?;
                    hash.try_into().map_err(|_| io::Error::other("Invalid stored session digest"))
                }).collect::<io::Result<_>>()?;
            tx.execute("INSERT INTO rusty_fluxer_auth_sessions (token_hash, user_id, last_used_ms)
                VALUES ($1, $2::bigint::numeric, $3::text::numeric)", &[&session_hash.as_slice(), &id, &now])
                .map_err(io::Error::other)?;
            tx.commit().map_err(io::Error::other)?;
            Ok(Some(Reset { created_at, revoked }))
        })?;
        let Some(Reset { created_at, revoked }) = result else { return Ok(invalid_key()); };
        if let Some(gateway) = &runtime.gateway_sessions {
            for digest in revoked {
                gateway.revoke(&digest);
            }
        }
        runtime.update_password_cache(account.id, new_phc)?;
        Ok(error_json(StatusCode::OK, json!({"token":session,"user_id":account.id.to_string(),
            "user":account.partial_profile,"recovery_key":key,"recovery_kit_created_at":created_at})))
    }).await
}

#[cfg(test)]
mod tests {
    use super::{encode_key, key_digest, login_name, normalize_password};

    #[test]
    fn recovery_key_uses_upstream_base32_wire_format_and_aliases() {
        assert_eq!(encode_key([0; 20]), *b"00000000000000000000000000000000");
        assert_eq!(encode_key([255; 20]), *b"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
        let canonical = key_digest("0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ");
        assert!(canonical.is_some());
        assert_eq!(
            canonical,
            key_digest("oI23‐4567 89ab–cdef ghjk mnpq − rstv ‐ wxyz")
        );
        assert!(key_digest("U123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ").is_none());
        assert!(key_digest("0123-4567").is_none());
    }

    #[test]
    fn only_username_handles_and_ordinary_password_bounds_are_valid() {
        assert_eq!(login_name("Tester_2#0000").as_deref(), Some("tester_2"));
        assert!(login_name("tester_2#0001").is_none());
        assert!(login_name("tester@example.test").is_none());
        assert!(normalize_password("1234567").is_none());
        assert!(normalize_password("long\r\nexample").is_none());
        assert_eq!(
            normalize_password(" Example pass ").as_deref(),
            Some("Example pass")
        );
    }
}
