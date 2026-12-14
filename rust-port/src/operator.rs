// SPDX-License-Identifier: AGPL-3.0-or-later

//! Private operator bootstrap and read-only PostgreSQL panel for the local port.

pub(crate) mod bootstrap;
mod db;
pub mod stock_admin;
pub(crate) mod secrets;
mod view;

use crate::pg_storage::PgStorage;
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{io, sync::Arc};
use tokio::sync::Semaphore;
use url::{Host, Position, Url};

use self::{
    db::{LOGIN_RETRY_SECONDS, Panel, SESSION_TTL_SECONDS, SignIn},
    secrets::{
        SESSION_PREFIX, SecretDigest, issued_secret, normalized_username, parse_digest,
        password_hash, valid_password,
    },
};

pub use bootstrap::run_cli;

#[derive(Clone)]
struct OperatorState {
    storage: PgStorage,
    origin: Arc<Origin>,
    dummy_phc: Arc<str>,
    password_worker: Arc<Semaphore>,
    browser_setup: Option<Arc<crate::browser_setup::BrowserSetup>>,
}

struct Origin {
    text: String,
    authority: String,
    secure: bool,
    loopback: bool,
}

impl Origin {
    fn parse(value: &str) -> io::Result<Self> {
        let invalid = || {
            crate::invalid_data(
                "operator origin must be an explicit HTTPS origin or loopback HTTP origin",
            )
        };
        let url = Url::parse(value).map_err(|_| invalid())?;
        let secure = url.scheme() == "https";
        let loopback = match url.host() {
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            Some(Host::Domain(name)) => name == "localhost",
            None => false,
        };
        if !(secure || url.scheme() == "http" && loopback)
            || url.host().is_none()
            || url.path() != "/"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        Ok(Self {
            text: url.origin().ascii_serialization(),
            authority: url[Position::BeforeHost..Position::AfterPort].to_owned(),
            secure,
            loopback,
        })
    }

    fn cookie_name(&self) -> &'static str {
        if self.secure {
            "__Secure-rusty_fluxer_operator"
        } else {
            "rusty_fluxer_operator"
        }
    }

    fn permits_submit(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        origins.next().and_then(|value| value.to_str().ok()) == Some(self.text.as_str())
            && origins.next().is_none()
    }
}

pub fn router(storage: PgStorage, expected_origin: &str) -> io::Result<Router> {
    router_with_browser_setup(storage, expected_origin, None)
}

pub fn router_with_browser_setup(
    storage: PgStorage,
    expected_origin: &str,
    browser_setup: Option<Arc<crate::browser_setup::BrowserSetup>>,
) -> io::Result<Router> {
    let origin = Arc::new(Origin::parse(expected_origin)?);
    let (dummy, _) = issued_secret(SESSION_PREFIX)?;
    let dummy_phc = Arc::from(password_hash(dummy.as_bytes())?);
    let state = OperatorState {
        storage,
        origin: Arc::clone(&origin),
        dummy_phc,
        password_worker: Arc::new(Semaphore::new(1)),
        browser_setup: browser_setup.filter(|_| origin.loopback),
    };
    let mut routes = Router::new()
        .route("/admin", get(dashboard))
        .route("/admin/", get(dashboard))
        .route("/admin/dashboard", get(dashboard))
        .route("/admin/instance-config", get(configuration))
        .route("/admin/login", get(login_page).post(login))
        .route("/admin/logout", post(logout))
        .route("/admin/api/status", get(api_status))
        .route("/admin/api/config", get(api_config))
        .route("/admin/operator.css", get(stylesheet));
    if state.browser_setup.is_some() {
        routes = routes.route("/admin/setup", get(setup_page).post(issue_setup_token));
    }
    Ok(routes
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(origin, boundary))
        .with_state(state))
}

async fn setup_page(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return unauthorized();
    }
    match state.browser_setup.as_ref().map(|setup| setup.can_issue()) {
        Some(Ok(true)) => setup_html(
            StatusCode::OK,
            "<p>Issue a token and enter it in the stock setup wizard. It is valid for ten minutes.</p><form method=\"post\" action=\"/admin/setup\"><button type=\"submit\">Issue setup token</button></form>",
        ),
        Some(Ok(false)) => setup_html(
            StatusCode::OK,
            "<p>Setup is locked.</p><p><a href=\"/admin/login\">Sign in to the private operator console</a>.</p>",
        ),
        _ => unavailable(),
    }
}

async fn issue_setup_token(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return unauthorized();
    }
    if !state.origin.permits_submit(&headers) {
        return forbidden();
    }
    let Some(setup) = state.browser_setup else {
        return forbidden();
    };
    match tokio::task::spawn_blocking(move || setup.issue()).await {
        Ok(Ok(Some(token))) => setup_html(
            StatusCode::OK,
            &format!(
                "<p>Enter this one-time token in the stock setup wizard on this workstation. Keep this page private.</p><output id=\"setup-token\">{token}</output>"
            ),
        ),
        Ok(Ok(None)) => setup_html(
            StatusCode::CONFLICT,
            "<p>A setup token is already active or setup is locked. A new token can only be issued before the first owner and after the active token expires.</p>",
        ),
        _ => unavailable(),
    }
}

fn setup_html(status: StatusCode, content: &str) -> Response {
    (status, Html(format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Rusty Fluxer setup</title><link rel=\"stylesheet\" href=\"/admin/operator.css\"><main><h1>Rusty Fluxer setup</h1>{content}</main></html>"))).into_response()
}

async fn boundary(State(origin): State<Arc<Origin>>, request: Request, next: Next) -> Response {
    let host_allowed = single_header(request.headers(), header::HOST)
        .is_some_and(|host| host.eq_ignore_ascii_case(&origin.authority));
    let mut response = if host_allowed {
        next.run(request).await
    } else {
        forbidden()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // Chrome sends `Origin: null` for same-origin form posts with `no-referrer`.
    // Keep referrers within this origin while requiring its exact Origin on writes.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ));
    response
}

async fn login_page(headers: HeaderMap) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return unauthorized();
    }
    Html(view::login(None)).into_response()
}

async fn login(State(state): State<OperatorState>, headers: HeaderMap, body: Bytes) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return unauthorized();
    }
    if !state.origin.permits_submit(&headers) {
        return forbidden();
    }
    let form =
        single_header(&headers, header::CONTENT_TYPE).and_then(|value| value.split(';').next());
    if !form.is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    }) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let Some((username, password)) = read_login_form(&body, state.browser_setup.is_some()) else {
        return (
            StatusCode::BAD_REQUEST,
            Html(view::login(Some(
                "Enter a valid operator username and password.",
            ))),
        )
            .into_response();
    };
    let Ok(permit) = Arc::clone(&state.password_worker).try_acquire_owned() else {
        return throttled(1);
    };
    let storage = state.storage.clone();
    let phc = Arc::clone(&state.dummy_phc);
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        db::sign_in(&storage, &username, password.as_bytes(), &phc)
    })
    .await
    {
        Ok(Ok(SignIn::Established(token))) => cookie_redirect(
            &state.origin,
            "/admin/dashboard",
            &token,
            SESSION_TTL_SECONDS,
        ),
        Ok(Ok(SignIn::Denied)) => (
            StatusCode::UNAUTHORIZED,
            Html(view::login(Some("Sign-in failed."))),
        )
            .into_response(),
        Ok(Ok(SignIn::Throttled)) => throttled(LOGIN_RETRY_SECONDS),
        _ => unavailable(),
    }
}

async fn logout(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return unauthorized();
    }
    if !state.origin.permits_submit(&headers) {
        return forbidden();
    }
    let Some(digest) = digest_from_cookie(&headers, &state.origin) else {
        return unauthorized();
    };
    let storage = state.storage.clone();
    match tokio::task::spawn_blocking(move || db::sign_out(&storage, digest)).await {
        Ok(Ok(true)) => cookie_redirect(&state.origin, "/admin/login", "", 0),
        Ok(Ok(false)) => unauthorized(),
        _ => unavailable(),
    }
}

async fn dashboard(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    match authorize_panel(&state, &headers, true).await {
        Ok(Some(panel)) => Html(view::dashboard(&state.origin, &panel)).into_response(),
        Ok(None) => Redirect::to("/admin/login").into_response(),
        Err(error) => error,
    }
}

async fn configuration(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    match authorize_panel(&state, &headers, false).await {
        Ok(Some(panel)) => Html(view::configuration(&state.origin, &panel)).into_response(),
        Ok(None) => Redirect::to("/admin/login").into_response(),
        Err(error) => error,
    }
}

async fn api_status(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    match authorize_panel(&state, &headers, true).await {
        Ok(Some(panel)) => {
            let Some(activity) = panel.activity else {
                return unavailable();
            };
            let audit: Vec<Value> = activity
                .audit
                .into_iter()
                .map(|(event, time)| json!({"event":event,"occurred_at_unix":time}))
                .collect();
            json_response(
                StatusCode::OK,
                json!({
                    "database": "ready", "stored_application_sessions": activity.application_sessions,
                    "stored_channels": activity.channel_rows, "stored_messages": activity.stored_messages, "recent_audit": audit
                }),
            )
        }
        Ok(None) => unauthorized(),
        Err(error) => error,
    }
}

async fn api_config(State(state): State<OperatorState>, headers: HeaderMap) -> Response {
    match authorize_panel(&state, &headers, false).await {
        Ok(Some(panel)) => json_response(
            StatusCode::OK,
            json!({
                "operator_origin": state.origin.text, "operator_https": state.origin.secure,
                "postgres_version":panel.postgres_version,"database_schema":panel.database_schema,
                "database_tls":panel.database_tls,"database_default_read_only":panel.database_read_only,
                "applied_migrations":panel.migrations
            }),
        ),
        Ok(None) => unauthorized(),
        Err(error) => error,
    }
}

async fn authorize_panel(
    state: &OperatorState,
    headers: &HeaderMap,
    include_activity: bool,
) -> Result<Option<Panel>, Response> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(unauthorized());
    }
    let Some(digest) = digest_from_cookie(headers, &state.origin) else {
        return Ok(None);
    };
    let storage = state.storage.clone();
    match tokio::task::spawn_blocking(move || db::read_panel(&storage, digest, include_activity))
        .await
    {
        Ok(Ok(panel)) => Ok(panel),
        _ => Err(unavailable()),
    }
}

async fn stylesheet() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        view::STYLESHEET,
    )
        .into_response()
}

fn single_header(headers: &HeaderMap, name: axum::http::HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn read_login_form(body: &[u8], browser_owner: bool) -> Option<(String, String)> {
    let (mut username, mut password) = (None, None);
    for (key, value) in url::form_urlencoded::parse(body) {
        match key.as_ref() {
            "username" if username.is_none() => username = Some(normalized_username(&value)?),
            "password"
                if password.is_none()
                    && (valid_password(value.as_bytes())
                        || browser_owner
                            && crate::browser_setup::valid_registration_password(&value)) =>
            {
                password = Some(value.into_owned())
            }
            _ => return None,
        }
    }
    Some((username?, password?))
}

fn digest_from_cookie(headers: &HeaderMap, origin: &Origin) -> Option<SecretDigest> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(name, value)| (name == origin.cookie_name()).then_some(value));
    let token = values.next()?;
    if values.next().is_some() {
        return None;
    }
    parse_digest(token, SESSION_PREFIX)
}

fn cookie_redirect(origin: &Origin, url: &str, value: &str, max_age: i32) -> Response {
    let mut response = Redirect::to(url).into_response();
    let secure = if origin.secure { "; Secure" } else { "" };
    let cookie = format!(
        "{}={value}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}",
        origin.cookie_name()
    );
    append_cookie(&mut response, &cookie);
    response
}

// Reused from pinned Fluxer fluxer_admin/src/session.rs. Operator sessions use their own token and storage.
fn append_cookie(response: &mut Response, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn unauthorized() -> Response {
    json_response(
        StatusCode::UNAUTHORIZED,
        json!({"code":"UNAUTHORIZED","message":"Operator sign-in required."}),
    )
}

fn forbidden() -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        json!({"code":"FORBIDDEN","message":"Operator origin check failed."}),
    )
}

fn unavailable() -> Response {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"code":"SERVICE_UNAVAILABLE","message":"Operator service unavailable."}),
    )
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn throttled(retry: u32) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Html(view::login(Some(
            "Too many sign-in attempts. Try again shortly.",
        ))),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_submissions_require_one_canonical_origin() {
        let origin = Origin::parse("https://operator.example").unwrap();
        let mut headers = HeaderMap::new();
        assert!(!origin.permits_submit(&headers));
        headers.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!origin.permits_submit(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://not-operator.example"),
        );
        assert!(!origin.permits_submit(&headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://operator.example"),
        );
        assert!(origin.permits_submit(&headers));
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://not-operator.example"),
        );
        assert!(!origin.permits_submit(&headers));
        assert!(Origin::parse("http://operator.example").is_err());
        assert!(Origin::parse("https://operator.example/not-an-origin").is_err());
        assert!(Origin::parse("http://127.0.0.1:8088").is_ok());
    }

    #[test]
    fn operator_cookie_rejects_bootstrap_and_ambiguous_credentials() {
        let origin = Origin::parse("https://operator.example").unwrap();
        let (token, digest) = issued_secret(SESSION_PREFIX).unwrap();
        let response = cookie_redirect(&origin, "/admin/dashboard", &token, SESSION_TTL_SECONDS);
        let set_cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.contains("; HttpOnly; SameSite=Strict; Max-Age=900; Secure"));
        let cookie = set_cookie.split(';').next().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        assert_eq!(digest_from_cookie(&headers, &origin), Some(digest));
        headers.append(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        assert_eq!(digest_from_cookie(&headers, &origin), None);

        let (bootstrap, _) = issued_secret(secrets::BOOTSTRAP_PREFIX).unwrap();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{}={bootstrap}", origin.cookie_name())).unwrap(),
        );
        assert_eq!(digest_from_cookie(&headers, &origin), None);
    }

    #[test]
    fn operator_login_form_keeps_password_bytes_and_rejects_duplicate_fields() {
        let (username, password) = read_login_form(
            b"username=Admin.Example&password=%20example%2Bpassword%20",
            false,
        )
        .unwrap();
        assert_eq!(username, "admin.example");
        assert_eq!(password, " example+password ");
        assert!(
            read_login_form(b"username=admin&password=123456789012&username=else", false).is_none()
        );
        assert!(read_login_form(b"username=admin&password=too-short", false).is_none());
        assert!(read_login_form(b"username=admin&password=8letters", true).is_some());
    }
}
