// SPDX-License-Identifier: AGPL-3.0-or-later

pub mod attachments;
mod auth_sessions;
pub mod browser_setup;
pub mod client_discovery;
mod direct_messages;
mod group_dms;
mod gateway_handshake;
mod gateway_live;
pub mod gateway_negotiation;
pub mod gateway_payload;
mod gateway_sessions;
mod guild_messages;
pub mod local_auth;
mod local_dm_api;
mod local_guild_api;
mod local_guilds;
mod message_search;
mod mailbox;
mod passwords;
mod password_upgrades;
pub mod operator;
pub mod ordinary_accounts;
pub mod pg_storage;
mod reactions;
mod read_state;
mod recovery_kit;
mod session_client_info;
mod synced_preferences;
mod user_connections;
mod wizard_config;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::{any, get},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fmt::Write as _, io, sync::Arc, time::SystemTime};

const API_SPEC: &[u8] = include_bytes!("../../fluxer_api/src/api/openapi/openapi.json");
const DISCOVERY_PATH: &str = "/.well-known/fluxer";
const VERSIONED_DISCOVERY_PATH: &str = "/v1/.well-known/fluxer";
const JSON_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/json; charset=utf-8");
const FLUXER_VERSION_HEADER: &str = "x-fluxer-version";

#[derive(Clone)]
struct PublicApi {
    discovery: Bytes,
    etag: HeaderValue,
    modified: HeaderValue,
    modified_at: SystemTime,
    version: HeaderValue,
    openapi: Bytes,
    browser_setup: Option<Arc<browser_setup::BrowserSetup>>,
}

/// Builds the Rust public bootstrap routes from an exported instance discovery document.
pub fn router(discovery: Bytes, published_at: SystemTime) -> io::Result<Router> {
    router_with_browser_setup(discovery, published_at, None)
}

pub fn router_with_browser_setup(
    discovery: Bytes,
    published_at: SystemTime,
    browser_setup: Option<Arc<browser_setup::BrowserSetup>>,
) -> io::Result<Router> {
    let document: Value = serde_json::from_slice(&discovery)?;
    let api_client = validate_discovery(&document)?;
    let version = HeaderValue::from_str(document["version"].as_str().unwrap_or("dev"))
        .map_err(|_| invalid_data("discovery version is invalid as a response header"))?;
    let mut spec: Value = serde_json::from_slice(API_SPEC)?;
    let spec = spec
        .as_object_mut()
        .ok_or_else(|| invalid_data("the bundled OpenAPI document must be an object"))?;
    spec.insert(
        "servers".into(),
        json!([{
            "url": format!("{}/v1", api_client.trim().trim_end_matches('/')),
            "description": "This deployment",
        }]),
    );

    let mut etag = String::with_capacity(66);
    etag.push('"');
    for byte in Sha256::digest(&discovery) {
        write!(&mut etag, "{byte:02x}").expect("writing into a string cannot fail");
    }
    etag.push('"');
    let modified = httpdate::fmt_http_date(published_at);
    let state = PublicApi {
        discovery,
        etag: HeaderValue::try_from(etag).expect("SHA-256 tag uses visible ASCII"),
        modified_at: httpdate::parse_http_date(&modified).expect("the date was formatted as HTTP"),
        modified: HeaderValue::try_from(modified).expect("HTTP date uses visible ASCII"),
        version,
        openapi: serde_json::to_vec(spec)?.into(),
        browser_setup,
    };

    let discovery_route = any(discovery_not_found)
        .get(discover)
        .options(discovery_preflight);
    Ok(Router::new()
        .route(DISCOVERY_PATH, discovery_route.clone())
        .route(VERSIONED_DISCOVERY_PATH, discovery_route)
        .route("/openapi.json", get(openapi))
        .route("/v1/openapi.json", get(openapi))
        .with_state(state))
}

fn validate_discovery(document: &Value) -> io::Result<&str> {
    let document = document
        .as_object()
        .ok_or_else(|| invalid_data("discovery must be a JSON object"))?;
    if document.get("api_code_version").and_then(Value::as_u64) != Some(1) {
        return Err(invalid_data("discovery must declare api_code_version 1"));
    }
    for key in [
        "endpoints",
        "captcha",
        "features",
        "gif",
        "sso",
        "registration",
        "community",
        "services",
        "limits",
        "push",
        "app_public",
        "age_policy",
    ] {
        if document.get(key).and_then(Value::as_object).is_none() {
            return Err(invalid_data(format!("discovery requires the object {key}")));
        }
    }
    let endpoints = &document["endpoints"];
    for key in [
        "api",
        "api_client",
        "api_public",
        "gateway",
        "media",
        "static_cdn",
        "marketing",
        "admin",
        "invite",
        "gift",
        "webapp",
    ] {
        if !endpoints[key].is_string() {
            return Err(invalid_data(format!(
                "discovery requires the string endpoints.{key}"
            )));
        }
    }
    let api_client = endpoints["api_client"].as_str().expect("validated above");
    if endpoints["api"].as_str() != Some(api_client) || api_client.trim().is_empty() {
        return Err(invalid_data(
            "discovery requires matching api and api_client URLs",
        ));
    }
    for key in ["branding", "setup", "legal", "registration"] {
        if !document["app_public"][key].is_object() {
            return Err(invalid_data(format!(
                "discovery requires the object app_public.{key}"
            )));
        }
    }
    Ok(api_client)
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

async fn discover(State(api): State<PublicApi>, request_headers: HeaderMap) -> Response {
    if let Some(setup) = &api.browser_setup {
        let Ok(document) = setup.document() else {
            return local_auth::unavailable();
        };
        let mut response = json_response(document);
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        add_api_headers(headers, api.version);
        add_discovery_cors_headers(headers);
        return response;
    }
    let mut response = if is_not_modified(&request_headers, &api) {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response
    } else {
        json_response(api.discovery)
    };
    let headers = response.headers_mut();
    headers.insert(header::ETAG, api.etag);
    headers.insert(header::LAST_MODIFIED, api.modified);
    add_api_headers(headers, api.version);
    add_discovery_cors_headers(headers);
    response
}

fn is_not_modified(headers: &HeaderMap, api: &PublicApi) -> bool {
    if headers.contains_key(header::IF_NONE_MATCH) {
        return headers.get_all(header::IF_NONE_MATCH).iter().any(|header| {
            header.to_str().is_ok_and(|value| {
                value.split(',').any(|candidate| {
                    let candidate = candidate.trim();
                    candidate == "*"
                        || candidate.strip_prefix("W/").unwrap_or(candidate) == api.etag
                })
            })
        });
    }
    headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| httpdate::parse_http_date(value).ok())
        .is_some_and(|since| api.modified_at <= since)
}

async fn discovery_preflight() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    add_discovery_cors_headers(headers);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, HEAD, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Accept, Content-Type, If-Modified-Since, If-None-Match"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    response
}

fn add_discovery_cors_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("ETag, Last-Modified"),
    );
}

async fn openapi(State(api): State<PublicApi>) -> Response {
    let mut response = json_response(api.openapi);
    let headers = response.headers_mut();
    add_api_headers(headers, api.version);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("X-Fluxer-Version, ETag"),
    );
    response
}

async fn discovery_not_found(State(api): State<PublicApi>) -> Response {
    let mut response = json_response(Bytes::from_static(
        br#"{"code":"NOT_FOUND","message":"Not found."}"#,
    ));
    *response.status_mut() = StatusCode::NOT_FOUND;
    let headers = response.headers_mut();
    add_api_headers(headers, api.version);
    add_discovery_cors_headers(headers);
    response
}

fn add_api_headers(headers: &mut HeaderMap, version: HeaderValue) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(FLUXER_VERSION_HEADER, version);
}

fn json_response(body: Bytes) -> Response {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, JSON_CONTENT_TYPE);
    response
}
