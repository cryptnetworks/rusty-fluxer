// SPDX-License-Identifier: AGPL-3.0-or-later

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderName, Method, Request, StatusCode, header},
    response::Response,
};
use fluxer_rust_port::{client_discovery::InstanceDiscovery, router};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use tower::ServiceExt as _;

const DISCOVERY_PATH: &str = "/.well-known/fluxer";
const VERSIONED_DISCOVERY_PATH: &str = "/v1/.well-known/fluxer";
const MODIFIED: &str = "Thu, 10 Dec 2026 14:34:56 GMT";

fn document() -> Bytes {
    json!({
        "api_code_version": 1,
        "endpoints": {
            "api": "https://client.example.test/api/",
            "api_client": "https://client.example.test/api/",
            "api_public": "https://public.example.test/api",
            "gateway": "wss://gateway.example.test",
            "media": "https://media.example.test",
            "static_cdn": "https://cdn.example.test",
            "marketing": "https://example.test",
            "admin": "https://admin.example.test",
            "invite": "https://invite.example.test",
            "gift": "https://gift.example.test",
            "webapp": "https://client.example.test",
        },
        "captcha": {}, "features": {}, "gif": {}, "sso": {}, "registration": {},
        "community": {}, "services": {}, "limits": {}, "push": {}, "age_policy": {},
        "app_public": {"branding": {}, "setup": {}, "legal": {}, "registration": {}},
        "notice": null,
    })
    .to_string()
    .into()
}

fn published_at() -> SystemTime {
    httpdate::parse_http_date(MODIFIED).unwrap() + Duration::from_millis(800)
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(HeaderName, &str)],
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(name, *value);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn discovery_preserves_the_exported_bytes_and_headers_at_both_paths() {
    let document = document();
    let app = router(document.clone(), published_at()).unwrap();
    for path in [DISCOVERY_PATH, VERSIONED_DISCOVERY_PATH] {
        let get = request(
            &app,
            Method::GET,
            path,
            &[(header::ORIGIN, "https://other.example.test")],
        )
        .await;
        assert_eq!(get.status(), StatusCode::OK);
        let headers = get.headers().clone();
        assert_eq!(
            headers[header::CONTENT_TYPE],
            "application/json; charset=utf-8"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(
            headers[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "ETag, Last-Modified"
        );
        assert_eq!(headers[header::LAST_MODIFIED], MODIFIED);
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
        assert_eq!(headers[header::VARY], "Origin");
        let body = to_bytes(get.into_body(), document.len()).await.unwrap();
        assert_eq!(body, document);
        let parsed = InstanceDiscovery::parse(&body).unwrap();
        assert_eq!(
            parsed.endpoints.api_client(),
            Some("https://client.example.test/api")
        );
        assert_eq!(
            parsed.endpoints.api_public(),
            Some("https://public.example.test/api")
        );
        assert_eq!(parsed.endpoints.gateway(), "wss://gateway.example.test");
        parsed
            .require_serving_origin("https://client.example.test/.well-known/fluxer")
            .unwrap();

        let head = request(&app, Method::HEAD, path, &[]).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[header::ETAG], headers[header::ETAG]);
        assert!(to_bytes(head.into_body(), 0).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn discovery_uses_weak_etag_comparison_and_prioritizes_the_tag_over_the_date() {
    let app = router(document(), published_at()).unwrap();
    let get = request(&app, Method::GET, DISCOVERY_PATH, &[]).await;
    let tag = get.headers()[header::ETAG].to_str().unwrap();
    assert_eq!(tag.len(), 66);
    let list = format!("\"unknown\", W/{tag}");
    for (method, headers, status) in [
        (
            Method::GET,
            vec![(header::IF_NONE_MATCH, list.as_str())],
            StatusCode::NOT_MODIFIED,
        ),
        (
            Method::HEAD,
            vec![(header::IF_NONE_MATCH, "*")],
            StatusCode::NOT_MODIFIED,
        ),
        (
            Method::GET,
            vec![(header::IF_MODIFIED_SINCE, MODIFIED)],
            StatusCode::NOT_MODIFIED,
        ),
        (
            Method::GET,
            vec![(header::IF_MODIFIED_SINCE, "invalid date")],
            StatusCode::OK,
        ),
        (
            Method::GET,
            vec![
                (header::IF_NONE_MATCH, "\"old\""),
                (header::IF_MODIFIED_SINCE, MODIFIED),
            ],
            StatusCode::OK,
        ),
    ] {
        let response = request(&app, method, VERSIONED_DISCOVERY_PATH, &headers).await;
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::ETAG], tag);
        assert_eq!(response.headers()[header::LAST_MODIFIED], MODIFIED);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        if status == StatusCode::NOT_MODIFIED {
            assert!(to_bytes(response.into_body(), 0).await.unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn preflight_exposes_conditional_request_headers() {
    let app = router(document(), published_at()).unwrap();
    let response = request(&app, Method::OPTIONS, DISCOVERY_PATH, &[]).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
        "GET, HEAD, OPTIONS"
    );
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
        "Accept, Content-Type, If-Modified-Since, If-None-Match"
    );
    assert_eq!(response.headers()[header::ACCESS_CONTROL_MAX_AGE], "86400");
}

#[tokio::test]
async fn discovery_uses_the_api_not_found_contract_for_unsupported_methods() {
    let app = router(document(), published_at()).unwrap();
    let response = request(&app, Method::POST, VERSIONED_DISCOVERY_PATH, &[]).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(!response.headers().contains_key(header::ALLOW));
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let body = to_bytes(response.into_body(), 1_024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["code"],
        "NOT_FOUND"
    );
}

#[tokio::test]
async fn openapi_changes_only_the_servers_from_the_pinned_spec() {
    let app = router(document(), published_at()).unwrap();
    let mut upstream: Value = serde_json::from_slice(include_bytes!(
        "../../fluxer_api/src/api/openapi/openapi.json"
    ))
    .unwrap();
    upstream["servers"] =
        json!([{"url": "https://client.example.test/api/v1", "description": "This deployment"}]);
    for path in ["/openapi.json", "/v1/openapi.json"] {
        let response = request(&app, Method::GET, path, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let body = to_bytes(response.into_body(), 4_000_000).await.unwrap();
        let candidate: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(candidate, upstream);
    }
}

#[test]
fn rejects_an_incomplete_bootstrap_export() {
    assert!(
        router(
            Bytes::from_static(br#"{"api_code_version":1}"#),
            published_at()
        )
        .is_err()
    );
}
