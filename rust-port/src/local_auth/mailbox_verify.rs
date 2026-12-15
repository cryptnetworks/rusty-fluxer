// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;

pub(super) async fn verify(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let result = if !auth
        .browser_setup
        .as_ref()
        .is_some_and(|setup| !setup.username_mode() && setup.allows_origin(&headers))
    {
        failure(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "Verification unavailable.",
        )
    } else if let Some(retry) = mark_budget(&auth.verification_attempts) {
        let mut result = error_json(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"code":"RATE_LIMITED","retry_after":retry,"global":false,"message":"You're being rate limited."}),
        );
        result
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry));
        result
    } else {
        let token = body
            .ok()
            .filter(|v| v.len() <= 1024)
            .and_then(|v| serde_json::from_slice::<Value>(&v).ok())
            .and_then(|v| v["token"].as_str().map(str::to_owned))
            .unwrap_or_default();
        match tokio::task::spawn_blocking(move || crate::mailbox::confirm(&token)).await {
            Ok(Ok(true)) => empty_response(),
            Ok(Ok(false)) => failure(
                StatusCode::BAD_REQUEST,
                "INVALID_OR_EXPIRED_VERIFICATION_TOKEN",
                "Invalid or expired verification token.",
            ),
            _ => unavailable(),
        }
    };
    with_api_headers(&auth, &headers, result)
}
