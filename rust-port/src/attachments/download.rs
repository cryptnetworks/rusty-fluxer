// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    AttachmentKind, AttachmentRuntime, StoredAttachment, filename_is_supported, find_attachment,
    token::AttachmentTokenClaims,
};
use crate::{
    auth_sessions::token_hash,
    guild_messages::{clock_ms, message_timestamp_ms},
    local_auth::{
        LocalAuth, error_json, form_error, preflight, request_token, unauthorized, with_api_headers,
    },
    local_guilds::READ_MESSAGE_HISTORY,
    pg_storage::Storage,
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::Response,
    routing::{get, post},
};
use chrono::{DateTime, SecondsFormat};
use futures_util::{StreamExt as _, stream};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    borrow::Cow,
    fmt::Write as _,
    ops::Range,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::OwnedSemaphorePermit;
use url::{Url, form_urlencoded};

const MAX_QUERY_DIMENSION: u32 = 8192;
const PREVIEW_WAIT: Duration = Duration::from_secs(3);

pub(super) fn router(auth: Arc<LocalAuth>) -> Router {
    let mut router = Router::new();
    for prefix in ["", "/v1"] {
        router = router
            .route(
                &format!("{prefix}/channels/{{channel}}/attachments/{{attachment}}/{{*filename}}"),
                get(download).options(preflight),
            )
            .route(
                &format!("{prefix}/users/@me/attachment-token"),
                post(mint).options(preflight),
            );
    }
    router
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(auth)
}

struct Location {
    channel: u64,
    attachment: u64,
    message: Option<u64>,
    filename: String,
}

struct Credential {
    session_hash: [u8; 32],
    file_token: Option<(u64, AttachmentTokenClaims)>,
}

impl Credential {
    fn header(headers: &HeaderMap) -> Option<Self> {
        Some(Self {
            session_hash: token_hash(request_token(headers)?),
            file_token: None,
        })
    }

    fn download(
        runtime: &AttachmentRuntime,
        headers: &HeaderMap,
        token: Option<&str>,
    ) -> Option<Self> {
        if headers
            .get_all(header::AUTHORIZATION)
            .iter()
            .any(|value| !value.is_empty())
        {
            return Self::header(headers);
        }
        let claims = runtime.tokens.open(token?, clock_ms().ok()?)?;
        let (user_id, session_hash) = claims.session()?;
        Some(Self {
            session_hash,
            file_token: Some((user_id, claims)),
        })
    }
}

async fn download(
    State(auth): State<Arc<LocalAuth>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(runtime) = auth.attachments.clone() else {
        return empty(&auth, &headers, StatusCode::NOT_FOUND);
    };
    let query_token = query_values(uri.query(), "mt").next();
    let Some(credential) = Credential::download(&runtime, &headers, query_token.as_deref()) else {
        return read_failure(
            &auth,
            &headers,
            StatusCode::UNAUTHORIZED,
            query_token.is_some(),
        );
    };
    let via_token = credential.file_token.is_some();
    let location = route_location(uri.path(), uri.query()).ok_or(StatusCode::NOT_FOUND);
    let query = download_query(uri.query());
    let query_status = query.as_ref().err().copied().unwrap_or(StatusCode::OK);
    let stored = tokio::task::spawn_blocking({
        let auth = auth.clone();
        move || authorize(&auth, &credential, location, query_status)
    })
    .await;
    let stored = match stored {
        Ok(Ok((_, stored))) => stored,
        Ok(Err(status)) => return read_failure(&auth, &headers, status, query_token.is_some()),
        Err(_) => return empty(&auth, &headers, StatusCode::SERVICE_UNAVAILABLE),
    };
    let Ok(options) = query else {
        return empty(&auth, &headers, query_status);
    };
    if options.webp.is_some() && matches!(stored.kind, AttachmentKind::Text) {
        return empty(&auth, &headers, StatusCode::BAD_REQUEST);
    }

    let Ok(permit) = runtime.downloads.clone().try_acquire_owned() else {
        return busy(&auth, &headers);
    };
    if let Some(preview) = options.webp {
        // The download permit bounds waiting requests and completed bodies. A brief queue
        // lets the single encoder service several images opened together in channel history.
        let Ok(Ok(encode_permit)) =
            tokio::time::timeout(PREVIEW_WAIT, runtime.previews.clone().acquire_owned()).await
        else {
            return busy(&auth, &headers);
        };
        // The detached task owns both permits through validation and encoding.
        let encoded = tokio::spawn(async move {
            let bytes = runtime
                .webp_preview(&stored, preview.width, preview.height)
                .await?;
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            drop(encode_permit);
            Ok::<_, std::io::Error>((bytes, digest, stored.filename, permit))
        })
        .await;
        return match encoded {
            Ok(Ok((bytes, digest, filename, permit))) => {
                let response = webp_response(
                    &method,
                    &headers,
                    bytes,
                    &digest,
                    filename,
                    options.force_download,
                    permit,
                );
                media_headers(&auth, &headers, response, via_token, "image/webp")
            }
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                empty(&auth, &headers, StatusCode::NOT_FOUND)
            }
            _ => empty(&auth, &headers, StatusCode::BAD_GATEWAY),
        };
    }

    let etag = attachment_etag(&stored.sha256);
    let modified = UNIX_EPOCH + Duration::from_secs(message_timestamp_ms(stored.message_id) / 1000);
    let selection = select_body(&headers, stored.size, &etag, modified);
    let filesystem = runtime.filesystem.clone();
    let selected_range = match &selection {
        Selection::Partial(range) => Some(range.clone()),
        Selection::NotModified | Selection::Unsatisfiable => Some(0..0),
        Selection::Full => None,
    };
    let StoredAttachment {
        key,
        filename,
        kind,
        size,
        sha256,
        ..
    } = stored;
    // Retain the permit through verification if the client disconnects while disk I/O is pending.
    let verified = tokio::spawn(async move {
        let body = filesystem.read(&key, size, sha256, selected_range).await?;
        Ok::<_, std::io::Error>((body, permit))
    })
    .await;
    let (body, permit) = match verified {
        Ok(Ok(verified)) => verified,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return empty(&auth, &headers, StatusCode::NOT_FOUND);
        }
        _ => return empty(&auth, &headers, StatusCode::BAD_GATEWAY),
    };
    let (status, length, content_range) = match selection {
        Selection::Full => (StatusCode::OK, Some(size), None),
        Selection::Partial(range) => (
            StatusCode::PARTIAL_CONTENT,
            Some(range.end - range.start),
            Some(format!("bytes {}-{}/{size}", range.start, range.end - 1)),
        ),
        Selection::NotModified => (StatusCode::NOT_MODIFIED, None, None),
        Selection::Unsatisfiable => (
            StatusCode::RANGE_NOT_SATISFIABLE,
            Some(0),
            Some(format!("bytes */{size}")),
        ),
    };
    let body = if method == Method::HEAD || length.is_none_or(|length| length == 0) {
        Body::empty()
    } else {
        hold_download_permit(body, permit)
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let disposition = original_disposition(&kind, &filename, options.force_download);
    let content_type = match kind {
        AttachmentKind::Text => "text/plain; charset=utf-8",
        _ => kind.content_type(),
    };
    let mut response = media_headers(&auth, &headers, response, via_token, content_type);
    let headers = response.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::ETAG, etag);
    headers.insert(
        header::LAST_MODIFIED,
        header_value(&httpdate::fmt_http_date(modified)),
    );
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    if let Some(length) = length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    if let Some(content_range) = content_range {
        headers.insert(header::CONTENT_RANGE, header_value(&content_range));
    }
    response
}

fn webp_response(
    method: &Method,
    headers: &HeaderMap,
    bytes: Bytes,
    digest: &[u8; 32],
    filename: String,
    force_download: bool,
    permit: OwnedSemaphorePermit,
) -> Response {
    let etag = attachment_etag(digest);
    let not_modified = matches_etag(headers, &etag);
    let length = bytes.len();
    let body = if not_modified || *method == Method::HEAD {
        Body::empty()
    } else {
        hold_download_permit(Body::from(bytes), permit)
    };
    let mut response = Response::new(body);
    if not_modified {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
    } else {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(length as u64));
    }
    let filename = if force_download {
        let stem = filename
            .rsplit_once('.')
            .map_or(filename.as_str(), |(stem, _)| stem);
        format!("{stem}.webp")
    } else {
        filename
    };
    let headers = response.headers_mut();
    headers.insert(header::ETAG, etag);
    headers.insert(
        header::CONTENT_DISPOSITION,
        content_disposition(&filename, force_download),
    );
    response
}

fn media_headers(
    auth: &LocalAuth,
    request: &HeaderMap,
    response: Response,
    via_token: bool,
    content_type: &'static str,
) -> Response {
    let mut response = with_api_headers(auth, request, response);
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, content_type),
        (
            header::CACHE_CONTROL,
            if via_token {
                "private, no-store"
            } else {
                "private, max-age=3600"
            },
        ),
        (header::VARY, "Authorization, Origin"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        ),
        (
            header::HeaderName::from_static("cdn-cache-control"),
            "no-store",
        ),
        (
            header::HeaderName::from_static("cross-origin-resource-policy"),
            "cross-origin",
        ),
        (
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            "Content-Disposition, Content-Range, Accept-Ranges, ETag, Last-Modified, X-Fluxer-Version",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn mint(State(auth): State<Arc<LocalAuth>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(runtime) = auth.attachments.clone() else {
        return empty(&auth, &headers, StatusCode::NOT_FOUND);
    };
    let Some(credential) = Credential::header(&headers) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let body = serde_json::from_slice::<Value>(&body);
    let location = body
        .as_ref()
        .ok()
        .and_then(|value| value.get("url"))
        .and_then(Value::as_str)
        .filter(|url| url.encode_utf16().count() <= 2048)
        .map(|url| url_location(url, &runtime.api_base));
    let location = location
        .ok_or(StatusCode::BAD_REQUEST)
        .and_then(|target| target.ok_or(StatusCode::NOT_FOUND));
    let scope = location
        .as_ref()
        .ok()
        .map(|target| (target.channel, target.attachment));
    let session_hash = credential.session_hash;
    let checked = tokio::task::spawn_blocking({
        let auth = auth.clone();
        move || authorize(&auth, &credential, location, StatusCode::OK).map(|(user, _)| user)
    })
    .await;
    let user = match checked {
        Ok(Ok(user)) => user,
        Ok(Err(StatusCode::UNAUTHORIZED)) => {
            return with_api_headers(&auth, &headers, unauthorized());
        }
        Ok(Err(StatusCode::BAD_REQUEST)) => {
            let fields = json!([{
                "path": "url", "code": "INVALID_FORMAT",
                "message": "The provided value is in an invalid format."
            }]);
            return with_api_headers(&auth, &headers, form_error(fields));
        }
        Ok(Err(status)) => return empty(&auth, &headers, status),
        Err(_) => return empty(&auth, &headers, StatusCode::SERVICE_UNAVAILABLE),
    };
    let (Some((channel, attachment)), Ok(now)) = (scope, clock_ms()) else {
        return empty(&auth, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let features = client_features(&headers);
    let Ok(issued) = runtime
        .tokens
        .issue(user, &session_hash, &features, channel, attachment, now)
    else {
        return empty(&auth, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some(expiry) = i64::try_from(issued.expires_at_ms)
        .ok()
        .and_then(DateTime::from_timestamp_millis)
    else {
        return empty(&auth, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let response = error_json(
        StatusCode::OK,
        json!({
            "token": issued.token, "expires_at": expiry.to_rfc3339_opts(SecondsFormat::Millis, true)
        }),
    );
    no_store(with_api_headers(&auth, &headers, response))
}

fn authorize(
    auth: &LocalAuth,
    credential: &Credential,
    location: Result<Location, StatusCode>,
    request_status: StatusCode,
) -> Result<(u64, StoredAttachment), StatusCode> {
    let account = auth
        .gateway_account(&credential.session_hash)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if credential
        .file_token
        .as_ref()
        .is_some_and(|(claimed, _)| *claimed != account.id)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let location = location?;
    if credential.file_token.as_ref().is_some_and(|(_, claims)| {
        !claims.matches_attachment(location.channel, location.attachment)
    }) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if request_status != StatusCode::OK {
        return Err(request_status);
    }
    let guilds = auth
        .guilds
        .as_ref()
        .filter(|guilds| guilds.has_guild_access(&account))
        .ok_or(StatusCode::NOT_FOUND)?;
    let Storage::Postgres(storage) = auth.sessions.backend() else {
        return Err(StatusCode::NOT_FOUND);
    };
    let catalog = guilds
        .catalog
        .read()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let access = catalog
        .channel(account.id, location.channel)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if !access.is_text() {
        return Err(StatusCode::NOT_FOUND);
    }
    let stored = find_attachment(storage, location.channel, location.attachment)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if location.filename != stored.filename
        || location.message.is_some_and(|id| id != stored.message_id)
    {
        return Err(StatusCode::NOT_FOUND);
    }
    if !access.can(READ_MESSAGE_HISTORY)
        && !access.history_cutoff_ms.is_some_and(|cutoff| {
            i128::from(message_timestamp_ms(stored.message_id)) >= i128::from(cutoff)
        })
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok((account.id, stored))
}

fn url_location(raw: &str, base: &Url) -> Option<Location> {
    let target = Url::parse(raw).ok()?;
    if target.origin() != base.origin() {
        return None;
    }
    // Inspect the original path before URL normalization can remove segments.
    let path = raw.split(['?', '#']).next()?.split_once("://")?.1;
    let path = path.get(path.find('/')?..)?;
    let path = path.strip_prefix(base.path().trim_end_matches('/'))?;
    route_location(path, target.query())
}

fn route_location(path: &str, query: Option<&str>) -> Option<Location> {
    let mut path = path.strip_prefix('/')?;
    if let Some((version, remaining)) = path.split_once('/')
        && let Some(digits) = version.strip_prefix('v')
        && !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        path = remaining;
    }
    let mut segments = path.split('/');
    let channel = match (segments.next()?, segments.next()?, segments.next()?) {
        ("channels", channel, "attachments") => id(channel)?,
        _ => return None,
    };
    let attachment = id(segments.next()?)?;
    let filename = segments.next()?;
    if segments.next().is_some()
        || filename.as_bytes().windows(3).any(|bytes| {
            matches!(
                bytes,
                [b'%', b'2', b'e' | b'E' | b'f' | b'F'] | [b'%', b'5', b'c' | b'C']
            )
        })
    {
        return None;
    }
    let filename = percent_decode_str(filename).decode_utf8().ok()?;
    if !filename_is_supported(&filename) {
        return None;
    }
    let mut messages = query_values(query, "mid");
    let message = match messages.next() {
        Some(message) => Some(id(&message)?),
        None => None,
    };
    if messages.next().is_some() {
        return None;
    }
    Some(Location {
        channel,
        attachment,
        message,
        filename: filename.into_owned(),
    })
}

fn id(raw: &str) -> Option<u64> {
    if !(1..=20).contains(&raw.len()) || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse()
        .ok()
        .filter(|id| (1..=i64::MAX as u64).contains(id))
}

fn query_values<'a>(
    query: Option<&'a str>,
    wanted: &'static str,
) -> impl Iterator<Item = Cow<'a, str>> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .filter_map(move |(name, value)| (name == wanted).then_some(value))
}

#[derive(Debug, PartialEq, Eq)]
struct DownloadOptions {
    force_download: bool,
    webp: Option<WebpPreview>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WebpPreview {
    width: Option<u32>,
    height: Option<u32>,
}

fn download_query(query: Option<&str>) -> Result<DownloadOptions, StatusCode> {
    let mut download = None;
    let mut webp = false;
    let mut preview = WebpPreview::default();
    for (name, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match name.as_ref() {
            "download" => {
                let enabled = value == "1" || value.eq_ignore_ascii_case("true");
                if !(enabled || value == "0" || value.eq_ignore_ascii_case("false"))
                    || download.replace(enabled).is_some()
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
            }
            "format" => {
                if webp || !value.eq_ignore_ascii_case("webp") {
                    return Err(StatusCode::BAD_REQUEST);
                }
                webp = true;
            }
            "width" | "height" => {
                let value = preview_dimension(&value).ok_or(StatusCode::BAD_REQUEST)?;
                let target = if name == "width" {
                    &mut preview.width
                } else {
                    &mut preview.height
                };
                if target.replace(value).is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
            }
            "fmt" | "quality" | "animated" | "effort" => return Err(StatusCode::BAD_REQUEST),
            _ => {}
        }
    }
    if !webp && (preview.width.is_some() || preview.height.is_some()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(DownloadOptions {
        force_download: download.unwrap_or_default(),
        webp: webp.then_some(preview),
    })
}

fn preview_dimension(value: &str) -> Option<u32> {
    if !(1..=5).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|value| (1..=MAX_QUERY_DIMENSION).contains(value))
}

fn content_disposition(filename: &str, force_download: bool) -> HeaderValue {
    let directive = if force_download {
        "attachment"
    } else {
        "inline"
    };
    header_value(&format!("{directive}; filename=\"{filename}\""))
}

fn original_disposition(
    kind: &AttachmentKind,
    filename: &str,
    force_download: bool,
) -> HeaderValue {
    content_disposition(
        filename,
        force_download || matches!(kind, AttachmentKind::Text),
    )
}

fn client_features(headers: &HeaderMap) -> Vec<String> {
    let mut features = Vec::new();
    for header in headers
        .get_all("x-fluxer-features")
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for raw in header.split(',').map(str::trim) {
            if !(1..=64).contains(&raw.len())
                || !raw
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || features
                    .iter()
                    .any(|feature: &String| feature.eq_ignore_ascii_case(raw))
            {
                continue;
            }
            features.push(raw.to_ascii_lowercase());
            if features.len() == 32 {
                return features;
            }
        }
    }
    features
}

#[derive(Debug, PartialEq, Eq)]
enum Selection {
    Full,
    Partial(Range<u64>),
    NotModified,
    Unsatisfiable,
}

fn select_body(
    headers: &HeaderMap,
    size: u64,
    etag: &HeaderValue,
    modified: SystemTime,
) -> Selection {
    if headers.contains_key(header::IF_NONE_MATCH) {
        if matches_etag(headers, etag) {
            return Selection::NotModified;
        }
    } else if headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(http_date)
        .is_some_and(|since| modified <= since)
    {
        return Selection::NotModified;
    }
    if let Some(if_range) = headers.get(header::IF_RANGE)
        && if_range != etag
        && http_date(if_range) != Some(modified)
    {
        return Selection::Full;
    }
    let mut ranges = headers.get_all(header::RANGE).iter();
    let Some(range) = ranges.next() else {
        return Selection::Full;
    };
    let Some((unit, raw)) = range.to_str().ok().and_then(|value| value.split_once('=')) else {
        return Selection::Unsatisfiable;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return Selection::Full;
    }
    if ranges.next().is_some() {
        return Selection::Unsatisfiable;
    }
    parse_range(raw, size).map_or(Selection::Unsatisfiable, Selection::Partial)
}

fn matches_etag(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*"
                || candidate.strip_prefix("W/").unwrap_or(candidate).as_bytes() == etag.as_bytes()
        })
}

fn parse_range(raw: &str, size: u64) -> Option<Range<u64>> {
    let (start, end) = raw.trim().split_once('-')?;
    if size == 0 {
        return None;
    }
    let unsigned = |raw: &str| {
        (!raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| raw.parse::<u64>().ok())
            .flatten()
    };
    if start.is_empty() {
        let suffix = unsigned(end)?.min(size);
        return (suffix > 0).then(|| size - suffix..size);
    }
    let start = unsigned(start)?;
    let end = if end.is_empty() {
        size
    } else {
        unsigned(end)?.saturating_add(1).min(size)
    };
    (start < end).then_some(start..end)
}

fn http_date(value: &HeaderValue) -> Option<SystemTime> {
    httpdate::parse_http_date(value.to_str().ok()?).ok()
}

fn attachment_etag(digest: &[u8; 32]) -> HeaderValue {
    let mut value = String::with_capacity(66);
    value.push('"');
    for byte in digest {
        write!(value, "{byte:02x}").expect("writing to a string cannot fail");
    }
    value.push('"');
    header_value(&value)
}

fn hold_download_permit(body: Body, permit: OwnedSemaphorePermit) -> Body {
    Body::from_stream(stream::unfold(
        (body.into_data_stream(), permit),
        |(mut data, permit)| async move { data.next().await.map(|chunk| (chunk, (data, permit))) },
    ))
}

fn header_value(value: &str) -> HeaderValue {
    HeaderValue::from_str(value)
        .expect("attachment response header is constructed from validated data")
}

fn read_failure(
    auth: &LocalAuth,
    headers: &HeaderMap,
    status: StatusCode,
    query_token: bool,
) -> Response {
    if status == StatusCode::UNAUTHORIZED && !query_token {
        with_api_headers(auth, headers, unauthorized())
    } else {
        empty(auth, headers, status)
    }
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn empty(auth: &LocalAuth, headers: &HeaderMap, status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    no_store(with_api_headers(auth, headers, response))
}

fn busy(auth: &LocalAuth, headers: &HeaderMap) -> Response {
    let mut response = empty(auth, headers, StatusCode::TOO_MANY_REQUESTS);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_target_has_the_configured_origin_and_exact_file_path() {
        let api = Url::parse("http://127.0.0.1:4000/api").unwrap();
        let filename_path = "/api/v1/channels/12/attachments/24/report%20draft.txt";
        let url = format!("http://127.0.0.1:4000{filename_path}?mid=36");
        let target = url_location(&url, &api).unwrap();
        assert_eq!(
            (target.channel, target.attachment, target.message),
            (12, 24, Some(36))
        );
        assert_eq!(target.filename, "report draft.txt");
        assert!(url_location(&format!("{url}&mid=36"), &api).is_none());
        assert!(url_location(&url.replace(":4000/", ":4001/"), &api).is_none());
        assert!(url_location(&url.replace("/api/", "/api-other/"), &api).is_none());
        assert!(url_location(&url.replace("draft.txt", "draft%2etxt"), &api).is_none());
        assert!(
            download_query(Some("download=true"))
                .unwrap()
                .force_download
        );
        assert_eq!(
            download_query(Some("width=16")),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn validated_original_rasters_render_inline_and_download_only_when_requested() {
        let api = Url::parse("http://127.0.0.1:4000/api").unwrap();
        for (filename, kind) in [
            ("image with spaces.PNG", AttachmentKind::Png),
            ("camera.JPG", AttachmentKind::Jpeg),
            ("scene.jpeg", AttachmentKind::Jpeg),
        ] {
            let url = format!(
                "http://127.0.0.1:4000/api/channels/12/attachments/24/{}?mid=36",
                filename.replace(' ', "%20")
            );
            assert_eq!(url_location(&url, &api).unwrap().filename, filename);
            assert_eq!(
                original_disposition(&kind, filename, false)
                    .to_str()
                    .unwrap(),
                format!("inline; filename=\"{filename}\"")
            );
            assert_eq!(
                original_disposition(&kind, filename, true)
                    .to_str()
                    .unwrap(),
                format!("attachment; filename=\"{filename}\"")
            );
        }
        assert!(
            !download_query(Some("mid=36&download=False"))
                .unwrap()
                .force_download
        );
        assert_eq!(
            download_query(Some("download=1&download=0")),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            original_disposition(&AttachmentKind::Text, "report.txt", false),
            "attachment; filename=\"report.txt\""
        );
    }

    #[test]
    fn stock_webp_query_accepts_optional_bounded_dimensions_only() {
        let options = download_query(Some("mid=36&format=webp")).unwrap();
        assert_eq!(options.webp, Some(WebpPreview::default()));
        let options =
            download_query(Some("mid=36&format=WEBP&width=8192&height=240&download=1")).unwrap();
        assert!(options.force_download);
        assert_eq!(
            options.webp,
            Some(WebpPreview {
                width: Some(8192),
                height: Some(240)
            })
        );
        for query in [
            "format=webp&width=0",
            "format=webp&height=8193",
            "format=webp&width=%2B1",
            "format=webp&height=1&height=2",
            "format=webp&format=webp",
            "height=2",
            "format=png",
            "format=webp&quality=low",
            "format=webp&animated=1",
        ] {
            assert_eq!(
                download_query(Some(query)),
                Err(StatusCode::BAD_REQUEST),
                "{query}"
            );
        }
    }

    #[tokio::test]
    async fn generated_image_uses_its_own_validator_and_whole_representation() {
        let bytes = Bytes::from_static(b"encoded test representation");
        let digest = Sha256::digest(&bytes).into();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let build = |method, request: &HeaderMap| {
            webp_response(
                method,
                request,
                bytes.clone(),
                &digest,
                "photo.jpg".to_owned(),
                true,
                slots.clone().try_acquire_owned().unwrap(),
            )
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-1"));
        let response = build(&Method::GET, &headers);
        assert_eq!(response.status(), StatusCode::OK);
        let sent = response.headers();
        assert!(!sent.contains_key(header::ACCEPT_RANGES));
        assert!(!sent.contains_key(header::CONTENT_RANGE));
        assert_eq!(
            sent[header::CONTENT_DISPOSITION],
            "attachment; filename=\"photo.webp\""
        );
        let validator = sent[header::ETAG].clone();
        let body = axum::body::to_bytes(response.into_body(), bytes.len())
            .await
            .unwrap();
        assert_eq!(body, bytes);

        let response = build(&Method::HEAD, &headers);
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            HeaderValue::from(bytes.len() as u64)
        );
        assert!(
            axum::body::to_bytes(response.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        headers.insert(header::IF_NONE_MATCH, validator);
        let response = build(&Method::GET, &headers);
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
    }

    #[test]
    fn conditionals_take_precedence_and_ranges_have_exact_bounds() {
        let etag = HeaderValue::from_static("\"fixture\"");
        let mut headers = HeaderMap::new();
        let modified = UNIX_EPOCH + Duration::from_secs(1000);
        headers.insert(header::RANGE, HeaderValue::from_static("bytes=2-7"));
        assert_eq!(
            select_body(&headers, 5, &etag, modified),
            Selection::Partial(2..5)
        );
        headers.insert(header::IF_RANGE, HeaderValue::from_static("\"previous\""));
        assert_eq!(select_body(&headers, 5, &etag, modified), Selection::Full);
        headers.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"fixture\""),
        );
        assert_eq!(
            select_body(&headers, 5, &etag, modified),
            Selection::NotModified
        );
        assert_eq!(parse_range("-2", 5), Some(3..5));
        assert_eq!(parse_range("3-", 5), Some(3..5));
        assert_eq!(parse_range("6-", 5), None);
        assert_eq!(parse_range("0-1,3-4", 5), None);
    }

    #[tokio::test]
    async fn streaming_permit_is_held_and_released_on_drop_or_completion() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let make_body = || {
            hold_download_permit(
                Body::from("text"),
                slots.clone().try_acquire_owned().unwrap(),
            )
        };
        let body = make_body();
        assert_eq!(slots.available_permits(), 0);
        drop(body);
        assert_eq!(slots.available_permits(), 1);
        let bytes = axum::body::to_bytes(make_body(), 4).await.unwrap();
        assert_eq!(bytes.as_ref(), b"text");
        assert_eq!(slots.available_permits(), 1);
    }
}
