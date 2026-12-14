// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    AttachmentKind, AttachmentRuntime, MAX_FILE_BYTES, MAX_FILES_PER_MESSAGE, NewAttachment,
    filesystem::StagedAttachment,
};
use crate::{
    auth_sessions::token_hash,
    local_auth::{
        LocalAuth, error_json, form_error, request_token, unauthorized, unavailable,
        with_api_headers,
    },
    local_guild_api::{AttachmentCommit, authorize_attachment_upload, commit_attachment_message},
};
use axum::{
    extract::{Path, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::Response,
};
use multer::{Constraints, Multipart, SizeLimit};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

const METADATA_BYTES: u64 = 16 * 1024;
const REQUEST_BYTES: u64 = MAX_FILE_BYTES + 32 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) async fn intercept(
    State(auth): State<Arc<LocalAuth>>,
    Path(channel): Path<String>,
    request: Request,
    next: Next,
) -> Response {
    let Some(runtime) = auth
        .attachments
        .clone()
        .filter(|_| request.method() == Method::POST)
    else {
        return next.run(request).await;
    };
    let Some(content_type) = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return next.run(request).await;
    };
    if !content_type
        .split(';')
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("multipart/form-data"))
    {
        return next.run(request).await;
    }
    let headers = request.headers().clone();
    let boundary = multer::parse_boundary(content_type)
        .ok()
        .filter(|value| (1..=70).contains(&value.len()));
    let response = match boundary {
        Some(boundary) => upload(Arc::clone(&auth), runtime, &channel, request, boundary).await,
        None => Problem::Invalid(
            "payload_json",
            "INVALID_MULTIPART_FORM_DATA",
            "Invalid multipart request.",
        )
        .response(),
    };
    with_api_headers(&auth, &headers, response)
}

async fn upload(
    auth: Arc<LocalAuth>,
    runtime: Arc<AttachmentRuntime>,
    raw_channel: &str,
    request: Request,
    boundary: String,
) -> Response {
    let Some(session) = request_token(request.headers()).map(token_hash) else {
        return unauthorized();
    };
    let Ok(channel) = raw_channel.parse::<u64>() else {
        return Problem::Invalid("channel_id", "INVALID_SNOWFLAKE", "Invalid snowflake.")
            .response();
    };
    if channel == 0 || channel > i64::MAX as u64 || channel.to_string() != raw_channel {
        return Problem::Invalid("channel_id", "INVALID_SNOWFLAKE", "Invalid snowflake.")
            .response();
    }
    let Ok(permit) = runtime.uploads.clone().try_acquire_owned() else {
        return retry_later();
    };
    let authorization = {
        let auth = Arc::clone(&auth);
        tokio::task::spawn_blocking(move || authorize_attachment_upload(&auth, &session, channel))
            .await
    };
    match authorization {
        Ok(Ok(())) => {}
        Ok(Err(response)) => return response,
        Err(_) => return unavailable(),
    }
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|size| size > REQUEST_BYTES)
    {
        return Problem::Size.response();
    }

    let parsed = tokio::time::timeout(READ_TIMEOUT, stage(&runtime, request, boundary)).await;
    let (body, files) = match parsed {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(error)) => return error.response(),
        Err(_) => {
            return error_json(
                StatusCode::REQUEST_TIMEOUT,
                json!({"code":"REQUEST_TIMEOUT","message":"The upload did not complete in time."}),
            );
        }
    };
    // Retain the upload slot through decode, publication, and a potentially ambiguous commit.
    tokio::spawn(async move {
        let _permit = permit;
        let mut published = Vec::with_capacity(files.len());
        let mut metadata = Vec::with_capacity(files.len());
        for (mut file, input) in files {
            let raster = match input.kind {
                AttachmentKind::Text => None,
                kind => match file.inspect_image(kind).await {
                    Ok(image) => Some(image),
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        return invalid_image().response();
                    }
                    Err(_) => return unavailable(),
                },
            };
            let Ok(blob) = file.publish().await else {
                return unavailable();
            };
            metadata.push(NewAttachment {
                key: blob.key().to_owned(),
                filename: input.filename,
                title: input.title,
                description: input.description,
                size: blob.len(),
                sha256: blob.sha256(),
                flags: input.flags,
                kind: input.kind,
                raster,
            });
            published.push(blob);
        }
        let keys: Vec<_> = metadata.iter().map(|file| file.key.clone()).collect();
        for file in published {
            file.keep();
        }
        match tokio::task::spawn_blocking(move || {
            commit_attachment_message(&auth, session, channel, &body, metadata)
        })
        .await
        {
            Ok(AttachmentCommit::Stored(response) | AttachmentCommit::Indeterminate(response)) => {
                response
            }
            Ok(AttachmentCommit::Unused(response)) => {
                for key in keys {
                    if runtime.filesystem.remove(&key).await.is_err() {
                        eprintln!("attachment cleanup deferred to reconciliation");
                    }
                }
                response
            }
            Err(_) => unavailable(),
        }
    })
    .await
    .unwrap_or_else(|_| unavailable())
}

fn retry_later() -> Response {
    let mut response = error_json(
        StatusCode::TOO_MANY_REQUESTS,
        json!({"code":"RATE_LIMITED","message":"Too many active attachment uploads."}),
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

enum Problem {
    Invalid(&'static str, &'static str, &'static str),
    Size,
    Storage,
}

impl Problem {
    fn response(self) -> Response {
        match self {
            Self::Invalid(path, code, message) => {
                form_error(json!([{"path":path,"code":code,"message":message}]))
            }
            Self::Size => error_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"code":"REQUEST_BODY_TOO_LARGE","message":"Attachments must total no more than 4 MiB."}),
            ),
            Self::Storage => unavailable(),
        }
    }
}

impl From<multer::Error> for Problem {
    fn from(error: multer::Error) -> Self {
        match error {
            multer::Error::StreamSizeExceeded { .. } | multer::Error::FieldSizeExceeded { .. } => {
                Self::Size
            }
            _ => Self::Invalid(
                "payload_json",
                "INVALID_MULTIPART_FORM_DATA",
                "Invalid multipart request.",
            ),
        }
    }
}

impl From<io::Error> for Problem {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::FileTooLarge {
            Self::Size
        } else {
            Self::Storage
        }
    }
}

type StagedFiles = Vec<(StagedAttachment, FileInput)>;
type PendingFile = (StagedAttachment, String, AttachmentKind);

async fn stage(
    runtime: &AttachmentRuntime,
    request: Request,
    boundary: String,
) -> Result<(Value, StagedFiles), Problem> {
    let limits = SizeLimit::new()
        .whole_stream(REQUEST_BYTES)
        .per_field(MAX_FILE_BYTES)
        .for_field("payload_json", METADATA_BYTES);
    let mut multipart = Multipart::with_constraints(
        request.into_body().into_data_stream(),
        boundary,
        Constraints::new().size_limit(limits),
    );
    let mut payload = None;
    let mut stages = BTreeMap::new();
    let mut total = 0_u64;
    while let Some(mut field) = multipart.next_field().await? {
        if field.name() == Some("payload_json") && field.file_name().is_none() {
            if payload.is_some() {
                return Err(bad_metadata());
            }
            payload = Some(
                serde_json::from_slice::<Value>(&field.bytes().await?)
                    .map_err(|_| bad_metadata())?,
            );
            continue;
        }
        let index = field
            .name()
            .and_then(|name| field_index(name, &stages))
            .ok_or_else(bad_file)?;
        if index >= MAX_FILES_PER_MESSAGE || stages.contains_key(&index) {
            return Err(bad_file());
        }
        let (filename, kind) = field
            .file_name()
            .and_then(|name| {
                AttachmentKind::from_filename(name).map(|kind| (name.to_owned(), kind))
            })
            .ok_or(Problem::Invalid(
                "files",
                "INVALID_FILENAME",
                "Use a .txt, .png, .jpg, or .jpeg file with a supported filename.",
            ))?;
        let left = MAX_FILE_BYTES
            .checked_sub(total)
            .filter(|left| *left > 0)
            .ok_or(Problem::Size)?;
        let mut file = runtime.filesystem.begin(left).await?;
        let mut text = TextCheck::default();
        let previous_total = total;
        while let Some(chunk) = field.chunk().await? {
            total = total
                .checked_add(chunk.len() as u64)
                .filter(|bytes| *bytes <= MAX_FILE_BYTES)
                .ok_or(Problem::Size)?;
            if kind == AttachmentKind::Text && !text.push(&chunk) {
                return Err(invalid_text());
            }
            file.write(&chunk).await?;
        }
        if kind == AttachmentKind::Text && (total == previous_total || text.partial_len != 0) {
            return Err(invalid_text());
        }
        if total == previous_total {
            return Err(invalid_image());
        }
        stages.insert(index, (file, filename, kind));
    }
    if stages.is_empty() {
        return Err(bad_file());
    }
    let mut body = payload.unwrap_or_else(|| json!({}));
    let descriptors = body
        .as_object_mut()
        .ok_or_else(bad_metadata)?
        .remove("attachments");
    let mut metadata = match descriptors {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Array(descriptors)) if descriptors.len() <= MAX_FILES_PER_MESSAGE => {
            let mut parsed = BTreeMap::new();
            for descriptor in descriptors {
                let id = descriptor["id"]
                    .as_u64()
                    .or_else(|| descriptor["id"].as_str()?.parse::<u64>().ok())
                    .and_then(|id| usize::try_from(id).ok())
                    .filter(|id| stages.contains_key(id))
                    .ok_or_else(bad_metadata)?;
                if parsed.insert(id, descriptor).is_some() {
                    return Err(bad_metadata());
                }
            }
            parsed
        }
        _ => return Err(bad_metadata()),
    };

    let files = stages
        .into_iter()
        .map(|(index, (file, filename, kind))| {
            let input = FileInput::parse(filename, kind, metadata.remove(&index))?;
            Ok((file, input))
        })
        .collect::<Result<_, Problem>>()?;
    Ok((body, files))
}

fn field_index(name: &str, stages: &BTreeMap<usize, PendingFile>) -> Option<usize> {
    if let Some(index) = name
        .strip_prefix("files[")
        .and_then(|name| name.strip_suffix(']'))
    {
        return index.parse().ok();
    }
    let index = name.strip_prefix("file")?;
    if index.is_empty() {
        return (0..MAX_FILES_PER_MESSAGE).find(|id| !stages.contains_key(id));
    }
    index.parse().ok()
}

struct FileInput {
    filename: String,
    kind: AttachmentKind,
    title: Option<String>,
    description: Option<String>,
    flags: u32,
}

impl FileInput {
    fn parse(
        filename: String,
        kind: AttachmentKind,
        descriptor: Option<Value>,
    ) -> Result<Self, Problem> {
        let mut input = Self {
            filename,
            kind,
            title: None,
            description: None,
            flags: 0,
        };
        let Some(descriptor) = descriptor else {
            return Ok(input);
        };
        if descriptor.get("uploaded_filename").is_some()
            || descriptor
                .get("filename")
                .is_some_and(|value| value.as_str() != Some(&input.filename))
            || descriptor
                .get("duration")
                .is_some_and(|value| !value.is_null())
            || descriptor
                .get("waveform")
                .is_some_and(|value| !value.is_null())
        {
            return Err(bad_metadata());
        }
        input.title = optional_caption(descriptor.get("title"), 100)?;
        input.description = optional_caption(descriptor.get("description"), 1024)?;
        input.flags = match descriptor.get("flags") {
            None | Some(Value::Null) => 0,
            Some(value) => value
                .as_u64()
                .filter(|value| value & !8 == 0)
                .ok_or_else(bad_metadata)? as u32,
        };
        Ok(input)
    }
}

fn optional_caption(value: Option<&Value>, limit: usize) -> Result<Option<String>, Problem> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.encode_utf16().count() <= limit => Ok(Some(text.clone())),
        _ => Err(bad_metadata()),
    }
}

fn bad_metadata() -> Problem {
    Problem::Invalid(
        "attachments",
        "INVALID_ATTACHMENT",
        "Invalid attachment metadata.",
    )
}

fn bad_file() -> Problem {
    Problem::Invalid(
        "files",
        "INVALID_MULTIPART_FORM_DATA",
        "Invalid or repeated upload field.",
    )
}

fn invalid_text() -> Problem {
    Problem::Invalid(
        "files",
        "INVALID_FILE",
        "Upload a nonempty UTF-8 plain text file.",
    )
}

fn invalid_image() -> Problem {
    Problem::Invalid(
        "files",
        "INVALID_FILE",
        "Use a metadata-free static PNG or baseline JPEG within the supported dimensions.",
    )
}

#[derive(Default)]
struct TextCheck {
    partial: [u8; 4],
    partial_len: usize,
}

impl TextCheck {
    fn push(&mut self, mut bytes: &[u8]) -> bool {
        if self.partial_len != 0 {
            let width = match self.partial[0] {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return false,
            };
            let taken = (width - self.partial_len).min(bytes.len());
            self.partial[self.partial_len..self.partial_len + taken]
                .copy_from_slice(&bytes[..taken]);
            self.partial_len += taken;
            if self.partial_len < width {
                return std::str::from_utf8(&self.partial[..self.partial_len])
                    .is_err_and(|error| error.error_len().is_none());
            }
            if !std::str::from_utf8(&self.partial[..width]).is_ok_and(supported_text) {
                return false;
            }
            self.partial_len = 0;
            bytes = &bytes[taken..];
        }
        match std::str::from_utf8(bytes) {
            Ok(text) => supported_text(text),
            Err(error) if error.error_len().is_none() => {
                let (complete, tail) = bytes.split_at(error.valid_up_to());
                self.partial[..tail.len()].copy_from_slice(tail);
                self.partial_len = tail.len();
                std::str::from_utf8(complete).is_ok_and(supported_text)
            }
            Err(_) => false,
        }
    }
}

fn supported_text(text: &str) -> bool {
    text.chars()
        .all(|ch| !ch.is_control() || matches!(ch, '\t' | '\n' | '\r'))
}

#[cfg(test)]
mod tests {
    use super::TextCheck;

    #[test]
    fn checks_utf8_across_chunks_without_altering_the_file() {
        let mut text = TextCheck::default();
        assert!(text.push(&b"A\xf0\x9f"[..]));
        assert!(text.push(&b"\x8c"[..]));
        assert!(text.push(&b"\x8e\r\n"[..]));
        assert_eq!(text.partial_len, 0);
        assert!(!text.push(b"NUL\0"));
        assert!(!text.push(b"Invalid \xff"));
    }
}
