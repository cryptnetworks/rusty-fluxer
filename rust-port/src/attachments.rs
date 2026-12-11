// SPDX-License-Identifier: AGPL-3.0-or-later

//! The opt-in PostgreSQL attachment profile stores independently verifiable immutable files.

mod download;
mod filesystem;
mod raster;
mod token;
pub(crate) mod upload;

use crate::{
    guild_messages::clock_ms, invalid_data, operator::bootstrap::read_private_file,
    pg_storage::PgStorage,
};
use axum::body::{Bytes, to_bytes};
use chrono::{DateTime, SecondsFormat};
use filesystem::AttachmentStore;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use std::{collections::HashSet, fmt::Write as _, io, path::PathBuf, sync::Arc, time::Duration};
use token::AttachmentTokens;
use tokio::{sync::Semaphore, time::MissedTickBehavior};
use url::Url;

pub(crate) const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_FILES_PER_MESSAGE: usize = 4;
pub(crate) const MAX_LIVE_OBJECTS: i64 = 2_000;
pub(crate) const MAX_LIVE_BYTES: i64 = 256 * 1024 * 1024;
const UPLOAD_SLOTS: u32 = 2;
const DOWNLOAD_SLOTS: usize = 8;
const RETENTION_MS: u64 = 1_095 * 24 * 60 * 60 * 1_000;
const FILENAME_ENCODE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.');

/// Private storage inputs for the local PostgreSQL application.
pub struct AttachmentConfig {
    pub directory: PathBuf,
    pub token_secret_file: PathBuf,
}

pub(crate) struct AttachmentRuntime {
    filesystem: AttachmentStore,
    tokens: AttachmentTokens,
    api_base: Url,
    uploads: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
    previews: Arc<Semaphore>,
    database: PgStorage,
}

impl AttachmentRuntime {
    pub(crate) fn open(
        config: AttachmentConfig,
        discovery: &Value,
        database: PgStorage,
    ) -> io::Result<Arc<Self>> {
        if discovery["features"]["proxy_attachments_through_api"] != true
            || discovery["features"]["presigned_attachment_uploads"] != false
        {
            return Err(invalid_data(
                "local attachments require API proxying and disabled presigned uploads in discovery",
            ));
        }
        let api_base = discovery["endpoints"]["api_client"]
            .as_str()
            .and_then(|value| Url::parse(value.trim_end_matches('/')).ok())
            .filter(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
            .ok_or_else(|| invalid_data("invalid attachment API origin"))?;
        let mut secret = read_private_file(&config.token_secret_file, 256)?;
        let tokens = if secret.len() >= 32 {
            AttachmentTokens::new(&secret)
        } else {
            Err(invalid_data(
                "attachment token secret needs at least 32 bytes",
            ))
        };
        secret.fill(0);
        let tokens = tokens?;
        let (dataset, committed): (String, HashSet<String>) = database.call(|client| {
            let dataset = client
                .query_one(
                    "SELECT dataset::text FROM rusty_fluxer_attachment_store WHERE singleton",
                    &[],
                )
                .and_then(|row| row.try_get(0))
                .map_err(io::Error::other)?;
            let now = i64::try_from(clock_ms()?).map_err(io::Error::other)?;
            let committed = client
                .query(
                    "SELECT object_key FROM rusty_fluxer_message_attachments WHERE expires_ms > $1",
                    &[&now],
                )
                .map_err(io::Error::other)?
                .iter()
                .map(|row| row.try_get(0).map_err(io::Error::other))
                .collect::<io::Result<_>>()?;
            Ok::<_, io::Error>((dataset, committed))
        })?;
        let filesystem = AttachmentStore::open(&config.directory, &dataset)?;
        filesystem.verify_inventory(&committed)?;
        let runtime = Arc::new(Self {
            filesystem,
            tokens,
            api_base,
            uploads: Arc::new(Semaphore::new(UPLOAD_SLOTS as usize)),
            downloads: Arc::new(Semaphore::new(DOWNLOAD_SLOTS)),
            previews: Arc::new(Semaphore::new(1)),
            database,
        });
        let weak = Arc::downgrade(&runtime);
        tokio::runtime::Handle::try_current()
            .map_err(io::Error::other)?
            .spawn(async move {
                let mut timer = tokio::time::interval(Duration::from_secs(30));
                timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
                loop {
                    timer.tick().await;
                    let Some(runtime) = weak.upgrade() else { break };
                    if runtime.reclaim_orphans().await.is_err() {
                        eprintln!("attachment reclamation could not complete");
                    }
                }
            });
        Ok(runtime)
    }

    async fn webp_preview(
        &self,
        stored: &StoredAttachment,
        width: Option<u32>,
        height: Option<u32>,
    ) -> io::Result<Bytes> {
        let dimensions = stored
            .dimensions
            .ok_or_else(|| invalid_data("raster attachment has no stored dimensions"))?;
        let body = self
            .filesystem
            .read(&stored.key, stored.size, stored.sha256, None)
            .await?;
        let data = to_bytes(body, MAX_FILE_BYTES as usize)
            .await
            .map_err(io::Error::other)?;
        let kind = stored.kind;
        tokio::task::spawn_blocking(move || {
            raster::preview(kind, &data, dimensions, width, height).map(Bytes::from)
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn reclaim_orphans(&self) -> io::Result<()> {
        // Files are published just before the database commit. No scanner may run in that gap.
        let Ok(_all_uploads) = self.uploads.clone().try_acquire_many_owned(UPLOAD_SLOTS) else {
            return Ok(());
        };
        let database = self.database.clone();
        let live = tokio::task::spawn_blocking(move || {
            database.call(move |client| {
                let now = i64::try_from(clock_ms()?).map_err(io::Error::other)?;
                let mut tx = client.transaction().map_err(io::Error::other)?;
                tx.execute(
                    "DELETE FROM rusty_fluxer_message_attachments WHERE expires_ms <= $1",
                    &[&now],
                )
                .map_err(io::Error::other)?;
                let live: HashSet<String> = tx
                    .query(
                        "SELECT object_key FROM rusty_fluxer_message_attachments",
                        &[],
                    )
                    .map_err(io::Error::other)?
                    .into_iter()
                    .map(|row| row.try_get(0).map_err(io::Error::other))
                    .collect::<io::Result<_>>()?;
                tx.commit().map_err(io::Error::other)?;
                Ok::<_, io::Error>(live)
            })
        })
        .await
        .map_err(io::Error::other)??;
        for key in self.filesystem.keys().await? {
            if !live.contains(&key) {
                self.filesystem.remove(&key).await?;
            }
        }
        Ok(())
    }
}

pub(crate) fn router(auth: Arc<crate::local_auth::LocalAuth>) -> axum::Router {
    download::router(auth)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AttachmentKind {
    Text,
    Png,
    Jpeg,
}

impl AttachmentKind {
    pub(crate) const fn content_type(self) -> &'static str {
        match self {
            Self::Text => "text/plain",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }

    fn from_mime(mime: &str) -> io::Result<Self> {
        match mime {
            "text/plain" => Ok(Self::Text),
            "image/png" => Ok(Self::Png),
            "image/jpeg" => Ok(Self::Jpeg),
            _ => Err(invalid_data("unsupported stored attachment content type")),
        }
    }

    fn from_filename(filename: &str) -> Option<Self> {
        if !(5..=128).contains(&filename.len())
            || !filename.as_bytes()[0].is_ascii_alphanumeric()
            || !filename.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b' ')
            })
        {
            return None;
        }
        let (_, extension) = filename.rsplit_once('.')?;
        if extension.eq_ignore_ascii_case("txt") {
            Some(Self::Text)
        } else if extension.eq_ignore_ascii_case("png") {
            Some(Self::Png)
        } else if extension.eq_ignore_ascii_case("jpeg") || extension.eq_ignore_ascii_case("jpg") {
            Some(Self::Jpeg)
        } else {
            None
        }
    }
}

pub(crate) struct NewAttachment {
    pub(crate) key: String,
    pub(crate) filename: String,
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
    pub(crate) flags: u32,
    pub(crate) kind: AttachmentKind,
    raster: Option<raster::RasterMetadata>,
}

impl NewAttachment {
    pub(crate) fn dimensions(&self) -> (Option<i32>, Option<i32>) {
        self.raster
            .as_ref()
            .map(|info| (Some(info.width as i32), Some(info.height as i32)))
            .unwrap_or((None, None))
    }

    /// Keep only a local route in durable history so restores can change the external origin.
    pub(crate) fn wire(
        &self,
        channel: u64,
        message: u64,
        id: u64,
        expires_ms: i64,
    ) -> io::Result<Value> {
        let filename = utf8_percent_encode(&self.filename, FILENAME_ENCODE);
        let path = format!("/channels/{channel}/attachments/{id}/{filename}?mid={message}");
        let expiry = DateTime::from_timestamp_millis(expires_ms)
            .ok_or_else(|| invalid_data("attachment expiry is outside the supported range"))?;
        let (width, height) = self.dimensions();
        let placeholder = self.raster.as_ref().map(|raster| &raster.placeholder);
        let content_hash = self.raster.as_ref().map(|_| {
            let mut digest = String::with_capacity(64);
            for byte in self.sha256 {
                write!(digest, "{byte:02x}")
                    .expect("formatting a digest into a String cannot fail");
            }
            digest
        });
        Ok(json!({
            "id": id.to_string(), "filename": self.filename, "title": self.title,
            "description": self.description, "content_type": self.kind.content_type(), "size": self.size,
            "url": path, "proxy_url": path, "height": height, "width": width,
            "content_hash": content_hash, "placeholder": placeholder, "flags": self.flags, "nsfw": null,
            "duration": null, "waveform": null, "expires_at": expiry.to_rfc3339_opts(SecondsFormat::Millis, true),
            "expired": false,
        }))
    }
}

pub(crate) fn expires_after(now_ms: i64) -> io::Result<i64> {
    now_ms
        .checked_add(RETENTION_MS as i64)
        .ok_or_else(|| invalid_data("attachment retention timestamp overflow"))
}

pub(crate) fn project_message(runtime: Option<&AttachmentRuntime>, message: &mut Value) {
    if let Some(rows) = message.as_array_mut() {
        for row in rows {
            project_message(runtime, row);
        }
        return;
    }
    let Some(attachments) = message.get_mut("attachments").and_then(Value::as_array_mut) else {
        return;
    };
    if attachments.is_empty() {
        return;
    }
    let now = clock_ms().unwrap_or(u64::MAX);
    for attachment in attachments {
        let Some(relative) = attachment["url"]
            .as_str()
            .filter(|url| url.starts_with("/channels/"))
        else {
            continue;
        };
        let expiry = attachment["expires_at"]
            .as_str()
            .and_then(|date| DateTime::parse_from_rfc3339(date).ok())
            .and_then(|date| u64::try_from(date.timestamp_millis()).ok());
        if let Some(runtime) = runtime
            && expiry.is_some_and(|expires| expires > now)
        {
            let full = format!(
                "{}{relative}",
                runtime.api_base.as_str().trim_end_matches('/')
            );
            attachment["url"] = json!(full);
            attachment["proxy_url"] = json!(full);
        } else {
            attachment["url"] = Value::Null;
            attachment["proxy_url"] = Value::Null;
            attachment["expired"] = Value::Bool(true);
        }
    }
}

pub(crate) struct StoredAttachment {
    pub(crate) message_id: u64,
    pub(crate) filename: String,
    pub(crate) key: String,
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
    pub(crate) kind: AttachmentKind,
    pub(crate) dimensions: Option<(u32, u32)>,
}

pub(crate) fn find_attachment(
    database: &PgStorage,
    channel: u64,
    attachment: u64,
) -> io::Result<Option<StoredAttachment>> {
    let channel = i64::try_from(channel).map_err(io::Error::other)?;
    let attachment = i64::try_from(attachment).map_err(io::Error::other)?;
    let now = i64::try_from(clock_ms()?).map_err(io::Error::other)?;
    database.call(move |client| {
        client
            .query_opt(
                "SELECT message_id, filename, object_key, size_bytes, sha256, content_type, width, height
                 FROM rusty_fluxer_message_attachments
                 WHERE channel_id = $1 AND attachment_id = $2 AND expires_ms > $3",
                &[&channel, &attachment, &now],
            )
            .map_err(io::Error::other)?
            .map(|row| {
                let message: i64 = row.try_get(0).map_err(io::Error::other)?;
                let size: i64 = row.try_get(3).map_err(io::Error::other)?;
                let sha256: Vec<u8> = row.try_get(4).map_err(io::Error::other)?;
                let mime: &str = row.try_get(5).map_err(io::Error::other)?;
                let width: Option<i32> = row.try_get(6).map_err(io::Error::other)?;
                let height: Option<i32> = row.try_get(7).map_err(io::Error::other)?;
                let dimensions = width.zip(height).map(|(width, height)| (width as u32, height as u32));
                Ok(StoredAttachment {
                    message_id: u64::try_from(message).map_err(io::Error::other)?,
                    filename: row.try_get(1).map_err(io::Error::other)?,
                    key: row.try_get(2).map_err(io::Error::other)?,
                    size: u64::try_from(size).map_err(io::Error::other)?,
                    sha256: sha256
                        .try_into()
                        .map_err(|_| invalid_data("invalid attachment checksum length"))?,
                    kind: AttachmentKind::from_mime(mime)?,
                    dimensions,
                })
            })
            .transpose()
    })
}

fn filename_is_supported(filename: &str) -> bool {
    AttachmentKind::from_filename(filename).is_some()
}
