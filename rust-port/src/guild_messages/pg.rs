// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    attachments::{MAX_LIVE_BYTES, MAX_LIVE_OBJECTS, NewAttachment, expires_after},
    direct_messages,
    message_search::{SearchOrder, SearchRequest},
    pg_storage::{PgStorage, advance_snowflake_floor, allocate_snowflake},
};
use axum::http::StatusCode;
use postgres::{GenericClient, IsolationLevel, Row};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io};

use super::{
    HistoryWindow, MessageError, MessageKey, MessageMutation, MessagePage, NONCE_TTL_MS,
    PlainRequest, authorize_message_delete, change_message, clock_ms, created_message,
    decode_message, deleted_message, edited_message, new_message, read_page, replayed_creation,
};

const GET: &str =
    "SELECT body FROM rusty_fluxer_message_rows WHERE channel_id = $1 AND message_id = $2";
const GET_FOR_UPDATE: &str = "SELECT body FROM rusty_fluxer_message_rows
    WHERE channel_id = $1 AND message_id = $2 FOR UPDATE";
const INSERT: &str =
    "INSERT INTO rusty_fluxer_message_rows (channel_id, message_id, body) VALUES ($1, $2, $3)";
pub(crate) const INSERT_DIRECT: &str = "INSERT INTO rusty_fluxer_message_rows
    (channel_id, message_id, body, guild_searchable) VALUES ($1, $2, $3, false)";
pub(crate) const SAVE_LAST: &str =
    "INSERT INTO rusty_fluxer_message_channel_last (channel_id, message_id)
    VALUES ($1, $2) ON CONFLICT (channel_id) DO UPDATE
    SET message_id = GREATEST(rusty_fluxer_message_channel_last.message_id, EXCLUDED.message_id)";

pub(super) fn search(
    storage: &PgStorage,
    search: &SearchRequest,
    user: u64,
    session: [u8; 32],
    minimum: u64,
) -> Result<Option<(Vec<Value>, u32)>, MessageError> {
    let channel = signed(search.channel_id)?;
    let user = signed(user)?;
    let minimum = signed(minimum)?;
    let limit = i64::from(search.hits_per_page);
    let offset = i64::from(search.offset());
    let content = search.content.clone();
    let order = match search.order {
        SearchOrder::Newest => "DESC",
        SearchOrder::Oldest => "ASC",
    };
    storage.call(move |client| {
        // Count and page share one MVCC snapshot. Only message IDs are materialized,
        // with the same ten-thousand-hit pagination ceiling as the pinned index.
        let sql = format!(
            "WITH live AS MATERIALIZED (
                SELECT EXISTS (
                    SELECT FROM rusty_fluxer_auth_sessions
                    WHERE token_hash = $1 AND user_id = $2::bigint::numeric
                ) AS permitted
            ), hits AS MATERIALIZED (
                SELECT message_id FROM rusty_fluxer_message_rows
                WHERE (SELECT permitted FROM live)
                  AND channel_id = $3 AND message_id >= $4 AND guild_searchable
                  AND rusty_fluxer_message_document(body) @@ plainto_tsquery('pg_catalog.simple', $5)
                ORDER BY message_id {order}
                LIMIT 10000
            )
            SELECT (SELECT permitted FROM live), (SELECT count(*) FROM hits),
                ARRAY(
                    SELECT m.body
                    FROM (
                        SELECT message_id FROM hits ORDER BY message_id {order} LIMIT $6 OFFSET $7
                    ) AS page
                    JOIN rusty_fluxer_message_rows AS m
                        ON m.channel_id = $3 AND m.message_id = page.message_id
                    ORDER BY page.message_id {order}
                )"
        );
        let result = client
            .query_one(&sql, &[&&session[..], &user, &channel, &minimum, &content, &limit, &offset])
            .map_err(io::Error::other)?;
        if !result.try_get::<_, bool>(0).map_err(io::Error::other)? {
            return Ok(None);
        }
        let total: i64 = result.try_get(1).map_err(io::Error::other)?;
        let total = u32::try_from(total).map_err(io::Error::other)?;
        let rows: Vec<String> = result.try_get(2).map_err(io::Error::other)?;
        let messages = rows.iter().map(|row| decode_message(row)).collect::<Result<_, _>>()?;
        Ok(Some((messages, total)))
    })
}

pub(super) fn initialize(
    storage: &PgStorage,
    rows: BTreeMap<MessageKey, String>,
    digest: [u8; 32],
) -> io::Result<()> {
    storage.call(move |client| {
        let mut write = client.transaction().map_err(io::Error::other)?;
        let inserted = write
            .execute(
                "INSERT INTO rusty_fluxer_message_seed (digest) VALUES ($1) ON CONFLICT DO NOTHING",
                &[&digest.as_slice()],
            )
            .map_err(io::Error::other)?;
        if inserted == 0 {
            let row = write
                .query_one(
                    "SELECT digest FROM rusty_fluxer_message_seed WHERE singleton",
                    &[],
                )
                .map_err(io::Error::other)?;
            let previous: Vec<u8> = row.try_get(0).map_err(io::Error::other)?;
            if previous.as_slice() != digest {
                return Err(crate::invalid_data(
                    "message seed differs from the original import; use a fresh local database",
                ));
            }
            // A restart must leave history edits and deletions intact.
            return Ok(());
        }

        let insert = write.prepare(INSERT).map_err(io::Error::other)?;
        let mut last_by_channel = BTreeMap::new();
        for ((channel, id), body) in rows {
            let (channel, id) = (signed(channel)?, signed(id)?);
            write
                .execute(&insert, &[&channel, &id, &body])
                .map_err(io::Error::other)?;
            // Rows are ordered by channel and then message ID.
            last_by_channel.insert(channel, id);
        }
        if let Some(highest) = last_by_channel.values().max() {
            advance_snowflake_floor(
                &mut write,
                u64::try_from(*highest).map_err(io::Error::other)?,
            )?;
            let save_last = write.prepare(SAVE_LAST).map_err(io::Error::other)?;
            for (channel, id) in last_by_channel {
                write
                    .execute(&save_last, &[&channel, &id])
                    .map_err(io::Error::other)?;
            }
        }
        write.commit().map_err(io::Error::other)
    })
}

pub(super) fn get(storage: &PgStorage, channel: u64, id: u64, viewer: Option<u64>) -> Result<Value, MessageError> {
    let (channel, id) = (signed(channel)?, signed(id)?);
    storage.call(move |client| {
        let Some(viewer) = viewer else {
            return lookup(client, GET, channel, id)?.ok_or_else(MessageError::unknown);
        };
        let mut read = client.build_transaction().read_only(true)
            .isolation_level(IsolationLevel::RepeatableRead).start().map_err(io::Error::other)?;
        let mut message = lookup(&mut read, GET, channel, id)?.ok_or_else(MessageError::unknown)?;
        crate::reactions::project(&mut read, channel, signed(viewer)?, std::slice::from_mut(&mut message))?;
        read.commit().map_err(io::Error::other)?;
        Ok(message)
    })
}

pub(super) fn last_message(storage: &PgStorage, channel: u64) -> io::Result<Option<u64>> {
    let channel = signed(channel)?;
    storage.call(move |client| {
        client
            .query_opt(
                "SELECT message_id FROM rusty_fluxer_message_channel_last WHERE channel_id = $1",
                &[&channel],
            )
            .map_err(io::Error::other)?
            .map(|row| {
                let id: i64 = row.try_get(0).map_err(io::Error::other)?;
                u64::try_from(id).map_err(io::Error::other)
            })
            .transpose()
    })
}

pub(super) fn list(
    storage: &PgStorage,
    channel: u64,
    page: MessagePage,
    minimum: u64,
    viewer: Option<u64>,
) -> Result<Vec<Value>, MessageError> {
    let channel = signed(channel)?;
    storage.call(move |client| {
        if page.around.is_none() && viewer.is_none() {
            return read_page(page, minimum, |window| read_window(client, channel, window));
        }
        // The neighboring spans and anchor must share one view of concurrent writes.
        let mut read = client
            .build_transaction()
            .read_only(true)
            .isolation_level(IsolationLevel::RepeatableRead)
            .start()
            .map_err(io::Error::other)?;
        let mut result = read_page(page, minimum, |window| {
            read_window(&mut read, channel, window)
        })?;
        if let Some(viewer) = viewer {
            crate::reactions::project(&mut read, channel, signed(viewer)?, &mut result)?;
        }
        read.commit().map_err(io::Error::other)?;
        Ok(result)
    })
}

pub(super) enum CreateScope {
    Guild,
    Attached(Vec<NewAttachment>, [u8; 32]),
    Direct([u8; 32]),
}

pub(super) fn create(
    storage: &PgStorage,
    channel: u64,
    author_id: u64,
    author: Value,
    request: PlainRequest,
    scope: CreateScope,
) -> Result<MessageMutation, MessageError> {
    let (sql_channel, author_id) = (signed(channel)?, signed(author_id)?);
    storage.call(move |client| {
        let mut write = client.transaction().map_err(io::Error::other)?;
        let direct = match &scope {
            CreateScope::Direct(session) => Some(direct_messages::authorize_send(
                &mut write,
                author_id,
                sql_channel,
                session,
            )?),
            _ => None,
        };
        if let CreateScope::Attached(_, session) = &scope {
            let active: bool = write
                .query_one(
                    "SELECT EXISTS (SELECT FROM rusty_fluxer_auth_sessions
                     WHERE token_hash = $1 AND user_id = $2::bigint::numeric)",
                    &[&&session[..], &author_id],
                )
                .and_then(|row| row.try_get(0))
                .map_err(io::Error::other)?;
            if !active {
                return Err(MessageError::simple(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized."));
            }
        }
        // The leased writer processes nonce decisions and message inserts through one queue.
        let now = signed(clock_ms()?)?;
        if let Some(nonce) = request.nonce.as_deref() {
            let key = nonce.as_bytes();
            prune_nonces(&mut write, now)?;
            let previous = write
                .query_opt(
                    "SELECT expires_ms, channel_id, message_id FROM rusty_fluxer_message_nonces
                     WHERE author_id = $1 AND nonce = $2",
                    &[&author_id, &key],
                )
                .map_err(io::Error::other)?;
            if let Some(row) = previous {
                let expires: i64 = row.try_get(0).map_err(io::Error::other)?;
                let earlier_channel: i64 = row.try_get(1).map_err(io::Error::other)?;
                let earlier_id: i64 = row.try_get(2).map_err(io::Error::other)?;
                if expires > now {
                    if earlier_channel != sql_channel {
                        return Err(MessageError::unknown());
                    }
                    if let Some(body) = lookup(&mut write, GET, sql_channel, earlier_id)? {
                        return Ok(replayed_creation(body, nonce));
                    }
                }
            }
        }

        let id = allocate_snowflake(&mut write, 0)?;
        let mut body = new_message(channel, id, author, &request)?;
        let sql_id = signed(id)?;
        match scope {
            CreateScope::Attached(attachments, _) => {
                insert_attached_message(&mut write, sql_channel, sql_id, now, &mut body, &attachments)?;
            }
            CreateScope::Guild | CreateScope::Direct(_) => {
                let sql = if matches!(scope, CreateScope::Direct(_)) { INSERT_DIRECT } else { INSERT };
                write.execute(sql, &[&sql_channel, &sql_id, &body.to_string()]).map_err(io::Error::other)?;
            }
        }
        if let Some(access) = direct {
            if access.needs_open {
                direct_messages::ensure_open_after_send(&mut write, sql_channel)?;
            }
            if let Some(recipient) = access.recipient {
                crate::read_state::increment_direct_mention(&mut write, recipient, sql_channel, sql_id)?;
            }
        }
        write.execute(SAVE_LAST, &[&sql_channel, &sql_id]).map_err(io::Error::other)?;
        crate::read_state::acknowledge_sent(&mut write, author_id, sql_channel, sql_id)?;
        if let Some(nonce) = request.nonce.as_deref() {
            let expires = now + signed(NONCE_TTL_MS)?;
            write
                .execute(
                    "INSERT INTO rusty_fluxer_message_nonces
                     (author_id, nonce, expires_ms, channel_id, message_id) VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (author_id, nonce) DO UPDATE SET expires_ms = EXCLUDED.expires_ms,
                       channel_id = EXCLUDED.channel_id, message_id = EXCLUDED.message_id",
                    &[&author_id, &nonce.as_bytes(), &expires, &sql_channel, &sql_id],
                )
                .map_err(io::Error::other)?;
        }
        write.commit().map_err(io::Error::other)?;
        Ok(created_message(body, request.nonce))
    })
}

fn insert_attached_message(
    write: &mut postgres::Transaction<'_>,
    channel: i64,
    message: i64,
    now: i64,
    body: &mut Value,
    attachments: &[NewAttachment],
) -> Result<(), MessageError> {
    let totals = write
        .query_one(
            "SELECT count(*), COALESCE(sum(size_bytes), 0)::bigint
             FROM rusty_fluxer_message_attachments WHERE expires_ms > $1",
            &[&now],
        )
        .map_err(io::Error::other)?;
    let count: i64 = totals.try_get(0).map_err(io::Error::other)?;
    let used: i64 = totals.try_get(1).map_err(io::Error::other)?;
    let sizes = attachments
        .iter()
        .map(|file| signed(file.size))
        .collect::<io::Result<Vec<_>>>()?;
    if count + attachments.len() as i64 > MAX_LIVE_OBJECTS
        || used + sizes.iter().sum::<i64>() > MAX_LIVE_BYTES
    {
        return Err(MessageError::simple(
            StatusCode::INSUFFICIENT_STORAGE,
            "ATTACHMENT_STORAGE_LIMIT_REACHED",
            "The attachment storage limit was reached.",
        ));
    }
    let expires = expires_after(now)?;
    let mut id_and_size = Vec::with_capacity(attachments.len());
    let mut wires = Vec::with_capacity(attachments.len());
    for (file, size) in attachments.iter().zip(sizes) {
        let id = allocate_snowflake(write, 0)?;
        wires.push(file.wire(channel as u64, message as u64, id, expires)?);
        id_and_size.push((signed(id)?, size));
    }
    body["attachments"] = Value::Array(wires);
    for name in [
        "call",
        "webhook_id",
        "message_reference",
        "message_snapshots",
        "nonce",
    ] {
        body[name] = Value::Null;
    }
    body["mention_channels"] = json!([]);
    body["reactions"] = json!([]);
    write
        .execute(INSERT, &[&channel, &message, &body.to_string()])
        .map_err(io::Error::other)?;
    for (file, (id, size)) in attachments.iter().zip(id_and_size) {
        let (width, height) = file.dimensions();
        write
            .execute(
                "INSERT INTO rusty_fluxer_message_attachments
                 (attachment_id, channel_id, message_id, filename, object_key, size_bytes, sha256, expires_ms,
                  content_type, width, height)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[&id, &channel, &message, &file.filename, &file.key, &size, &&file.sha256[..],
                  &expires, &file.kind.content_type(), &width, &height],
            )
            .map_err(io::Error::other)?;
    }
    Ok(())
}

pub(super) fn edit(
    storage: &PgStorage,
    channel: u64,
    id: u64,
    actor: u64,
    request: PlainRequest,
    project_reactions: bool,
) -> Result<MessageMutation, MessageError> {
    let (channel, id) = (signed(channel)?, signed(id)?);
    storage.call(move |client| {
        let mut write = client.transaction().map_err(io::Error::other)?;
        let mut body = lookup(&mut write, GET_FOR_UPDATE, channel, id)?.ok_or_else(MessageError::unknown)?;
        change_message(&mut body, actor, request)?;
        write
            .execute(
                "UPDATE rusty_fluxer_message_rows SET body = $3 WHERE channel_id = $1 AND message_id = $2",
                &[&channel, &id, &body.to_string()],
            )
            .map_err(io::Error::other)?;
        let mut edited = edited_message(body);
        if project_reactions {
            crate::reactions::project(&mut write, channel, signed(actor)?, std::slice::from_mut(&mut edited.response))?;
            // A shared MESSAGE_UPDATE cannot carry a viewer-specific `me` flag.
            if let Some(fields) = edited.dispatch.as_mut().and_then(Value::as_object_mut) {
                fields.remove("reactions");
            }
        }
        write.commit().map_err(io::Error::other)?;
        Ok(edited)
    })
}

pub(super) fn delete(
    storage: &PgStorage,
    channel: u64,
    id: u64,
    actor: u64,
    can_manage: bool,
) -> Result<MessageMutation, MessageError> {
    let (sql_channel, sql_id) = (signed(channel)?, signed(id)?);
    storage.call(move |client| {
        let mut write = client.transaction().map_err(io::Error::other)?;
        let body = lookup(&mut write, GET_FOR_UPDATE, sql_channel, sql_id)?
            .ok_or_else(MessageError::unknown)?;
        authorize_message_delete(&body, actor, can_manage)?;
        write
            .execute(
                "DELETE FROM rusty_fluxer_message_rows WHERE channel_id = $1 AND message_id = $2",
                &[&sql_channel, &sql_id],
            )
            .map_err(io::Error::other)?;
        // Keep the channel high-water mark when its latest message is deleted.
        write.commit().map_err(io::Error::other)?;
        Ok(deleted_message(channel, id, &body))
    })
}

fn signed(value: u64) -> io::Result<i64> {
    i64::try_from(value).map_err(io::Error::other)
}

fn lookup(
    client: &mut impl GenericClient,
    statement: &str,
    channel: i64,
    id: i64,
) -> Result<Option<Value>, MessageError> {
    client
        .query_opt(statement, &[&channel, &id])
        .map_err(io::Error::other)?
        .map(decode_row)
        .transpose()
}

fn decode_row(row: Row) -> Result<Value, MessageError> {
    let body: &str = row.try_get(0).map_err(io::Error::other)?;
    decode_message(body)
}

fn read_window(
    client: &mut impl GenericClient,
    channel: i64,
    window: HistoryWindow,
) -> Result<Vec<Value>, MessageError> {
    let query = if window.newest_first {
        "SELECT body FROM rusty_fluxer_message_rows WHERE channel_id = $1 AND message_id BETWEEN $2 AND $3
         ORDER BY message_id DESC LIMIT $4"
    } else {
        "SELECT body FROM rusty_fluxer_message_rows WHERE channel_id = $1 AND message_id BETWEEN $2 AND $3
         ORDER BY message_id ASC LIMIT $4"
    };
    let lower = signed(window.lower)?;
    let upper = signed(window.upper)?;
    let limit = i64::try_from(window.limit).map_err(io::Error::other)?;
    client
        .query(query, &[&channel, &lower, &upper, &limit])
        .map_err(io::Error::other)?
        .into_iter()
        .map(decode_row)
        .collect()
}

fn prune_nonces(client: &mut impl GenericClient, now: i64) -> io::Result<()> {
    client
        .execute(
            "WITH expired AS (
                 SELECT author_id, nonce FROM rusty_fluxer_message_nonces WHERE expires_ms <= $1
                 ORDER BY expires_ms, author_id, nonce LIMIT 64
             )
             DELETE FROM rusty_fluxer_message_nonces AS nonce_row USING expired
             WHERE nonce_row.author_id = expired.author_id AND nonce_row.nonce = expired.nonce",
            &[&now],
        )
        .map_err(io::Error::other)?;
    Ok(())
}
