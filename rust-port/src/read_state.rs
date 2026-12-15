// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{direct_messages, guild_messages::SNOWFLAKE_TIME_SHIFT, pg_storage::PgStorage};
use postgres::GenericClient;
use serde_json::{Value, json};
use std::io;

#[derive(Clone, Copy)]
pub(crate) struct Ack {
    pub(crate) channel: i64,
    pub(crate) message: i64,
    pub(crate) mentions: i32,
    pub(crate) manual: Option<bool>,
}

#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Guild { minimum: i64 },
    Direct,
}

pub(crate) enum Outcome {
    Hidden,
    Missing,
    Saved(Position),
}

pub(crate) struct Position {
    pub(crate) channel: i64,
    pub(crate) message: i64,
    mentions: i32,
}

impl Position {
    pub(crate) fn wire(&self) -> Value {
        json!({
            "id": self.channel.to_string(),
            "mention_count": self.mentions,
            "last_message_id": self.message.to_string(),
            "last_pin_timestamp": null,
            "version": "0",
        })
    }

    pub(crate) fn event(&self, manual: Option<bool>) -> Value {
        let mut data = json!({
            "channel_id": self.channel.to_string(),
            "message_id": self.message.to_string(),
            "mention_count": self.mentions,
            "version": "0",
        });
        if let Some(manual) = manual {
            data["manual"] = json!(manual);
        }
        data
    }
}

const MILLIS_BUCKET: i64 = 1 << SNOWFLAKE_TIME_SHIFT;
const UPSERT: &str = "INSERT INTO rusty_fluxer_read_states AS old
    (account_id, channel_id, message_id, mention_count)
    SELECT account_id, $2, $3, $4 FROM rusty_fluxer_ordinary_accounts WHERE account_id = $1
    ON CONFLICT (account_id, channel_id) DO UPDATE
    SET message_id = EXCLUDED.message_id, mention_count = EXCLUDED.mention_count
    WHERE ($5 OR old.message_id <= EXCLUDED.message_id)
      AND (old.message_id, old.mention_count) IS DISTINCT FROM
          (EXCLUDED.message_id, EXCLUDED.mention_count)
    RETURNING channel_id, message_id, mention_count";

fn read_position(row: postgres::Row) -> io::Result<Position> {
    Ok(Position {
        channel: row.try_get(0).map_err(io::Error::other)?,
        message: row.try_get(1).map_err(io::Error::other)?,
        mentions: row.try_get(2).map_err(io::Error::other)?,
    })
}

pub(crate) fn load_ready(storage: &PgStorage, user: u64) -> io::Result<Vec<(Position, bool)>> {
    let user = i64::try_from(user).map_err(io::Error::other)?;
    storage.call(move |client| {
        client
            .query(
                "SELECT r.channel_id, r.message_id, r.mention_count, dm.channel_id IS NOT NULL OR EXISTS(
                     SELECT FROM rusty_fluxer_group_dms g WHERE g.channel_id=r.channel_id
                     AND r.account_id=ANY(g.members))
                 FROM rusty_fluxer_read_states r
                 LEFT JOIN rusty_fluxer_direct_channels dm ON dm.channel_id = r.channel_id
                    AND r.account_id IN (dm.first_account, dm.second_account)
                 WHERE r.account_id = $1 ORDER BY r.channel_id",
                &[&user],
            )
            .map_err(io::Error::other)?
            .into_iter()
            .map(|row| {
                let direct_participant = row.try_get(3).map_err(io::Error::other)?;
                Ok((read_position(row)?, direct_participant))
            })
            .collect()
    })
}

pub(crate) fn acknowledge_sent(
    client: &mut impl GenericClient,
    user: i64,
    channel: i64,
    message: i64,
) -> io::Result<()> {
    client
        .query_opt(UPSERT, &[&user, &channel, &message, &0i32, &false])
        .map_err(io::Error::other)?;
    Ok(())
}

pub(crate) fn increment_direct_mention(
    client: &mut impl GenericClient,
    recipient: i64,
    channel: i64,
    message: i64,
) -> io::Result<()> {
    // Upstream uses the channel ID as the initial cursor and never advances an
    // existing cursor for an incoming DM. Count only messages beyond it.
    client
        .execute(
            "INSERT INTO rusty_fluxer_read_states AS old
                (account_id, channel_id, message_id, mention_count)
             SELECT $1::bigint, $2::bigint, $2, 1 WHERE $2 < $3::bigint
             ON CONFLICT (account_id, channel_id) DO UPDATE
             SET mention_count = old.mention_count + 1
             WHERE old.message_id < $3 AND old.mention_count < $4",
            &[&recipient, &channel, &message, &i32::MAX],
        )
        .map_err(io::Error::other)?;
    Ok(())
}

pub(crate) fn apply(
    storage: &PgStorage,
    user: u64,
    session: [u8; 32],
    entries: Vec<(Ack, Option<Scope>)>,
) -> io::Result<Option<Vec<Outcome>>> {
    let user = i64::try_from(user).map_err(io::Error::other)?;
    storage.call(move |client| {
        let mut tx = client.transaction().map_err(io::Error::other)?;
        let active: bool = tx
            .query_one(
                "SELECT EXISTS (
                    SELECT FROM rusty_fluxer_auth_sessions s
                    JOIN rusty_fluxer_ordinary_accounts a ON a.account_id::numeric = s.user_id
                    WHERE s.token_hash = $1 AND a.account_id = $2
                )",
                &[&&session[..], &user],
            )
            .and_then(|row| row.try_get(0))
            .map_err(io::Error::other)?;
        if !active {
            return Ok(None);
        }
        let upsert = tx.prepare(UPSERT).map_err(io::Error::other)?;
        let mut results = Vec::with_capacity(entries.len());
        for (ack, scope) in entries {
            let (guild, minimum) = match scope {
                Some(Scope::Guild { minimum }) => (true, minimum),
                Some(Scope::Direct)
                    if direct_messages::channel_for_viewer(&mut tx, user, ack.channel)
                        .map_err(|_| io::Error::other("Could not verify read-state participants."))?
                        .is_some()
                        || crate::group_dms::member(&mut tx, user, ack.channel)
                            .map_err(io::Error::other)? =>
                {
                    (false, 0)
                }
                _ => {
                    results.push(Outcome::Hidden);
                    continue;
                }
            };
            if !valid_target(&mut tx, ack, guild, minimum)? {
                results.push(Outcome::Missing);
                continue;
            }
            let saved = tx
                .query_opt(
                    &upsert,
                    &[
                        &user,
                        &ack.channel,
                        &ack.message,
                        &ack.mentions,
                        &ack.manual.unwrap_or(false),
                    ],
                )
                .map_err(io::Error::other)?;
            let row = match saved {
                Some(row) => row,
                None => tx
                    .query_one(
                        "SELECT channel_id, message_id, mention_count FROM rusty_fluxer_read_states
                         WHERE account_id = $1 AND channel_id = $2",
                        &[&user, &ack.channel],
                    )
                    .map_err(io::Error::other)?,
            };
            results.push(Outcome::Saved(read_position(row)?));
        }
        tx.commit().map_err(io::Error::other)?;
        Ok(Some(results))
    })
}

fn valid_target(
    client: &mut impl GenericClient,
    ack: Ack,
    guild: bool,
    minimum: i64,
) -> io::Result<bool> {
    let manual = ack.manual == Some(true);
    if manual && (ack.message == 0 || ack.message == ack.channel) {
        return Ok(true);
    }
    if ack.message == 0 || ack.message < minimum {
        return Ok(false);
    }

    // Stock Mark Unread can send the millisecond boundary just before the first
    // loaded message. Require an actual same-channel message in that next bucket.
    let virtual_boundary = (manual && ack.message % MILLIS_BUCKET == 0)
        .then(|| ack.message.checked_add(MILLIS_BUCKET))
        .flatten();
    let end = virtual_boundary.map(|start| start.saturating_add(MILLIS_BUCKET - 1));
    client
        .query_one(
            "SELECT EXISTS (
                SELECT FROM rusty_fluxer_message_rows
                WHERE channel_id = $1 AND guild_searchable = $2
                  AND (message_id = $3 OR message_id BETWEEN $4 AND $5)
            )",
            &[&ack.channel, &guild, &ack.message, &virtual_boundary, &end],
        )
        .and_then(|row| row.try_get(0))
        .map_err(io::Error::other)
}
