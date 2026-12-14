// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::pg_storage::PgStorage;
use postgres::GenericClient;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io};

const EMOJI: &[&str] = include!("reactions/emoji_catalog.rs");
const MAX_KINDS: i64 = 30;
const MAX_USERS: i32 = 1_000_000;

pub(crate) fn valid_unicode(emoji: &str) -> bool {
    EMOJI.binary_search(&emoji).is_ok()
}

pub(crate) struct Request {
    pub(crate) channel: u64,
    pub(crate) message: u64,
    pub(crate) user: u64,
    pub(crate) session: [u8; 32],
    pub(crate) emoji: String,
    pub(crate) add: bool,
    pub(crate) may_introduce: bool,
}

pub(crate) enum Outcome {
    Unauthorized,
    UnknownMessage,
    MissingPermission,
    InvalidEmoji,
    Limit(i64),
    Unchanged,
    Changed,
}

pub(crate) fn apply(storage: &PgStorage, request: Request) -> io::Result<Outcome> {
    let channel = i64::try_from(request.channel).map_err(io::Error::other)?;
    let message = i64::try_from(request.message).map_err(io::Error::other)?;
    let user = i64::try_from(request.user).map_err(io::Error::other)?;
    storage.call(move |client| {
        let mut tx = client.transaction().map_err(io::Error::other)?;
        let active: bool = tx
            .query_one(
                "SELECT EXISTS (
                    SELECT FROM rusty_fluxer_auth_sessions s
                    JOIN rusty_fluxer_ordinary_accounts a ON a.account_id::numeric = s.user_id
                    WHERE s.token_hash = $1 AND a.account_id = $2
                )",
                &[&request.session.as_slice(), &user],
            )
            .and_then(|row| row.try_get(0))
            .map_err(io::Error::other)?;
        if !active {
            return Ok(Outcome::Unauthorized);
        }
        let exists = tx
            .query_opt(
                "SELECT 1 FROM rusty_fluxer_message_rows
                 WHERE channel_id = $1 AND message_id = $2 AND guild_searchable FOR KEY SHARE",
                &[&channel, &message],
            )
            .map_err(io::Error::other)?
            .is_some();
        if !exists {
            return Ok(if request.add { Outcome::UnknownMessage } else { Outcome::Unchanged });
        }
        let key: &[&(dyn postgres::types::ToSql + Sync)] = &[&channel, &message, &request.emoji, &user];
        let row = tx
            .query_opt(
                "SELECT c.reaction_count, EXISTS (
                    SELECT FROM rusty_fluxer_reaction_users
                    WHERE channel_id = $1 AND message_id = $2 AND emoji = $3 AND account_id = $4
                 ) FROM rusty_fluxer_reaction_counts c
                 WHERE c.channel_id = $1 AND c.message_id = $2 AND c.emoji = $3",
                key,
            )
            .map_err(io::Error::other)?;
        let (count, own) = row
            .map(|row| Ok::<_, postgres::Error>((row.try_get::<_, i32>(0)?, row.try_get::<_, bool>(1)?)))
            .transpose()
            .map_err(io::Error::other)?
            .unwrap_or_default();
        if request.add == own {
            return Ok(Outcome::Unchanged);
        }
        if request.add {
            if count == 0 {
                if !request.may_introduce {
                    return Ok(Outcome::MissingPermission);
                }
                if !valid_unicode(&request.emoji) {
                    return Ok(Outcome::InvalidEmoji);
                }
                let kinds: i64 = tx
                    .query_one(
                        "SELECT count(*) FROM rusty_fluxer_reaction_counts WHERE channel_id = $1 AND message_id = $2",
                        &key[..2],
                    )
                    .and_then(|row| row.try_get(0))
                    .map_err(io::Error::other)?;
                if kinds >= MAX_KINDS {
                    return Ok(Outcome::Limit(MAX_KINDS));
                }
            } else if count >= MAX_USERS {
                return Ok(Outcome::Limit(i64::from(MAX_USERS)));
            }
            tx.execute(
                "INSERT INTO rusty_fluxer_reaction_counts AS c (channel_id, message_id, emoji, reaction_count)
                 VALUES ($1, $2, $3, 1) ON CONFLICT (channel_id, message_id, emoji)
                 DO UPDATE SET reaction_count = c.reaction_count + 1",
                &key[..3],
            ).map_err(io::Error::other)?;
            tx.execute(
                "INSERT INTO rusty_fluxer_reaction_users (channel_id, message_id, emoji, account_id)
                 VALUES ($1, $2, $3, $4)",
                key,
            ).map_err(io::Error::other)?;
        } else {
            tx.execute(
                "DELETE FROM rusty_fluxer_reaction_users
                 WHERE channel_id = $1 AND message_id = $2 AND emoji = $3 AND account_id = $4",
                key,
            ).map_err(io::Error::other)?;
            let update = if count == 1 {
                "DELETE FROM rusty_fluxer_reaction_counts WHERE channel_id = $1 AND message_id = $2 AND emoji = $3"
            } else {
                "UPDATE rusty_fluxer_reaction_counts SET reaction_count = reaction_count - 1
                 WHERE channel_id = $1 AND message_id = $2 AND emoji = $3"
            };
            tx.execute(update, &key[..3]).map_err(io::Error::other)?;
        }
        tx.commit().map_err(io::Error::other)?;
        Ok(Outcome::Changed)
    })
}

pub(crate) fn project(
    client: &mut impl GenericClient,
    channel: i64,
    viewer: i64,
    messages: &mut [Value],
) -> io::Result<()> {
    if messages.is_empty() {
        return Ok(());
    }
    let ids: Vec<i64> = messages
        .iter()
        .map(|message| message["id"].as_str().and_then(|id| id.parse::<i64>().ok()))
        .collect::<Option<_>>()
        .ok_or_else(|| io::Error::other("Invalid stored message identity."))?;
    let rows = client
        .query(
            "SELECT c.message_id, c.emoji, c.reaction_count, u.account_id IS NOT NULL AS mine
             FROM rusty_fluxer_reaction_counts c
             LEFT JOIN rusty_fluxer_reaction_users u
                ON (u.channel_id, u.message_id, u.emoji) = (c.channel_id, c.message_id, c.emoji)
               AND u.account_id = $2
             WHERE c.channel_id = $1 AND c.message_id = ANY($3::bigint[])
             ORDER BY c.message_id, c.first_added_at, c.emoji",
            &[&channel, &viewer, &ids],
        )
        .map_err(io::Error::other)?;
    let mut groups: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    for row in rows {
        let (id, emoji, count, mine): (i64, String, i32, bool) = (
            row.try_get(0).map_err(io::Error::other)?,
            row.try_get(1).map_err(io::Error::other)?,
            row.try_get(2).map_err(io::Error::other)?,
            row.try_get(3).map_err(io::Error::other)?,
        );
        groups.entry(id).or_default().push(json!({
            "emoji": {"id": null, "name": emoji},
            "count": count,
            "me": mine,
        }));
    }
    for (message, id) in messages.iter_mut().zip(ids) {
        message["reactions"] = groups.remove(&id).map_or(Value::Null, Value::Array);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EMOJI, valid_unicode};

    #[test]
    fn pinned_catalog_is_sorted_and_checks_complete_sequences() {
        assert!(EMOJI.windows(2).all(|pair| pair[0] < pair[1]));
        for emoji in ["👍", "👍🏽", "👩‍🔬", "1️⃣", "🇨🇦", "🇦", "❤", "❤️"]
        {
            assert!(valid_unicode(emoji), "{emoji}");
        }
        for text in ["", "thumbsup", "👍👍", "👍text", "1", "👩‍a"] {
            assert!(!valid_unicode(text), "{text}");
        }
    }
}
