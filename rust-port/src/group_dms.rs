// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fixed-roster group channels. Pair open/close and friendship changes never
//! mutate this roster. The session and membership are checked again on send.
use crate::{
    direct_messages::{DirectError, is_friend_pair, project_message, require_session},
    guild_messages::{
        message_timestamp_ms,
        pg::{INSERT_DIRECT, SAVE_LAST},
        timestamp,
    },
    pg_storage::{PgStorage, allocate_snowflake},
};
use postgres::GenericClient;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(crate) struct Group {
    pub id: u64,
    pub members: Vec<u64>,
    pub last: Option<u64>,
}

pub(crate) fn member(
    client: &mut impl GenericClient,
    user: i64,
    id: i64,
) -> Result<bool, postgres::Error> {
    client.query_one("SELECT EXISTS(SELECT FROM rusty_fluxer_group_dms WHERE channel_id=$1 AND $2=ANY(members))",&[&id,&user])?.try_get(0)
}

pub(crate) fn list(
    db: &PgStorage,
    user: u64,
    channel: Option<u64>,
) -> Result<Vec<Group>, DirectError> {
    let user = i64::try_from(user).map_err(|_| DirectError::Database)?;
    let channel = channel
        .map(i64::try_from)
        .transpose()
        .map_err(|_| DirectError::Database)?;
    db.call(move |client| {
        client
            .query(
                "SELECT g.channel_id, g.members, m.message_id FROM rusty_fluxer_group_dms g
 LEFT JOIN rusty_fluxer_message_channel_last m USING(channel_id)
 WHERE g.members @> ARRAY[$1::bigint] AND ($2::bigint IS NULL OR g.channel_id=$2)
 ORDER BY COALESCE(m.message_id,g.channel_id) DESC LIMIT 150",
                &[&user, &channel],
            )?
            .iter()
            .map(|row| {
                Ok(Group {
                    id: row.try_get::<_, i64>(0)? as u64,
                    members: row
                        .try_get::<_, Vec<i64>>(1)?
                        .into_iter()
                        .map(|i| i as u64)
                        .collect(),
                    last: row.try_get::<_, Option<i64>>(2)?.map(|i| i as u64),
                })
            })
            .collect()
    })
}

pub(crate) fn valid_members(ids: &[u64]) -> bool {
    (3..=50).contains(&ids.len())
        && ids.iter().all(|id| (1..=i64::MAX as u64).contains(id))
        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}

pub(crate) fn create(
    db: &PgStorage,
    members: Vec<u64>,
    profiles: Vec<Value>,
    session: [u8; 32],
) -> Result<(Group, Vec<Value>), DirectError> {
    if !valid_members(&members) || profiles.len() != members.len() {
        return Err(DirectError::CannotSend);
    }
    let ids: Vec<i64> = members.iter().map(|id| *id as i64).collect();
    db.call(move |client| {
        let mut tx = client.transaction()?;
        let owner = ids[0];
        require_session(&mut tx, owner, &session)?;
        // Serialize with other channel allocations before counting each user's groups.
        let id = allocate_snowflake(&mut tx, 0)?;
        for &user in &ids {
            if user != owner && !is_friend_pair(&mut tx, owner, user)? {
                return Err(DirectError::CannotSend);
            }
            let count: i64 = tx.query_one(
                "SELECT count(*) FROM rusty_fluxer_group_dms WHERE members @> ARRAY[$1::bigint]",
                &[&user],
            )?.try_get(0)?;
            if count >= 150 {
                return Err(DirectError::ChannelLimit);
            }
        }
        let channel = id as i64;
        tx.execute(
            "INSERT INTO rusty_fluxer_group_dms (channel_id,members) VALUES ($1,$2)",
            &[&channel, &ids],
        )?;
        let mut events = Vec::new();
        for recipient in &profiles[1..] {
            let mid = allocate_snowflake(&mut tx, id)?;
            let event = project_message(json!({
                "id": mid.to_string(), "channel_id": id.to_string(), "author": profiles[0],
                "type": 1, "flags": 0, "content": null, "timestamp": timestamp(message_timestamp_ms(mid))?,
                "edited_timestamp": null, "pinned": false, "mention_everyone": false, "tts": false,
                "mentions": [recipient], "mention_roles": [], "embeds": null, "attachments": null,
                "stickers": null
            }));
            tx.execute(INSERT_DIRECT, &[&channel, &(mid as i64), &event.to_string()])?;
            tx.execute(SAVE_LAST, &[&channel, &(mid as i64)])?;
            events.push(event);
        }
        tx.commit()?;
        Ok((Group { id, members, last: None }, events))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roster_includes_owner_and_distinct_recipients() {
        assert!(valid_members(&[1, 2, 3]));
        assert!(!valid_members(&[1, 2]));
        assert!(!valid_members(&[1, 2, 1]));
        assert!(!valid_members(&[1, 2, 2]));
        assert!(valid_members(&(1..=50).collect::<Vec<_>>()));
        assert!(!valid_members(&(1..=51).collect::<Vec<_>>()));
    }
}
