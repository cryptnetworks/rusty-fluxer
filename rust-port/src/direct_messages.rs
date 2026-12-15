// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable one-to-one channel membership, consent, and friend request settings.

use crate::{
    guild_messages::{MessageError, clock_ms},
    pg_storage::{PgStorage, allocate_snowflake},
};
use axum::http::StatusCode;
use postgres::{GenericClient, Row, Transaction};
use serde_json::Value;
use std::{collections::BTreeMap, io};

pub(crate) const DEFAULT_FRIEND_FLAGS: u8 = 3;
const MAX_RELATIONSHIPS: i64 = 1000;
const MAX_OPEN_CHANNELS: i64 = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i16)]
pub(crate) enum Kind {
    Friend = 1,
    Blocked = 2,
    Incoming = 3,
    Outgoing = 4,
}

#[derive(Clone, Copy)]
pub(crate) struct Relationship {
    pub peer: u64,
    pub kind: Kind,
    pub since_ms: i64,
}

#[derive(Clone, Copy)]
pub(crate) struct DirectChannel {
    pub id: u64,
    pub participants: [u64; 2],
    pub last_message: Option<u64>,
    pub open: [bool; 2],
}

impl DirectChannel {
    pub(crate) fn peer(self, user: u64) -> Option<u64> {
        match self.participants {
            [first, second] if first == user => Some(second),
            [first, second] if second == user => Some(first),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Command {
    Request { by_username: bool },
    Accept,
    Block,
    Remove,
}

pub(crate) enum RelationshipEvent {
    Add(Relationship),
    Update(Relationship),
    Remove(u64),
}

pub(crate) struct RelationshipChange {
    pub response: Option<Relationship>,
    pub actor_event: Option<RelationshipEvent>,
    pub peer_event: Option<RelationshipEvent>,
    pub opened_channel: Option<(DirectChannel, [bool; 2])>,
}

impl RelationshipChange {
    fn quiet(response: Option<Relationship>) -> Self {
        Self {
            response,
            actor_event: None,
            peer_event: None,
            opened_channel: None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum DirectError {
    Unauthorized,
    UnknownUser,
    FriendRequestBlocked,
    RequestToBlocked,
    AlreadyFriends,
    CannotSend,
    RelationshipLimit,
    ChannelLimit,
    Database,
}

impl From<io::Error> for DirectError {
    fn from(_: io::Error) -> Self {
        Self::Database
    }
}

impl From<postgres::Error> for DirectError {
    fn from(_: postgres::Error) -> Self {
        Self::Database
    }
}

fn signed(id: u64) -> Result<i64, DirectError> {
    i64::try_from(id).map_err(|_| DirectError::Database)
}

fn snowflake(id: i64) -> Result<u64, DirectError> {
    u64::try_from(id).map_err(|_| DirectError::Database)
}

fn relationship_from_row(row: &Row) -> Result<Relationship, DirectError> {
    let kind = match row.try_get::<_, i16>(1)? {
        1 => Kind::Friend,
        2 => Kind::Blocked,
        3 => Kind::Incoming,
        4 => Kind::Outgoing,
        _ => return Err(DirectError::Database),
    };
    Ok(Relationship {
        peer: snowflake(row.try_get(0)?)?,
        kind,
        since_ms: row.try_get(2)?,
    })
}

fn channel_from_row(row: &Row) -> Result<DirectChannel, DirectError> {
    Ok(DirectChannel {
        id: snowflake(row.try_get(0)?)?,
        participants: [snowflake(row.try_get(1)?)?, snowflake(row.try_get(2)?)?],
        open: [row.try_get(3)?, row.try_get(4)?],
        last_message: row
            .try_get::<_, Option<i64>>(5)?
            .map(snowflake)
            .transpose()?,
    })
}

const CHANNEL_ROWS: &str =
    "SELECT c.channel_id,c.first_account,c.second_account,c.first_open,c.second_open,m.message_id
     FROM rusty_fluxer_direct_channels c
     LEFT JOIN rusty_fluxer_message_channel_last m ON m.channel_id=c.channel_id";

pub(crate) fn channel(
    db: &PgStorage,
    viewer: u64,
    id: u64,
) -> Result<Option<DirectChannel>, DirectError> {
    let (viewer, id) = (signed(viewer)?, signed(id)?);
    db.call(move |client| channel_for_viewer(client, viewer, id))
}

pub(crate) fn channel_for_viewer(
    client: &mut impl GenericClient,
    viewer: i64,
    id: i64,
) -> Result<Option<DirectChannel>, DirectError> {
    let sql = format!(
        "{CHANNEL_ROWS} WHERE c.channel_id=$1 AND $2 IN (c.first_account,c.second_account)"
    );
    client
        .query_opt(&sql, &[&id, &viewer])?
        .as_ref()
        .map(channel_from_row)
        .transpose()
}

fn list_channels(
    client: &mut impl GenericClient,
    account: i64,
) -> Result<Vec<DirectChannel>, DirectError> {
    let sql = format!(
        "{CHANNEL_ROWS}
        WHERE (c.first_account=$1 AND c.first_open) OR (c.second_account=$1 AND c.second_open)
        ORDER BY COALESCE(m.message_id,c.channel_id) DESC LIMIT $2"
    );
    client
        .query(&sql, &[&account, &MAX_OPEN_CHANNELS])?
        .iter()
        .map(channel_from_row)
        .collect()
}

fn list_relationships(
    client: &mut impl GenericClient,
    account: i64,
) -> Result<Vec<Relationship>, DirectError> {
    client
        .query(
            "SELECT peer_id,kind,since_ms FROM rusty_fluxer_relationships
         WHERE account_id=$1 ORDER BY peer_id LIMIT $2",
            &[&account, &MAX_RELATIONSHIPS],
        )?
        .iter()
        .map(relationship_from_row)
        .collect()
}

pub(crate) fn channels(db: &PgStorage, account: u64) -> Result<Vec<DirectChannel>, DirectError> {
    let account = signed(account)?;
    db.call(move |client| list_channels(client, account))
}

pub(crate) fn relationships(
    db: &PgStorage,
    account: u64,
) -> Result<Vec<Relationship>, DirectError> {
    let account = signed(account)?;
    db.call(move |client| list_relationships(client, account))
}

pub(crate) fn ready(
    db: &PgStorage,
    account: u64,
) -> Result<(Vec<DirectChannel>, Vec<Relationship>), DirectError> {
    let account = signed(account)?;
    db.call(move |client| {
        Ok((
            list_channels(client, account)?,
            list_relationships(client, account)?,
        ))
    })
}

pub(crate) fn preload(
    db: &PgStorage,
    viewer: u64,
    ids: Vec<i64>,
) -> Result<BTreeMap<String, Value>, DirectError> {
    let viewer = signed(viewer)?;
    db.call(move |client| {
        // Initialize requested IDs alike. Only a participant's lookup can fill a value.
        let mut messages: BTreeMap<_, _> =
            ids.iter().map(|id| (id.to_string(), Value::Null)).collect();
        for row in client.query(
            "SELECT c.channel_id,m.body FROM rusty_fluxer_direct_channels c
             JOIN rusty_fluxer_message_channel_last last ON last.channel_id=c.channel_id
             JOIN rusty_fluxer_message_rows m ON m.channel_id=c.channel_id AND m.message_id=last.message_id
             WHERE c.channel_id=ANY($1) AND $2 IN(c.first_account,c.second_account)
             UNION ALL
             SELECT g.channel_id,m.body FROM rusty_fluxer_group_dms g
             JOIN rusty_fluxer_message_channel_last last USING(channel_id)
             JOIN rusty_fluxer_message_rows m ON m.channel_id=g.channel_id AND m.message_id=last.message_id
             WHERE g.channel_id=ANY($1) AND $2=ANY(g.members)",
            &[&ids, &viewer],
        )? {
            let id: i64 = row.try_get(0)?;
            let body: &str = row.try_get(1)?;
            let message = serde_json::from_str(body).map_err(|_| DirectError::Database)?;
            messages.insert(id.to_string(), project_message(message));
        }
        Ok(messages)
    })
}

pub(crate) fn project_message(mut message: Value) -> Value {
    // The message service serializes absent system text as the empty string.
    if message["type"] == 1 && message["content"].is_null() {
        message["content"] = Value::String(String::new());
    }
    if let Some(fields) = message.as_object_mut() {
        for key in [
            "webhook_id",
            "mention_channels",
            "reactions",
            "message_reference",
            "message_snapshots",
            "nonce",
            "call",
        ] {
            fields.entry(key).or_insert(Value::Null);
        }
        for key in ["embeds", "attachments", "stickers"] {
            if let Some(value) = fields.get_mut(key)
                && value.as_array().is_some_and(Vec::is_empty)
            {
                *value = Value::Null;
            }
        }
    }
    message
}

fn active_session(
    client: &mut impl GenericClient,
    user: i64,
    session: &[u8; 32],
) -> Result<bool, DirectError> {
    Ok(client
        .query_one(
            "SELECT EXISTS (SELECT FROM rusty_fluxer_auth_sessions
         WHERE user_id=$1::bigint::numeric AND token_hash=$2)",
            &[&user, &&session[..]],
        )?
        .try_get(0)?)
}

pub(crate) fn require_session(
    client: &mut impl GenericClient,
    user: i64,
    session: &[u8; 32],
) -> Result<(), DirectError> {
    if active_session(client, user, session)? {
        Ok(())
    } else {
        Err(DirectError::Unauthorized)
    }
}

fn load_flags(client: &mut impl GenericClient, account: i64) -> Result<u8, DirectError> {
    let Some(row) = client.query_opt(
        "SELECT friend_source_flags FROM rusty_fluxer_dm_privacy WHERE account_id=$1",
        &[&account],
    )?
    else {
        return Ok(DEFAULT_FRIEND_FLAGS);
    };
    u8::try_from(row.try_get::<_, i16>(0)?).map_err(|_| DirectError::Database)
}

fn relationship(
    client: &mut impl GenericClient,
    account: i64,
    peer: i64,
) -> Result<Option<Relationship>, DirectError> {
    client.query_opt(
        "SELECT peer_id,kind,since_ms FROM rusty_fluxer_relationships WHERE account_id=$1 AND peer_id=$2",
        &[&account, &peer],
    )?.as_ref().map(relationship_from_row).transpose()
}

fn insert_relationship(
    tx: &mut Transaction<'_>,
    account: i64,
    peer: i64,
    kind: Kind,
    since_ms: i64,
) -> Result<Relationship, DirectError> {
    tx.execute(
        "INSERT INTO rusty_fluxer_relationships (account_id,peer_id,kind,since_ms) VALUES ($1,$2,$3,$4)
         ON CONFLICT (account_id,peer_id) DO UPDATE SET kind=EXCLUDED.kind,since_ms=EXCLUDED.since_ms",
        &[&account, &peer, &(kind as i16), &since_ms],
    )?;
    Ok(Relationship {
        peer: snowflake(peer)?,
        kind,
        since_ms,
    })
}

fn delete_relationship(
    tx: &mut Transaction<'_>,
    account: i64,
    peer: i64,
) -> Result<(), DirectError> {
    tx.execute(
        "DELETE FROM rusty_fluxer_relationships WHERE account_id=$1 AND peer_id=$2",
        &[&account, &peer],
    )?;
    Ok(())
}

fn check_relationship_limit(tx: &mut Transaction<'_>, account: i64) -> Result<(), DirectError> {
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM rusty_fluxer_relationships WHERE account_id=$1",
            &[&account],
        )?
        .try_get(0)?;
    if count >= MAX_RELATIONSHIPS {
        Err(DirectError::RelationshipLimit)
    } else {
        Ok(())
    }
}

fn accepts_request(tx: &mut Transaction<'_>, actor: i64, peer: i64) -> Result<bool, DirectError> {
    let flags = load_flags(tx, peer)?;
    if flags & 4 != 0 {
        return Ok(true);
    }
    if flags & 1 != 0
        && tx
            .query_one(
                "SELECT EXISTS(SELECT FROM rusty_fluxer_relationships a
         JOIN rusty_fluxer_relationships b ON a.peer_id=b.peer_id
         WHERE a.account_id=$1 AND b.account_id=$2 AND a.kind=1 AND b.kind=1)",
                &[&actor, &peer],
            )?
            .try_get::<_, bool>(0)?
    {
        return Ok(true);
    }
    if flags & 2 != 0 {
        return Ok(tx
            .query_one(
                "SELECT EXISTS(SELECT FROM rusty_fluxer_guild_members a
             JOIN rusty_fluxer_guild_members b ON a.guild_id=b.guild_id
             WHERE a.account_id=$1 AND b.account_id=$2)",
                &[&actor, &peer],
            )?
            .try_get(0)?);
    }
    Ok(false)
}

fn check_open_limit(tx: &mut Transaction<'_>, account: i64) -> Result<(), DirectError> {
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM rusty_fluxer_direct_channels
         WHERE (first_account=$1 AND first_open) OR (second_account=$1 AND second_open)",
            &[&account],
        )?
        .try_get(0)?;
    if count >= MAX_OPEN_CHANNELS {
        Err(DirectError::ChannelLimit)
    } else {
        Ok(())
    }
}

fn open_channel(
    tx: &mut Transaction<'_>,
    actor: i64,
    peer: i64,
    include_peer: bool,
) -> Result<(DirectChannel, [bool; 2]), DirectError> {
    let (first, second) = (actor.min(peer), actor.max(peer));
    let wanted = [
        include_peer || actor == first,
        include_peer || actor == second,
    ];
    let sql = format!("{CHANNEL_ROWS} WHERE c.first_account=$1 AND c.second_account=$2");
    let prior = tx
        .query_opt(&sql, &[&first, &second])?
        .as_ref()
        .map(channel_from_row)
        .transpose()?;
    let mut channel = match prior {
        Some(channel) => channel,
        None => {
            if !include_peer && !is_friend_pair(tx, actor, peer)? {
                return Err(DirectError::CannotSend);
            }
            let id = allocate_snowflake(tx, 0)?;
            DirectChannel {
                id,
                participants: [snowflake(first)?, snowflake(second)?],
                last_message: None,
                open: [false; 2],
            }
        }
    };
    let opened = [wanted[0] && !channel.open[0], wanted[1] && !channel.open[1]];
    for account in [opened[0].then_some(first), opened[1].then_some(second)]
        .into_iter()
        .flatten()
    {
        check_open_limit(tx, account)?;
    }
    channel.open = [channel.open[0] || wanted[0], channel.open[1] || wanted[1]];
    if prior.is_none() || opened.iter().any(|open| *open) {
        tx.execute(
            "INSERT INTO rusty_fluxer_direct_channels (channel_id,first_account,second_account,first_open,second_open)
             VALUES ($1,$2,$3,$4,$5) ON CONFLICT (first_account,second_account) DO UPDATE
             SET first_open=EXCLUDED.first_open,second_open=EXCLUDED.second_open",
            &[&signed(channel.id)?, &first, &second, &channel.open[0], &channel.open[1]],
        )?;
    }
    Ok((channel, opened))
}

fn accept(
    tx: &mut Transaction<'_>,
    actor: i64,
    peer: i64,
    open_both: bool,
) -> Result<RelationshipChange, DirectError> {
    let since_ms = signed(clock_ms()?)?;
    let current = insert_relationship(tx, actor, peer, Kind::Friend, since_ms)?;
    let inverse = insert_relationship(tx, peer, actor, Kind::Friend, since_ms)?;
    Ok(RelationshipChange {
        response: Some(current),
        actor_event: Some(RelationshipEvent::Update(current)),
        peer_event: Some(RelationshipEvent::Update(inverse)),
        opened_channel: open_both
            .then(|| open_channel(tx, actor, peer, true))
            .transpose()?,
    })
}

fn request(
    tx: &mut Transaction<'_>,
    actor: i64,
    peer: i64,
    current: Option<Relationship>,
    inverse: Option<Relationship>,
    by_username: bool,
) -> Result<RelationshipChange, DirectError> {
    match current.map(|row| row.kind) {
        Some(Kind::Blocked) => return Err(DirectError::RequestToBlocked),
        Some(Kind::Friend) if by_username => return Err(DirectError::AlreadyFriends),
        Some(Kind::Friend | Kind::Outgoing) => return Ok(RelationshipChange::quiet(current)),
        Some(Kind::Incoming) if inverse.is_some_and(|row| row.kind == Kind::Outgoing) => {
            return accept(tx, actor, peer, false);
        }
        _ => {}
    }
    if inverse.is_some_and(|row| row.kind == Kind::Blocked) || !accepts_request(tx, actor, peer)? {
        return Err(DirectError::FriendRequestBlocked);
    }
    check_relationship_limit(tx, actor)?;
    check_relationship_limit(tx, peer)?;
    let since_ms = signed(clock_ms()?)?;
    let current = insert_relationship(tx, actor, peer, Kind::Outgoing, since_ms)?;
    let inverse = insert_relationship(tx, peer, actor, Kind::Incoming, since_ms)?;
    Ok(RelationshipChange {
        response: Some(current),
        actor_event: Some(RelationshipEvent::Add(current)),
        peer_event: Some(RelationshipEvent::Add(inverse)),
        opened_channel: None,
    })
}

pub(crate) fn change_relationship(
    db: &PgStorage,
    actor: u64,
    peer: u64,
    session: [u8; 32],
    command: Command,
    direct_enabled: bool,
) -> Result<RelationshipChange, DirectError> {
    let (actor, peer) = (signed(actor)?, signed(peer)?);
    db.call(move |client| {
        let mut tx = client.transaction()?;
        require_session(&mut tx, actor, &session)?;
        let current = relationship(&mut tx, actor, peer)?;
        let inverse = relationship(&mut tx, peer, actor)?;
        let change = match command {
            Command::Request { by_username } => {
                request(&mut tx, actor, peer, current, inverse, by_username)?
            }
            Command::Accept => {
                if !current.is_some_and(|row| row.kind == Kind::Incoming)
                    || !inverse.is_some_and(|row| row.kind == Kind::Outgoing)
                {
                    return Err(DirectError::UnknownUser);
                }
                accept(&mut tx, actor, peer, direct_enabled)?
            }
            Command::Block => {
                if current.is_some_and(|row| row.kind == Kind::Blocked) {
                    return Ok(RelationshipChange::quiet(current));
                }
                if current.is_none() {
                    check_relationship_limit(&mut tx, actor)?;
                }
                let block =
                    insert_relationship(&mut tx, actor, peer, Kind::Blocked, signed(clock_ms()?)?)?;
                let mut change = RelationshipChange::quiet(Some(block));
                change.actor_event = Some(RelationshipEvent::Add(block));
                if matches!(
                    current.map(|row| row.kind),
                    Some(Kind::Friend | Kind::Outgoing)
                ) && inverse.is_some_and(|row| row.kind != Kind::Blocked)
                {
                    delete_relationship(&mut tx, peer, actor)?;
                    change.peer_event = Some(RelationshipEvent::Remove(snowflake(actor)?));
                }
                change
            }
            Command::Remove => {
                let current = current.ok_or(DirectError::UnknownUser)?;
                delete_relationship(&mut tx, actor, peer)?;
                let mut change = RelationshipChange::quiet(None);
                change.actor_event = Some(RelationshipEvent::Remove(snowflake(peer)?));
                if matches!(current.kind, Kind::Friend | Kind::Outgoing)
                    && inverse.is_some_and(|row| row.kind != Kind::Blocked)
                {
                    delete_relationship(&mut tx, peer, actor)?;
                    change.peer_event = Some(RelationshipEvent::Remove(snowflake(actor)?));
                } else if current.kind == Kind::Blocked
                    && inverse.is_some_and(|row| row.kind == Kind::Outgoing)
                {
                    // Clear a request that was deliberately hidden when its recipient blocked.
                    delete_relationship(&mut tx, peer, actor)?;
                }
                change
            }
        };
        tx.commit()?;
        Ok(change)
    })
}

pub(crate) fn is_friend_pair(
    tx: &mut Transaction<'_>,
    actor: i64,
    peer: i64,
) -> Result<bool, DirectError> {
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM rusty_fluxer_relationships WHERE kind=1 AND
         ((account_id=$1 AND peer_id=$2) OR (account_id=$2 AND peer_id=$1))",
            &[&actor, &peer],
        )?
        .try_get(0)?;
    Ok(count == 2)
}

pub(crate) fn open(
    db: &PgStorage,
    actor: u64,
    peer: u64,
    session: [u8; 32],
) -> Result<DirectChannel, DirectError> {
    let (actor, peer) = (signed(actor)?, signed(peer)?);
    db.call(move |client| {
        let mut tx = client.transaction()?;
        require_session(&mut tx, actor, &session)?;
        // Existing participants retain access to stored history after a block or unfriend.
        let (channel, _) = open_channel(&mut tx, actor, peer, false)?;
        tx.commit()?;
        Ok(channel)
    })
}

pub(crate) fn close(
    db: &PgStorage,
    actor: u64,
    channel: u64,
    session: [u8; 32],
) -> Result<Option<DirectChannel>, DirectError> {
    let (actor, channel) = (signed(actor)?, signed(channel)?);
    db.call(move |client| {
        let mut tx = client.transaction()?;
        require_session(&mut tx, actor, &session)?;
        let Some(direct) = channel_for_viewer(&mut tx, actor, channel)? else {
            return Ok(None);
        };
        // The private directory is per participant. Keep membership, history and
        // read positions so either participant can return to the same channel.
        tx.execute(
            "UPDATE rusty_fluxer_direct_channels
             SET first_open = first_open AND first_account <> $2,
                 second_open = second_open AND second_account <> $2
             WHERE channel_id = $1
               AND ((first_account = $2 AND first_open) OR (second_account = $2 AND second_open))",
            &[&channel, &actor],
        )?;
        tx.commit()?;
        Ok(Some(direct))
    })
}

pub(crate) struct SendAccess {
    pub(crate) recipient: Option<i64>,
    pub(crate) needs_open: bool,
}

pub(crate) fn authorize_send(
    tx: &mut Transaction<'_>,
    actor: i64,
    channel: i64,
    session: &[u8; 32],
) -> Result<SendAccess, MessageError> {
    let lookup = |error: DirectError| {
        io::Error::other(format!("Direct message authorization failed: {error:?}"))
    };
    if !active_session(tx, actor, session).map_err(lookup)? {
        return Err(MessageError::simple(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "Unauthorized.",
        ));
    }
    let row = tx.query_opt(
        "SELECT c.first_open AND c.second_open, COALESCE(a.kind=1 AND b.kind=1,false),
                CASE WHEN c.first_account = $2 THEN c.second_account ELSE c.first_account END
         FROM rusty_fluxer_direct_channels c
         LEFT JOIN rusty_fluxer_relationships a ON a.account_id=c.first_account AND a.peer_id=c.second_account
         LEFT JOIN rusty_fluxer_relationships b ON b.account_id=c.second_account AND b.peer_id=c.first_account
         WHERE c.channel_id=$1 AND $2 IN (c.first_account,c.second_account)",
        &[&channel, &actor],
    ).map_err(io::Error::other)?;
    if row.is_none() && crate::group_dms::member(tx, actor, channel).map_err(io::Error::other)? {
        // Group text does not generate a one-to-one DM mention.
        return Ok(SendAccess {
            recipient: None,
            needs_open: false,
        });
    }
    let row = row.ok_or_else(|| {
        MessageError::simple(
            StatusCode::NOT_FOUND,
            "UNKNOWN_CHANNEL",
            "Channel wasn't found.",
        )
    })?;
    if !row.try_get::<_, bool>(1).map_err(io::Error::other)? {
        return Err(MessageError::simple(
            StatusCode::BAD_REQUEST,
            "CANNOT_SEND_MESSAGES_TO_USER",
            "You can't send messages to this user.",
        ));
    }
    Ok(SendAccess {
        recipient: Some(row.try_get(2).map_err(io::Error::other)?),
        needs_open: !row.try_get::<_, bool>(0).map_err(io::Error::other)?,
    })
}

pub(crate) fn ensure_open_after_send(
    tx: &mut Transaction<'_>,
    channel: i64,
) -> Result<(), MessageError> {
    // Separate per-user open flags also cover the crossed-request flow, in which
    // accepted friends have not necessarily visited the channel yet.
    let row = tx
        .query_one(
            "SELECT first_account, second_account, first_open, second_open
         FROM rusty_fluxer_direct_channels WHERE channel_id=$1",
            &[&channel],
        )
        .map_err(io::Error::other)?;
    for (account, open) in [(0, 2), (1, 3)] {
        if !row.try_get::<_, bool>(open).map_err(io::Error::other)? {
            let account = row.try_get(account).map_err(io::Error::other)?;
            check_open_limit(tx, account).map_err(|error| match error {
                DirectError::ChannelLimit => MessageError::simple(
                    StatusCode::BAD_REQUEST,
                    "MAX_PRIVATE_CHANNELS",
                    "Too many private channels are open.",
                ),
                _ => io::Error::other("Direct message open capacity is unavailable.").into(),
            })?;
        }
    }
    tx.execute(
        "UPDATE rusty_fluxer_direct_channels SET first_open=true, second_open=true
         WHERE channel_id=$1 AND (NOT first_open OR NOT second_open)",
        &[&channel],
    )
    .map_err(io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod group_wire_tests {
    use super::project_message;
    use serde_json::json;

    #[test]
    fn additions_have_string_content_on_the_wire() {
        let addition = project_message(json!({"type": 1, "content": null}));
        assert_eq!(addition["content"], "");
        let text = project_message(json!({"type": 0, "content": "hello"}));
        assert_eq!(text["content"], "hello");
    }
}
