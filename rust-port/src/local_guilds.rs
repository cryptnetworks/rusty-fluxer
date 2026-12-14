// SPDX-License-Identifier: AGPL-3.0-or-later

//! Guild and channel catalog with permission-filtered projections.

mod production;

pub(crate) use production::{CatalogChangeError, GuildOverviewUpdate, PRODUCTION_GUILD_LIMIT};

use crate::{
    guild_messages::{clock_ms, reserve_snowflake},
    invalid_data,
    pg_storage::{Storage, allocate_snowflake},
};
use chrono::DateTime;
use perm_core::{
    ChannelId, ChannelKind, ChannelSpec, Config, Cutoff, GuildId, Hoist, Meter, Nsfw,
    OverwriteSpec, OverwriteTarget, Permissions, PermsShared, RankPos, RoleId, RoleList, RoleSpec,
    Scope, Snapshot, UserId,
};
use redb::{
    Database, ReadableDatabase, ReadableTable, TableDefinition, TableError, WriteTransaction,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    sync::Arc,
};

pub(crate) const VIEW_CHANNEL: u64 = Permissions::VIEW_CHANNEL.bits();
pub(crate) const SEND_MESSAGES: u64 = Permissions::SEND_MESSAGES.bits();
pub(crate) const READ_MESSAGE_HISTORY: u64 = Permissions::READ_MESSAGE_HISTORY.bits();
pub(crate) const ADD_REACTIONS: u64 = 1 << 6;
pub(crate) const MANAGE_MESSAGES: u64 = 1 << 13;
// Pinned PermissionBits.ATTACH_FILES.
pub(crate) const ATTACH_FILES: u64 = 1 << 15;
pub(crate) const VIEW_CHANNEL_MEMBERS: u64 = Permissions::VIEW_CHANNEL_MEMBERS.bits();

const CHANNELS: TableDefinition<u64, &str> = TableDefinition::new("local_guild_channel_config");
const CHANNEL_SEED: TableDefinition<u8, &[u8; 32]> =
    TableDefinition::new("local_guild_channel_seed");
const CHANNEL_SEED_KEY: u8 = 0;
const SEED_MISMATCH: &str =
    "guild fixture differs from the channel configuration import; use a fresh local database";
const MAX_GUILD_CHANNELS: usize = 500;
const MAX_CHANNELS_PER_CATEGORY: usize = 50;
// Pinned non-experimental permissions, excluding stage and member-list bits. Preserve existing
// bits outside this ordinary text-channel write profile, including unrecognized future bits.
const EDITABLE_OVERWRITE_BITS: u64 = ((1 << 19) - 1)
    | (((1 << 11) - 1) << 20)
    | (1 << 37)
    | (1 << 40)
    | (1 << 43)
    | (1 << 51)
    | (1 << 52)
    | (1 << 53);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GuildError {
    UnknownGuild,
    UnknownChannel,
    UnknownGuildMember,
    MissingPermissions,
}

#[derive(Debug)]
pub(crate) enum ChannelWriteError {
    Guild(GuildError),
    InvalidRole { id: u64, index: Option<usize> },
    InvalidParent { category_required: bool },
    MaxChannels { within_category: bool },
    Internal,
}

impl From<GuildError> for ChannelWriteError {
    fn from(error: GuildError) -> Self {
        Self::Guild(error)
    }
}

impl From<io::Error> for ChannelWriteError {
    fn from(_: io::Error) -> Self {
        Self::Internal
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ChannelOverwrite {
    pub(crate) id: u64,
    pub(crate) kind: u8,
    pub(crate) allow: u64,
    pub(crate) deny: u64,
}

impl ChannelOverwrite {
    fn from_wire(wire: &Value) -> io::Result<Self> {
        Ok(Self {
            id: snowflake(&wire["id"], "permission overwrite target")?,
            kind: if wire["type"] == 0 { 0 } else { 1 },
            allow: permission_bits(&wire["allow"])?.bits(),
            deny: permission_bits(&wire["deny"])?.bits(),
        })
    }

    fn wire(self) -> Value {
        json!({"id": self.id.to_string(), "type": self.kind,
               "allow": self.allow.to_string(), "deny": self.deny.to_string()})
    }
}

pub(crate) struct TextChannelRequest {
    pub(crate) name: String,
    pub(crate) topic: Option<String>,
    pub(crate) parent_id: Option<u64>,
    pub(crate) overwrites: Option<Vec<ChannelOverwrite>>,
    pub(crate) rate_limit_per_user: u64,
}

pub(crate) struct ChannelChange {
    pub(crate) before: Vec<u64>,
    pub(crate) after: Vec<u64>,
    pub(crate) wire: Value,
    pub(crate) channel_id: u64,
    pub(crate) guild_id: u64,
}

pub(crate) struct ChannelAccess<'a> {
    pub(crate) guild_id: u64,
    pub(crate) permissions: u64,
    pub(crate) wire: &'a Value,
    pub(crate) history_cutoff_ms: Option<i64>,
}

impl ChannelAccess<'_> {
    pub(crate) fn can(&self, permission: u64) -> bool {
        permission != 0 && self.permissions & permission == permission
    }

    pub(crate) fn is_text(&self) -> bool {
        self.wire["type"] == 0
    }

    pub(crate) fn can_read_message(&self, message: u64) -> bool {
        self.can(READ_MESSAGE_HISTORY)
            || self.history_cutoff_ms.is_some_and(|cutoff| {
                i128::from(crate::guild_messages::message_timestamp_ms(message)) >= i128::from(cutoff)
            })
    }
}

#[derive(Clone)]
struct Guild {
    wire: Value,
    roles: Vec<Value>,
    channels: Vec<(u64, Value)>,
    members: BTreeMap<u64, Value>,
    listings: BTreeMap<u64, Value>,
    ready: BTreeMap<u64, Value>,
    permissions: Arc<PermsShared>,
    history_cutoff_ms: Option<i64>,
    changed_channels: BTreeSet<u64>,
}

type StoredChannels = Vec<(u64, Value)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CatalogSource {
    Fixture,
    Production,
}

impl CatalogSource {
    fn name(self) -> &'static str {
        match self {
            Self::Fixture => "fixture",
            Self::Production => "production",
        }
    }
}

fn read_redb_channels(database: &Database, seed_digest: &[u8; 32]) -> io::Result<StoredChannels> {
    let read = database.begin_read().map_err(io::Error::other)?;
    let stored = match read.open_table(CHANNELS) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(error) => return Err(io::Error::other(error)),
    };
    let tag = read.open_table(CHANNEL_SEED).map_err(io::Error::other)?;
    if tag
        .get(CHANNEL_SEED_KEY)
        .map_err(io::Error::other)?
        .is_none_or(|old| old.value() != seed_digest)
    {
        return Err(invalid_data(SEED_MISMATCH));
    }
    stored
        .iter()
        .map_err(io::Error::other)?
        .map(|row| {
            let (key, data) = row.map_err(io::Error::other)?;
            Ok((key.value(), serde_json::from_str(data.value())?))
        })
        .collect()
}

fn persist_redb_channel(
    write: WriteTransaction,
    seed_digest: &[u8; 32],
    channel: u64,
    wire: &Value,
) -> io::Result<()> {
    {
        let mut tag = write.open_table(CHANNEL_SEED).map_err(io::Error::other)?;
        let matching_seed = tag
            .get(CHANNEL_SEED_KEY)
            .map_err(io::Error::other)?
            .map(|old| old.value() == seed_digest);
        match matching_seed {
            Some(false) => return Err(invalid_data(SEED_MISMATCH)),
            Some(true) => {}
            None => {
                tag.insert(CHANNEL_SEED_KEY, seed_digest)
                    .map_err(io::Error::other)?;
            }
        }
        write
            .open_table(CHANNELS)
            .map_err(io::Error::other)?
            .insert(channel, wire.to_string().as_str())
            .map_err(io::Error::other)?;
    }
    write.commit().map_err(io::Error::other)
}

fn read_pg_channels(
    client: &mut postgres::Client,
    seed_digest: &[u8; 32],
) -> io::Result<(i64, StoredChannels)> {
    let mut transaction = client.transaction().map_err(io::Error::other)?;
    let revision = open_pg_seed(&mut transaction, CatalogSource::Fixture, seed_digest)?;
    let rows = transaction
        .query(
            "SELECT channel_id, wire FROM local_guild_channel_config ORDER BY channel_id",
            &[],
        )
        .map_err(io::Error::other)?
        .into_iter()
        .map(|row| {
            let id: i64 = row.try_get(0).map_err(io::Error::other)?;
            let wire: Value = row.try_get(1).map_err(io::Error::other)?;
            Ok((u64::try_from(id).map_err(io::Error::other)?, wire))
        })
        .collect::<io::Result<StoredChannels>>()?;
    transaction.commit().map_err(io::Error::other)?;
    Ok((revision, rows))
}

fn open_pg_seed(
    transaction: &mut postgres::Transaction<'_>,
    source: CatalogSource,
    seed_digest: &[u8; 32],
) -> io::Result<i64> {
    transaction
        .execute(
            "INSERT INTO local_guild_catalog_seed (seed_digest, source_mode) VALUES ($1, $2)
         ON CONFLICT (singleton) DO NOTHING",
            &[&seed_digest.as_slice(), &source.name()],
        )
        .map_err(io::Error::other)?;
    let seed = transaction
        .query_one(
            "SELECT seed_digest, revision, source_mode FROM local_guild_catalog_seed
             WHERE singleton FOR SHARE",
            &[],
        )
        .map_err(io::Error::other)?;
    check_pg_seed(&seed, source, seed_digest)
}

fn check_pg_seed(
    seed: &postgres::Row,
    source: CatalogSource,
    seed_digest: &[u8; 32],
) -> io::Result<i64> {
    let stored_source: &str = seed.try_get(2).map_err(io::Error::other)?;
    if stored_source != source.name() {
        return Err(invalid_data(
            "guild catalog production and fixture sources cannot be mixed",
        ));
    }
    let digest: &[u8] = seed.try_get(0).map_err(io::Error::other)?;
    if digest != seed_digest {
        return Err(invalid_data(match source {
            CatalogSource::Fixture => SEED_MISMATCH,
            CatalogSource::Production => "unexpected production guild catalog marker",
        }));
    }
    seed.try_get(1).map_err(io::Error::other)
}

fn lock_pg_seed(
    write: &mut postgres::Transaction<'_>,
    source: CatalogSource,
    seed_digest: &[u8; 32],
    revision: i64,
) -> io::Result<()> {
    let seed = write
        .query_one(
            "SELECT seed_digest, revision, source_mode FROM local_guild_catalog_seed
             WHERE singleton FOR UPDATE",
            &[],
        )
        .map_err(io::Error::other)?;
    let stored_revision = check_pg_seed(&seed, source, seed_digest)?;
    if stored_revision != revision {
        return Err(io::Error::other(
            "guild catalog revision changed; reopen the application",
        ));
    }
    Ok(())
}

fn upsert_pg_channel(
    write: &mut postgres::Transaction<'_>,
    guild: u64,
    channel: u64,
    wire: &Value,
) -> io::Result<()> {
    let guild = i64::try_from(guild).map_err(io::Error::other)?;
    let channel = i64::try_from(channel).map_err(io::Error::other)?;
    let count = write
        .execute(
            "INSERT INTO local_guild_channel_config (channel_id, guild_id, wire)
         VALUES ($1, $2, $3)
         ON CONFLICT (channel_id) DO UPDATE SET wire = excluded.wire
         WHERE local_guild_channel_config.guild_id = excluded.guild_id",
            &[&channel, &guild, wire],
        )
        .map_err(io::Error::other)?;
    if count != 1 {
        return Err(invalid_data("stored channel belongs to a different guild"));
    }
    Ok(())
}

fn bump_pg_revision(write: &mut postgres::Transaction<'_>) -> io::Result<i64> {
    let seed = write.query_one(
        "UPDATE local_guild_catalog_seed SET revision = revision + 1 WHERE singleton RETURNING revision", &[],
    ).map_err(io::Error::other)?;
    seed.try_get(0).map_err(io::Error::other)
}

pub(crate) struct LocalGuilds {
    guilds: BTreeMap<u64, Arc<Guild>>,
    channels: HashMap<u64, (u64, usize)>,
    seed_digest: [u8; 32],
    pg_revision: i64,
    source: CatalogSource,
}

impl LocalGuilds {
    pub(crate) fn from_json(seed: &Value) -> io::Result<Self> {
        let mut index = Self {
            guilds: BTreeMap::new(),
            channels: HashMap::new(),
            seed_digest: Sha256::digest(seed["guilds"].to_string().as_bytes()).into(),
            pg_revision: 0,
            source: CatalogSource::Fixture,
        };
        for entry in array(seed, "guilds")? {
            let id = snowflake(&entry["guild"]["id"], "guild id")?;
            let guild = Guild::from_json(id, entry)?;
            for (position, (channel, _)) in guild.channels.iter().enumerate() {
                if index.channels.insert(*channel, (id, position)).is_some() {
                    return Err(invalid_data("duplicate channel in the guild fixture"));
                }
            }
            if index.guilds.insert(id, Arc::new(guild)).is_some() {
                return Err(invalid_data("duplicate guild in the guild fixture"));
            }
        }
        Ok(index)
    }

    pub(crate) fn load(seed: &Value, storage: Storage<'_>) -> io::Result<Self> {
        let mut catalog = Self::from_json(seed)?;
        let seed_digest = catalog.seed_digest;
        let rows = match storage {
            Storage::Redb(database) => read_redb_channels(database, &seed_digest)?,
            Storage::Postgres(database) => {
                let (revision, rows) =
                    database.call(move |client| read_pg_channels(client, &seed_digest))?;
                catalog.pg_revision = revision;
                rows
            }
        };
        let mut changes = BTreeMap::<u64, BTreeMap<u64, Value>>::new();
        for (id, wire) in rows {
            let guild = snowflake(&wire["guild_id"], "stored channel guild id")?;
            if snowflake(&wire["id"], "stored channel id")? != id
                || catalog
                    .channels
                    .get(&id)
                    .is_some_and(|(owner, _)| *owner != guild)
            {
                return Err(invalid_data(
                    "stored channel does not match its key or guild",
                ));
            }
            changes.entry(guild).or_default().insert(id, wire);
        }
        for (guild_id, changed) in changes {
            let guild = catalog.guilds.get(&guild_id).ok_or_else(|| {
                invalid_data("stored channel references a guild absent from the fixture")
            })?;
            let reloaded = guild.with_channels(guild_id, changed)?;
            catalog.replace_guild(guild_id, reloaded);
        }
        Ok(catalog)
    }

    pub(crate) fn create_text_channel(
        &mut self,
        storage: Storage<'_>,
        actor: u64,
        guild_id: u64,
        request: TextChannelRequest,
    ) -> Result<ChannelChange, ChannelWriteError> {
        let guild = self.member_guild(actor, guild_id)?;
        let scope = request.parent_id.map_or(Scope::Guild, |parent| {
            Scope::Channel(ChannelId::new(parent))
        });
        let permissions = guild.actor_permissions(actor, scope)?;
        if !permissions.contains(Permissions::MANAGE_CHANNELS) {
            return Err(GuildError::MissingPermissions.into());
        }
        let parent = match request.parent_id {
            Some(parent) => {
                let wire = guild
                    .channels
                    .iter()
                    .find(|(id, _)| *id == parent)
                    .map(|(_, wire)| wire)
                    .ok_or(ChannelWriteError::InvalidParent {
                        category_required: false,
                    })?;
                if wire["type"] != 4 {
                    return Err(ChannelWriteError::InvalidParent {
                        category_required: true,
                    });
                }
                Some(wire)
            }
            None => None,
        };
        if request.overwrites.is_some() && !permissions.contains(Permissions::MANAGE_ROLES) {
            return Err(GuildError::MissingPermissions.into());
        }
        let position = guild.new_channel_position(parent)?;
        let overwrites = if let Some(overwrites) = request.overwrites {
            let mut rows = Vec::with_capacity(overwrites.len());
            let mut indexes = HashMap::with_capacity(overwrites.len());
            for (index, mut overwrite) in overwrites.into_iter().enumerate() {
                guild.validate_overwrite_target(guild_id, &mut overwrite, Some(index))?;
                overwrite.allow &= EDITABLE_OVERWRITE_BITS;
                overwrite.deny &= EDITABLE_OVERWRITE_BITS;
                if overwrite.allow & !permissions.bits() != 0 {
                    return Err(GuildError::MissingPermissions.into());
                }
                let at = *indexes.entry(overwrite.id).or_insert(rows.len());
                if at == rows.len() {
                    rows.push(overwrite);
                } else {
                    rows[at] = overwrite;
                }
            }
            json!(
                rows.into_iter()
                    .map(ChannelOverwrite::wire)
                    .collect::<Vec<_>>()
            )
        } else {
            parent.map_or_else(|| json!([]), |wire| wire["permission_overwrites"].clone())
        };

        let wire = json!({
            "type": 0, "guild_id": guild_id.to_string(), "name": request.name,
            "position": position, "permission_overwrites": overwrites,
            "parent_id": request.parent_id.map(|id| id.to_string()), "topic": request.topic,
            "nsfw": false, "nsfw_override": null, "content_warning_level": 0,
            "content_warning_text": null, "last_message_id": null, "last_pin_timestamp": null,
            "rate_limit_per_user": request.rate_limit_per_user,
        });
        self.commit_channel(storage, guild_id, None, wire, Vec::new())
    }

    pub(crate) fn change_overwrite(
        &mut self,
        storage: Storage<'_>,
        actor: u64,
        channel: u64,
        target: u64,
        change: Option<ChannelOverwrite>,
    ) -> Result<ChannelChange, ChannelWriteError> {
        let &(guild_id, position) = self
            .channels
            .get(&channel)
            .ok_or(GuildError::UnknownChannel)?;
        let guild = self.member_guild(actor, guild_id)?;
        let permissions =
            guild.actor_permissions(actor, Scope::Channel(ChannelId::new(channel)))?;
        if !permissions.contains(Permissions::MANAGE_ROLES) {
            return Err(GuildError::MissingPermissions.into());
        }

        let mut wire = guild.channels[position].1.clone();
        if wire["type"] != 0 {
            return Err(GuildError::UnknownChannel.into());
        }
        let mut rows = array(&wire, "permission_overwrites")?
            .iter()
            .map(ChannelOverwrite::from_wire)
            .collect::<io::Result<Vec<_>>>()?;
        let existing = rows.iter().find(|row| row.id == target).copied();
        let (existing_allow, existing_deny) = existing.map_or((0, 0), |row| (row.allow, row.deny));
        let next = if let Some(mut next) = change {
            next.id = target;
            guild.validate_overwrite_target(guild_id, &mut next, None)?;
            let prior_for_type = existing.filter(|row| row.kind == next.kind);
            next.allow = (next.allow & EDITABLE_OVERWRITE_BITS)
                | prior_for_type.map_or(0, |row| row.allow & !EDITABLE_OVERWRITE_BITS);
            next.deny = (next.deny & EDITABLE_OVERWRITE_BITS)
                | prior_for_type.map_or(0, |row| row.deny & !EDITABLE_OVERWRITE_BITS);
            Some(next)
        } else {
            existing.and_then(|mut row| {
                row.allow &= !EDITABLE_OVERWRITE_BITS;
                row.deny &= !EDITABLE_OVERWRITE_BITS;
                (row.allow != 0 || row.deny != 0).then_some(row)
            })
        };
        let (next_allow, next_deny) = next.map_or((0, 0), |row| (row.allow, row.deny));
        let grants = (next_allow & !existing_allow) | (existing_deny & !next_deny);
        if !permissions.contains(Permissions::ADMINISTRATOR) && grants & !permissions.bits() != 0 {
            return Err(GuildError::MissingPermissions.into());
        }
        set_overwrite(&mut rows, target, next);
        wire["permission_overwrites"] = json!(
            rows.into_iter()
                .map(ChannelOverwrite::wire)
                .collect::<Vec<_>>()
        );
        let before = self.visible_members(channel);
        self.commit_channel(storage, guild_id, Some(channel), wire, before)
    }

    fn commit_channel(
        &mut self,
        storage: Storage<'_>,
        guild: u64,
        channel: Option<u64>,
        mut wire: Value,
        before: Vec<u64>,
    ) -> Result<ChannelChange, ChannelWriteError> {
        let existing_max =
            channel.map_or_else(|| self.channels.keys().copied().max().unwrap_or(0), |_| 0);
        let catalog = Arc::clone(&self.guilds[&guild]);
        let seed_digest = self.seed_digest;
        let source = self.source;
        // Prepare the replacement permission engine before committing. Both durable state
        // and the replacement become visible to this runtime under the catalog write lock.
        let (channel, replacement, wire) = match storage {
            Storage::Redb(database) => {
                let write = database.begin_write().map_err(io::Error::other)?;
                let channel = match channel {
                    Some(id) => id,
                    None => reserve_snowflake(&write, clock_ms()?, existing_max)?,
                };
                wire["id"] = json!(channel.to_string());
                let replacement =
                    catalog.with_channels(guild, BTreeMap::from([(channel, wire.clone())]))?;
                persist_redb_channel(write, &seed_digest, channel, &wire)?;
                (channel, replacement, wire)
            }
            Storage::Postgres(database) => {
                let revision = self.pg_revision;
                let (channel, replacement, wire, new_revision) = database.call(move |client| {
                    let mut write = client.transaction().map_err(io::Error::other)?;
                    lock_pg_seed(&mut write, source, &seed_digest, revision)?;
                    let channel = match channel {
                        Some(id) => id,
                        None => allocate_snowflake(&mut write, existing_max)?,
                    };
                    wire["id"] = json!(channel.to_string());
                    let replacement =
                        catalog.with_channels(guild, BTreeMap::from([(channel, wire.clone())]))?;
                    upsert_pg_channel(&mut write, guild, channel, &wire)?;
                    let new_revision = bump_pg_revision(&mut write)?;
                    write.commit().map_err(io::Error::other)?;
                    Ok::<_, io::Error>((channel, replacement, wire, new_revision))
                })?;
                self.pg_revision = new_revision;
                (channel, replacement, wire)
            }
        };
        self.replace_guild(guild, replacement);
        Ok(ChannelChange {
            before,
            after: self.visible_members(channel),
            wire,
            channel_id: channel,
            guild_id: guild,
        })
    }

    fn replace_guild(&mut self, guild_id: u64, guild: Guild) {
        for (position, (channel, _)) in guild.channels.iter().enumerate() {
            self.channels.insert(*channel, (guild_id, position));
        }
        self.guilds.insert(guild_id, Arc::new(guild));
    }

    pub(crate) fn guilds(&self, user: u64) -> Vec<Value> {
        self.guilds
            .values()
            .filter(|guild| guild.members.contains_key(&user))
            .map(|guild| guild.listing(user))
            .collect()
    }

    pub(crate) fn guild(&self, user: u64, guild: u64) -> Result<Value, GuildError> {
        let guild = self.member_guild(user, guild)?;
        let mut wire = guild.wire.clone();
        guild.filter_channels(user, &mut wire);
        Ok(wire)
    }

    pub(crate) fn channels(&self, user: u64, guild: u64) -> Result<Vec<Value>, GuildError> {
        Ok(self.member_guild(user, guild)?.viewable_channels(user))
    }

    pub(crate) fn channel(&self, user: u64, channel: u64) -> Result<ChannelAccess<'_>, GuildError> {
        let &(guild_id, position) = self
            .channels
            .get(&channel)
            .ok_or(GuildError::UnknownChannel)?;
        let guild = self.member_guild(user, guild_id)?;
        let view = guild
            .permissions
            .view()
            .map_err(|_| GuildError::MissingPermissions)?;
        let permissions = view
            .permissions(UserId::new(user), Scope::Channel(ChannelId::new(channel)))
            .map_err(|_| GuildError::MissingPermissions)?;
        if permissions.bits() & VIEW_CHANNEL != VIEW_CHANNEL {
            return Err(GuildError::UnknownChannel);
        }
        Ok(ChannelAccess {
            guild_id,
            permissions: permissions.bits(),
            wire: &guild.channels[position].1,
            history_cutoff_ms: guild.history_cutoff_ms,
        })
    }

    pub(crate) fn channel_guild_id(&self, channel: u64) -> Option<u64> {
        self.channels.get(&channel).map(|&(guild, _)| guild)
    }

    pub(crate) fn member(&self, user: u64, guild: u64, target: u64) -> Result<&Value, GuildError> {
        self.member_guild(user, guild)?
            .members
            .get(&target)
            .ok_or(GuildError::UnknownGuildMember)
    }

    pub(crate) fn roles(&self, user: u64, guild: u64) -> Result<Vec<Value>, GuildError> {
        Ok(self.member_guild(user, guild)?.roles.clone())
    }

    pub(crate) fn member_ids(&self, user: u64, guild: u64) -> Result<Vec<u64>, GuildError> {
        Ok(self
            .member_guild(user, guild)?
            .members
            .keys()
            .copied()
            .collect())
    }

    pub(crate) fn can_list_all_members(&self, user: u64, guild: u64) -> bool {
        const KICK_MEMBERS: u64 = 1 << 1;
        const BAN_MEMBERS: u64 = 1 << 2;
        let required = Permissions::from_bits_retain(
            Permissions::MANAGE_ROLES.bits() | KICK_MEMBERS | BAN_MEMBERS,
        );
        self.member_guild(user, guild).is_ok_and(|guild| {
            guild.permissions.view().is_ok_and(|view| {
                view.check(UserId::new(user), Scope::Guild, required)
                    .is_ok_and(|allowed| allowed)
            })
        })
    }

    pub(crate) fn member_chunk_projection(
        &self,
        user: u64,
        guild: u64,
        target: u64,
    ) -> Result<Value, GuildError> {
        let mut member = self.member(user, guild, target)?.clone();
        member["user"] = partial_user(&member["user"]);
        Ok(member)
    }

    pub(crate) fn member_event(&self, guild: u64, author: u64) -> Option<Value> {
        let mut member = self.guilds.get(&guild)?.members.get(&author)?.clone();
        member.as_object_mut()?.remove("user");
        Some(member)
    }

    pub(crate) fn visible_members(&self, channel: u64) -> Vec<u64> {
        let Some(&(guild, _)) = self.channels.get(&channel) else {
            return Vec::new();
        };
        let guild = &self.guilds[&guild];
        let Ok(view) = guild.permissions.view() else {
            return Vec::new();
        };
        view.viewers(ChannelId::new(channel), &mut Meter::new())
            .into_iter()
            .map(UserId::get)
            .collect()
    }

    pub(crate) fn ready_projection(&self, user: u64) -> (Vec<Value>, Vec<Value>) {
        let mut guilds = Vec::new();
        let mut users = BTreeMap::new();
        for guild in self
            .guilds
            .values()
            .filter(|guild| guild.members.contains_key(&user))
        {
            let wire = guild.ready(user);
            if let Some(members) = wire["members"].as_array() {
                for member in members {
                    if let Ok(member_id) = snowflake(&member["user"]["id"], "READY member id")
                        && let Some(member) = guild.members.get(&member_id)
                    {
                        users
                            .entry(member_id)
                            .or_insert_with(|| partial_user(&member["user"]));
                    }
                }
            }
            guilds.push(wire);
        }
        (guilds, users.into_values().collect())
    }

    pub(crate) fn sync_projection(&self, user: u64, guild: u64) -> Result<Value, GuildError> {
        let guild = self.member_guild(user, guild)?;
        Ok(guild.sync(user))
    }

    fn member_guild(&self, user: u64, guild: u64) -> Result<&Guild, GuildError> {
        let guild = self.guilds.get(&guild).ok_or(GuildError::UnknownGuild)?;
        if !guild.members.contains_key(&user) {
            return Err(GuildError::MissingPermissions);
        }
        Ok(guild)
    }
}

impl Guild {
    fn from_json(id: u64, entry: &Value) -> io::Result<Self> {
        let wire = entry["guild"].clone();
        if wire["nsfw"] == true
            || wire["nsfw_level"].as_u64().is_some_and(|level| level != 0)
            || wire["content_warning_level"]
                .as_u64()
                .is_some_and(|level| level != 0)
            || wire["mfa_level"].as_u64().is_some_and(|level| level != 0)
            || wire["disabled_operations"]
                .as_u64()
                .is_some_and(|flags| flags != 0)
        {
            return Err(invalid_data(
                "the local fixture requires an ordinary unrestricted guild",
            ));
        }

        let history_cutoff_ms = match wire.get("message_history_cutoff") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(|date| DateTime::parse_from_rfc3339(date).ok())
                    .ok_or_else(|| invalid_data("invalid guild history cutoff"))?
                    .timestamp_millis(),
            ),
        };
        let guild_id = GuildId::new(id);
        let owner = snowflake(&wire["owner_id"], "guild owner id")?;
        let mut snapshot = Snapshot::new(guild_id, Some(UserId::new(owner)));
        snapshot.cutoff = history_cutoff_ms.map_or(Cutoff::Missing, Cutoff::AtMillis);
        let roles = array(entry, "roles")?.clone();
        let mut role_ids = BTreeSet::new();
        for role in &roles {
            let id = snowflake(&role["id"], "role id")?;
            if !role_ids.insert(id) {
                return Err(invalid_data("duplicate role in the guild fixture"));
            }
            snapshot.roles.push(RoleSpec {
                id: RoleId::new(id),
                permissions: permission_bits(&role["permissions"])?,
                position: role["position"]
                    .as_i64()
                    .map_or(RankPos::Undefined, RankPos::Int),
                hoist: if role["hoist"] == true {
                    Hoist::Hoisted(role["hoist_position"].as_i64())
                } else {
                    Hoist::NotHoisted
                },
            });
        }
        if !role_ids.contains(&id) {
            return Err(invalid_data(
                "the guild fixture requires its @everyone role",
            ));
        }

        let mut members = BTreeMap::new();
        for member in array(entry, "members")? {
            let id = snowflake(&member["user"]["id"], "member user id")?;
            if member
                .get("communication_disabled_until")
                .is_some_and(|value| !value.is_null())
            {
                return Err(invalid_data(
                    "the guild fixture does not import timed-out members",
                ));
            }
            if ["token", "password_hash", "password", "email"]
                .iter()
                .any(|key| member["user"].get(key).is_some())
            {
                return Err(invalid_data(
                    "guild member user must be a public projection",
                ));
            }
            let mut assigned = BTreeSet::new();
            for role in array(member, "roles")? {
                let role = snowflake(role, "member role id")?;
                if !role_ids.contains(&role) || !assigned.insert(RoleId::new(role)) {
                    return Err(invalid_data("member has an unknown or duplicate role"));
                }
            }
            snapshot.members.push((
                UserId::new(id),
                RoleList::Roles(assigned.into_iter().collect()),
            ));
            if members.insert(id, member.clone()).is_some() {
                return Err(invalid_data("duplicate member in the guild fixture"));
            }
        }
        if !members.contains_key(&owner) {
            return Err(invalid_data(
                "the guild owner must be present among the members",
            ));
        }

        let mut channels = Vec::new();
        let mut categories = BTreeSet::new();
        let mut channel_ids = BTreeSet::new();
        for channel in array(entry, "channels")? {
            let channel_id = snowflake(&channel["id"], "channel id")?;
            if snowflake(&channel["guild_id"], "channel guild id")? != id
                || !channel_ids.insert(channel_id)
            {
                return Err(invalid_data(
                    "channel does not belong to the guild or is duplicated",
                ));
            }
            let kind = match channel["type"].as_u64() {
                Some(0) => ChannelKind::Text,
                Some(2) => ChannelKind::Voice,
                Some(4) => {
                    categories.insert(channel_id);
                    ChannelKind::Category
                }
                _ => {
                    return Err(invalid_data(
                        "the local fixture supports text, category, and voice channel discovery",
                    ));
                }
            };
            if channel["nsfw"] == true
                || channel["nsfw_override"] == true
                || channel["content_warning_level"]
                    .as_u64()
                    .is_some_and(|level| level != 0)
            {
                return Err(invalid_data(
                    "the guild fixture does not import age-restricted channels",
                ));
            }
            let parent = match channel.get("parent_id") {
                None | Some(Value::Null) => None,
                Some(value) => Some(ChannelId::new(snowflake(value, "parent category id")?)),
            };
            let mut overwrites = Vec::new();
            let mut targets = BTreeSet::new();
            for overwrite in array(channel, "permission_overwrites")? {
                let id = snowflake(&overwrite["id"], "permission overwrite target")?;
                let kind = overwrite["type"].as_u64();
                let target = match kind {
                    Some(0) if role_ids.contains(&id) => OverwriteTarget::Role(RoleId::new(id)),
                    Some(1) if members.contains_key(&id) => {
                        OverwriteTarget::Member(UserId::new(id))
                    }
                    _ => {
                        return Err(invalid_data(
                            "permission overwrite references an unknown target",
                        ));
                    }
                };
                if !targets.insert((kind, id)) {
                    return Err(invalid_data("duplicate channel permission overwrite"));
                }
                overwrites.push(OverwriteSpec {
                    target,
                    allow: permission_bits(&overwrite["allow"])?,
                    deny: permission_bits(&overwrite["deny"])?,
                });
            }
            snapshot.channels.push(ChannelSpec {
                id: ChannelId::new(channel_id),
                parent,
                kind,
                overwrites,
                nsfw: if channel["nsfw_override"] == false {
                    Nsfw::Safe
                } else {
                    Nsfw::Inherit
                },
                named: channel["name"]
                    .as_str()
                    .is_some_and(|name| !name.is_empty()),
            });
            channels.push((channel_id, channel.clone()));
        }
        if snapshot.channels.iter().any(|channel| {
            channel.parent.is_some_and(|parent| {
                channel.kind == ChannelKind::Category || !categories.contains(&parent.get())
            })
        }) {
            return Err(invalid_data("a channel has an invalid parent category"));
        }

        let listings = projections(entry.get("listings"), id, &members)?;
        let ready = projections(entry.get("ready"), id, &members)?;
        for projection in ready.values() {
            let mut ready_members = BTreeSet::new();
            for member in array(projection, "members")? {
                let id = snowflake(&member["user"]["id"], "READY member id")?;
                if !members.contains_key(&id) || !ready_members.insert(id) {
                    return Err(invalid_data(
                        "READY references an unknown or duplicate member",
                    ));
                }
            }
            let mut ready_channels = BTreeSet::new();
            for channel in array(projection, "channels")? {
                let id = snowflake(&channel["id"], "READY channel id")?;
                if !channel_ids.contains(&id) || !ready_channels.insert(id) {
                    return Err(invalid_data(
                        "READY references an unknown or duplicate channel",
                    ));
                }
            }
        }
        let permissions = PermsShared::new(guild_id, Config::default());
        permissions
            .load(&snapshot)
            .map_err(|error| invalid_data(format!("invalid guild permissions: {error:?}")))?;
        Ok(Self {
            wire,
            roles,
            channels,
            members,
            listings,
            ready,
            permissions,
            history_cutoff_ms,
            changed_channels: BTreeSet::new(),
        })
    }

    fn with_channels(&self, guild_id: u64, mut updates: BTreeMap<u64, Value>) -> io::Result<Self> {
        let mut changed_channels = self.changed_channels.clone();
        changed_channels.extend(updates.keys().copied());
        let mut channels: Vec<_> = self
            .channels
            .iter()
            .map(|(id, wire)| updates.remove(id).unwrap_or_else(|| wire.clone()))
            .collect();
        channels.extend(updates.into_values());
        let seed = json!({
            "guild": self.wire,
            "roles": self.roles,
            "members": self.members.values().collect::<Vec<_>>(),
            "channels": channels,
            "listings": self.listings,
            "ready": self.ready,
        });
        let mut replacement = Self::from_json(guild_id, &seed)?;
        replacement.changed_channels = changed_channels;
        Ok(replacement)
    }

    fn actor_permissions(&self, actor: u64, scope: Scope) -> Result<Permissions, GuildError> {
        self.permissions
            .view()
            .and_then(|view| view.permissions(UserId::new(actor), scope))
            .map_err(|_| GuildError::MissingPermissions)
    }

    fn validate_overwrite_target(
        &self,
        guild: u64,
        overwrite: &mut ChannelOverwrite,
        index: Option<usize>,
    ) -> Result<(), ChannelWriteError> {
        if overwrite.id == guild {
            overwrite.kind = 0;
        }
        let target_is_role = self
            .roles
            .iter()
            .any(|role| role["id"].as_str().and_then(parse_snowflake) == Some(overwrite.id));
        let valid = match overwrite.kind {
            0 => target_is_role,
            1 => !target_is_role && self.members.contains_key(&overwrite.id),
            _ => false,
        };
        if !valid {
            return Err(ChannelWriteError::InvalidRole {
                id: overwrite.id,
                index,
            });
        }
        Ok(())
    }

    fn new_channel_position(&self, parent: Option<&Value>) -> Result<i64, ChannelWriteError> {
        if self.channels.len() >= MAX_GUILD_CHANNELS {
            return Err(ChannelWriteError::MaxChannels {
                within_category: false,
            });
        }
        let position = |wire: &Value| wire["position"].as_i64().unwrap_or_default();
        let Some(parent) = parent else {
            return self
                .channels
                .iter()
                .map(|(_, wire)| position(wire))
                .max()
                .unwrap_or(0)
                .max(0)
                .checked_add(1)
                .ok_or(ChannelWriteError::Internal);
        };
        let mut children = 0;
        let mut text_position = None::<i64>;
        for (_, wire) in &self.channels {
            if wire["parent_id"] == parent["id"] {
                children += 1;
                if wire["type"] == 0 {
                    let previous = text_position.unwrap_or(0);
                    text_position = Some(previous.max(position(wire)));
                }
            }
        }
        if children >= MAX_CHANNELS_PER_CATEGORY {
            return Err(ChannelWriteError::MaxChannels {
                within_category: true,
            });
        }
        text_position
            .unwrap_or_else(|| position(parent))
            .checked_add(1)
            .ok_or(ChannelWriteError::Internal)
    }

    fn viewable_ids(&self, user: u64) -> BTreeSet<u64> {
        let Ok(view) = self.permissions.view() else {
            return BTreeSet::new();
        };
        view.viewable(UserId::new(user), &mut Meter::new())
            .into_iter()
            .map(ChannelId::get)
            .collect()
    }

    fn viewable_channels(&self, user: u64) -> Vec<Value> {
        let viewable = self.viewable_ids(user);
        self.channels
            .iter()
            .filter(|(id, _)| viewable.contains(id))
            .map(|(_, wire)| wire.clone())
            .collect()
    }

    fn filter_channels(&self, user: u64, wire: &mut Value) {
        if let Some(channels) = wire.get_mut("channels").and_then(Value::as_array_mut) {
            let viewable = self.viewable_ids(user);
            channels.retain(|row| {
                snowflake(&row["id"], "channel id")
                    .is_ok_and(|id| viewable.contains(&id) && !self.changed_channels.contains(&id))
            });
            channels.extend(
                self.channels
                    .iter()
                    .filter(|(id, _)| viewable.contains(id) && self.changed_channels.contains(id))
                    .map(|(_, row)| row.clone()),
            );
        }
    }

    fn listing(&self, user: u64) -> Value {
        let mut listing = self
            .listings
            .get(&user)
            .cloned()
            .unwrap_or_else(|| Value::Object(plain_guild_properties(&self.wire)));
        if let Ok(view) = self.permissions.view()
            && let Ok(permissions) = view.permissions(UserId::new(user), Scope::Guild)
        {
            listing["permissions"] = json!(permissions.bits().to_string());
        }
        listing
    }

    fn ready(&self, user: u64) -> Value {
        if let Some(captured) = self.ready.get(&user) {
            let mut wire = captured.clone();
            self.filter_channels(user, &mut wire);
            // The persisted channel collection is the order used by a fresh upstream guild actor.
            // An export taken after CHANNEL_CREATE can hold that actor's prepended live channel.
            let channels = wire["channels"]
                .as_array_mut()
                .expect("validated READY channels");
            let mut by_id: HashMap<_, _> = channels
                .drain(..)
                .map(|row| {
                    let id =
                        snowflake(&row["id"], "READY channel id").expect("validated channel id");
                    (id, row)
                })
                .collect();
            channels.extend(self.channels.iter().filter_map(|(id, _)| by_id.remove(id)));
            for member in wire["members"]
                .as_array_mut()
                .expect("validated READY members")
            {
                member["user"] = json!({"id": member["user"]["id"]});
            }
            return wire;
        }
        let members: Vec<_> = self
            .members
            .values()
            .cloned()
            .map(|mut row| {
                row["user"] = json!({"id": row["user"]["id"]});
                row
            })
            .collect();
        json!({
            "id": self.wire["id"],
            "properties": plain_guild_properties(&self.wire),
            "channels": self.viewable_channels(user),
            "roles": self.roles,
            "members": members,
            "emojis": self.wire.get("emojis").cloned().unwrap_or_else(|| json!([])),
            "stickers": self.wire.get("stickers").cloned().unwrap_or_else(|| json!([])),
            "member_count": self.members.len(),
            "online_count": 0,
            "presences": [],
            "voice_states": [],
            "threads": [],
            "joined_at": self.members[&user]["joined_at"],
        })
    }

    fn sync(&self, user: u64) -> Value {
        let mut wire = self.ready(user);
        if let Some(members) = wire["members"].as_array_mut() {
            for member in members {
                if let Ok(id) = snowflake(&member["user"]["id"], "sync member id")
                    && let Some(canonical) = self.members.get(&id)
                {
                    member["user"] = partial_user(&canonical["user"]);
                }
            }
        }
        wire
    }
}

fn set_overwrite(rows: &mut Vec<ChannelOverwrite>, target: u64, next: Option<ChannelOverwrite>) {
    let previous = rows.iter().position(|row| row.id == target);
    match (previous, next) {
        (Some(index), Some(row)) => rows[index] = row,
        (None, Some(row)) => rows.push(row),
        (Some(index), None) => {
            rows.remove(index);
        }
        (None, None) => {}
    }
}

fn array<'a>(object: &'a Value, key: &str) -> io::Result<&'a Vec<Value>> {
    object[key]
        .as_array()
        .ok_or_else(|| invalid_data(format!("guild fixture needs a {key} array")))
}

fn parse_snowflake(value: &str) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|id| *id != 0 && i64::try_from(*id).is_ok() && id.to_string() == value)
}

fn snowflake(value: &Value, field: &str) -> io::Result<u64> {
    value.as_str().and_then(parse_snowflake).ok_or_else(|| {
        invalid_data(format!(
            "{field} must be a positive decimal snowflake string"
        ))
    })
}

fn permission_bits(value: &Value) -> io::Result<Permissions> {
    value
        .as_str()
        .and_then(|bits| {
            bits.parse::<u64>()
                .ok()
                .filter(|number| number.to_string() == bits)
        })
        .map(Permissions::from_bits_retain)
        .ok_or_else(|| invalid_data("permission bits must be a decimal string"))
}

fn projections(
    value: Option<&Value>,
    guild: u64,
    members: &BTreeMap<u64, Value>,
) -> io::Result<BTreeMap<u64, Value>> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let values = value
        .as_object()
        .ok_or_else(|| invalid_data("guild projections must be keyed by member id"))?;
    let mut projections = BTreeMap::new();
    for (key, projection) in values {
        let member = parse_snowflake(key)
            .filter(|id| members.contains_key(id))
            .ok_or_else(|| invalid_data("guild projection references an unknown member"))?;
        if snowflake(&projection["id"], "projected guild id")? != guild {
            return Err(invalid_data("projection belongs to another guild"));
        }
        projections.insert(member, projection.clone());
    }
    Ok(projections)
}

fn plain_guild_properties(wire: &Value) -> Map<String, Value> {
    let mut properties = wire.as_object().expect("validated guild wire").clone();
    for key in [
        "channels",
        "roles",
        "emojis",
        "stickers",
        "member_count",
        "online_count",
    ] {
        properties.remove(key);
    }
    properties
}

fn partial_user(user: &Value) -> Value {
    let mut partial: Map<_, _> = [
        "id",
        "username",
        "discriminator",
        "global_name",
        "avatar",
        "avatar_color",
        "bot",
        "system",
        "flags",
        "mention_flags",
    ]
    .into_iter()
    .filter_map(|key| user.get(key).cloned().map(|value| (key.to_owned(), value)))
    .collect();
    if user["profile_restricted"] == true {
        partial.insert("global_name".to_owned(), Value::Null);
        partial.insert("avatar".to_owned(), Value::Null);
    }
    Value::Object(partial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guild_messages::MessageStore;
    use std::{env, fs, path::PathBuf};

    struct TempDatabase(PathBuf);

    impl TempDatabase {
        fn new() -> Self {
            let mut random = [0; 8];
            getrandom::fill(&mut random).unwrap();
            Self(env::temp_dir().join(format!(
                "fluxer-channel-state-{}.redb",
                u64::from_ne_bytes(random)
            )))
        }

        fn open(&self) -> Database {
            Database::create(&self.0).unwrap()
        }
    }

    impl Drop for TempDatabase {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn fixture() -> Value {
        let public_bits = VIEW_CHANNEL | SEND_MESSAGES | READ_MESSAGE_HISTORY;
        json!({
            "guilds": [{
                "guild": {"id": "10", "owner_id": "1", "name": "Disposable guild"},
                "roles": [
                    {"id": "10", "permissions": public_bits.to_string()},
                    {"id": "11", "permissions": MANAGE_MESSAGES.to_string()},
                    {"id": "12", "permissions": "0"}
                ],
                "channels": [
                    {"id": "100", "guild_id": "10", "type": 0, "name": "General", "permission_overwrites": []},
                    {"id": "101", "guild_id": "10", "type": 0, "name": "Restricted", "permission_overwrites": [
                        {"id": "10", "type": 0, "allow": "0", "deny": VIEW_CHANNEL.to_string()},
                        {"id": "11", "type": 0, "allow": VIEW_CHANNEL.to_string(), "deny": SEND_MESSAGES.to_string()},
                        {"id": "12", "type": 0, "allow": SEND_MESSAGES.to_string(), "deny": "0"},
                        {"id": "2", "type": 1, "allow": "0", "deny": (READ_MESSAGE_HISTORY | MANAGE_MESSAGES).to_string()}
                    ]}
                ],
                "members": [
                    {"user": {"id": "1", "username": "owner"}, "roles": []},
                    {"user": {"id": "2", "username": "permitted"}, "roles": ["11", "12"]},
                    {"user": {"id": "3", "username": "member"}, "roles": []}
                ]
            }]
        })
    }

    fn private_channel_request() -> TextChannelRequest {
        TextChannelRequest {
            name: "private-verification".into(),
            topic: None,
            parent_id: None,
            overwrites: Some(vec![ChannelOverwrite {
                id: 10,
                kind: 0,
                allow: 0,
                deny: VIEW_CHANNEL,
            }]),
            rate_limit_per_user: 0,
        }
    }

    #[test]
    fn permission_overwrites_govern_reads_and_gateway_audience() {
        let guilds = LocalGuilds::from_json(&fixture()).unwrap();
        let owner = guilds.channel(1, 101).unwrap();
        assert!(owner.can(VIEW_CHANNEL | SEND_MESSAGES | READ_MESSAGE_HISTORY | MANAGE_MESSAGES));
        let permitted = guilds.channel(2, 101).unwrap();
        assert!(permitted.can(VIEW_CHANNEL | SEND_MESSAGES));
        assert!(!permitted.can(READ_MESSAGE_HISTORY));
        assert!(!permitted.can(MANAGE_MESSAGES));
        assert!(matches!(
            guilds.channel(3, 101),
            Err(GuildError::UnknownChannel)
        ));
        assert!(matches!(
            guilds.channel(4, 100),
            Err(GuildError::MissingPermissions)
        ));
        assert!(matches!(
            guilds.guild(4, 10),
            Err(GuildError::MissingPermissions)
        ));
        assert_eq!(
            guilds
                .visible_members(101)
                .into_iter()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([1, 2])
        );
        assert_eq!(guilds.channels(3, 10).unwrap().len(), 1);
        assert!(guilds.ready_projection(4).0.is_empty());
        let (ready, users) = guilds.ready_projection(3);
        assert_eq!(ready[0]["channels"].as_array().unwrap().len(), 1);
        assert_eq!(ready[0]["members"][0]["user"], json!({"id": "1"}));
        assert_eq!(users[0], json!({"id": "1", "username": "owner"}));
        assert!(guilds.member_event(10, 2).unwrap().get("user").is_none());
    }

    #[test]
    fn rejects_an_overwrite_for_an_unknown_member_even_if_no_user_views_it() {
        let mut seed = fixture();
        seed["guilds"][0]["channels"][1]["permission_overwrites"][3]["id"] = json!("4");
        assert!(LocalGuilds::from_json(&seed).is_err());
    }

    #[test]
    fn ready_and_sync_use_persisted_channel_order_with_their_own_member_wire_shape() {
        let mut seed = fixture();
        let channels = &seed["guilds"][0]["channels"];
        seed["guilds"][0]["ready"] = json!({
            "2": {
                "id": "10",
                "channels": [channels[1], channels[0]],
                "members": [{"user": {"id": "3"}, "roles": [] }],
            }
        });
        let guilds = LocalGuilds::from_json(&seed).unwrap();
        let (ready, _) = guilds.ready_projection(2);
        assert_eq!(ready[0]["channels"][0]["id"], "100");
        assert_eq!(ready[0]["channels"][1]["id"], "101");
        assert_eq!(ready[0]["members"][0]["user"], json!({"id": "3"}));
        let sync = guilds.sync_projection(2, 10).unwrap();
        assert_eq!(sync["channels"], ready[0]["channels"]);
        assert_eq!(
            sync["members"][0]["user"],
            json!({"id": "3", "username": "member"})
        );
    }

    #[test]
    fn private_channel_and_role_transitions_survive_reopen() {
        let root = TempDatabase::new();
        let mut seed = fixture();
        let general = seed["guilds"][0]["channels"][0].clone();
        seed["guilds"][0]["guild"]["channels"] = json!([general]);
        seed["guilds"][0]["ready"] = json!({
            "2": {"id": "10", "channels": [general], "members": []},
            "3": {"id": "10", "channels": [general], "members": []},
        });
        let private = {
            let db = root.open();
            MessageStore::new(&db).initialize(&[]).unwrap();
            let mut guilds = LocalGuilds::load(&seed, Storage::Redb(&db)).unwrap();
            assert!(matches!(
                guilds.create_text_channel(Storage::Redb(&db), 3, 10, private_channel_request()),
                Err(ChannelWriteError::Guild(GuildError::MissingPermissions))
            ));
            let creation = guilds
                .create_text_channel(Storage::Redb(&db), 1, 10, private_channel_request())
                .unwrap();
            assert!(creation.before.is_empty());
            assert_eq!(creation.after, [1]);
            assert_eq!(creation.guild_id, 10);
            assert_eq!(creation.wire["name"], "private-verification");
            let private = creation.channel_id;
            let overwrite = ChannelOverwrite {
                id: 11,
                kind: 0,
                allow: VIEW_CHANNEL,
                deny: 0,
            };
            assert!(matches!(
                guilds.change_overwrite(Storage::Redb(&db), 3, private, 11, Some(overwrite)),
                Err(ChannelWriteError::Guild(GuildError::MissingPermissions))
            ));
            let grant = guilds
                .change_overwrite(Storage::Redb(&db), 1, private, 11, Some(overwrite))
                .unwrap();
            assert_eq!(grant.before, [1]);
            assert_eq!(
                grant.after.into_iter().collect::<BTreeSet<_>>(),
                BTreeSet::from([1, 2])
            );
            assert!(matches!(
                guilds.channel(3, private),
                Err(GuildError::UnknownChannel)
            ));
            assert!(
                guilds
                    .channel(2, private)
                    .unwrap()
                    .can(READ_MESSAGE_HISTORY | SEND_MESSAGES)
            );
            assert_eq!(
                guilds.ready_projection(2).0[0]["channels"][1]["id"],
                private.to_string()
            );
            assert_eq!(
                guilds.ready_projection(3).0[0]["channels"],
                json!([general])
            );
            assert_eq!(
                guilds.guild(2, 10).unwrap()["channels"][1]["id"],
                private.to_string()
            );
            let latest_message = MessageStore::new(&db)
                .create(
                    10,
                    private,
                    &json!({"id":"1","username":"owner","discriminator":"0001"}),
                    &json!({"content":"durable ID ordering"}),
                )
                .unwrap()
                .response;
            assert!(snowflake(&latest_message["id"], "message").unwrap() > private);
            let hide = ChannelOverwrite {
                id: 2,
                kind: 1,
                allow: 0,
                deny: VIEW_CHANNEL,
            };
            let revoke = guilds
                .change_overwrite(Storage::Redb(&db), 1, private, 2, Some(hide))
                .unwrap();
            assert_eq!(revoke.after, [1]);
            assert!(matches!(
                guilds.channel(2, private),
                Err(GuildError::UnknownChannel)
            ));
            private
        };
        {
            let db = root.open();
            let mut reopened = LocalGuilds::load(&seed, Storage::Redb(&db)).unwrap();
            assert!(matches!(
                reopened.channel(2, private),
                Err(GuildError::UnknownChannel)
            ));
            let restored = reopened
                .change_overwrite(Storage::Redb(&db), 1, private, 2, None)
                .unwrap();
            assert_eq!(
                restored.after.into_iter().collect::<BTreeSet<_>>(),
                BTreeSet::from([1, 2])
            );
            assert!(reopened.channel(2, private).is_ok());
            let mut different = seed.clone();
            different["guilds"][0]["members"][1]["roles"] = json!([]);
            assert!(LocalGuilds::load(&different, Storage::Redb(&db)).is_err());
        }
    }

    #[test]
    fn delegated_editor_cannot_remove_a_deny_for_an_unheld_permission() {
        let root = TempDatabase::new();
        let db = root.open();
        let mut seed = fixture();
        seed["guilds"][0]["roles"][1]["permissions"] =
            json!(Permissions::MANAGE_ROLES.bits().to_string());
        let protected = VIEW_CHANNEL_MEMBERS;
        seed["guilds"][0]["channels"][0]["permission_overwrites"] = json!([
            {"id":"12", "type":0, "allow":"0", "deny":(MANAGE_MESSAGES | protected).to_string()}
        ]);
        let mut guilds = LocalGuilds::load(&seed, Storage::Redb(&db)).unwrap();
        let ordinary = ChannelOverwrite {
            id: 12,
            kind: 0,
            allow: VIEW_CHANNEL,
            deny: MANAGE_MESSAGES,
        };
        assert!(
            guilds
                .change_overwrite(Storage::Redb(&db), 2, 100, 12, Some(ordinary))
                .is_ok()
        );
        assert!(matches!(
            guilds.change_overwrite(Storage::Redb(&db), 2, 100, 12, None),
            Err(ChannelWriteError::Guild(GuildError::MissingPermissions))
        ));
        let change = guilds
            .change_overwrite(Storage::Redb(&db), 1, 100, 12, None)
            .unwrap();
        assert_eq!(
            change.wire["permission_overwrites"],
            json!([
                {"id":"12", "type":0, "allow":"0", "deny":protected.to_string()}
            ])
        );
    }

    #[test]
    #[ignore = "requires a freshly migrated disposable PostgreSQL test database"]
    fn postgres_guild_catalog_reopens_and_rejects_a_stale_revision() {
        use crate::pg_storage::{PgConfig, PgStorage};

        let config_path = PathBuf::from(env::var_os("FLUXER_POSTGRES_TEST_CONFIG_FILE").unwrap());
        let ca_path = env::var_os("FLUXER_POSTGRES_TEST_CA_FILE").map(PathBuf::from);
        let open = || {
            // The previous worker closes the client when its final sender drops.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                let config =
                    PgConfig::read(&config_path, ca_path.as_deref(), ca_path.is_none()).unwrap();
                match PgStorage::open(config) {
                    Err(error)
                        if error.kind() == io::ErrorKind::AlreadyExists
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    result => break result.unwrap(),
                }
            }
        };
        let fixture = fixture();
        let mut unrelated = fixture.clone();
        unrelated["guilds"][0]["members"][1]["roles"] = json!([]);
        let member_overwrite = |deny| ChannelOverwrite {
            id: 2,
            kind: 1,
            allow: if deny { 0 } else { VIEW_CHANNEL },
            deny: if deny { VIEW_CHANNEL } else { 0 },
        };

        let private = {
            let database = open();
            let storage = Storage::Postgres(&database);
            let mut active = LocalGuilds::load(&fixture, storage).unwrap();
            assert_eq!(
                active.pg_revision, 0,
                "Use a database dedicated to this test"
            );
            assert!(LocalGuilds::load(&unrelated, storage).is_err());
            let mut stale = LocalGuilds::load(&fixture, storage).unwrap();
            assert!(matches!(
                active.create_text_channel(storage, 3, 10, private_channel_request()),
                Err(ChannelWriteError::Guild(GuildError::MissingPermissions))
            ));
            let created = active
                .create_text_channel(storage, 1, 10, private_channel_request())
                .unwrap();
            assert_eq!(created.after, [1]);
            let private = created.channel_id;
            assert!(matches!(
                active.change_overwrite(storage, 3, private, 2, Some(member_overwrite(false))),
                Err(ChannelWriteError::Guild(GuildError::MissingPermissions))
            ));
            assert!(matches!(
                stale.change_overwrite(storage, 1, 100, 2, Some(member_overwrite(true))),
                Err(ChannelWriteError::Internal)
            ));
            let granted = active
                .change_overwrite(storage, 1, private, 2, Some(member_overwrite(false)))
                .unwrap();
            assert!(granted.after.contains(&2));
            assert!(active.channel(2, private).is_ok());
            assert!(matches!(
                active.channel(3, private),
                Err(GuildError::UnknownChannel)
            ));
            private
        };

        let database = open();
        let storage = Storage::Postgres(&database);
        let mut reopened = LocalGuilds::load(&fixture, storage).unwrap();
        assert_eq!(reopened.pg_revision, 2);
        assert!(reopened.channel(2, private).is_ok());
        assert!(reopened.channel(2, 100).is_ok());
        let removed = reopened
            .change_overwrite(storage, 1, private, 2, None)
            .unwrap();
        assert_eq!(removed.after, [1]);
        assert_eq!(reopened.pg_revision, 3);
        assert!(matches!(
            reopened.channel(2, private),
            Err(GuildError::UnknownChannel)
        ));
    }
}
