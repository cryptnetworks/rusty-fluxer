// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    CatalogSource, Guild, GuildError, LocalGuilds, bump_pg_revision, lock_pg_seed, open_pg_seed, partial_user,
    snowflake, upsert_pg_channel,
};
use crate::{
    guild_messages::clock_ms,
    invalid_data,
    local_auth::Account,
    pg_storage::{Storage, allocate_snowflake},
};
use chrono::{DateTime, SecondsFormat, Utc};
use perm_core::{Permissions, Scope};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::Arc,
};

pub(crate) const PRODUCTION_GUILD_LIMIT: usize = 100;
// ChannelConstants.DEFAULT_PERMISSIONS | ThreadPermissionUtils.DEFAULT_THREAD_PERMISSIONS.
const EVERYONE_PERMISSIONS: &str = "18014918304714305";
// GuildOperationsService.BASE_GUILD_FEATURES, then VISITS_ENABLED.
// Admin Overview renders the stored sequence without sorting it.
const DEFAULT_FEATURES: [&str; 5] = [
    "ANIMATED_ICON",
    "ANIMATED_BANNER",
    "BANNER",
    "INVITE_SPLASH",
    "VISITS_ENABLED",
];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CatalogChangeError {
    Denied,
    Quota,
    Guild(GuildError),
    Unavailable,
}

impl From<io::Error> for CatalogChangeError {
    fn from(_: io::Error) -> Self {
        Self::Unavailable
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GuildOverviewUpdate {
    Name(String),
    SystemChannelFlags(i32),
}

pub(crate) struct CreatedGuild {
    pub(crate) guild: Value,
    pub(crate) event: Value,
}

#[derive(Default)]
struct StoredGuild {
    wire: Value,
    roles: Vec<Value>,
    members: Vec<Value>,
    channels: Vec<Value>,
}

impl StoredGuild {
    fn into_guild(self, id: u64) -> io::Result<Guild> {
        Guild::from_json(
            id,
            &json!({"guild": self.wire, "roles": self.roles, "members": self.members,
                    "channels": self.channels}),
        )
    }
}

impl LocalGuilds {
    pub(crate) fn load_production(
        storage: Storage<'_>,
        accounts: &HashMap<u64, Arc<Account>>,
    ) -> io::Result<Self> {
        let Storage::Postgres(database) = storage else {
            return Err(invalid_data("production guild catalogs require PostgreSQL"));
        };
        let accounts = accounts.clone();
        let source = CatalogSource::Production;
        // The marker identifies this catalog's source, independent of rows changed by live writes.
        let seed_digest = Sha256::digest(b"rusty-fluxer/catalog/production/v1").into();
        database.call(move |client| {
            let mut transaction = client.transaction().map_err(io::Error::other)?;
            let pg_revision = open_pg_seed(&mut transaction, source, &seed_digest)?;
            let mut catalog = Self {
                guilds: BTreeMap::new(),
                channels: HashMap::new(),
                seed_digest,
                pg_revision,
                source,
            };
            for (id, rows) in read_guilds(&mut transaction, &accounts)? {
                catalog.replace_guild(id, rows.into_guild(id)?);
            }
            transaction.commit().map_err(io::Error::other)?;
            Ok(catalog)
        })
    }

    pub(crate) fn create_production_guild(
        &mut self,
        storage: Storage<'_>,
        owner: &Account,
        name: &str,
        empty_features: bool,
    ) -> Result<CreatedGuild, CatalogChangeError> {
        let Storage::Postgres(database) = storage else {
            return Err(CatalogChangeError::Denied);
        };
        if self.source != CatalogSource::Production {
            return Err(CatalogChangeError::Denied);
        }

        let source = self.source;
        let digest = self.seed_digest;
        let revision = self.pg_revision;
        let owner_id = owner.id;
        let profile = partial_user(&owner.public_profile());
        let name = name.to_owned();
        let (id, replacement, next_revision, created) = database.call(move |client| {
            let mut transaction = client.transaction().map_err(io::Error::other)?;
            lock_pg_seed(&mut transaction, source, &digest, revision)?;
            check_owner_quota(&mut transaction, owner_id)?;

            let ids = StarterIds {
                guild: allocate_snowflake(&mut transaction, owner_id)?,
                text_category: allocate_snowflake(&mut transaction, 0)?,
                voice_category: allocate_snowflake(&mut transaction, 0)?,
                text: allocate_snowflake(&mut transaction, 0)?,
                voice: allocate_snowflake(&mut transaction, 0)?,
            };
            let millis = i64::try_from(clock_ms()?).map_err(io::Error::other)?;
            let joined_at = DateTime::<Utc>::from_timestamp_millis(millis)
                .ok_or_else(|| invalid_data("invalid guild creation clock"))?
                .to_rfc3339_opts(SecondsFormat::Millis, true);
            let member = starter_member(&joined_at);
            let replacement =
                starter_guild(ids, owner_id, &name, empty_features, &member, profile)?;
            let created = CreatedGuild {
                guild: replacement.wire.clone(),
                event: replacement.sync(owner_id),
            };
            insert_guild(&mut transaction, ids.guild, owner_id, &member, &replacement)?;
            let next_revision = bump_pg_revision(&mut transaction)?;
            transaction.commit().map_err(io::Error::other)?;
            Ok::<_, CatalogChangeError>((ids.guild, replacement, next_revision, created))
        })?;
        self.replace_guild(id, replacement);
        self.pg_revision = next_revision;
        Ok(created)
    }

    pub(crate) fn update_overview_production_guild(
        &mut self,
        storage: Storage<'_>,
        actor: u64,
        guild_id: u64,
        update: GuildOverviewUpdate,
    ) -> Result<(Value, Vec<u64>), CatalogChangeError> {
        let Storage::Postgres(database) = storage else {
            return Err(CatalogChangeError::Denied);
        };
        if self.source != CatalogSource::Production {
            return Err(CatalogChangeError::Denied);
        }
        let guild = self.member_guild(actor, guild_id).map_err(CatalogChangeError::Guild)?;
        // Pinned ChannelConstants.Permissions.MANAGE_GUILD.
        let manage_guild = Permissions::from_bits_retain(1 << 5);
        if !guild
            .actor_permissions(actor, Scope::Guild)
            .map_err(CatalogChangeError::Guild)?
            .contains(manage_guild)
        {
            return Err(CatalogChangeError::Denied);
        }

        let source = self.source;
        let digest = self.seed_digest;
        let revision = self.pg_revision;
        let id = i64::try_from(guild_id).map_err(io::Error::other)?;
        let (wire, revision) = database.call(move |client| {
            let mut tx = client.transaction().map_err(io::Error::other)?;
            lock_pg_seed(&mut tx, source, &digest, revision)?;
            let row = match update {
                GuildOverviewUpdate::Name(name) => tx.query_one(
                    "UPDATE rusty_fluxer_guilds
                     SET wire = jsonb_set(wire, '{name}', to_jsonb($2::text), true)
                     WHERE guild_id = $1 RETURNING wire",
                    &[&id, &name],
                ),
                GuildOverviewUpdate::SystemChannelFlags(flags) => tx.query_one(
                    "UPDATE rusty_fluxer_guilds
                     SET wire = jsonb_set(wire, '{system_channel_flags}', to_jsonb($2::integer), true)
                     WHERE guild_id = $1 RETURNING wire",
                    &[&id, &flags],
                ),
            }.map_err(io::Error::other)?;
            let wire: Value = row.try_get(0).map_err(io::Error::other)?;
            let next = bump_pg_revision(&mut tx)?;
            tx.commit().map_err(io::Error::other)?;
            Ok::<_, io::Error>((wire, next))
        })?;
        self.pg_revision = revision;
        let guild = Arc::make_mut(self.guilds.get_mut(&guild_id).expect("validated guild exists"));
        guild.wire = wire.clone();
        Ok((wire, guild.members.keys().copied().collect()))
    }
}

fn read_guilds(
    transaction: &mut postgres::Transaction<'_>,
    accounts: &HashMap<u64, Arc<Account>>,
) -> io::Result<BTreeMap<u64, StoredGuild>> {
    let rows = transaction
        .query(
            "SELECT guild_id AS guild, 0 AS kind, guild_id AS child, wire FROM rusty_fluxer_guilds
             UNION ALL SELECT guild_id, 1, role_id, wire FROM rusty_fluxer_guild_roles
             UNION ALL SELECT guild_id, 2, account_id, wire FROM rusty_fluxer_guild_members
             UNION ALL SELECT guild_id, 3, channel_id, wire FROM local_guild_channel_config
             ORDER BY guild, kind, child",
            &[],
        )
        .map_err(io::Error::other)?;
    let mut guilds = BTreeMap::new();
    for row in rows {
        let id: i64 = row.try_get(0).map_err(io::Error::other)?;
        let id = u64::try_from(id).map_err(io::Error::other)?;
        let kind: i32 = row.try_get(1).map_err(io::Error::other)?;
        let mut wire: Value = row.try_get(3).map_err(io::Error::other)?;
        if kind == 0 {
            guilds.insert(
                id,
                StoredGuild {
                    wire,
                    ..StoredGuild::default()
                },
            );
            continue;
        }
        let guild = guilds
            .get_mut(&id)
            .ok_or_else(|| invalid_data("stored production guild child has no guild"))?;
        match kind {
            1 => guild.roles.push(wire),
            2 => {
                let account_id: i64 = row.try_get(2).map_err(io::Error::other)?;
                let account_id = u64::try_from(account_id).map_err(io::Error::other)?;
                let account = accounts.get(&account_id).ok_or_else(|| {
                    invalid_data("stored guild member has no provisioned account")
                })?;
                wire["user"] = partial_user(&account.public_profile());
                guild.members.push(wire);
            }
            3 => guild.channels.push(wire),
            _ => return Err(invalid_data("unknown production guild row kind")),
        }
    }
    Ok(guilds)
}

fn check_owner_quota(
    transaction: &mut postgres::Transaction<'_>,
    owner: u64,
) -> Result<(), CatalogChangeError> {
    let owner = i64::try_from(owner).map_err(io::Error::other)?;
    let row = transaction
        .query_opt(
            "SELECT (SELECT count(*) FROM rusty_fluxer_guild_members WHERE account_id = $1)
             FROM rusty_fluxer_ordinary_accounts WHERE account_id = $1",
            &[&owner],
        )
        .map_err(io::Error::other)?
        .ok_or(CatalogChangeError::Denied)?;
    let count: i64 = row.try_get(0).map_err(io::Error::other)?;
    if count >= PRODUCTION_GUILD_LIMIT as i64 {
        return Err(CatalogChangeError::Quota);
    }
    Ok(())
}

fn insert_guild(
    transaction: &mut postgres::Transaction<'_>,
    guild_id: u64,
    owner: u64,
    member: &Value,
    guild: &Guild,
) -> io::Result<()> {
    let database_id = i64::try_from(guild_id).map_err(io::Error::other)?;
    let owner = i64::try_from(owner).map_err(io::Error::other)?;
    transaction
        .execute(
            "INSERT INTO rusty_fluxer_guilds (guild_id, owner_id, wire) VALUES ($1, $2, $3)",
            &[&database_id, &owner, &guild.wire],
        )
        .map_err(io::Error::other)?;
    for role in &guild.roles {
        let role_id =
            i64::try_from(snowflake(&role["id"], "stored role id")?).map_err(io::Error::other)?;
        transaction
            .execute(
                "INSERT INTO rusty_fluxer_guild_roles (guild_id, role_id, wire) VALUES ($1, $2, $3)",
                &[&database_id, &role_id, role],
            )
            .map_err(io::Error::other)?;
    }
    transaction
        .execute(
            "INSERT INTO rusty_fluxer_guild_members (guild_id, account_id, wire) VALUES ($1, $2, $3)",
            &[&database_id, &owner, member],
        )
        .map_err(io::Error::other)?;
    for (id, wire) in &guild.channels {
        upsert_pg_channel(transaction, guild_id, *id, wire)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct StarterIds {
    guild: u64,
    text_category: u64,
    voice_category: u64,
    text: u64,
    voice: u64,
}

fn starter_guild(
    ids: StarterIds,
    owner: u64,
    name: &str,
    empty_features: bool,
    member: &Value,
    profile: Value,
) -> io::Result<Guild> {
    let features: &[&str] = if empty_features {
        &[]
    } else {
        &DEFAULT_FEATURES
    };
    let guild_id = ids.guild.to_string();
    let wire = json!({
        "id": guild_id, "name": name, "icon": null, "banner": null,
        "banner_width": null, "banner_height": null, "splash": null,
        "splash_width": null, "splash_height": null, "embed_splash": null,
        "embed_splash_width": null, "embed_splash_height": null, "splash_card_alignment": 0,
        "features": features, "badge_ids": [], "vanity_url_code": null, "owner_id": owner.to_string(),
        "system_channel_id": ids.text.to_string(), "system_channel_flags": 0,
        "rules_channel_id": null, "afk_channel_id": null, "afk_timeout": 300,
        "verification_level": 0, "mfa_level": 0, "nsfw_level": 0, "nsfw": false,
        "content_warning_level": 0, "content_warning_text": null, "explicit_content_filter": 0,
        "default_message_notifications": 0, "disabled_operations": 0, "message_history_cutoff": null,
    });
    let role = json!({
        "id": guild_id, "name": "@everyone", "color": 0, "position": 0,
        "hoist_position": null, "permissions": EVERYONE_PERMISSIONS, "hoist": false,
        "mentionable": false, "icon": null, "unicode_emoji": null,
    });
    let mut member = member.clone();
    member["user"] = profile;
    let mut text = starter_channel(ids.text, &guild_id, 0, "general", 0);
    text["parent_id"] = json!(ids.text_category.to_string());
    let mut voice = starter_channel(ids.voice, &guild_id, 2, "General", 0);
    voice["parent_id"] = json!(ids.voice_category.to_string());
    voice["bitrate"] = json!(64000);
    voice["user_limit"] = json!(0);
    voice["voice_connection_limit"] = json!(5);
    voice["rtc_region"] = Value::Null;
    voice["rtc_p2p"] = json!(false);
    StoredGuild {
        wire,
        roles: vec![role],
        members: vec![member],
        channels: vec![
            starter_channel(ids.text_category, &guild_id, 4, "Text channels", 0),
            starter_channel(ids.voice_category, &guild_id, 4, "Voice channels", 1),
            text,
            voice,
        ],
    }
    .into_guild(ids.guild)
}

fn starter_channel(id: u64, guild: &str, kind: u8, name: &str, position: u8) -> Value {
    let mut wire = json!({
        "id": id.to_string(), "type": kind, "guild_id": guild, "name": name,
        "position": position, "permission_overwrites": [], "nsfw": false,
        "nsfw_override": null, "content_warning_level": 0, "content_warning_text": null,
    });
    if kind != 4 {
        wire["last_message_id"] = Value::Null;
        wire["last_pin_timestamp"] = Value::Null;
        wire["topic"] = Value::Null;
        wire["rate_limit_per_user"] = json!(0);
    }
    wire
}

fn starter_member(joined_at: &str) -> Value {
    json!({
        "nick": null, "avatar": null, "banner": null, "accent_color": null, "roles": [],
        "joined_at": joined_at, "mute": false, "deaf": false, "communication_disabled_until": null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_guild_preserves_channel_types_permissions_and_profile_visibility() {
        let ids = StarterIds {
            guild: 10,
            text_category: 11,
            voice_category: 12,
            text: 13,
            voice: 14,
        };
        let member = starter_member("2026-12-10T04:00:00.000Z");
        let profile = json!({"id": "1", "username": "owner", "discriminator": "0000"});
        let guild = starter_guild(ids, 1, "Community", false, &member, profile.clone()).unwrap();

        assert_eq!(guild.wire["system_channel_id"], "13");
        assert!(guild.wire.get("channels").is_none());
        assert_eq!(
            guild.wire["features"],
            json!([
                "ANIMATED_ICON",
                "ANIMATED_BANNER",
                "BANNER",
                "INVITE_SPLASH",
                "VISITS_ENABLED"
            ])
        );
        assert_eq!(guild.roles[0]["id"], "10");
        assert_eq!(guild.roles[0]["permissions"], "18014918304714305");

        let channels = guild.viewable_channels(1);
        assert_eq!(channels[0]["name"], "Text channels");
        assert_eq!(channels[0]["type"], 4);
        assert_eq!(channels[0]["position"], 0);
        assert_eq!(channels[1]["name"], "Voice channels");
        assert_eq!(channels[1]["type"], 4);
        assert_eq!(channels[1]["position"], 1);
        assert_eq!(channels[2]["type"], 0);
        assert_eq!(channels[2]["name"], "general");
        assert_eq!(channels[2]["parent_id"], "11");
        assert_eq!(channels[2]["position"], 0);
        assert_eq!(channels[3]["type"], 2);
        assert_eq!(channels[3]["name"], "General");
        assert_eq!(channels[3]["parent_id"], "12");
        assert_eq!(channels[3]["position"], 0);
        assert_eq!(channels[3]["bitrate"], 64000);
        assert_eq!(channels[3]["voice_connection_limit"], 5);
        assert!(guild.viewable_channels(2).is_empty());

        assert_eq!(guild.ready(1)["members"][0]["user"], json!({"id": "1"}));
        assert_eq!(guild.sync(1)["members"][0]["user"], profile);
        assert!(member.get("user").is_none());
        let empty = starter_guild(ids, 1, "Community", true, &member, profile).unwrap();
        assert_eq!(empty.wire["features"], json!([]));
    }
}
