-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE local_guild_catalog_seed (
    singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    seed_digest bytea NOT NULL CHECK (octet_length(seed_digest) = 32),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0)
);

CREATE TABLE local_guild_channel_config (
    channel_id bigint PRIMARY KEY CHECK (channel_id > 0),
    guild_id bigint NOT NULL CHECK (guild_id > 0),
    singleton boolean NOT NULL DEFAULT TRUE CHECK (singleton)
        REFERENCES local_guild_catalog_seed (singleton),
    wire jsonb NOT NULL CHECK (jsonb_typeof(wire) = 'object'),
    CHECK ((wire -> 'id') IS NOT DISTINCT FROM to_jsonb(channel_id::text)),
    CHECK ((wire -> 'guild_id') IS NOT DISTINCT FROM to_jsonb(guild_id::text))
);
