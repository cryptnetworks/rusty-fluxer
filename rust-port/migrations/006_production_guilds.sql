-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE local_guild_catalog_seed
    ADD COLUMN source_mode TEXT NOT NULL DEFAULT 'fixture'
        CHECK (source_mode IN ('fixture', 'production')),
    ADD UNIQUE (singleton, source_mode);

CREATE TABLE rusty_fluxer_guilds (
    guild_id BIGINT PRIMARY KEY CHECK (guild_id > 0),
    owner_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    singleton BOOLEAN NOT NULL DEFAULT TRUE CHECK (singleton),
    source_mode TEXT NOT NULL DEFAULT 'production' CHECK (source_mode = 'production'),
    wire JSONB NOT NULL CHECK (jsonb_typeof(wire) = 'object'),
    FOREIGN KEY (singleton, source_mode) REFERENCES local_guild_catalog_seed (singleton, source_mode),
    CHECK ((wire -> 'id') IS NOT DISTINCT FROM to_jsonb(guild_id::text)),
    CHECK ((wire -> 'owner_id') IS NOT DISTINCT FROM to_jsonb(owner_id::text))
);

CREATE TABLE rusty_fluxer_guild_roles (
    guild_id BIGINT NOT NULL REFERENCES rusty_fluxer_guilds (guild_id),
    role_id BIGINT NOT NULL CHECK (role_id > 0),
    wire JSONB NOT NULL CHECK (jsonb_typeof(wire) = 'object'),
    PRIMARY KEY (guild_id, role_id),
    CHECK ((wire -> 'id') IS NOT DISTINCT FROM to_jsonb(role_id::text))
);

CREATE TABLE rusty_fluxer_guild_members (
    guild_id BIGINT NOT NULL REFERENCES rusty_fluxer_guilds (guild_id),
    account_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    wire JSONB NOT NULL CHECK (jsonb_typeof(wire) = 'object' AND NOT (wire ? 'user')),
    PRIMARY KEY (guild_id, account_id)
);

CREATE INDEX rusty_fluxer_guild_members_by_account ON rusty_fluxer_guild_members (account_id);

-- The current service creates and reads these records. Channel updates use the existing channel table.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE UPDATE, DELETE ON rusty_fluxer_guilds, rusty_fluxer_guild_roles,
            rusty_fluxer_guild_members FROM rusty_app;
    END IF;
END
$$;
