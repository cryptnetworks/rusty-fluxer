-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_dm_privacy (
    account_id BIGINT PRIMARY KEY REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    friend_source_flags SMALLINT NOT NULL CHECK (friend_source_flags BETWEEN 0 AND 7)
);

CREATE TABLE rusty_fluxer_relationships (
    account_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    peer_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    kind SMALLINT NOT NULL CHECK (kind BETWEEN 1 AND 4),
    since_ms BIGINT NOT NULL CHECK (since_ms >= 0),
    PRIMARY KEY (account_id, peer_id),
    CHECK (account_id <> peer_id)
);

CREATE TABLE rusty_fluxer_direct_channels (
    channel_id BIGINT PRIMARY KEY CHECK (channel_id > 0),
    first_account BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    second_account BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    first_open BOOLEAN NOT NULL,
    second_open BOOLEAN NOT NULL,
    UNIQUE (first_account, second_account),
    CHECK (first_account < second_account)
);

CREATE INDEX rusty_fluxer_direct_channels_by_second
    ON rusty_fluxer_direct_channels (second_account, channel_id);

-- Existing rows are guild history. New private messages stay out of the guild index.
ALTER TABLE rusty_fluxer_message_rows ADD COLUMN guild_searchable BOOLEAN NOT NULL DEFAULT TRUE;
DROP INDEX rusty_fluxer_message_document_gin;
CREATE INDEX rusty_fluxer_message_document_gin ON rusty_fluxer_message_rows
    USING GIN (rusty_fluxer_message_document(body)) WHERE guild_searchable;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE DELETE, UPDATE ON rusty_fluxer_direct_channels FROM rusty_app;
        GRANT UPDATE (first_open, second_open) ON rusty_fluxer_direct_channels TO rusty_app;
    END IF;
END
$$;
