-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_reaction_counts (
    channel_id BIGINT NOT NULL,
    message_id BIGINT NOT NULL,
    emoji TEXT COLLATE "C" NOT NULL CHECK (octet_length(emoji) BETWEEN 1 AND 256),
    reaction_count INTEGER NOT NULL CHECK (reaction_count BETWEEN 1 AND 1000000),
    first_added_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (channel_id, message_id, emoji),
    FOREIGN KEY (channel_id, message_id) REFERENCES rusty_fluxer_message_rows
        (channel_id, message_id) ON DELETE CASCADE
);

CREATE TABLE rusty_fluxer_reaction_users (
    channel_id BIGINT NOT NULL,
    message_id BIGINT NOT NULL,
    emoji TEXT COLLATE "C" NOT NULL,
    account_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    PRIMARY KEY (channel_id, message_id, emoji, account_id),
    FOREIGN KEY (channel_id, message_id, emoji) REFERENCES rusty_fluxer_reaction_counts
        (channel_id, message_id, emoji) ON DELETE CASCADE
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE UPDATE ON rusty_fluxer_reaction_counts, rusty_fluxer_reaction_users FROM rusty_app;
        GRANT UPDATE (reaction_count) ON rusty_fluxer_reaction_counts TO rusty_app;
    END IF;
END
$$;
