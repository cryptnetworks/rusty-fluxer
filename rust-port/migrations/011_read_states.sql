-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_read_states (
    account_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id) ON DELETE CASCADE,
    channel_id BIGINT NOT NULL CHECK (channel_id > 0),
    message_id BIGINT NOT NULL CHECK (message_id >= 0),
    mention_count INTEGER NOT NULL CHECK (mention_count >= 0),
    PRIMARY KEY (account_id, channel_id)
);

-- A cursor remains useful after the message is deleted. The application checks
-- access for both guild text channels and private conversations.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE UPDATE, DELETE ON rusty_fluxer_read_states FROM rusty_app;
        GRANT UPDATE (message_id, mention_count) ON rusty_fluxer_read_states TO rusty_app;
    END IF;
END
$$;
