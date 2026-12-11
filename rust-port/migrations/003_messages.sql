-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_message_seed (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32)
);

CREATE TABLE rusty_fluxer_message_rows (
    channel_id BIGINT NOT NULL CHECK (channel_id > 0),
    message_id BIGINT NOT NULL CHECK (message_id > 0),
    -- Keep the JSON wire encoding so escaped NULs remain representable.
    body TEXT NOT NULL CHECK (body <> ''),
    PRIMARY KEY (channel_id, message_id)
);

CREATE TABLE rusty_fluxer_message_channel_last (
    channel_id BIGINT PRIMARY KEY CHECK (channel_id > 0),
    message_id BIGINT NOT NULL CHECK (message_id > 0)
);

CREATE TABLE rusty_fluxer_message_nonces (
    author_id BIGINT NOT NULL CHECK (author_id >= 0),
    -- The validated nonce can contain a NUL, which PostgreSQL TEXT cannot store.
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) BETWEEN 1 AND 128),
    expires_ms BIGINT NOT NULL CHECK (expires_ms >= 0),
    channel_id BIGINT NOT NULL CHECK (channel_id > 0),
    message_id BIGINT NOT NULL CHECK (message_id > 0),
    PRIMARY KEY (author_id, nonce)
);

CREATE INDEX rusty_fluxer_message_nonce_expiry
    ON rusty_fluxer_message_nonces (expires_ms, author_id, nonce);
