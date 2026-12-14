-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_attachment_store (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    dataset UUID NOT NULL DEFAULT gen_random_uuid()
);

INSERT INTO rusty_fluxer_attachment_store DEFAULT VALUES;

CREATE TABLE rusty_fluxer_message_attachments (
    attachment_id BIGINT PRIMARY KEY CHECK (attachment_id > 0),
    channel_id BIGINT NOT NULL,
    message_id BIGINT NOT NULL,
    filename TEXT NOT NULL CHECK (octet_length(filename) BETWEEN 1 AND 128),
    object_key TEXT NOT NULL UNIQUE CHECK (object_key ~ '^[0-9a-f]{32}$'),
    size_bytes BIGINT NOT NULL CHECK (size_bytes BETWEEN 1 AND 4194304),
    sha256 BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
    expires_ms BIGINT NOT NULL CHECK (expires_ms > 0),
    FOREIGN KEY (channel_id, message_id) REFERENCES rusty_fluxer_message_rows (channel_id, message_id)
        ON DELETE CASCADE
);

CREATE INDEX rusty_fluxer_message_attachments_owner
    ON rusty_fluxer_message_attachments (channel_id, message_id);

CREATE INDEX rusty_fluxer_message_attachments_expiry
    ON rusty_fluxer_message_attachments (expires_ms);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_attachment_store FROM rusty_app;
        GRANT SELECT ON rusty_fluxer_attachment_store TO rusty_app;
        REVOKE UPDATE ON rusty_fluxer_message_attachments FROM rusty_app;
    END IF;
END
$$;
