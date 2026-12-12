-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_user_connections (
    account_id BIGINT NOT NULL REFERENCES rusty_fluxer_ordinary_accounts (account_id) ON DELETE CASCADE,
    connection_id TEXT COLLATE "C" NOT NULL CHECK (octet_length(connection_id) BETWEEN 1 AND 128),
    connection_type TEXT COLLATE "C" NOT NULL CHECK (connection_type IN ('domain', 'bsky', 'oauth')),
    name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 1024),
    verified BOOLEAN NOT NULL,
    visibility_flags INTEGER NOT NULL CHECK (visibility_flags BETWEEN 0 AND 7),
    sort_order INTEGER NOT NULL,
    identifier TEXT,
    PRIMARY KEY (account_id, connection_id),
    CHECK (CASE connection_type
        WHEN 'domain' THEN identifier IS NOT NULL AND identifier ~ '^[A-Za-z0-9.-]{1,253}$'
        WHEN 'bsky' THEN identifier IS NOT NULL AND identifier ~ '^[-A-Za-z0-9._:%]+$'
            AND octet_length(identifier) BETWEEN 1 AND 2048
        WHEN 'oauth' THEN identifier IS NULL
    END)
);

CREATE INDEX rusty_fluxer_user_connections_order
    ON rusty_fluxer_user_connections (account_id, sort_order, connection_type, connection_id);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_user_connections FROM rusty_app;
        GRANT SELECT ON rusty_fluxer_user_connections TO rusty_app;
    END IF;
END
$$;
