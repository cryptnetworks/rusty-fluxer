-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_ordinary_accounts (
    account_id BIGINT PRIMARY KEY CHECK (account_id > 0),
    username TEXT COLLATE "C" NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_]{1,32}$'),
    password_phc TEXT NOT NULL CHECK (
        octet_length(password_phc) BETWEEN 40 AND 256 AND password_phc LIKE '$argon2id$v=19$%'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Apply only to the named role in the bundled PostgreSQL profile. Other deployments
-- can grant these same read-only columns to their own runtime role.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_ordinary_accounts FROM rusty_app;
        GRANT SELECT (account_id, username, password_phc) ON rusty_fluxer_ordinary_accounts TO rusty_app;
    END IF;
END
$$;
