-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_stock_admin_roles (
    account_id BIGINT PRIMARY KEY REFERENCES rusty_fluxer_ordinary_accounts ON DELETE CASCADE,
    user_lookup BOOLEAN NOT NULL
);

CREATE TABLE rusty_fluxer_stock_admin_grants (
    session_hash BYTEA PRIMARY KEY REFERENCES rusty_fluxer_auth_sessions(token_hash) ON DELETE CASCADE,
    code_hash BYTEA UNIQUE CHECK (octet_length(code_hash) = 32),
    code_challenge TEXT CHECK (length(code_challenge) = 43),
    code_redirect_uri TEXT CHECK (length(code_redirect_uri) <= 2048),
    code_expires_at TIMESTAMPTZ,
    access_hash BYTEA UNIQUE CHECK (octet_length(access_hash) = 32),
    access_expires_at TIMESTAMPTZ,
    CHECK ((code_hash IS NULL) = (code_challenge IS NULL)
        AND (code_hash IS NULL) = (code_expires_at IS NULL)
        AND (code_hash IS NULL) = (code_redirect_uri IS NULL)),
    CHECK ((access_hash IS NULL) = (access_expires_at IS NULL))
);

CREATE TABLE rusty_fluxer_stock_admin_audit (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id BIGINT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    action TEXT NOT NULL CHECK (action = 'search_users'),
    metadata JSONB NOT NULL CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX rusty_fluxer_stock_admin_audit_by_actor
    ON rusty_fluxer_stock_admin_audit (actor_id, occurred_at DESC);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_stock_admin_roles, rusty_fluxer_stock_admin_audit FROM rusty_app;
        REVOKE ALL ON rusty_fluxer_stock_admin_grants FROM rusty_app;
        GRANT SELECT, INSERT, UPDATE ON rusty_fluxer_stock_admin_grants TO rusty_app;
        GRANT SELECT ON rusty_fluxer_stock_admin_roles TO rusty_app;
        GRANT SELECT (actor_id, occurred_at), INSERT (actor_id, action, metadata)
            ON rusty_fluxer_stock_admin_audit TO rusty_app;
    END IF;
END
$$;
