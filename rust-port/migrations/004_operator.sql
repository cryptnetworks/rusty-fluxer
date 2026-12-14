-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_operator_bootstrap (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    token_digest BYTEA CHECK (octet_length(token_digest) = 32),
    expires_at TIMESTAMPTZ,
    CHECK ((token_digest IS NULL) = (expires_at IS NULL))
);
INSERT INTO rusty_fluxer_operator_bootstrap DEFAULT VALUES;

CREATE TABLE rusty_fluxer_operator_owner (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    username TEXT NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9_.-]{2,31}$'),
    password_phc TEXT NOT NULL CHECK (password_phc LIKE '$argon2id$%'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE rusty_fluxer_operator_sessions (
    token_digest BYTEA PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    owner BOOLEAN NOT NULL DEFAULT TRUE CHECK (owner) REFERENCES rusty_fluxer_operator_owner (singleton),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at)
);
CREATE INDEX rusty_fluxer_operator_session_expiry ON rusty_fluxer_operator_sessions (expires_at);

CREATE TABLE rusty_fluxer_operator_login_rate (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    window_start TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    attempts SMALLINT NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    throttle_reported BOOLEAN NOT NULL DEFAULT FALSE
);
INSERT INTO rusty_fluxer_operator_login_rate DEFAULT VALUES;

CREATE TABLE rusty_fluxer_operator_audit (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    event TEXT NOT NULL CHECK (event IN (
        'bootstrap_issued', 'bootstrap_issue_refused', 'bootstrap_consumed', 'bootstrap_consume_refused',
        'sign_in_succeeded', 'sign_in_failed', 'sign_in_throttled', 'sign_out'
    ))
);
CREATE INDEX rusty_fluxer_operator_audit_recent ON rusty_fluxer_operator_audit (occurred_at DESC, event_id DESC);

-- Narrow the scoped runtime role even if the deployment grants defaults on application tables.
-- External deployments can apply the equivalent grants to their chosen runtime role.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_operator_bootstrap, rusty_fluxer_operator_owner,
            rusty_fluxer_operator_sessions, rusty_fluxer_operator_login_rate, rusty_fluxer_operator_audit
            FROM rusty_app;
        GRANT SELECT (singleton, username, password_phc) ON rusty_fluxer_operator_owner TO rusty_app;
        GRANT SELECT, DELETE ON rusty_fluxer_operator_sessions TO rusty_app;
        GRANT INSERT (token_digest, expires_at) ON rusty_fluxer_operator_sessions TO rusty_app;
        GRANT SELECT ON rusty_fluxer_operator_login_rate TO rusty_app;
        GRANT UPDATE (window_start, attempts, throttle_reported) ON rusty_fluxer_operator_login_rate TO rusty_app;
        GRANT SELECT ON rusty_fluxer_operator_audit TO rusty_app;
        GRANT INSERT (event) ON rusty_fluxer_operator_audit TO rusty_app;
    END IF;
END
$$;
