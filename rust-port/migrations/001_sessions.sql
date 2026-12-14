-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_auth_sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    user_id numeric(20, 0) NOT NULL CHECK (user_id BETWEEN 0 AND 18446744073709551615),
    last_used_ms numeric(20, 0) CHECK (last_used_ms BETWEEN 0 AND 18446744073709551615),
    peer_ip inet,
    user_agent text,
    reported_os text,
    CHECK (last_used_ms IS NOT NULL OR (peer_ip IS NULL AND user_agent IS NULL AND reported_os IS NULL))
);

CREATE INDEX rusty_fluxer_auth_sessions_by_owner
    ON rusty_fluxer_auth_sessions (user_id, last_used_ms DESC NULLS LAST, token_hash);

CREATE TABLE rusty_fluxer_gateway_started_users (
    user_id numeric(20, 0) PRIMARY KEY CHECK (user_id BETWEEN 0 AND 18446744073709551615)
);
