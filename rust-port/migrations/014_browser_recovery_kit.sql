-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE rusty_fluxer_user_recovery_kits (
    account_id BIGINT PRIMARY KEY REFERENCES rusty_fluxer_ordinary_accounts (account_id) ON DELETE CASCADE,
    secret_hash BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_user_recovery_kits FROM rusty_app;
        GRANT SELECT, INSERT ON rusty_fluxer_user_recovery_kits TO rusty_app;
        GRANT UPDATE (secret_hash, created_at) ON rusty_fluxer_user_recovery_kits TO rusty_app;
        GRANT UPDATE (password_phc) ON rusty_fluxer_ordinary_accounts TO rusty_app;
    END IF;
END
$$;
