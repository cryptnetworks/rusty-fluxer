-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE rusty_fluxer_ordinary_accounts
    ADD COLUMN email TEXT COLLATE "C" UNIQUE CHECK (email IS NULL OR (octet_length(email) BETWEEN 3 AND 254 AND email = lower(email))),
    ADD COLUMN global_name TEXT CHECK (global_name IS NULL OR char_length(global_name) BETWEEN 1 AND 32),
    ADD COLUMN birth_date DATE,
    ADD COLUMN theme TEXT CHECK (theme IN ('light', 'dark'));

ALTER TABLE rusty_fluxer_operator_owner
    DROP CONSTRAINT rusty_fluxer_operator_owner_username_check,
    ADD CONSTRAINT rusty_fluxer_operator_owner_username_check CHECK (
        username ~ '^[a-z0-9][a-z0-9_.-]{2,31}$' OR username ~ '^[a-z0-9_]{1,32}$'
    );

CREATE TABLE rusty_fluxer_browser_setup (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    mode TEXT NOT NULL DEFAULT 'username' CHECK (mode IN ('username', 'email')),
    owner_account_id BIGINT UNIQUE REFERENCES rusty_fluxer_ordinary_accounts (account_id),
    configured BOOLEAN NOT NULL DEFAULT FALSE,
    settings JSONB CHECK (settings IS NULL OR jsonb_typeof(settings) = 'object'),
    token_digest BYTEA CHECK (octet_length(token_digest) = 32),
    token_expires_at TIMESTAMPTZ,
    CHECK ((token_digest IS NULL) = (token_expires_at IS NULL)),
    CHECK (owner_account_id IS NULL OR token_digest IS NULL)
);
INSERT INTO rusty_fluxer_browser_setup (configured)
    SELECT EXISTS (SELECT FROM rusty_fluxer_operator_owner WHERE singleton);

-- The application can claim one first owner and clear its challenge. The
-- maintenance CLI and browser claim serialize on the same operator bootstrap row.
CREATE FUNCTION rusty_fluxer_claim_browser_owner(proof BYTEA, requested_account BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM 1 FROM rusty.rusty_fluxer_operator_bootstrap WHERE singleton FOR UPDATE;
    IF EXISTS (SELECT FROM rusty.rusty_fluxer_operator_owner WHERE singleton)
        OR NOT EXISTS (SELECT FROM rusty.rusty_fluxer_ordinary_accounts WHERE account_id = requested_account) THEN
        RETURN FALSE;
    END IF;
    UPDATE rusty.rusty_fluxer_browser_setup SET owner_account_id = requested_account,
        token_digest = NULL, token_expires_at = NULL
        WHERE singleton AND NOT configured AND owner_account_id IS NULL
            AND token_digest = proof AND token_expires_at > clock_timestamp();
    IF NOT FOUND THEN RETURN FALSE; END IF;
    INSERT INTO rusty.rusty_fluxer_operator_owner (username, password_phc)
        SELECT username, password_phc FROM rusty.rusty_fluxer_ordinary_accounts WHERE account_id = requested_account;
    UPDATE rusty.rusty_fluxer_operator_bootstrap SET token_digest = NULL, expires_at = NULL WHERE singleton;
    INSERT INTO rusty.rusty_fluxer_operator_audit (event) VALUES ('bootstrap_consumed');
    RETURN TRUE;
END
$$;
REVOKE ALL ON FUNCTION rusty_fluxer_claim_browser_owner(BYTEA, BIGINT) FROM PUBLIC;

CREATE FUNCTION rusty_fluxer_recover_operator(requested_account BIGINT, new_phc TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (SELECT FROM rusty.rusty_fluxer_browser_setup setup
        JOIN rusty.rusty_fluxer_ordinary_accounts account ON account.account_id = setup.owner_account_id
        WHERE setup.owner_account_id = requested_account AND account.password_phc = new_phc) THEN
        UPDATE rusty.rusty_fluxer_operator_owner SET password_phc = new_phc WHERE singleton;
        DELETE FROM rusty.rusty_fluxer_operator_sessions WHERE owner;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION rusty_fluxer_recover_operator(BIGINT, TEXT) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_browser_setup FROM rusty_app;
        GRANT SELECT, UPDATE (mode, configured, settings, token_digest, token_expires_at) ON rusty_fluxer_browser_setup TO rusty_app;
        GRANT SELECT (email, global_name, birth_date, theme),
            INSERT (account_id, username, password_phc, email, global_name, birth_date, theme)
            ON rusty_fluxer_ordinary_accounts TO rusty_app;
        GRANT EXECUTE ON FUNCTION rusty_fluxer_claim_browser_owner(BYTEA, BIGINT),
            rusty_fluxer_recover_operator(BIGINT, TEXT) TO rusty_app;
    END IF;
END
$$;
