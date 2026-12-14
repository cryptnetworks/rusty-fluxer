-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Compare-and-swap verified rehashes; no password reset or session revocation.
CREATE FUNCTION rusty_fluxer_rehash_account(requested_account BIGINT, expected_phc TEXT, replacement_phc TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF replacement_phc NOT LIKE '$argon2id$v=19$%' OR octet_length(replacement_phc) NOT BETWEEN 40 AND 256 THEN
        RAISE EXCEPTION 'Invalid credential encoding';
    END IF;
    UPDATE rusty.rusty_fluxer_ordinary_accounts SET password_phc = replacement_phc
        WHERE account_id = requested_account AND password_phc = expected_phc;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    -- Preserve the existing linked-owner mirror only while its credential still
    -- matches. A separately updated operator credential must not be overwritten.
    UPDATE rusty.rusty_fluxer_operator_owner SET password_phc = replacement_phc
        WHERE singleton AND password_phc = expected_phc AND EXISTS (
            SELECT FROM rusty.rusty_fluxer_browser_setup WHERE owner_account_id = requested_account);
    RETURN TRUE;
END
$$;
REVOKE ALL ON FUNCTION rusty_fluxer_rehash_account(BIGINT,TEXT,TEXT) FROM PUBLIC;

CREATE FUNCTION rusty_fluxer_rehash_operator(requested_username TEXT, expected_phc TEXT, replacement_phc TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF replacement_phc NOT LIKE '$argon2id$v=19$%' OR octet_length(replacement_phc) NOT BETWEEN 40 AND 256 THEN
        RAISE EXCEPTION 'Invalid credential encoding';
    END IF;
    UPDATE rusty.rusty_fluxer_operator_owner SET password_phc = replacement_phc
        WHERE singleton AND username = requested_username AND password_phc = expected_phc;
    RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION rusty_fluxer_rehash_operator(TEXT,TEXT,TEXT) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rusty_app') THEN
        GRANT EXECUTE ON FUNCTION rusty_fluxer_rehash_account(BIGINT,TEXT,TEXT),
            rusty_fluxer_rehash_operator(TEXT,TEXT,TEXT) TO rusty_app;
    END IF;
END
$$;
