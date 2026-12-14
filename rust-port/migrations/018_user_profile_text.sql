-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE rusty_fluxer_ordinary_accounts
    ADD COLUMN bio TEXT CHECK (bio IS NULL OR char_length(bio) BETWEEN 1 AND 320),
    ADD COLUMN pronouns TEXT CHECK (pronouns IS NULL OR char_length(pronouns) BETWEEN 1 AND 40),
    ADD COLUMN accent_color INT CHECK (accent_color IS NULL OR accent_color BETWEEN 0 AND 16777215);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rusty_app') THEN
        GRANT SELECT (bio, pronouns, accent_color),
            UPDATE (global_name, bio, pronouns, accent_color)
            ON rusty_fluxer_ordinary_accounts TO rusty_app;
    END IF;
END
$$;
