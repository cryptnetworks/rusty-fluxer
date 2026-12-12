-- SPDX-License-Identifier: AGPL-3.0-or-later

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        GRANT UPDATE (wire) ON rusty_fluxer_guilds TO rusty_app;
    END IF;
END
$$;
