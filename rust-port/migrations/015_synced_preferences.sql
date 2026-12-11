-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE rusty_fluxer_dm_privacy
    ADD COLUMN synced_preferences_snapshot BYTEA
        CHECK (octet_length(synced_preferences_snapshot) BETWEEN 1 AND 524288);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        GRANT SELECT (synced_preferences_snapshot), INSERT (synced_preferences_snapshot),
            UPDATE (synced_preferences_snapshot) ON rusty_fluxer_dm_privacy TO rusty_app;
    END IF;
END
$$;
