-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Pinned TimeFormatTypes: AUTO=0, TWELVE_HOUR=1, TWENTY_FOUR_HOUR=2.
ALTER TABLE rusty_fluxer_dm_privacy
    ADD COLUMN time_format SMALLINT NOT NULL DEFAULT 0 CHECK (time_format BETWEEN 0 AND 2);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        GRANT SELECT (time_format), INSERT (time_format), UPDATE (time_format)
            ON rusty_fluxer_dm_privacy TO rusty_app;
    END IF;
END
$$;
