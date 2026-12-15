-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Fixed roster. The owner is always the first participant.
CREATE TABLE rusty_fluxer_group_dms (
    channel_id BIGINT PRIMARY KEY CHECK (channel_id > 0),
    members BIGINT[] NOT NULL CHECK (
        array_ndims(members) = 1 AND array_lower(members, 1) = 1
        AND cardinality(members) BETWEEN 3 AND 50
        AND array_position(members, NULL) IS NULL AND 0 < ALL(members)
    )
);
CREATE INDEX rusty_fluxer_group_members ON rusty_fluxer_group_dms USING gin(members);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE DELETE, UPDATE ON rusty_fluxer_group_dms FROM rusty_app;
    END IF;
END
$$;
