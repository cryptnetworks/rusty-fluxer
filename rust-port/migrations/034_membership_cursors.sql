-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Preserve prior events. Record only requested boundaries, never returned guilds.
ALTER TABLE rusty_fluxer_canonical_admin_audit
    ADD COLUMN after_guild_id BIGINT,
    ADD COLUMN before_guild_id BIGINT,
    ADD CONSTRAINT rusty_membership_cursors CHECK (
        (after_guild_id IS NULL OR (action='list_user_guilds' AND after_guild_id>0))
        AND (before_guild_id IS NULL OR (action='list_user_guilds' AND before_guild_id>0))
    );

DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  GRANT SELECT(after_guild_id,before_guild_id), INSERT(after_guild_id,before_guild_id)
    ON rusty_fluxer_canonical_admin_audit TO rusty_app;
 END IF;
END
$$;
