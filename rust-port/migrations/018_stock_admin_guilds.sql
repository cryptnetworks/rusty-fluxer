-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Independent, opt-in read scope; existing admin roles gain no guild access.
ALTER TABLE rusty_fluxer_stock_admin_roles
    ADD COLUMN guild_lookup BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE rusty_fluxer_stock_admin_audit
    DROP CONSTRAINT rusty_fluxer_stock_admin_audit_action_check;
ALTER TABLE rusty_fluxer_stock_admin_audit
    ADD CHECK (action IN ('search_users', 'search_guilds', 'get_guild'));
