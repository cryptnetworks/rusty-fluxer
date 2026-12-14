-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Extend only the existing redacted read-audit vocabulary; no new role access.
ALTER TABLE rusty_fluxer_stock_admin_audit
    DROP CONSTRAINT rusty_fluxer_stock_admin_audit_action_check;
ALTER TABLE rusty_fluxer_stock_admin_audit
    ADD CONSTRAINT rusty_fluxer_stock_admin_audit_action_check
    CHECK (action IN ('search_users', 'search_guilds', 'get_guild', 'get_user'));
