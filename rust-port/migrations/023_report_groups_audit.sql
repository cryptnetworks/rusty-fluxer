-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Add the read-only group audit action without changing applied migrations.
ALTER TABLE rusty_fluxer_stock_admin_audit DROP CONSTRAINT rusty_fluxer_stock_admin_audit_action_check;
ALTER TABLE rusty_fluxer_stock_admin_audit ADD CONSTRAINT rusty_fluxer_stock_admin_audit_action_check
 CHECK (action IN ('search_users','search_guilds','get_guild','get_user','search_reports','list_report_groups'));
