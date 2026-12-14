-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Existing imported rows also count for duplicate detection and hourly limits.
CREATE INDEX rusty_fluxer_report_by_filer
 ON rusty_fluxer_stock_admin_reports ((wire->>'reporter_id'),reported_at DESC)
 WHERE report_type=1;
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  GRANT INSERT(report_id, status, report_type, reported_at, created_at, wire)
   ON rusty_fluxer_stock_admin_reports TO rusty_app;
  GRANT INSERT(report_id, user_id, captured_at, username, discriminator, global_name, bio, pronouns)
   ON rusty_fluxer_report_user_snapshots TO rusty_app;
 END IF;
END
$$;
