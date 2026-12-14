-- SPDX-License-Identifier: AGPL-3.0-or-later
-- A catalog row is not evidence. Only explicitly stored account reports with
-- a text-only user snapshot and no message, DM, guild or hold context qualify.
CREATE TABLE rusty_fluxer_report_user_snapshots (
    report_id BIGINT PRIMARY KEY REFERENCES rusty_fluxer_stock_admin_reports ON DELETE CASCADE,
    user_id BIGINT NOT NULL CHECK (user_id > 0),
    captured_at TIMESTAMPTZ NOT NULL,
    username VARCHAR(64) NOT NULL,
    discriminator VARCHAR(4) CHECK (discriminator ~ '^[0-9]{4}$'),
    global_name VARCHAR(128),
    bio VARCHAR(4096),
    pronouns VARCHAR(128)
);
CREATE TABLE rusty_fluxer_report_notes (
    report_id BIGINT NOT NULL REFERENCES rusty_fluxer_report_user_snapshots ON DELETE CASCADE,
    note_id BIGINT NOT NULL CHECK (note_id > 0),
    author_id BIGINT NOT NULL CHECK (author_id > 0),
    body TEXT NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 8192),
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (report_id, note_id)
);
ALTER TABLE rusty_fluxer_stock_admin_audit DROP CONSTRAINT rusty_fluxer_stock_admin_audit_action_check;
ALTER TABLE rusty_fluxer_stock_admin_audit ADD CONSTRAINT rusty_fluxer_stock_admin_audit_action_check
 CHECK (action IN ('search_users','search_guilds','get_guild','get_user','search_reports','list_report_groups','list_report_reasons','get_report'));

-- Preserve the existing canonical event shapes and require typed report metadata.
ALTER TABLE rusty_fluxer_canonical_admin_audit
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_target_type_check,
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_action_check,
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_filter_kind_check,
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_check,
 ADD COLUMN report_type SMALLINT,
 ADD COLUMN report_status SMALLINT,
 ADD CHECK (target_type IN ('user','audit_log','report')),
 ADD CHECK (action IN ('get_user','list_audit_logs','get_audit_log','get_report')),
 ADD CHECK (filter_kind IN ('user','audit_log','report')),
 ADD CHECK (
    (action='get_report' AND target_type='report' AND target_id>0 AND found IS NULL
     AND report_type IS NOT NULL AND report_type=1 AND report_status IS NOT NULL AND report_status IN (0,1)
     AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
     AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
    OR (report_type IS NULL AND report_status IS NULL AND (
      (action='get_user' AND target_type='user' AND target_id>0 AND found IS NOT NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='get_audit_log' AND target_type='audit_log' AND target_id>0 AND found IS NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='list_audit_logs' AND target_type='audit_log' AND target_id=0 AND found IS NULL
       AND page_limit IS NOT NULL AND page_offset IS NOT NULL AND result_count IS NOT NULL AND total_count IS NOT NULL)
    ))
 );
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  REVOKE ALL ON rusty_fluxer_report_user_snapshots, rusty_fluxer_report_notes FROM rusty_app;
  GRANT SELECT ON rusty_fluxer_report_user_snapshots, rusty_fluxer_report_notes TO rusty_app;
  GRANT SELECT(report_type,report_status), INSERT(report_type,report_status)
   ON rusty_fluxer_canonical_admin_audit TO rusty_app;
 END IF;
END
$$;
