-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Preserve 031 event shapes. Never persist search text or a copy of the hits.
ALTER TABLE rusty_fluxer_canonical_admin_audit
 ADD COLUMN search_order text,
 ADD CHECK ((action='search_audit_logs' AND search_order IS NOT NULL AND search_order IN ('asc','desc'))
            OR (action<>'search_audit_logs' AND search_order IS NULL)),
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_action_check,
 ADD CHECK (action IN ('get_user','list_audit_logs','get_audit_log','get_report','search_audit_logs')),
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_check,
 ADD CHECK (
    (action='get_report' AND target_type='report' AND target_id>0 AND found IS NULL
     AND report_type IS NOT NULL AND report_type IN (0,1) AND report_status IS NOT NULL AND report_status IN (0,1)
     AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
     AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
    OR (report_type IS NULL AND report_status IS NULL AND (
      (action='get_user' AND target_type='user' AND target_id>0 AND found IS NOT NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='get_audit_log' AND target_type='audit_log' AND target_id>0 AND found IS NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action IN ('list_audit_logs','search_audit_logs') AND target_type='audit_log' AND target_id=0 AND found IS NULL
       AND page_limit IS NOT NULL AND page_offset IS NOT NULL AND result_count IS NOT NULL AND total_count IS NOT NULL)
    ))
 );

DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  GRANT SELECT(search_order), INSERT(search_order) ON rusty_fluxer_canonical_admin_audit TO rusty_app;
 END IF;
END
$$;
