-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Independent opt-in. Never infer membership access from lookup.
ALTER TABLE rusty_fluxer_stock_admin_roles ADD COLUMN user_list_guilds BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE rusty_fluxer_stock_admin_audit DROP CONSTRAINT rusty_fluxer_stock_admin_audit_action_check;
ALTER TABLE rusty_fluxer_stock_admin_audit ADD CONSTRAINT rusty_fluxer_stock_admin_audit_action_check
 CHECK (action IN ('search_users','search_guilds','get_guild','get_user','search_reports','list_report_groups','list_report_reasons','get_report','list_user_guilds'));

-- In 032 the first multi-column check protects search_order. Only
-- replace the second (event shape) check, and fail closed on schema drift.
DO $$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_constraint
    WHERE conrelid='rusty_fluxer_canonical_admin_audit'::regclass
      AND conname='rusty_fluxer_canonical_admin_audit_check1'
      AND pg_get_constraintdef(oid) LIKE '%get_report%'
      AND pg_get_constraintdef(oid) NOT LIKE '%search_order%') THEN
    RAISE EXCEPTION 'Expected migration 032 audit event constraint';
 END IF;
END
$$;

ALTER TABLE rusty_fluxer_canonical_admin_audit
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_action_check,
 ADD CHECK (action IN ('get_user','list_audit_logs','get_audit_log','get_report','search_audit_logs','list_user_guilds')),
 DROP CONSTRAINT rusty_fluxer_canonical_admin_audit_check1,
 ADD CONSTRAINT rusty_admin_event_shape CHECK (
    (action='get_report' AND target_type='report' AND target_id>0 AND found IS NULL
     AND report_type IS NOT NULL AND report_type IN (0,1) AND report_status IS NOT NULL AND report_status IN (0,1)
     AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
     AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
    OR (report_type IS NULL AND report_status IS NULL AND (
      (action='list_user_guilds' AND target_type='user' AND target_id>0 AND found IS NULL
       AND page_limit IS NOT NULL AND result_count IS NOT NULL AND result_count<=page_limit
       AND page_offset IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='get_user' AND target_type='user' AND target_id>0 AND found IS NOT NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='get_audit_log' AND target_type='audit_log' AND target_id>0 AND found IS NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action IN ('list_audit_logs','search_audit_logs') AND target_type='audit_log' AND target_id=0 AND found IS NULL
       AND page_limit IS NOT NULL AND page_offset IS NOT NULL AND result_count IS NOT NULL AND total_count IS NOT NULL)
    ))
 );
