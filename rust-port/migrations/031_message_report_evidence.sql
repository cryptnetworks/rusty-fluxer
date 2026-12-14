-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Evidence belongs to the report. Never cascade a change to the original message.
CREATE TABLE rusty_fluxer_report_text_context (
 report_id bigint NOT NULL REFERENCES rusty_fluxer_report_user_snapshots ON DELETE CASCADE,
 channel_id bigint NOT NULL CHECK (channel_id>0),
 message_id bigint NOT NULL CHECK (message_id>0),
 author_id bigint NOT NULL CHECK (author_id>0),
 username varchar(64) NOT NULL,
 global_name varchar(128),
 content text NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 16384),
 sent_at timestamptz NOT NULL,
 nick varchar(128), joined_at timestamptz,
 PRIMARY KEY(report_id,message_id)
);
CREATE INDEX rusty_fluxer_message_reports_by_filer
 ON rusty_fluxer_stock_admin_reports ((wire->>'reporter_id'),reported_at DESC)
 WHERE report_type=0;
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  REVOKE ALL ON rusty_fluxer_report_text_context FROM rusty_app;
  GRANT SELECT, INSERT ON rusty_fluxer_report_text_context TO rusty_app;
 END IF;
END
$$;
-- Preserve 028 event shapes, admitting MESSAGE as well as USER for detail reads.
ALTER TABLE rusty_fluxer_canonical_admin_audit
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
      OR (action='list_audit_logs' AND target_type='audit_log' AND target_id=0 AND found IS NULL
       AND page_limit IS NOT NULL AND page_offset IS NOT NULL AND result_count IS NOT NULL AND total_count IS NOT NULL)
    ))
 );
CREATE OR REPLACE VIEW rusty_fluxer_admin_events WITH (security_invoker=true) AS
 SELECT e.*,NULL::text AS resolution,NULL::bigint AS duplicate_of,NULL::text AS outcome,NULL::boolean AS notify_reporter,
 'read'::text AS access FROM rusty_fluxer_canonical_admin_audit e
 UNION ALL
 SELECT log_id,actor_id,'report',report_id,'resolve_report',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,
 created_at,(SELECT r.report_type FROM rusty_fluxer_stock_admin_reports r WHERE r.report_id=d.report_id),1::smallint,resolution,duplicate_of,outcome,notify_reporter,'write'
 FROM rusty_fluxer_report_resolutions d;
