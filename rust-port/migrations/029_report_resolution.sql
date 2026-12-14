-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Each immutable decision is also its write audit. No UPDATE on imported evidence.
ALTER TABLE rusty_fluxer_stock_admin_roles ADD COLUMN report_resolve BOOLEAN NOT NULL
 DEFAULT FALSE CHECK (NOT report_resolve OR report_view);
CREATE TABLE rusty_fluxer_report_resolutions (
    report_id BIGINT PRIMARY KEY REFERENCES rusty_fluxer_report_user_snapshots,
    log_id BIGINT NOT NULL UNIQUE CHECK (log_id > 0),
    actor_id BIGINT NOT NULL CHECK (actor_id > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    resolution TEXT NOT NULL CHECK (resolution IN ('duplicate','no_violation','actioned')),
    duplicate_of BIGINT REFERENCES rusty_fluxer_stock_admin_reports,
    outcome TEXT CHECK (outcome IN ('no_violation','removed','warned','restricted','action_taken')),
    notify_reporter BOOLEAN NOT NULL,
    public_comment VARCHAR(512),
    internal_comment VARCHAR(512),
    CHECK (CASE WHEN notify_reporter THEN internal_comment IS NULL ELSE public_comment IS NULL END),
    CHECK ((resolution='duplicate') = (duplicate_of IS NOT NULL) AND duplicate_of IS DISTINCT FROM report_id),
    CHECK (resolution='duplicate' OR (outcome IS NOT NULL AND (resolution='no_violation')=(outcome='no_violation')))
);
CREATE VIEW rusty_fluxer_effective_reports WITH (security_invoker=true) AS
 SELECT r.report_id, CASE WHEN d.log_id IS NULL THEN r.status ELSE 1::smallint END AS status,
 r.report_type,r.reported_at,r.created_at,coalesce(d.created_at,r.resolved_at) AS resolved_at,
 CASE WHEN d.log_id IS NULL THEN r.wire ELSE r.wire || jsonb_build_object(
  'status',1,'resolved_by_admin_id',d.actor_id::text,'public_comment',d.public_comment,
  'resolved_at',to_char(d.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) END AS wire
 FROM rusty_fluxer_stock_admin_reports r LEFT JOIN rusty_fluxer_report_resolutions d USING(report_id);
CREATE VIEW rusty_fluxer_admin_events WITH (security_invoker=true) AS
 SELECT e.*,NULL::text AS resolution,NULL::bigint AS duplicate_of,NULL::text AS outcome,NULL::boolean AS notify_reporter,
 'read'::text AS access FROM rusty_fluxer_canonical_admin_audit e
 UNION ALL
 SELECT log_id,actor_id,'report',report_id,'resolve_report',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,
 created_at,1::smallint,1::smallint,resolution,duplicate_of,outcome,notify_reporter,'write'
 FROM rusty_fluxer_report_resolutions;
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  REVOKE ALL ON rusty_fluxer_report_resolutions FROM rusty_app;
  GRANT INSERT(report_id,log_id,actor_id,resolution,duplicate_of,outcome,notify_reporter,public_comment,internal_comment),
    SELECT(report_id,log_id,actor_id,created_at,resolution,duplicate_of,outcome,notify_reporter,public_comment)
    ON rusty_fluxer_report_resolutions TO rusty_app;
  GRANT SELECT ON rusty_fluxer_admin_events,rusty_fluxer_effective_reports TO rusty_app;
 END IF;
END
$$;
