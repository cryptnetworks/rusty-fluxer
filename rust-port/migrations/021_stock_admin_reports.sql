-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Read-only report catalog; report intake and moderation remain separate.
ALTER TABLE rusty_fluxer_stock_admin_roles ADD COLUMN report_view BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE rusty_fluxer_stock_admin_reports (
    report_id BIGINT PRIMARY KEY CHECK (report_id > 0),
    status SMALLINT NOT NULL CHECK (status IN (0, 1)),
    report_type SMALLINT NOT NULL CHECK (report_type IN (0, 1, 2)),
    reported_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ,
    wire JSONB NOT NULL CHECK (
        jsonb_typeof(wire) = 'object' AND wire ?& ARRAY['report_id','status','report_type','reported_at'] AND octet_length(wire::text) <= 65536
        AND wire->>'report_id' = report_id::text
        AND (wire->>'reported_at')::timestamptz = reported_at
        AND (wire->>'status')::smallint = status
        AND (wire->>'report_type')::smallint = report_type
    ),
    CHECK (status = 0 OR resolved_at IS NOT NULL)
);
CREATE INDEX rusty_fluxer_reports_by_reported ON rusty_fluxer_stock_admin_reports (reported_at DESC, report_id DESC);
CREATE INDEX rusty_fluxer_reports_by_status ON rusty_fluxer_stock_admin_reports (status, reported_at DESC, report_id DESC);
ALTER TABLE rusty_fluxer_stock_admin_audit DROP CONSTRAINT rusty_fluxer_stock_admin_audit_action_check;
ALTER TABLE rusty_fluxer_stock_admin_audit ADD CONSTRAINT rusty_fluxer_stock_admin_audit_action_check
    CHECK (action IN ('search_users','search_guilds','get_guild','get_user','search_reports'));
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rusty_app') THEN
        REVOKE ALL ON rusty_fluxer_stock_admin_reports FROM rusty_app;
        GRANT SELECT ON rusty_fluxer_stock_admin_reports TO rusty_app;
    END IF;
END
$$;
