-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Only newly emitted typed reads. Legacy UUID/quota events are never copied.
ALTER TABLE rusty_fluxer_stock_admin_roles ADD COLUMN audit_log_view BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE rusty_fluxer_canonical_admin_audit (
    log_id BIGINT PRIMARY KEY CHECK (log_id > 0),
    actor_id BIGINT NOT NULL CHECK (actor_id > 0),
    target_type TEXT NOT NULL CHECK (target_type IN ('user','audit_log')),
    target_id BIGINT NOT NULL CHECK (target_id >= 0),
    action TEXT NOT NULL CHECK (action IN ('get_user','list_audit_logs','get_audit_log')),
    found BOOLEAN,
    page_limit INTEGER CHECK (page_limit BETWEEN 1 AND 200),
    page_offset INTEGER CHECK (page_offset BETWEEN 0 AND 100000),
    result_count INTEGER CHECK (result_count BETWEEN 0 AND 200),
    total_count BIGINT CHECK (total_count >= 0),
    filter_actor BIGINT CHECK (filter_actor >= 0),
    filter_kind TEXT CHECK (filter_kind IN ('user','audit_log')),
    filter_target BIGINT CHECK (filter_target >= 0),
    filter_access TEXT CHECK (filter_access IN ('read','write')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (
      (action='get_user' AND target_type='user' AND target_id>0 AND found IS NOT NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='get_audit_log' AND target_type='audit_log' AND target_id>0 AND found IS NULL
       AND page_limit IS NULL AND page_offset IS NULL AND result_count IS NULL AND total_count IS NULL
       AND filter_actor IS NULL AND filter_kind IS NULL AND filter_target IS NULL AND filter_access IS NULL)
      OR (action='list_audit_logs' AND target_type='audit_log' AND target_id=0 AND found IS NULL
       AND page_limit IS NOT NULL AND page_offset IS NOT NULL AND result_count IS NOT NULL AND total_count IS NOT NULL)
    )
);
CREATE INDEX rusty_canonical_audit_recent ON rusty_fluxer_canonical_admin_audit(created_at DESC,log_id DESC);
CREATE INDEX rusty_canonical_audit_actor ON rusty_fluxer_canonical_admin_audit(actor_id,created_at DESC,log_id DESC);
CREATE INDEX rusty_canonical_audit_target ON rusty_fluxer_canonical_admin_audit(target_type,target_id,created_at DESC,log_id DESC);
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='rusty_app') THEN
  REVOKE ALL ON rusty_fluxer_canonical_admin_audit FROM rusty_app;
  GRANT SELECT(log_id,actor_id,target_type,target_id,action,found,page_limit,page_offset,result_count,total_count,filter_actor,filter_kind,filter_target,filter_access,created_at),
        INSERT(log_id,actor_id,target_type,target_id,action,found,page_limit,page_offset,result_count,total_count,filter_actor,filter_kind,filter_target,filter_access)
   ON rusty_fluxer_canonical_admin_audit TO rusty_app;
 END IF;
END
$$;
