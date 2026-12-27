-- Match diagnostics to their own measurement even across a portal rollback.
-- Pre-upgrade service counts alone cannot authorize an automatic restart.
ALTER TABLE warp_watch
 ADD COLUMN diagnostics_at timestamptz,
 ADD COLUMN diagnostics jsonb,
 ADD COLUMN recent_failures jsonb NOT NULL DEFAULT '[]'::jsonb
 CHECK (jsonb_typeof(recent_failures)='array' AND jsonb_array_length(recent_failures)<=10);

UPDATE warp_watch SET
 bad_count=0, retry_at=NULL,
 state=CASE WHEN automatic AND state='queued' THEN 'cancelled' ELSE state END,
 next_check=CASE WHEN state IN ('running','verifying') THEN next_check ELSE now() END,
 recent_failures=CASE WHEN last_failure IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(last_failure) END;
