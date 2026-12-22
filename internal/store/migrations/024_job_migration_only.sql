-- Only the revocation side of a cross-server reissue may be quiet.
-- Unknown or mixed legacy requests stay actionable.
ALTER TABLE jobs ADD COLUMN migration_only boolean NOT NULL DEFAULT false
 CHECK (NOT migration_only OR kind='sync');
UPDATE jobs j SET migration_only=true WHERE j.kind='sync' AND EXISTS (
 SELECT 1 FROM notifications n WHERE n.kind='job_failed' AND n.operation='migration_cleanup'
 AND n.event_key='job:'||j.id::text
);
CREATE INDEX jobs_latest_server ON jobs(server_id,created_at DESC);
