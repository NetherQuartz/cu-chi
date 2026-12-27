-- A rollback to a 028 worker updates checked_at, passed and tested without
-- writing per-service details. Never require old probes to match a newer
-- worker's control list. Only display those details for their own sample.
ALTER TABLE warp_watch ADD COLUMN details_at timestamptz;
UPDATE warp_watch SET details_at=checked_at;
ALTER TABLE warp_watch
 DROP CONSTRAINT warp_watch_check1,
 ADD CONSTRAINT warp_watch_sample_controls CHECK (
    details_at IS DISTINCT FROM checked_at OR controls IS NULL OR
    (tested=3 AND cardinality(controls)=passed AND controls <@ ARRAY['google','apple','aws'])
 );
