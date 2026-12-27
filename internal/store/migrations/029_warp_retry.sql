-- Store the most recent starts, newest first. The rolling cap spans incidents
-- and configuration revisions. Older workers still use the original columns.
ALTER TABLE warp_watch
 ADD COLUMN auto_starts timestamptz[] NOT NULL DEFAULT '{}' CHECK (cardinality(auto_starts) <= 6),
 ADD COLUMN auto_attempts integer NOT NULL DEFAULT 0 CHECK (auto_attempts >= 0),
 ADD COLUMN retry_at timestamptz,
 ADD COLUMN controls text[] CHECK (controls IS NULL OR
   (tested=3 AND cardinality(controls)=passed AND controls <@ ARRAY['google','apple','aws'])),
 ADD COLUMN last_failure jsonb;

UPDATE warp_watch SET
 auto_starts=array_remove(ARRAY[last_auto,previous_auto],NULL),
 auto_attempts=CASE WHEN auto_locked AND automatic AND last_auto IS NOT NULL THEN 1 ELSE 0 END,
 bad_count=0,
 state=CASE WHEN automatic AND state='queued' THEN 'cancelled' ELSE state END,
 next_check=CASE WHEN state IN ('running','verifying') THEN next_check ELSE now() END;
