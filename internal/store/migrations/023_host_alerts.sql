-- Host observations are independent of the synthetic AmneziaWG tunnel probe.
ALTER TABLE monitor_state
 ADD COLUMN was_active boolean NOT NULL DEFAULT false,
 ADD COLUMN failed_since timestamptz,
 ADD COLUMN incident_id uuid,
 ADD COLUMN recoveries integer NOT NULL DEFAULT 0;

-- Previous counts include inactive and historical VPS failures.
UPDATE monitor_state SET failures=0;

ALTER TABLE notifications DROP CONSTRAINT notifications_kind_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_kind_check
 CHECK(kind IN ('outage','management','recovery','reminder','test','job_failed','xray_available','awg_profile_update','host_offline','host_recovered'));
