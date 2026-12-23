-- Historical AWG results do not prove which egress the portal expected.
ALTER TABLE health_state ADD COLUMN warp_checked boolean NOT NULL DEFAULT false;

CREATE TABLE xray_warp_health (
 server_id uuid PRIMARY KEY REFERENCES xray_nodes(server_id) ON DELETE CASCADE,
 revision bigint NOT NULL,
 attempted_at timestamptz NOT NULL,
 result text NOT NULL CHECK(result IN ('ok','data','off','management','host_key_mismatch','configuration','skipped')),
 failures integer NOT NULL DEFAULT 0,
 successes integer NOT NULL DEFAULT 0,
 incident_id uuid,
 incident_kind text NOT NULL DEFAULT '' CHECK(incident_kind IN ('','data','management')),
 opened_at timestamptz
);

ALTER TABLE notifications DROP CONSTRAINT notifications_kind_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_kind_check CHECK(kind IN (
 'outage','management','recovery','reminder','test','job_failed','xray_available',
 'awg_profile_update','host_offline','host_recovered','warp_offline','warp_recovered'
));
