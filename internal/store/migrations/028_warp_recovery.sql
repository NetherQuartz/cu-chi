-- One persistent, revision-fenced operation per route. Never use a change of
-- egress mode or a new registration as a repair mechanism.
CREATE TABLE warp_watch (
 server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 protocol text NOT NULL CHECK(protocol IN ('awg','xhttp')),
 revision bigint NOT NULL,
 checked_at timestamptz,
 result text NOT NULL DEFAULT '',
 passed smallint NOT NULL DEFAULT 0,
 tested smallint NOT NULL DEFAULT 0 CHECK(tested IN (0,3) AND passed BETWEEN 0 AND tested),
 trace_ip inet,
 external_ip inet,
 bad_count int NOT NULL DEFAULT 0,
 auto_locked boolean NOT NULL DEFAULT false,
 last_auto timestamptz,
 previous_auto timestamptz,
 next_check timestamptz,
 state text NOT NULL DEFAULT '' CHECK(state IN ('','queued','running','verifying','failed','recovered','cancelled')),
 reconnect_error text NOT NULL DEFAULT '' CHECK(reconnect_error IN ('','management','configuration','host_key_mismatch','data','partial','off')),
 request_id uuid,
 requested_at timestamptz,
 started_at timestamptz,
 automatic boolean NOT NULL DEFAULT false,
 attempts int NOT NULL DEFAULT 0,
 PRIMARY KEY (server_id,protocol)
);
CREATE INDEX warp_watch_queue ON warp_watch(requested_at) WHERE state IN ('queued','running');

CREATE TABLE warp_exit_history (
 server_id uuid NOT NULL,
 protocol text NOT NULL,
 observed_at timestamptz NOT NULL,
 trace_ip inet,
 external_ip inet,
 PRIMARY KEY(server_id,protocol,observed_at),
 FOREIGN KEY (server_id,protocol) REFERENCES warp_watch(server_id,protocol) ON DELETE CASCADE,
 CHECK (trace_ip IS NOT NULL OR external_ip IS NOT NULL)
);

ALTER TABLE notifications DROP CONSTRAINT notifications_kind_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_kind_check CHECK(kind IN (
 'outage','management','recovery','reminder','test','job_failed','xray_available',
 'awg_profile_update','host_offline','host_recovered','warp_offline','warp_recovered','warp_reconnect_failed'
));
