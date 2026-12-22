-- Full AWG snapshots omit deleted peers. Keep only the generation to apply,
-- so an offline VPS can catch up without retaining any device credentials.
CREATE TABLE pending_device_removals (
 server_id uuid PRIMARY KEY REFERENCES servers(id),
 generation bigint NOT NULL,
 actor_id uuid NOT NULL REFERENCES users(id),
 retry_after timestamptz NOT NULL DEFAULT now()
);
