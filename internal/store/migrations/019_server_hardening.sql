-- The applied policy remains authoritative while the next change is in flight.
CREATE TABLE server_hardening (
 server_id uuid PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
 operation uuid NOT NULL UNIQUE,
 actor_id uuid NOT NULL REFERENCES users(id),
 state text NOT NULL CHECK(state IN ('queued','running','ready','failed')),
 error text NOT NULL DEFAULT '',
 requested_at timestamptz NOT NULL DEFAULT now(),
 desired_enabled boolean NOT NULL,
 desired_port int NOT NULL CHECK(desired_port BETWEEN 1 AND 65535),
 restrict_ssh boolean NOT NULL,
 enabled boolean NOT NULL DEFAULT false,
 original_port int NOT NULL CHECK(original_port BETWEEN 1 AND 65535),
 source text NOT NULL DEFAULT ''
);
