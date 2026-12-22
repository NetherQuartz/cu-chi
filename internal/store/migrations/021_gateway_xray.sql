-- Keep the last successfully deployed server, including its name after archival.
ALTER TABLE gateways
 ADD COLUMN desired_xray_id uuid REFERENCES servers(id),
 ADD COLUMN applied_xray_id uuid REFERENCES servers(id),
 ADD CHECK (desired_xray_id IS NULL OR desired_profile_id IS NULL),
 ADD CHECK (applied_xray_id IS NULL OR applied_profile_id IS NULL);

-- A gateway is never a subscriber. While switching, both the old and new
-- server can have a grant. Only the selected grant survives a successful job.
CREATE TABLE gateway_xray_peers (
 gateway_id uuid NOT NULL REFERENCES gateways(id),
 server_id uuid NOT NULL REFERENCES xray_nodes(server_id) ON DELETE CASCADE,
 secret bytea NOT NULL,
 revision bigint NOT NULL,
 PRIMARY KEY (gateway_id, server_id)
);
