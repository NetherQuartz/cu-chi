-- A dedicated exit never participates in profile issuance or Xray publication.
CREATE TABLE outbound_nodes (
 server_id uuid PRIMARY KEY REFERENCES servers(id),
 public_key text,
 encrypted_key bytea,
 state text NOT NULL DEFAULT 'new' CHECK(state IN ('new','queued','running','ready','failed','deleted')),
 generation bigint NOT NULL DEFAULT 0,
 applied bigint NOT NULL DEFAULT 0 CHECK(applied>=0 AND applied<=generation),
 applied_at timestamptz,
 attempts integer NOT NULL DEFAULT 0,
 retry_at timestamptz NOT NULL DEFAULT now(),
 run_token uuid,
 error text NOT NULL DEFAULT '',
 CHECK (state IN ('new','deleted') OR (public_key IS NOT NULL AND encrypted_key IS NOT NULL))
);

-- Keep a separate key even on legacy mixed entry servers. Keep both peer
-- authorizations until an entry confirms which snapshot it actually installed.
CREATE TABLE outbound_links (
 exit_id uuid NOT NULL REFERENCES outbound_nodes(server_id),
 entry_id uuid NOT NULL REFERENCES servers(id) CHECK(entry_id<>exit_id),
 protocol text NOT NULL CHECK(protocol IN ('awg','xray')),
 public_key text NOT NULL UNIQUE,
 encrypted_key bytea NOT NULL,
 slot integer NOT NULL CHECK(slot BETWEEN 2 AND 65534),
 generation bigint NOT NULL,
 PRIMARY KEY (exit_id,entry_id,protocol),
 UNIQUE (exit_id,slot)
);

ALTER TABLE servers
 DROP CONSTRAINT servers_egress_mode_check,
 DROP CONSTRAINT servers_applied_egress_mode_check,
 ADD COLUMN outbound_id uuid REFERENCES outbound_nodes(server_id),
 ADD COLUMN applied_outbound_id uuid REFERENCES outbound_nodes(server_id),
 ADD CONSTRAINT servers_egress_mode_check CHECK(egress_mode IN ('direct','warp','outbound') AND (egress_mode='outbound')=(outbound_id IS NOT NULL)),
 ADD CONSTRAINT servers_applied_egress_mode_check CHECK(applied_egress_mode IN ('direct','warp','outbound') AND (applied_egress_mode='outbound')=(applied_outbound_id IS NOT NULL));
ALTER TABLE xray_nodes
 DROP CONSTRAINT xray_nodes_egress_mode_check,
 DROP CONSTRAINT xray_nodes_applied_egress_mode_check,
 DROP CONSTRAINT xray_egress_transport,
 ADD COLUMN outbound_id uuid REFERENCES outbound_nodes(server_id),
 ADD COLUMN applied_outbound_id uuid REFERENCES outbound_nodes(server_id),
 ADD CONSTRAINT xray_nodes_egress_mode_check CHECK(egress_mode IN ('direct','warp','outbound') AND (egress_mode='outbound')=(outbound_id IS NOT NULL)),
 ADD CONSTRAINT xray_nodes_applied_egress_mode_check CHECK(applied_egress_mode IN ('direct','warp','outbound') AND (applied_egress_mode='outbound')=(applied_outbound_id IS NOT NULL)),
 ADD CONSTRAINT xray_egress_transport CHECK(transport='xhttp' OR (egress_mode<>'warp' AND applied_egress_mode<>'warp'));
ALTER TABLE health_state ADD COLUMN outbound_id uuid REFERENCES outbound_nodes(server_id);
ALTER TABLE xray_warp_health ADD COLUMN outbound_id uuid REFERENCES outbound_nodes(server_id);
