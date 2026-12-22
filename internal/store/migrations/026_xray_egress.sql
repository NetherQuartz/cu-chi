-- AWG and XHTTP can coexist on older servers. Share only the encrypted
-- registration in servers, never the desired or confirmed routing policy.
ALTER TABLE xray_nodes
 ADD COLUMN egress_mode text NOT NULL DEFAULT 'direct' CHECK (egress_mode IN ('direct','warp')),
 ADD COLUMN applied_egress_mode text NOT NULL DEFAULT 'direct' CHECK (applied_egress_mode IN ('direct','warp')),
 ADD COLUMN egress_error text NOT NULL DEFAULT '',
 -- A lost worker may already have activated WARP. Never infer direct from
 -- a failed retry until the remote state has been confirmed again.
 ADD COLUMN warp_attempt bigint NOT NULL DEFAULT 0,
 ADD CONSTRAINT xray_egress_transport CHECK (
    transport='xhttp' OR (egress_mode='direct' AND applied_egress_mode='direct')
 );
