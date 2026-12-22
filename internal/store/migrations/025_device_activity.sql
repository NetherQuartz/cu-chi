-- Activity history survives a node replacement. The current counter baseline
-- belongs to a particular server and disappears with that node or device.
ALTER TABLE devices ADD COLUMN xray_last_seen timestamptz;
ALTER TABLE xray_nodes ADD COLUMN activity_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE xray_peer_counters (
 server_id uuid NOT NULL REFERENCES xray_nodes(server_id) ON DELETE CASCADE,
 device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 label text NOT NULL CHECK (label ~ '^[0-9a-f]{32}$'),
 epoch text, observed_at timestamptz, last_seen timestamptz,
 uplink bigint NOT NULL DEFAULT 0 CHECK (uplink >= 0),
 downlink bigint NOT NULL DEFAULT 0 CHECK (downlink >= 0),
 PRIMARY KEY (device_id,server_id),
 UNIQUE (server_id,label)
);
