ALTER TABLE xray_nodes
 ADD COLUMN transport text NOT NULL DEFAULT 'reality',
 ADD COLUMN domain text NOT NULL DEFAULT '',
 ADD CONSTRAINT xray_transport_domain CHECK (
    (transport='reality' AND domain='')
    OR (transport='xhttp' AND length(domain) BETWEEN 1 AND 253)
 );
