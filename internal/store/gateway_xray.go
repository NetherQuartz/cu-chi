package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Grant access to one published, ready server. A retry or a VM image update
// with an existing grant never rotates its identity or restarts the server.
func grantGatewayXray(ctx context.Context, tx pgx.Tx, id, server string, seed []byte) error {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM gateway_xray_peers
 WHERE gateway_id=$1 AND server_id=$2) FROM xray_nodes
 WHERE server_id=$2 AND published AND applied=revision AND applied>0 AND error=''`, id, server).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) || len(seed) == 0 {
		return ErrConflict
	}
	if err != nil || exists {
		return err
	}
	_, err = tx.Exec(ctx, `WITH updated AS (
 UPDATE xray_nodes SET revision=nextval('xray_revision'),retry_at=now()
 WHERE server_id=$2 RETURNING server_id,revision
 ) INSERT INTO gateway_xray_peers(gateway_id,server_id,secret,revision)
 SELECT $1,server_id,$3,revision FROM updated`, id, server, seed)
	return err
}

const gatewayXrayReady = ` FROM gateway_xray_peers p
 JOIN xray_nodes n ON n.server_id=p.server_id JOIN servers s ON s.id=n.server_id
 WHERE p.gateway_id=$1 AND p.server_id=$2 AND n.applied>=p.revision
 AND n.published AND s.deleted_at IS NULL`

func (s *Store) GatewayXray(ctx context.Context, g Gateway) (XNode, []byte, error) {
	var n XNode
	var secret []byte
	err := s.Pool.QueryRow(ctx, `SELECT n.server_id,s.hostname,n.transport,n.domain,n.sni,n.public_key,n.short_id,p.secret`+
		gatewayXrayReady, g.ID, g.DesiredXrayID).Scan(&n.ID, &n.Host, &n.Transport, &n.Domain, &n.SNI, &n.Public, &n.Short, &secret)
	return n, secret, err
}

// Keep the last confirmed grant on failure. Queue revocations per old server
// independently of the VM so a dead VPS cannot block a switch.
func pruneGatewayXray(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `WITH dropped AS (
 DELETE FROM gateway_xray_peers p USING gateways g
 WHERE p.gateway_id=g.id AND g.id=$1 AND p.server_id IS DISTINCT FROM g.applied_xray_id
 RETURNING p.server_id
 ) UPDATE xray_nodes SET revision=nextval('xray_revision'),retry_at=now()
 WHERE server_id IN (SELECT server_id FROM dropped)`, id)
	return err
}
