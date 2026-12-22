package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// MemoryTarget reads just the pinned SSH target for a deployed XHTTP server.
// The caller holds BeginServerUse until the read-only SSH operation is over.
func (s *Store) MemoryTarget(ctx context.Context, actor, id string) (Target, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Target{}, err
	}
	defer tx.Rollback(ctx)
	var t Target
	err = tx.QueryRow(ctx, `SELECT s.id::text,s.hostname,s.ssh_port,s.ssh_user,s.host_key_fingerprint,
 s.ssh_auth_method,COALESCE(s.ssh_key_id::text,''),COALESCE(k.encrypted_private_key,s.encrypted_private_key)
 FROM servers s JOIN xray_nodes n ON n.server_id=s.id
 LEFT JOIN ssh_keys k ON k.id=s.ssh_key_id
 WHERE s.id=$1 AND s.deleted_at IS NULL AND n.transport='xhttp' AND n.applied>0`, id).Scan(
		&t.ID, &t.Hostname, &t.SSHPort, &t.SSHUser, &t.Fingerprint, &t.AuthMethod, &t.SSHKeyID, &t.EncryptedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	if err != nil {
		return Target{}, err
	}
	if err = audit(ctx, tx, actor, "server.memory_check", id); err != nil {
		return Target{}, err
	}
	return t, tx.Commit(ctx)
}
