package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *Store) DeleteDevice(ctx context.Context, u User, id string) error {
	_, err := s.RemoveDevice(ctx, u, id, false)
	return err
}

// RemoveDevice retains the strict revoke-first behavior unless local is explicit.
// A true result means at least one remote revocation is unconfirmed, including
// credentials on an archived VPS that we can no longer contact.
func (s *Store) RemoveDevice(ctx context.Context, u User, id string, local bool) (bool, error) {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var gateway, active, archived bool
	err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM gateways WHERE device_id=d.id),
 EXISTS(SELECT 1 FROM profiles WHERE device_id=d.id AND state NOT IN ('revoked','archived'))
   OR EXISTS(SELECT 1 FROM xray_devices WHERE device_id=d.id),
 EXISTS(SELECT 1 FROM profiles WHERE device_id=d.id AND state='archived')
   OR EXISTS(SELECT 1 FROM archived_xray_devices WHERE device_id=d.id)
 FROM devices d WHERE d.id=$1 AND (d.user_id=$2 OR $3) FOR UPDATE`, id, u.ID, u.Role == "admin").Scan(&gateway, &active, &archived)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if gateway || (active && !local) {
		return false, ErrConflict
	}
	if active {
		if err = queueDeviceRemoval(ctx, tx, id, u.ID); err != nil {
			return false, err
		}
	}
	// Traffic history is keyed independently by the original device UUID.
	if _, err = tx.Exec(ctx, "DELETE FROM profiles WHERE device_id=$1", id); err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM devices WHERE id=$1", id); err != nil {
		return false, err
	}
	if err = audit(ctx, tx, u.ID, "device.deleted", id); err != nil {
		return false, err
	}
	return active || archived, tx.Commit(ctx)
}

func queueDeviceRemoval(ctx context.Context, tx pgx.Tx, deviceID, actor string) error {
	// Fence in-flight snapshots, including retries for peers already revoking
	// on older servers. Coalesce multiple removals into one sync per server.
	rows, err := tx.Query(ctx, `WITH changed AS (
 UPDATE servers SET desired_generation=desired_generation+1
 WHERE deleted_at IS NULL AND id IN (
  SELECT server_id FROM profiles WHERE device_id=$1 AND state NOT IN ('revoked','archived'))
 RETURNING id,desired_generation)
 INSERT INTO pending_device_removals(server_id,generation,actor_id)
 SELECT id,desired_generation,$2 FROM changed
 ON CONFLICT(server_id) DO UPDATE SET generation=excluded.generation,actor_id=excluded.actor_id,retry_after=now()
 RETURNING server_id::text`, deviceID, actor)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err = enqueue(ctx, tx, id, actor, "sync"); err != nil {
			return err
		}
	}

	// A previously revoked Xray device already has a pending revision.
	// Removing its token must not restart nodes that applied it successfully.
	var desired bool
	err = tx.QueryRow(ctx, "DELETE FROM xray_devices WHERE device_id=$1 RETURNING desired", deviceID).Scan(&desired)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err == nil && desired {
		_, err = tx.Exec(ctx, "UPDATE xray_nodes SET revision=(SELECT nextval('xray_revision')),retry_at=now(),error=''")
	}
	return err
}

// Once ordinary retries are exhausted, leave the queue free for monitoring,
// SSH checks and server edits. A successful connection requeues the removal.
func retryDeviceRemoval(ctx context.Context, tx pgx.Tx, serverID string) error {
	var actor string
	err := tx.QueryRow(ctx, `SELECT r.actor_id::text FROM pending_device_removals r
 JOIN servers s ON s.id=r.server_id
 WHERE r.server_id=$1 AND s.deleted_at IS NULL AND s.applied_generation<r.generation
 AND r.retry_after<=now()
 AND NOT EXISTS(SELECT 1 FROM jobs WHERE server_id=$1 AND status IN ('queued','running'))
 FOR UPDATE OF r SKIP LOCKED`, serverID).Scan(&actor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = enqueue(ctx, tx, serverID, actor, "sync"); err != nil {
		return err
	}
	// Bound repeated application failures even if SSH stays healthy.
	_, err = tx.Exec(ctx, "UPDATE pending_device_removals SET retry_after=now()+interval '1 hour' WHERE server_id=$1", serverID)
	return err
}
