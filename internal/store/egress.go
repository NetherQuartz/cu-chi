package store

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
)

// Changing egress preserves endpoint, all AWG keys and profile revisions.
func (s *Store) QueueEgress(ctx context.Context, u User, id, mode string) (string, error) {
	return s.QueueEgressVia(ctx, u, id, mode, OutboundChoice{})
}

func (s *Store) QueueEgressVia(ctx context.Context, u User, id, mode string, exit OutboundChoice) (string, error) {
	if u.Role != "admin" || (mode != "direct" && mode != "warp" && mode != "outbound") {
		return "", ErrConflict
	}
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var ready, busy, xrayWarp bool
	var failure string
	var desired, applied, desiredID, appliedID string
	err = tx.QueryRow(ctx, `SELECT vpn_state='ready',egress_mode,applied_egress_mode,vpn_error,COALESCE(outbound_id::text,''),COALESCE(applied_outbound_id::text,''),
 EXISTS(SELECT 1 FROM jobs WHERE server_id=servers.id AND status IN ('queued','running')),
 EXISTS(SELECT 1 FROM xray_nodes WHERE server_id=servers.id AND
   (egress_mode='warp' OR applied_egress_mode='warp' OR warp_attempt<>0))
 FROM servers WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&ready, &desired, &applied, &failure, &desiredID, &appliedID, &busy, &xrayWarp)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	// Legacy mixed nodes share one registration. Never run two WARP peers
	// with its key, including while a previous change remains unconfirmed.
	if !ready || mode == "warp" && xrayWarp {
		return "", ErrConflict
	}
	if mode == desired && exit.ID == desiredID && (busy || mode == applied && exit.ID == appliedID && failure == "") {
		return "", ErrConflict
	}
	if err = prepareOutbound(ctx, tx, id, "awg", mode, exit); err != nil {
		return "", err
	}
	// A second explicit selection supersedes a queued change. The single worker
	// and generation fencing serialize in-flight changes, including turning off.
	if _, err = tx.Exec(ctx, `UPDATE servers SET egress_mode=$2,outbound_id=NULLIF($3,'')::uuid,desired_generation=desired_generation+1,vpn_error='' WHERE id=$1`, id, mode, exit.ID); err != nil {
		return "", err
	}
	job, err := enqueue(ctx, tx, id, u.ID, "sync")
	if err != nil {
		return "", err
	}
	if err = audit(ctx, tx, u.ID, "server.egress_"+mode+"_queued", id); err != nil {
		return "", err
	}
	return job, tx.Commit(ctx)
}

// First registration is immutable and encrypted under a server-specific namespace.
func (s *Store) SaveWarpConfig(ctx context.Context, id string, encrypted []byte) ([]byte, error) {
	var saved []byte
	err := s.Pool.QueryRow(ctx, `UPDATE servers SET encrypted_warp_config=COALESCE(encrypted_warp_config,$2) WHERE id=$1 AND deleted_at IS NULL RETURNING encrypted_warp_config`, id, encrypted).Scan(&saved)
	return saved, err
}
