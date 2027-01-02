package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var (
	ErrGuarded   = errors.New("server firewall protects this port")
	ErrGuardPort = errors.New("invalid or unavailable SSH port")
)

type Hardening struct {
	HardeningEnabled      bool   `json:"hardening_enabled"`
	HardeningSource       string `json:"hardening_source"`
	HardeningOriginalPort int    `json:"hardening_original_port"`
	HardeningState        string `json:"hardening_state"`
	HardeningError        string `json:"hardening_error"`
}

type HardeningJob struct {
	ID, Operation, PreviousSource          string
	Enabled, RestrictSSH, WasEnabled, Xray bool
	Port, OriginalPort, AWGPort            int
}

// Server registration, edits and queueing share vpnTx. Do not let another
// inventory entry take an address needed for the new connection or rollback.
func checkGuardAddress(ctx context.Context, tx pgx.Tx, v Server) error {
	var reserved bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM server_hardening h JOIN servers s ON s.id=h.server_id
 WHERE s.deleted_at IS NULL AND s.hostname=$1 AND s.id<>$2
 AND ((h.enabled AND h.original_port=$3) OR (h.state IN ('queued','running') AND $3 IN (h.original_port,h.desired_port))))`, v.Hostname, v.ID, v.SSHPort).Scan(&reserved)
	if err == nil && reserved {
		return ErrGuardPort
	}
	return err
}

func checkGuardChange(ctx context.Context, tx pgx.Tx, id string, sshPort int) error {
	var pending, protected bool
	err := tx.QueryRow(ctx, `SELECT h.state IN ('queued','running'), h.enabled AND s.ssh_port<>$2
 FROM server_hardening h JOIN servers s ON s.id=h.server_id WHERE s.id=$1`, id, sshPort).Scan(&pending, &protected)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if pending {
		return ErrServerBusy
	}
	if protected && sshPort != 0 {
		return ErrGuarded
	}
	return nil
}

// A protocol may be reconciled, but first-time installation would introduce a
// new public port absent from the approved rules.
func checkGuardProtocol(ctx context.Context, tx pgx.Tx, id string, xray bool) error {
	var dedicated bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM outbound_nodes WHERE server_id=$1)", id).Scan(&dedicated); err != nil {
		return err
	}
	if dedicated {
		return ErrOutboundDedicated
	}
	var blocked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM server_hardening h JOIN servers s ON h.server_id=s.id
 WHERE s.id=$1 AND (h.enabled OR h.state IN ('queued','running')) AND
 CASE WHEN $2 THEN NOT EXISTS (SELECT 1 FROM xray_nodes WHERE server_id=s.id) ELSE s.endpoint='' END)`, id, xray).Scan(&blocked)
	if err == nil && blocked {
		return ErrGuarded
	}
	return err
}

func (s *Store) QueueHardening(ctx context.Context, u User, id string, revision int64, enabled bool, port int, restrict bool, awgPort int, xray bool) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = lockServerEdit(ctx, tx, id); err != nil {
		return err
	}
	var rev int64
	var current, original int
	var active, busy, hasXray bool
	var actualAWG int
	var host string
	err = tx.QueryRow(ctx, `SELECT s.edit_revision,s.hostname,s.ssh_port,
 CASE WHEN h.enabled THEN h.original_port ELSE s.ssh_port END,COALESCE(h.enabled,false),
 COALESCE(h.state IN ('queued','running'),false) OR EXISTS(SELECT 1 FROM outbound_nodes o WHERE o.server_id=s.id AND o.state IN ('queued','running')),
 CASE WHEN s.endpoint<>'' THEN s.vpn_port
 WHEN EXISTS(SELECT 1 FROM outbound_nodes o WHERE o.server_id=s.id AND o.applied>0) THEN 51820 ELSE 0 END, EXISTS(SELECT 1 FROM xray_nodes WHERE server_id=s.id)
 FROM servers s LEFT JOIN server_hardening h ON h.server_id=s.id WHERE s.id=$1 AND s.deleted_at IS NULL FOR UPDATE OF s`, id).Scan(&rev, &host, &current, &original, &active, &busy, &actualAWG, &hasXray)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if rev != revision {
		return ErrServerChanged
	}
	if busy {
		return ErrServerBusy
	}
	if !enabled {
		if !active {
			return ErrConflict
		}
		port, restrict = original, false
	} else if !hasXray && actualAWG == 0 {
		return ErrConflict
	} else if actualAWG != awgPort || hasXray != xray {
		return ErrServerChanged
	}
	if port < 1 || port > 65535 || port == 443 || original == 443 || (port < 1024 && port != current && port != original) {
		return ErrGuardPort
	}
	var taken bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM servers WHERE deleted_at IS NULL AND hostname=$1 AND id<>$2 AND ssh_port IN ($3,$4))`, host, id, port, original).Scan(&taken)
	if err != nil {
		return err
	}
	if taken {
		return ErrGuardPort
	}
	if err = checkGuardAddress(ctx, tx, Server{ID: id, Hostname: host, SSHPort: port}); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO server_hardening(server_id,operation,actor_id,state,desired_enabled,desired_port,restrict_ssh,original_port)
 VALUES($1,gen_random_uuid(),$2,'queued',$3,$4,$5,$6)
 ON CONFLICT(server_id) DO UPDATE SET operation=excluded.operation,actor_id=excluded.actor_id,state='queued',
 requested_at=now(),error='',desired_enabled=excluded.desired_enabled,desired_port=excluded.desired_port,
 restrict_ssh=excluded.restrict_ssh, original_port=excluded.original_port`, id, u.ID, enabled, port, restrict, original)
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, u.ID, "server.hardening_requested", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Only the elected worker consumes this queue. A running operation after
// restart reuses the same token so the VPS can acknowledge a lost commit.
func (s *Store) NextHardening(ctx context.Context) (HardeningJob, error) {
	var j HardeningJob
	err := s.Pool.QueryRow(ctx, `UPDATE server_hardening h SET state='running' FROM servers s
 WHERE s.id=h.server_id AND s.deleted_at IS NULL AND h.server_id=(
 SELECT server_id FROM server_hardening WHERE state IN ('queued','running') ORDER BY requested_at LIMIT 1)
 RETURNING s.id,h.operation,h.enabled,h.source,h.desired_enabled,h.desired_port,h.restrict_ssh,h.original_port,
 CASE WHEN s.endpoint<>'' THEN s.vpn_port
 WHEN EXISTS(SELECT 1 FROM outbound_nodes o WHERE o.server_id=s.id AND o.applied>0) THEN 51820 ELSE 0 END, EXISTS(SELECT 1 FROM xray_nodes WHERE server_id=s.id)`).
		Scan(&j.ID, &j.Operation, &j.WasEnabled, &j.PreviousSource, &j.Enabled, &j.Port, &j.RestrictSSH, &j.OriginalPort, &j.AWGPort, &j.Xray)
	return j, err
}

func (s *Store) FinishHardening(ctx context.Context, j HardeningJob, source, failure string) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var actor string
	err = tx.QueryRow(ctx, `UPDATE server_hardening SET state=CASE WHEN $3='' THEN 'ready' ELSE 'failed' END,error=$3,
 enabled=CASE WHEN $3='' THEN desired_enabled ELSE enabled END,
 source=CASE WHEN $3='' THEN $4 ELSE source END
 WHERE server_id=$1 AND operation=$2 AND state='running' RETURNING actor_id`, j.ID, j.Operation, failure, source).Scan(&actor)
	if err != nil {
		return err
	}
	action := "server.hardening_failed"
	if failure == "" {
		action = "server.hardened"
		if !j.Enabled {
			action = "server.hardening_disabled"
		}
		if _, err = tx.Exec(ctx, `UPDATE servers SET ssh_port=$2,edit_revision=edit_revision+1 WHERE id=$1 AND deleted_at IS NULL`, j.ID, j.Port); err != nil {
			return err
		}
	}
	if err = audit(ctx, tx, actor, action, j.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
