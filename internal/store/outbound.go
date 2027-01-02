package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/jackc/pgx/v5"
)

var (
	ErrOutboundInUse       = errors.New("exit still has VPN peers")
	ErrOutboundUnavailable = errors.New("exit unavailable")
	ErrOutboundDedicated   = errors.New("dedicated exit required")
)

type OutboundNode struct {
	State     string     `json:"state"`
	Port      int        `json:"port"`
	AppliedAt *time.Time `json:"applied_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	Links     int        `json:"links"`
}
type OutboundHealth struct {
	Result    string    `json:"result"`
	CheckedAt time.Time `json:"checked_at"`
}
type OutboundKey struct {
	Public    string
	Encrypted []byte
}
type OutboundChoice struct {
	ID  string
	Key OutboundKey
}
type OutboundWork struct {
	ID, Token  string
	Generation int64
	Encrypted  []byte
	Peers      []OutboundPeer
}
type OutboundPeer struct {
	PublicKey, Address string
}
type OutboundProfile struct {
	IP, Address, PublicKey string
	Encrypted              []byte
}

func PeerNamespace(exit, entry, protocol string) string {
	return "outbound-peer:" + exit + ":" + entry + ":" + protocol
}
func slotIP(slot int) string { return fmt.Sprintf("172.30.%d.%d/32", slot/256, slot%256) }

// Avoid aliases at another port on a dedicated host. A pinned host key
// also detects an alias registered by DNS name instead of the numeric IP.
func checkOutboundHost(ctx context.Context, tx pgx.Tx, id, host, pin string, dedicated bool) error {
	if dedicated && !egress.ValidOutboundIP(host) {
		return ErrOutboundDedicated
	}
	var conflict bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM servers s LEFT JOIN outbound_nodes o ON o.server_id=s.id
 WHERE s.deleted_at IS NULL AND s.id<>$1 AND (s.hostname=$2 OR s.host_key_fingerprint=$3)
 AND ($4 OR o.server_id IS NOT NULL))`, id, host, pin, dedicated).Scan(&conflict)
	if err == nil && conflict {
		return ErrOutboundDedicated
	}
	return err
}

func (s *Store) QueueOutbound(ctx context.Context, u User, id string, key OutboundKey) error {
	if u.Role != "admin" || key.Public == "" || len(key.Encrypted) == 0 {
		return ErrConflict
	}
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = checkGuardChangeForExit(ctx, tx, id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE outbound_nodes o SET generation=generation+1, state='queued',retry_at=now(),attempts=0,error='',
 public_key=COALESCE(public_key,$2),encrypted_key=COALESCE(encrypted_key,$3)
 FROM servers s WHERE o.server_id=$1 AND s.id=o.server_id AND s.deleted_at IS NULL AND s.vpn_state='checked'
 AND o.state IN ('new','failed','ready') AND NOT EXISTS(SELECT 1 FROM jobs WHERE server_id=s.id AND status IN ('queued','running'))`, id, key.Public, key.Encrypted)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrOutboundUnavailable
	}
	if err = audit(ctx, tx, u.ID, "server.outbound_queued", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func checkGuardChangeForExit(ctx context.Context, tx pgx.Tx, id string) error {
	var busy bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM server_hardening WHERE server_id=$1 AND state IN ('queued','running'))`, id).Scan(&busy)
	if err == nil && busy {
		return ErrServerBusy
	}
	return err
}

func prepareOutbound(ctx context.Context, tx pgx.Tx, id, protocol, mode string, exit OutboundChoice) error {
	if mode != "outbound" {
		if exit.ID != "" {
			return ErrConflict
		}
		return nil
	}
	if exit.ID == "" || exit.ID == id || exit.Key.Public == "" || len(exit.Key.Encrypted) == 0 {
		return ErrOutboundUnavailable
	}
	if err := checkGuardChangeForExit(ctx, tx, exit.ID); err != nil {
		return err
	}
	var gen int64
	var exists bool
	err := tx.QueryRow(ctx, `SELECT o.generation,EXISTS(SELECT 1 FROM outbound_links WHERE exit_id=o.server_id AND entry_id=$2 AND protocol=$3)
 FROM outbound_nodes o JOIN servers s ON s.id=o.server_id
 WHERE o.server_id=$1 AND s.deleted_at IS NULL AND s.vpn_error='' AND o.applied>0 AND o.state IN ('ready','queued','running')
 FOR UPDATE OF o`, exit.ID, id, protocol).Scan(&gen, &exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOutboundUnavailable
	}
	if err != nil || exists {
		return err
	}
	// Serialized by vpnTx. Allocate the first available /32, reusing a slot
	// only after the previous association has been retired.
	tag, err := tx.Exec(ctx, `INSERT INTO outbound_links(exit_id,entry_id,protocol,public_key,encrypted_key,generation,slot)
 SELECT $1,$2,$3,$4,$5,$6,n FROM generate_series(2,65534) AS n
 WHERE NOT EXISTS (SELECT 1 FROM outbound_links WHERE exit_id=$1 AND slot=n) ORDER BY n LIMIT 1`, exit.ID, id, protocol, exit.Key.Public, exit.Key.Encrypted, gen+1)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	_, err = tx.Exec(ctx, `UPDATE outbound_nodes SET generation=generation+1,state='queued',attempts=0,error='',retry_at=now() WHERE server_id=$1`, exit.ID)
	return err
}

// Cleanup is itself a fenced exit deployment. A lost acknowledgement on the
// entry never authorizes removal of its old peer. Preserve any newer request.
func pruneOutbound(ctx context.Context, tx pgx.Tx, id, protocol string) error {
	_, err := tx.Exec(ctx, `WITH removed AS (
 DELETE FROM outbound_links l WHERE l.entry_id=$1 AND ($2='' OR l.protocol=$2)
 AND NOT EXISTS (SELECT 1 FROM servers s LEFT JOIN xray_nodes x ON x.server_id=s.id
 WHERE s.id=l.entry_id AND s.deleted_at IS NULL AND
 ((l.protocol='awg' AND l.exit_id IN (s.outbound_id,s.applied_outbound_id))
 OR (l.protocol='xray' AND l.exit_id IN (x.outbound_id,x.applied_outbound_id))))
 RETURNING exit_id)
 UPDATE outbound_nodes SET generation=generation+1,state='queued',attempts=0,error='',retry_at=now()
 WHERE server_id IN (SELECT exit_id FROM removed)`, id, protocol)
	return err
}

func (s *Store) OutboundProfile(ctx context.Context, entry, protocol, exit string) (OutboundProfile, error) {
	var p OutboundProfile
	var slot int
	err := s.Pool.QueryRow(ctx, `SELECT s.hostname,o.public_key,l.slot,l.encrypted_key
 FROM outbound_links l JOIN outbound_nodes o ON o.server_id=l.exit_id JOIN servers s ON s.id=o.server_id
 WHERE l.exit_id=$1 AND l.entry_id=$2 AND l.protocol=$3 AND s.deleted_at IS NULL AND o.applied>=l.generation`, exit, entry, protocol).Scan(&p.IP, &p.PublicKey, &slot, &p.Encrypted)
	if err != nil {
		return p, ErrOutboundUnavailable
	}
	p.Address = slotIP(slot)
	return p, nil
}

func (s *Store) NextOutbound(ctx context.Context) (OutboundWork, error) {
	var w OutboundWork
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return w, err
	}
	defer tx.Rollback(ctx)
	// As with hardening, the elected worker can reclaim a running snapshot
	// after a crash. A new token fences any late result for the same generation.
	err = tx.QueryRow(ctx, `UPDATE outbound_nodes SET state='running',attempts=attempts+1,run_token=gen_random_uuid()
 WHERE server_id=(SELECT o.server_id FROM outbound_nodes o WHERE o.state IN ('queued','running') AND o.retry_at<=now()
 AND NOT EXISTS(SELECT 1 FROM server_hardening h WHERE h.server_id=o.server_id AND h.state IN ('queued','running'))
 ORDER BY o.retry_at LIMIT 1) RETURNING server_id,run_token,generation,encrypted_key`).Scan(&w.ID, &w.Token, &w.Generation, &w.Encrypted)
	if err != nil {
		return w, err
	}
	rows, err := tx.Query(ctx, `SELECT public_key,slot FROM outbound_links WHERE exit_id=$1 ORDER BY slot`, w.ID)
	if err != nil {
		return w, err
	}
	defer rows.Close()
	for rows.Next() {
		var p OutboundPeer
		var slot int
		if err = rows.Scan(&p.PublicKey, &slot); err != nil {
			return w, err
		}
		p.Address = slotIP(slot)
		w.Peers = append(w.Peers, p)
	}
	if err = rows.Err(); err != nil {
		return w, err
	}
	return w, tx.Commit(ctx)
}

func (s *Store) FinishOutbound(ctx context.Context, w OutboundWork, failure string) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var state string
	err = tx.QueryRow(ctx, `UPDATE outbound_nodes SET
 state=CASE WHEN $4='' THEN 'ready' WHEN attempts>=3 OR $4='SSH host key fingerprint mismatch' THEN 'failed' ELSE 'queued' END,
 error=$4,applied=CASE WHEN $4='' THEN generation ELSE applied END,
 applied_at=CASE WHEN $4='' THEN now() ELSE applied_at END,run_token=NULL,retry_at=now()+interval '15 seconds'
 WHERE server_id=$1 AND generation=$2 AND run_token=$3 AND state='running' RETURNING state`, w.ID, w.Generation, w.Token, failure).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if state == "failed" {
		if _, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,operation)
  SELECT id,$2,'job_failed','warning',$1,'outbound' FROM users WHERE role='admin' ON CONFLICT DO NOTHING`, w.ID, "outbound:"+w.Token); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func canDetachExit(ctx context.Context, tx pgx.Tx, id string) error {
	var busy, linked bool
	err := tx.QueryRow(ctx, `SELECT state IN ('queued','running'),EXISTS(SELECT 1 FROM outbound_links WHERE exit_id=$1)
 FROM outbound_nodes WHERE server_id=$1 FOR UPDATE`, id).Scan(&busy, &linked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if linked {
		return ErrOutboundInUse
	}
	if busy {
		return ErrServerBusy
	}
	return nil
}
