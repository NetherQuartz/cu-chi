package store

import (
	"context"
	"errors"
	"fmt"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrConflict = errors.New("operation conflicts with current VPN state")

type Profile struct {
	SignatureRevision int64     `json:"signature_revision"`
	UpdateRequired    bool      `json:"update_required"`
	OwnerName         string    `json:"-"`
	DeviceName        string    `json:"-"`
	NeedsAttention    bool      `json:"needs_attention"`
	ID                string    `json:"id"`
	DeviceID          string    `json:"device_id"`
	ServerID          string    `json:"server_id"`
	ServerName        string    `json:"server_name"`
	Revision          int       `json:"revision"`
	Address           string    `json:"address"`
	PublicKey         string    `json:"public_key"`
	State             string    `json:"state"`
	Desired           bool      `json:"desired"`
	CreatedAt         time.Time `json:"created_at"`
	EncryptedKeys     []byte    `json:"-"`
}
type Job struct {
	MigrationOnly bool      `json:"migration_only"`
	ServerName    string    `json:"server_name,omitempty"`
	RunToken      string    `json:"-"`
	ID            string    `json:"id"`
	ServerID      string    `json:"server_id"`
	Kind          string    `json:"kind"`
	Status        string    `json:"status"`
	Stage         string    `json:"stage"`
	Attempts      int       `json:"attempts"`
	Error         string    `json:"error"`
	CreatedAt     time.Time `json:"created_at"`
}
type Target struct {
	Server
	XHTTPDomain, AppliedOutboundIP                 string
	EncryptedKey, EncryptedSettings, EncryptedWarp []byte
	Generation                                     int64
	Profiles                                       []Profile
}

// Mutations are short transactions. The worker never holds this lock over SSH.
func vpnTx(ctx context.Context, s *Store) (pgx.Tx, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(718352105)"); err != nil {
		tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

func (s *Store) QueueServer(ctx context.Context, u User, id, kind, endpoint string, port int, settings []byte) (string, error) {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var oldEndpoint string
	var oldPort int
	var initialized bool
	err = tx.QueryRow(ctx, "SELECT endpoint,vpn_port,encrypted_vpn_settings IS NOT NULL FROM servers WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", id).Scan(&oldEndpoint, &oldPort, &initialized)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if kind == "deploy" {
		if err = checkGuardProtocol(ctx, tx, id, false); err != nil {
			return "", err
		}
		if initialized && (oldEndpoint != endpoint || oldPort != port) {
			return "", ErrConflict
		}
		_, err = tx.Exec(ctx, `UPDATE servers SET endpoint=$2,vpn_port=$3,encrypted_vpn_settings=COALESCE(encrypted_vpn_settings,$4),desired_generation=desired_generation+1,vpn_state='deploying',vpn_error='' WHERE id=$1`, id, endpoint, port, settings)
		if err != nil {
			return "", err
		}
	}
	job, err := enqueue(ctx, tx, id, u.ID, kind)
	if err != nil {
		return "", err
	}
	if err = audit(ctx, tx, u.ID, "server."+kind+"_queued", id); err != nil {
		return "", err
	}
	return job, tx.Commit(ctx)
}
func (s *Store) SetDefaultServer(ctx context.Context, u User, id string) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var ready bool
	err = tx.QueryRow(ctx, "SELECT vpn_state='ready' FROM servers WHERE id=$1 AND deleted_at IS NULL", id).Scan(&ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !ready {
		return ErrConflict
	}
	var unchanged bool
	if err = tx.QueryRow(ctx, `SELECT COALESCE(default_server_id=$1,false) FROM vpn_preferences`, id).Scan(&unchanged); err != nil {
		return err
	}
	if unchanged {
		return nil
	}
	// A previous migration campaign no longer describes the current main-server change.
	if _, err = tx.Exec(ctx, `UPDATE notifications SET expires_at=LEAST(expires_at,now()) WHERE kind='reminder'`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE vpn_preferences SET default_server_id=$1", id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id) SELECT DISTINCT u.id,$2,'reminder','warning',$1::uuid FROM users u JOIN devices d ON d.user_id=u.id JOIN profiles p ON p.device_id=d.id WHERE u.role<>'denied' AND p.desired AND p.server_id<>$1::uuid ON CONFLICT DO NOTHING`, id, "reminder:change:"+cryptobox.ID()); err != nil {
		return err
	}
	if err = audit(ctx, tx, u.ID, "server.default_changed", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Issue(ctx context.Context, u User, p Profile) (Profile, error) {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return p, err
	}
	defer tx.Rollback(ctx)
	var deviceID string
	err = tx.QueryRow(ctx, "SELECT id::text FROM devices WHERE id=$1 AND (user_id=$2 OR $3) FOR UPDATE", p.DeviceID, u.ID, u.Role == "admin").Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	var next int
	err = tx.QueryRow(ctx, `SELECT s.id::text,s.next_address,s.signature_revision FROM servers s JOIN vpn_preferences v ON v.default_server_id=s.id WHERE s.vpn_state='ready' FOR UPDATE OF s`).Scan(&p.ServerID, &next, &p.SignatureRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrConflict
	}
	if err != nil {
		return p, err
	}
	if next >= 65534 {
		return p, ErrConflict
	}
	// Block duplicate issuance only on this target. An unreachable former default
	// must not strand the device. Its pending key will be marked revoking below.
	var pending bool
	err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM profiles WHERE device_id=$1 AND server_id=$2 AND desired AND state='pending')", deviceID, p.ServerID).Scan(&pending)
	if err != nil {
		return p, err
	}
	if pending {
		return p, ErrConflict
	}
	if _, err = tx.Exec(ctx, "UPDATE profiles SET desired=false WHERE device_id=$1 AND state='archived' AND desired", deviceID); err != nil {
		return p, err
	}
	rows, err := tx.Query(ctx, "UPDATE profiles SET desired=false,state='revoking' WHERE device_id=$1 AND desired RETURNING server_id::text", deviceID)
	if err != nil {
		return p, err
	}
	changed := map[string]bool{p.ServerID: true}
	for rows.Next() {
		var server string
		if err = rows.Scan(&server); err != nil {
			rows.Close()
			return p, err
		}
		changed[server] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return p, err
	}
	p.Address = fmt.Sprintf("10.66.%d.%d", next/256, next%256)
	err = tx.QueryRow(ctx, "SELECT COALESCE(max(revision),0)+1 FROM profiles WHERE device_id=$1", deviceID).Scan(&p.Revision)
	if err != nil {
		return p, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO profiles(id,device_id,server_id,revision,address,public_key,encrypted_keys,signature_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at`, p.ID, deviceID, p.ServerID, p.Revision, p.Address, p.PublicKey, p.EncryptedKeys, p.SignatureRevision).Scan(&p.CreatedAt)
	if err != nil {
		return p, err
	}
	if _, err = tx.Exec(ctx, "UPDATE servers SET next_address=next_address+1 WHERE id=$1", p.ServerID); err != nil {
		return p, err
	}
	for id := range changed {
		if _, err = tx.Exec(ctx, "UPDATE servers SET desired_generation=desired_generation+1 WHERE id=$1", id); err != nil {
			return p, err
		}
		if _, err = enqueueJob(ctx, tx, id, u.ID, "sync", id != p.ServerID); err != nil {
			return p, err
		}
	}
	if err = audit(ctx, tx, u.ID, "profile.issued", p.ID); err != nil {
		return p, err
	}
	p.State = "pending"
	p.Desired = true
	return p, tx.Commit(ctx)
}
func (s *Store) Revoke(ctx context.Context, u User, deviceID string) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var found string
	err = tx.QueryRow(ctx, "SELECT id::text FROM devices WHERE id=$1 AND (user_id=$2 OR $3) FOR UPDATE", deviceID, u.ID, u.Role == "admin").Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE profiles SET desired=false WHERE device_id=$1 AND state='archived' AND desired", deviceID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "UPDATE profiles SET desired=false,state='revoking' WHERE device_id=$1 AND state NOT IN ('revoked','archived') RETURNING server_id::text", deviceID)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids[id] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for id := range ids {
		if _, err = tx.Exec(ctx, "UPDATE servers SET desired_generation=desired_generation+1 WHERE id=$1", id); err != nil {
			return err
		}
		if _, err = enqueue(ctx, tx, id, u.ID, "sync"); err != nil {
			return err
		}
	}
	if err = audit(ctx, tx, u.ID, "profile.revocation_requested", deviceID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Profiles(ctx context.Context, u User) ([]Profile, error) {
	// Retrying a job is normal progress. An unrelated successful SSH check
	// cannot clear the need to reconcile a stranded pending profile.
	rows, err := s.Pool.Query(ctx, `SELECT p.id::text,p.device_id::text,p.server_id::text,s.display_name,
 p.revision,p.address,p.public_key,p.state,p.desired,p.created_at,
 (p.desired AND p.state='pending' AND NOT EXISTS (
   SELECT 1 FROM jobs j WHERE j.server_id=s.id AND j.kind IN ('sync','deploy')
    AND j.status IN ('queued','running'))),
 s.signature_revision,(p.desired AND s.deleted_at IS NULL AND p.signature_revision<s.signature_revision)
 FROM profiles p JOIN devices d ON d.id=p.device_id JOIN servers s ON s.id=p.server_id
 WHERE (d.user_id=$1 OR $2) AND (p.state<>'revoked' OR s.deleted_at IS NOT NULL)
 ORDER BY p.revision DESC`, u.ID, u.Role == "admin")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		var p Profile
		if err = rows.Scan(&p.ID, &p.DeviceID, &p.ServerID, &p.ServerName, &p.Revision, &p.Address, &p.PublicKey, &p.State, &p.Desired, &p.CreatedAt, &p.NeedsAttention, &p.SignatureRevision, &p.UpdateRequired); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (s *Store) Download(ctx context.Context, u User, id string) (Profile, Target, error) {
	var p Profile
	var t Target
	err := s.Pool.QueryRow(ctx, `SELECT p.id::text,p.device_id::text,p.server_id::text,p.address,p.encrypted_keys,s.endpoint,s.vpn_port,s.encrypted_vpn_settings,u.username,d.name,s.name,p.revision,p.created_at,s.awg_signature,s.signature_revision FROM profiles p JOIN devices d ON d.id=p.device_id JOIN users u ON u.id=d.user_id JOIN servers s ON s.id=p.server_id WHERE p.id=$1 AND (d.user_id=$2 OR $3) AND p.state='ready' AND p.desired`, id, u.ID, u.Role == "admin").Scan(&p.ID, &p.DeviceID, &p.ServerID, &p.Address, &p.EncryptedKeys, &t.Endpoint, &t.VPNPort, &t.EncryptedSettings, &p.OwnerName, &p.DeviceName, &p.ServerName, &p.Revision, &p.CreatedAt, &t.Signature, &p.SignatureRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	t.ID = p.ServerID
	return p, t, err
}
func (s *Store) Target(ctx context.Context, id string) (Target, error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return Target{}, err
	}
	defer tx.Rollback(ctx)
	var t Target
	err = tx.QueryRow(ctx, `SELECT s.id::text,s.hostname,s.ssh_port,s.ssh_user,s.host_key_fingerprint,COALESCE(k.encrypted_private_key,s.encrypted_private_key),s.encrypted_vpn_settings,s.endpoint,s.vpn_port,s.desired_generation,s.ssh_auth_method,COALESCE(s.ssh_key_id::text,''),s.egress_mode,s.applied_egress_mode,s.encrypted_warp_config,COALESCE(s.outbound_id::text,''),COALESCE(s.applied_outbound_id::text,''),
 COALESCE((SELECT hostname FROM servers e WHERE e.id=s.applied_outbound_id AND e.deleted_at IS NULL),''),
 COALESCE((SELECT n.domain FROM xray_nodes n WHERE n.server_id=s.id AND n.transport='xhttp' AND n.applied>0
 AND (n.published OR EXISTS(SELECT 1 FROM gateways g WHERE g.applied_xray_id=s.id))),'')
 FROM servers s LEFT JOIN ssh_keys k ON k.id=s.ssh_key_id WHERE s.id=$1 AND s.deleted_at IS NULL`, id).Scan(&t.ID, &t.Hostname, &t.SSHPort, &t.SSHUser, &t.Fingerprint, &t.EncryptedKey, &t.EncryptedSettings, &t.Endpoint, &t.VPNPort, &t.Generation, &t.AuthMethod, &t.SSHKeyID, &t.EgressMode, &t.AppliedEgressMode, &t.EncryptedWarp, &t.OutboundID, &t.AppliedOutboundID, &t.AppliedOutboundIP, &t.XHTTPDomain)
	if err != nil {
		return t, err
	}
	rows, err := tx.Query(ctx, "SELECT id::text,device_id::text,public_key,address,encrypted_keys,desired FROM profiles WHERE server_id=$1 AND state<>'revoked' ORDER BY id", id)
	if err != nil {
		return t, err
	}
	for rows.Next() {
		var p Profile
		p.ServerID = id
		if err = rows.Scan(&p.ID, &p.DeviceID, &p.PublicKey, &p.Address, &p.EncryptedKeys, &p.Desired); err != nil {
			rows.Close()
			return t, err
		}
		t.Profiles = append(t.Profiles, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return t, err
	}
	return t, tx.Commit(ctx)
}
func (s *Store) Jobs(ctx context.Context) ([]Job, error) {
	rows, err := s.Pool.Query(ctx, "SELECT j.id::text,j.server_id::text,j.kind,j.status,j.stage,j.attempts,j.error,j.created_at,s.display_name,j.migration_only FROM jobs j JOIN servers s ON s.id=j.server_id ORDER BY j.created_at DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		var j Job
		if err = rows.Scan(&j.ID, &j.ServerID, &j.Kind, &j.Status, &j.Stage, &j.Attempts, &j.Error, &j.CreatedAt, &j.ServerName, &j.MigrationOnly); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
func (s *Store) Claim(ctx context.Context) (Job, error) {
	var j Job
	err := s.Pool.QueryRow(ctx, `UPDATE jobs SET status='running',stage='connecting',started_at=now(),attempts=attempts+1,run_token=gen_random_uuid() WHERE id=(SELECT id FROM jobs q WHERE status='queued' AND run_after<=now()
 AND (q.kind='check' OR NOT EXISTS(SELECT 1 FROM servers s JOIN outbound_links l ON l.entry_id=s.id AND l.exit_id=s.outbound_id
 JOIN outbound_nodes o ON o.server_id=l.exit_id WHERE s.id=q.server_id AND l.protocol='awg'
 AND l.generation>o.applied AND o.state IN ('queued','running'))) ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING id::text,server_id::text,kind,attempts,run_token::text,migration_only`).Scan(&j.ID, &j.ServerID, &j.Kind, &j.Attempts, &j.RunToken, &j.MigrationOnly)
	return j, err
}
func (s *Store) Finish(ctx context.Context, j Job, t Target, failure string) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var active string
	err = tx.QueryRow(ctx, "SELECT id::text FROM jobs WHERE id=$1 AND run_token=$2 AND status='running' FOR UPDATE", j.ID, j.RunToken).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	if failure != "" {
		// Retry transient failures, then leave a visible failed job for manual retry.
		status := "failed"
		hostMismatch := failure == "SSH host key fingerprint mismatch"
		var pending bool
		if !hostMismatch {
			pending, err = mergeUnfinishedJobs(ctx, tx, j.ID)
			if err != nil {
				return err
			}
			if j.Attempts < 3 && !pending {
				status = "queued"
			}
		}
		var cleanup bool
		err = tx.QueryRow(ctx, `UPDATE jobs j SET status=$2,stage=$2,error=$3,finished_at=now(),
 run_after=now()+interval '30 seconds' WHERE id=$1 RETURNING `+migrationFailureSQL, j.ID, status, failure).Scan(&cleanup)
		if err != nil {
			return err
		}
		if status == "failed" && !pending {
			severity, operation := "warning", j.Kind
			if hostMismatch {
				operation = "host_key_mismatch"
			} else if cleanup {
				severity, operation = "info", "migration_cleanup"
			}
			if _, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,actor_names,operation)
 SELECT id,'job:'||$1::text,'job_failed',$3,$2,
 COALESCE((SELECT string_agg(u.username, ', ' ORDER BY u.username,u.id) FROM job_actors a JOIN users u ON u.id=a.user_id WHERE a.job_id=$1::uuid),''),$4
 FROM users WHERE role='admin' ON CONFLICT DO NOTHING`, j.ID, j.ServerID, severity, operation); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE servers SET vpn_error=$2 WHERE id=$1", j.ServerID, failure)
	} else {
		_, err = tx.Exec(ctx, "UPDATE jobs SET status='succeeded',stage='done',error='',finished_at=now() WHERE id=$1", j.ID)
		if err != nil {
			return err
		}
		if j.Kind == "check" {
			_, err = tx.Exec(ctx, "UPDATE servers SET checked_at=now(),vpn_error='',vpn_state=CASE WHEN vpn_state='new' THEN 'checked' ELSE vpn_state END WHERE id=$1", j.ServerID)
			if err == nil {
				err = retryDeviceRemoval(ctx, tx, j.ServerID)
			}
		} else {
			_, err = tx.Exec(ctx, "UPDATE servers SET vpn_state='ready',vpn_error='',applied_generation=$2,applied_egress_mode=$3,applied_outbound_id=NULLIF($4,'')::uuid,checked_at=now() WHERE id=$1", j.ServerID, t.Generation, t.EgressMode, t.OutboundID)
			if err != nil {
				return err
			}
			// Do not carry a WARP or previous exit outage into the new path.
			// Profile-only syncs retain the incident and its counters.
			if _, err = tx.Exec(ctx, `WITH previous AS (
 DELETE FROM health_state WHERE server_id=$1 AND outbound_id IS DISTINCT FROM NULLIF($2,'')::uuid RETURNING incident_id
 ) UPDATE notifications SET expires_at=LEAST(expires_at,now())
 WHERE kind IN ('outage','management') AND incident_id IN (SELECT incident_id FROM previous)`, j.ServerID, t.OutboundID); err != nil {
				return err
			}
			if err = pruneOutbound(ctx, tx, j.ServerID, "awg"); err != nil {
				return err
			}
			if t.EgressMode != "warp" {
				if _, err = tx.Exec(ctx, `DELETE FROM warp_watch WHERE server_id=$1 AND protocol='awg'`, j.ServerID); err != nil {
					return err
				}
			}
			if _, err = tx.Exec(ctx, "DELETE FROM pending_device_removals WHERE server_id=$1 AND generation<=$2", j.ServerID, t.Generation); err != nil {
				return err
			}
			for _, p := range t.Profiles {
				state := "revoked"
				if p.Desired {
					state = "ready"
				}
				if _, err = tx.Exec(ctx, "UPDATE profiles SET state=$2,applied_at=now() WHERE id=$1 AND desired=$3", p.ID, state, p.Desired); err != nil {
					return err
				}
			}
		}
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
