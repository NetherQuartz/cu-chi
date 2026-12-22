package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Record the purpose when a change is requested. Unrelated pending profiles
// and earlier failed revocations can live on an offline VPS for months.
func enqueue(ctx context.Context, tx pgx.Tx, serverID, actor, kind string) (string, error) {
	return enqueueJob(ctx, tx, serverID, actor, kind, false)
}

func enqueueJob(ctx context.Context, tx pgx.Tx, serverID, actor, kind string, migrationOnly bool) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO jobs(server_id,created_by,kind,migration_only) VALUES($1,$2,$3,$4)
 ON CONFLICT(server_id) WHERE status='queued' DO UPDATE SET
 kind=CASE WHEN jobs.kind='deploy' OR excluded.kind='deploy' THEN 'deploy'
           WHEN jobs.kind='sync' OR excluded.kind='sync' THEN 'sync' ELSE 'check' END,
 migration_only=jobs.migration_only AND excluded.migration_only,
 run_after=now(),attempts=0,error='' RETURNING id::text`, serverID, actor, kind, migrationOnly).Scan(&id)
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO job_actors(job_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, actor)
	}
	return id, err
}

// A newer snapshot supersedes an unsuccessful run. Carry forward its work
// and initiators before suppressing the superseded job's notification.
// An empty ID handles every interrupted run during worker recovery.
func mergeUnfinishedJobs(ctx context.Context, tx pgx.Tx, id string) (bool, error) {
	var merged bool
	err := tx.QueryRow(ctx, `WITH merged AS (
 UPDATE jobs q SET migration_only=q.migration_only AND r.migration_only,
 kind=CASE WHEN q.kind='deploy' OR r.kind='deploy' THEN 'deploy'
           WHEN q.kind='sync' OR r.kind='sync' THEN 'sync' ELSE 'check' END
 FROM jobs r WHERE r.status='running' AND (NULLIF($1,'') IS NULL OR r.id=NULLIF($1,'')::uuid)
 AND q.server_id=r.server_id AND q.status='queued'
 RETURNING q.id,r.id AS previous
 ), inherited AS (
 INSERT INTO job_actors(job_id,user_id) SELECT m.id,a.user_id FROM merged m JOIN job_actors a ON a.job_id=m.previous
 ON CONFLICT DO NOTHING
 ) SELECT EXISTS(SELECT 1 FROM merged)`, id).Scan(&merged)
	return merged, err
}

func (s *Store) RecoverInterruptedJobs(ctx context.Context) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = mergeUnfinishedJobs(ctx, tx, ""); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE jobs j SET
 status=CASE WHEN EXISTS(SELECT 1 FROM jobs q WHERE q.server_id=j.server_id AND q.status='queued') THEN 'failed' ELSE 'queued' END,
 stage='interrupted',error='Worker restarted; reconciliation queued',run_after=now()
 WHERE status='running'`)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Only connection failures on the old side of a migration are informational.
// Host identity and configuration errors must stay actionable.
const migrationFailureSQL = `j.migration_only AND j.error IN (
 'SSH connection failed','SSH operation timed out or cancelled',
 'SSH authentication or handshake failed','SSH session failed')`

const migrationCleanupSQL = `SELECT j.error=s.vpn_error AND ` + migrationFailureSQL + `
 FROM jobs j WHERE j.server_id=s.id ORDER BY j.created_at DESC LIMIT 1`
