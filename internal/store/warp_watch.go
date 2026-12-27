package store

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/jackc/pgx/v5"
)

type WarpExit struct {
	At         time.Time `json:"at"`
	TraceIP    string    `json:"trace_ip"`
	ExternalIP string    `json:"external_ip"`
}

type WarpFailure struct {
	Diagnostics *egress.WarpDiagnostics `json:"diagnostics,omitempty"`
	At          time.Time               `json:"checked_at"`
	Result      string                  `json:"result"`
	Passed      int                     `json:"passed"`
	Tested      int                     `json:"tested"`
	Controls    []string                `json:"controls"`
}

type WarpRecovery struct {
	Diagnostics    *egress.WarpDiagnostics `json:"diagnostics,omitempty"`
	RecentFailures []WarpFailure           `json:"recent_failures,omitempty"`
	Controls       []string                `json:"controls"`
	RetryAt        *time.Time              `json:"retry_at"`
	RetryLimited   bool                    `json:"retry_limited"`
	AutoAttempts   int                     `json:"auto_attempts"`
	LastFailure    *WarpFailure            `json:"last_failure"`
	ReconnectError string                  `json:"reconnect_error"`
	Passed         int                     `json:"passed"`
	Tested         int                     `json:"tested"`
	TraceIP        string                  `json:"trace_ip"`
	ExternalIP     string                  `json:"external_ip"`
	State          string                  `json:"reconnect_state"`
	ReconnectAt    *time.Time              `json:"reconnect_at"`
	Attempts       int                     `json:"attempts"`
	Automatic      bool                    `json:"automatic"`
	NextAllowedAt  *time.Time              `json:"next_allowed_at"`
	History        []WarpExit              `json:"ip_history"`
}

// Only the admin view joins this projection. An address is a snapshot seen by
// one service, never a promise that all destinations observe the same exit.
const warpProjection = `CASE WHEN $2 AND w.server_id IS NOT NULL THEN jsonb_build_object(
 'checked_at',w.checked_at,'result',w.result,'passed',w.passed,'tested',w.tested,
 'diagnostics',CASE WHEN w.diagnostics_at=w.checked_at THEN w.diagnostics END,'recent_failures',w.recent_failures,
 'controls',CASE WHEN w.details_at=w.checked_at THEN w.controls END,'last_failure',w.last_failure,
 'auto_attempts',w.auto_attempts,'retry_at',CASE WHEN w.details_at=w.checked_at THEN w.retry_at END,
 'retry_limited',w.details_at IS NOT DISTINCT FROM w.checked_at AND w.retry_at IS NOT NULL AND COALESCE(w.auto_starts[6]>now()-interval '1 hour',false),
 'trace_ip',host(w.trace_ip),'external_ip',host(w.external_ip),
 'reconnect_state',w.state,'reconnect_error',w.reconnect_error,'reconnect_at',w.requested_at,'attempts',w.attempts,'automatic',w.automatic,
 'next_allowed_at',CASE WHEN w.started_at>now()-interval '1 minute' THEN w.started_at+interval '1 minute' END,
 'ip_history',(SELECT jsonb_agg(jsonb_build_object('at',a.observed_at,'trace_ip',host(a.trace_ip),
 'external_ip',host(a.external_ip)) ORDER BY a.observed_at DESC)
 FROM warp_exit_history a WHERE a.server_id=w.server_id AND a.protocol=w.protocol)) END`

func publicExit(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() {
		return ""
	}
	return a.String()
}

func saveExit(ctx context.Context, tx pgx.Tx, id, protocol string, at time.Time, trace, external string) error {
	if trace == "" && external == "" {
		return nil
	}
	// A missing measurement must not turn a temporary timeout into a change
	// of IP. Only compare services which produced a fresh address.
	tag, err := tx.Exec(ctx, `INSERT INTO warp_exit_history(server_id,protocol,observed_at,trace_ip,external_ip)
 SELECT $1,$2,$3,NULLIF($4,'')::inet,NULLIF($5,'')::inet
 WHERE NOT EXISTS(SELECT 1 FROM (SELECT * FROM warp_exit_history
 WHERE server_id=$1 AND protocol=$2 ORDER BY observed_at DESC LIMIT 1) h
 WHERE ($4='' OR host(h.trace_ip)=$4) AND ($5='' OR host(h.external_ip)=$5))
 ON CONFLICT DO NOTHING`, id, protocol, at, trace, external)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM warp_exit_history WHERE server_id=$1 AND protocol=$2 AND observed_at IN
 (SELECT observed_at FROM warp_exit_history WHERE server_id=$1 AND protocol=$2 ORDER BY observed_at DESC OFFSET 20)`, id, protocol)
	return err
}

// Check the very same deadlines when scheduling a probe and when claiming
// its action. The last six automatic starts bound the rate across recoveries.
// Manual starts delay automation by at least a minute but do not use its budget.
const warpAutoAfter = `GREATEST(
 w.started_at + interval '1 minute', w.auto_starts[6] + interval '1 hour',
 w.last_auto + CASE w.auto_attempts
   WHEN 0 THEN interval '0 seconds'
   WHEN 1 THEN interval '1 minute'
   WHEN 2 THEN interval '3 minutes'
   WHEN 3 THEN interval '15 minutes'
   ELSE interval '1 hour' END)`

type warpObservation struct {
	at                time.Time
	revision          int64
	previous          *time.Time
	notBefore         *time.Time
	state, reason     string
	automatic, locked bool
	bad, autoAttempts int
}

type warpPlan struct {
	schedule           bool
	nextCheck, retryAt *time.Time
}

// A timer can request a probe, never a restart. Count only complete probes
// since the most recent attempt. Don't disturb working sessions if an exit
// heals during the wait or just one of the external services is unavailable.
func (w *warpObservation) observe(rev int64, c egress.WarpCheck, successes int) (plan warpPlan) {
	if w.revision != rev {
		w.bad, w.state, w.reason = 0, "", ""
	}
	if w.previous == nil || w.at.Sub(*w.previous) > 5*time.Minute {
		w.bad = 0
	}
	cause := c.Cause()
	strong := cause == "off" || cause == "transport"
	if strong {
		w.bad++
	} else {
		w.bad = 0
	}
	if w.state == "queued" && w.automatic && !strong {
		w.state = "cancelled"
	}
	if c.Result == "ok" {
		if w.state == "verifying" || w.state == "failed" {
			w.state = "recovered"
		}
		if successes >= 2 {
			w.locked = false
			w.autoAttempts = 0
		}
	} else if w.state == "verifying" && c.Result != "skipped" {
		w.state = "failed"
		w.reason = c.Result
	} else if w.state == "recovered" && w.locked && strong {
		w.state = "failed"
		w.reason = c.Result
	}

	if w.state == "running" || w.state == "queued" {
		return plan
	}
	short := w.at.Add(30 * time.Second)
	if w.state == "verifying" || (c.Result == "ok" && w.locked && successes < 2) {
		plan.nextCheck = &short
	}
	if !strong {
		return plan
	}
	if w.bad == 1 {
		plan.nextCheck = &short
	}
	// Pin and configuration failures need attention. A temporary SSH error
	// is different: two new complete probes also prove SSH is working again.
	if w.state == "failed" && (w.reason == "host_key_mismatch" || w.reason == "configuration") {
		return plan
	}
	if w.notBefore != nil && w.at.Before(*w.notBefore) {
		when := *w.notBefore
		if w.bad == 1 && when.Before(short) {
			when = short
		}
		plan.retryAt = &when
		// During long pauses the normal probes continue, so spontaneous
		// recovery is visible even while automatic attempts are limited.
		if w.bad > 1 || w.locked {
			plan.nextCheck = &when
		}
	} else if w.bad >= 2 {
		plan.schedule = true
	} else if w.locked {
		plan.retryAt = &short
	}
	return plan
}

// Save the evidence and schedule work in the same transaction as the tunnel
// probe. Administrative errors and missing samples must never restart traffic.
func saveWarpCheck(ctx context.Context, tx pgx.Tx, id, protocol string, rev int64, at time.Time, c egress.WarpCheck, successes int) (bool, error) {
	if c.Tested != 3 || c.Passed < 0 || c.Passed > 3 {
		c.Tested, c.Passed, c.Controls, c.Diagnostics = 0, 0, nil, nil
	}
	trace, external := publicExit(c.TraceIP), publicExit(c.ExternalIP)
	if c.Result == "off" || c.Tested == 0 {
		trace, external = "", ""
	}
	if _, err := tx.Exec(ctx, `INSERT INTO warp_watch(server_id,protocol,revision) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, id, protocol, rev); err != nil {
		return false, err
	}
	w := warpObservation{at: at}
	err := tx.QueryRow(ctx, `SELECT revision,state,auto_locked,
 CASE WHEN diagnostics_at=checked_at THEN bad_count ELSE 0 END,checked_at,automatic,auto_attempts,reconnect_error,
 `+warpAutoAfter+` FROM warp_watch w WHERE server_id=$1 AND protocol=$2 FOR UPDATE`, id, protocol).
		Scan(&w.revision, &w.state, &w.locked, &w.bad, &w.previous, &w.automatic, &w.autoAttempts, &w.reason, &w.notBefore)
	if err != nil {
		return false, err
	}
	if w.previous != nil && !at.After(*w.previous) {
		return false, nil
	}
	// Persist the same classification used for the restart decision. Never
	// use a remote-provided label as authorization for a reconnect.
	if c.Diagnostics != nil {
		d := *c.Diagnostics
		d.Cause = c.Cause()
		c.Diagnostics = &d
	}
	var failure *WarpFailure
	if c.Tested == 3 && (c.Result == "off" || c.Result == "partial" || c.Result == "data") {
		failure = &WarpFailure{At: at, Result: c.Result, Passed: c.Passed, Tested: c.Tested, Controls: c.Controls, Diagnostics: c.Diagnostics}
	}
	plan := w.observe(rev, c, successes)
	if w.state != "failed" {
		w.reason = ""
	}
	_, err = tx.Exec(ctx, `UPDATE warp_watch SET revision=$3,checked_at=$4,result=$5,passed=$6,tested=$7,
 trace_ip=NULLIF($8,'')::inet,external_ip=NULLIF($9,'')::inet,auto_locked=$10,bad_count=LEAST($11,1000),
 next_check=$12,state=$13,reconnect_error=$14,retry_at=$15,auto_attempts=$16,controls=$17,details_at=$4,
 diagnostics_at=$4,diagnostics=$18::jsonb,
 last_failure=COALESCE($19::jsonb,last_failure),
 recent_failures=CASE WHEN $19::jsonb IS NULL THEN recent_failures
 ELSE jsonb_build_array($19::jsonb) || (recent_failures - 9) END
 WHERE server_id=$1 AND protocol=$2`, id, protocol, rev, at, c.Result, c.Passed, c.Tested, trace, external, w.locked, w.bad,
		plan.nextCheck, w.state, w.reason, plan.retryAt, w.autoAttempts, c.Controls, c.Diagnostics, failure)
	if err != nil {
		return false, err
	}
	if err = saveExit(ctx, tx, id, protocol, at, trace, external); err != nil {
		return false, err
	}
	if plan.schedule {
		_, err = tx.Exec(ctx, `UPDATE warp_watch SET request_id=gen_random_uuid(),requested_at=$3,automatic=true,
 state='queued',reconnect_error='',next_check=NULL WHERE server_id=$1 AND protocol=$2`, id, protocol, at)
	}
	return w.state == "failed" && !plan.schedule, err
}

var ErrWarpCooldown = errors.New("warp reconnect temporarily unavailable")

type WarpRequest struct {
	ID, Protocol, Token string
	Revision            int64
}

// Recheck the live route before every attempt. A newer deployment, hidden
// unused node or explicit request for direct routing supersedes a repair.
const canReconnect = `COALESCE((s.deleted_at IS NULL AND (s.maintenance_until IS NULL OR s.maintenance_until<now())
 AND NOT EXISTS(SELECT 1 FROM server_hardening sh WHERE sh.server_id=s.id AND sh.state IN ('queued','running'))
 AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.server_id=s.id AND j.status IN ('queued','running'))
 AND ((w.protocol='xhttp' AND ` + xrayWarpActive + ` AND x.revision=x.applied AND x.applied=w.revision
       AND x.egress_mode='warp' AND x.error='')
   OR (w.protocol='awg' AND s.applied_generation>0 AND s.applied_generation=w.revision
       AND s.applied_generation=s.desired_generation AND s.egress_mode='warp' AND s.applied_egress_mode='warp'
       AND ` + monitorActive + `))),false)`

func (s *Store) RequestWarpReconnect(ctx context.Context, u User, id, protocol string) error {
	if u.Role != "admin" || (protocol != "awg" && protocol != "xhttp") {
		return ErrConflict
	}
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var rev int64
	err = tx.QueryRow(ctx, `SELECT CASE WHEN $2='awg' THEN s.applied_generation ELSE COALESCE(x.applied,0) END
 FROM servers s LEFT JOIN xray_nodes x ON x.server_id=s.id WHERE s.id=$1 AND s.deleted_at IS NULL FOR UPDATE OF s`, id, protocol).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO warp_watch(server_id,protocol,revision) VALUES($1,$2,$3)
 ON CONFLICT(server_id,protocol) DO UPDATE SET revision=$3`, id, protocol, rev); err != nil {
		return err
	}
	var eligible, limited bool
	err = tx.QueryRow(ctx, `SELECT `+canReconnect+`, w.state IN ('queued','running','verifying')
 OR COALESCE(w.started_at>now()-interval '1 minute',false) FROM warp_watch w JOIN servers s ON s.id=w.server_id
 LEFT JOIN xray_nodes x ON x.server_id=s.id WHERE w.server_id=$1 AND w.protocol=$2`, id, protocol).Scan(&eligible, &limited)
	if err != nil {
		return err
	}
	if !eligible {
		return ErrConflict
	}
	if limited {
		return ErrWarpCooldown
	}
	_, err = tx.Exec(ctx, `UPDATE warp_watch SET request_id=gen_random_uuid(),requested_at=now(),automatic=false,state='queued',reconnect_error='',
 next_check=NULL,retry_at=NULL WHERE server_id=$1 AND protocol=$2`, id, protocol)
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, u.ID, "server.warp_reconnect_requested", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ClaimWarpReconnect(ctx context.Context) (req WarpRequest, err error) {
	// Unknown outcome after a process crash: verify first, never replay a restart.
	_, err = s.Pool.Exec(ctx, `UPDATE warp_watch SET state='verifying',next_check=now()
 WHERE state='running' AND started_at<now()-interval '2 minutes'`)
	if err != nil {
		return req, err
	}
	err = s.Pool.QueryRow(ctx, `WITH candidate AS (
 SELECT w.server_id,w.protocol,w.request_id,w.revision,
 (`+canReconnect+`) AND w.requested_at >now()-interval '10 minutes'
 AND (NOT w.automatic OR (w.bad_count>=2 AND w.tested=3
      AND w.checked_at>now()-interval '90 seconds'
      AND w.diagnostics_at=w.checked_at
      AND ((w.result='off' AND w.diagnostics->>'cause'='off')
        OR (w.result='data' AND w.passed=0 AND w.diagnostics->>'cause'='transport'))
      AND COALESCE((`+warpAutoAfter+`)<=now(),true))) AS valid
 FROM warp_watch w JOIN servers s ON s.id=w.server_id LEFT JOIN xray_nodes x ON x.server_id=s.id
 WHERE w.state='queued' ORDER BY w.requested_at LIMIT 1 FOR UPDATE OF w SKIP LOCKED
 ),claimed AS (
 UPDATE warp_watch w SET state=CASE WHEN c.valid THEN 'running' ELSE 'cancelled' END,
 started_at=CASE WHEN c.valid THEN now() ELSE w.started_at END,
 attempts=CASE WHEN c.valid THEN (CASE WHEN w.auto_locked THEN w.attempts ELSE 0 END)+1 ELSE w.attempts END,
 auto_locked=w.auto_locked OR c.valid, bad_count=0, retry_at=NULL,
 auto_starts=CASE WHEN c.valid AND w.automatic THEN array_prepend(now(),w.auto_starts[1:5]) ELSE w.auto_starts END,
 auto_attempts=CASE WHEN c.valid AND w.automatic THEN LEAST(w.auto_attempts+1,1000) ELSE w.auto_attempts END,
 previous_auto=CASE WHEN c.valid AND w.automatic THEN w.last_auto ELSE w.previous_auto END,
 last_auto=CASE WHEN c.valid AND w.automatic THEN now() ELSE w.last_auto END
 FROM candidate c WHERE w.request_id=c.request_id AND w.server_id=c.server_id AND w.protocol=c.protocol
 RETURNING w.server_id,w.protocol,w.revision,w.request_id,w.state)
 SELECT server_id::text,protocol,revision,request_id::text FROM claimed WHERE state='running'`).
		Scan(&req.ID, &req.Protocol, &req.Revision, &req.Token)
	return req, err
}

func (s *Store) FinishWarpReconnect(ctx context.Context, r WarpRequest, result string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	state := "failed"
	reason := ""
	switch result {
	case "ok":
		state = "verifying"
	case "skipped":
		state = "cancelled"
	case "management", "configuration", "host_key_mismatch":
		reason = result
	default:
		reason = "management"
	}
	tag, err := tx.Exec(ctx, `UPDATE warp_watch SET state=$5,reconnect_error=$6,next_check=now()+interval '10 seconds'
 WHERE server_id=$1 AND protocol=$2 AND revision=$3 AND request_id=$4 AND state='running'`, r.ID, r.Protocol, r.Revision, r.Token, state, reason)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if state == "failed" {
		_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id,operation)
   SELECT id,$2,'warp_reconnect_failed','critical',$1,$3,$4 FROM users WHERE role='admin' ON CONFLICT DO NOTHING`,
			r.ID, "warp-reconnect:"+r.Token, r.Token, "warp_"+r.Protocol)
		if err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
