package store

import (
	"context"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/egress"
)

type WarpHealth struct {
	WarpRecovery
	Protocol  string     `json:"protocol"`
	At        *time.Time `json:"checked_at"`
	Result    string     `json:"result"`
	Failures  int        `json:"failures"`
	Successes int        `json:"successes"`
	Incident  string     `json:"incident_id,omitempty"`
}

type XrayWarpTarget struct {
	ID, Domain, OutboundID, IP string
	Revision                   int64
}

// Keep monitoring the installed route while a requested change is pending.
const xrayWarpActive = `s.deleted_at IS NULL AND x.transport='xhttp'
 AND x.applied_egress_mode='warp' AND x.applied>0
 AND (x.published OR EXISTS(SELECT 1 FROM gateways g WHERE g.applied_xray_id=s.id))`

// Only WARP routes participate in automatic reconnects. Both kinds of
// verified egress share the scheduler, incident streaks and admin alerts.
const xrayVerifiedActive = `((` + xrayWarpActive + `) OR (
 s.deleted_at IS NULL AND x.applied_egress_mode='outbound' AND x.applied>0
 AND (x.published OR EXISTS(SELECT 1 FROM gateways g WHERE g.applied_xray_id=s.id))))`

const probeIdle = `NOT EXISTS(SELECT 1 FROM jobs j WHERE j.server_id=s.id AND j.status IN ('queued','running'))
 AND NOT EXISTS(SELECT 1 FROM monitor_state m WHERE m.server_id=s.id AND m.attempted_at>now()-interval '5 minutes'
 AND m.attempted_at IS DISTINCT FROM m.succeeded_at)`

func (s *Store) NextXrayWarpProbe(ctx context.Context) (XrayWarpTarget, error) {
	var t XrayWarpTarget
	err := s.Pool.QueryRow(ctx, `SELECT s.id::text,x.domain,x.applied,COALESCE(x.applied_outbound_id::text,''),COALESCE((SELECT hostname FROM servers e WHERE e.id=x.applied_outbound_id AND e.deleted_at IS NULL),'')
 FROM servers s JOIN xray_nodes x ON x.server_id=s.id LEFT JOIN xray_warp_health h ON h.server_id=s.id
 WHERE `+xrayVerifiedActive+` AND `+probeIdle+` AND (s.maintenance_until IS NULL OR s.maintenance_until<now())
 AND (h.attempted_at IS NULL OR h.revision<>x.applied OR h.attempted_at<now()-interval '2 minutes' OR
 EXISTS(SELECT 1 FROM warp_watch w WHERE w.server_id=s.id AND w.protocol='xhttp' AND w.revision=x.applied AND w.next_check<=now()))
 ORDER BY h.attempted_at NULLS FIRST LIMIT 1`).Scan(&t.ID, &t.Domain, &t.Revision, &t.OutboundID, &t.IP)
	return t, err
}

// Classify a failure to run the test separately from a failed tunnel.
func warpClass(result string) string {
	switch result {
	case "off", "data":
		return "data"
	case "ok", "skipped":
		return result
	default:
		return "management"
	}
}

func (s *Store) SaveXrayWarpProbe(ctx context.Context, t XrayWarpTarget, at time.Time, result string) error {
	return s.SaveXrayWarpDetails(ctx, t, at, egress.WarpCheck{Result: result})
}
func (s *Store) SaveXrayWarpDetails(ctx context.Context, t XrayWarpTarget, at time.Time, check egress.WarpCheck) error {
	result := check.Result
	if result == "partial" {
		result = "data"
	}
	at = at.UTC().Truncate(time.Microsecond)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var eligible bool
	err = tx.QueryRow(ctx, `SELECT `+xrayVerifiedActive+` AND x.applied=$2 AND x.domain=$3 AND COALESCE(x.applied_outbound_id::text,'')=$5
 AND (s.maintenance_until IS NULL OR s.maintenance_until<$4) AND `+probeIdle+`
 FROM servers s JOIN xray_nodes x ON x.server_id=s.id WHERE s.id=$1 FOR UPDATE OF s,x`, t.ID, t.Revision, t.Domain, at, t.OutboundID).Scan(&eligible)
	if err != nil || !eligible {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO xray_warp_health(server_id,revision,attempted_at,result)
 VALUES($1,$2,'epoch','skipped') ON CONFLICT DO NOTHING`, t.ID, t.Revision); err != nil {
		return err
	}
	var last time.Time
	var old, incident, kind string
	var failures, successes int
	var opened *time.Time
	err = tx.QueryRow(ctx, `SELECT attempted_at,result,failures,successes,COALESCE(incident_id::text,''),incident_kind,opened_at
 FROM xray_warp_health WHERE server_id=$1 FOR UPDATE`, t.ID).Scan(&last, &old, &failures, &successes, &incident, &kind, &opened)
	if err != nil || !at.After(last) {
		return err
	}
	class := warpClass(result)
	failures, successes = probeCounts(at.Sub(last), warpClass(old), class, failures, successes)
	reconnectFailed := false
	if t.OutboundID == "" {
		reconnectFailed, err = saveWarpCheck(ctx, tx, t.ID, "xhttp", t.Revision, at, check, successes)
		if err != nil {
			return err
		}
	}
	recovered := incident != "" && successes >= 2
	open := failures >= 3 && (incident == "" || (kind == "management" && class == "data"))
	if incident != "" && (recovered || open) {
		if _, err = tx.Exec(ctx, `UPDATE notifications SET expires_at=LEAST(expires_at,$2)
 WHERE incident_id=$1 AND kind='warp_offline'`, incident, at); err != nil {
			return err
		}
	}
	if recovered {
		_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id,operation)
 SELECT n.user_id,$2,'warp_recovered','info',$1,$3,CASE WHEN $4 THEN 'outbound_xray' ELSE 'warp_xhttp' END
 FROM notifications n JOIN users u ON u.id=n.user_id
 WHERE n.incident_id=$3 AND n.kind='warp_offline' AND u.role='admin' ON CONFLICT DO NOTHING`,
			t.ID, incident+":recovery", incident, t.OutboundID != "")
		if err != nil {
			return err
		}
		incident, kind, opened = "", "", nil
	}
	if open {
		incident, kind, opened = cryptobox.ID(), class, &at
		op, severity := "warp_xhttp", "critical"
		if t.OutboundID != "" {
			op = "outbound_xray"
			if class == "management" {
				op, severity = "outbound_xray_check", "warning"
			}
		} else if class == "management" {
			op, severity = "warp_xhttp_check", "warning"
		} else if result == "off" {
			op = "warp_xhttp_off"
		} else if reconnectFailed {
			op = "warp_xhttp_failed"
		} else if check.Result == "partial" {
			op = "warp_xhttp_partial"
		}
		_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id,operation)
 SELECT id,$2,'warp_offline',$3,$1,$4,$5 FROM users WHERE role='admin' ON CONFLICT DO NOTHING`,
			t.ID, incident+":open", severity, incident, op)
		if err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE xray_warp_health SET revision=$2,attempted_at=$3,result=$4,failures=$5,successes=$6,
 incident_id=NULLIF($7,'')::uuid,incident_kind=$8,opened_at=$9,outbound_id=NULLIF($10,'')::uuid WHERE server_id=$1`,
		t.ID, t.Revision, at, result, failures, successes, incident, kind, opened, t.OutboundID)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
