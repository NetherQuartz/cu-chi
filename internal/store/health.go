package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/egress"
)

type Health struct {
	Warp             *WarpHealth `json:"warp,omitempty"`
	ServerID         string      `json:"server_id"`
	At               *time.Time  `json:"checked_at"`
	Result           string      `json:"result"`
	Failures         int         `json:"failures"`
	Successes        int         `json:"successes"`
	Incident         string      `json:"incident_id,omitempty"`
	Kind             string      `json:"incident_kind,omitempty"`
	OpenedAt         *time.Time  `json:"opened_at"`
	MaintenanceUntil *time.Time  `json:"maintenance_until"`
}

func (s *Store) NextProbe(ctx context.Context) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `SELECT s.id::text FROM servers s LEFT JOIN health_state h ON h.server_id=s.id WHERE s.deleted_at IS NULL AND `+monitorActive+` AND s.applied_generation>0 AND s.desired_generation=s.applied_generation
 AND `+probeIdle+` AND (s.maintenance_until IS NULL OR s.maintenance_until<now())
 AND (h.attempted_at IS NULL OR h.attempted_at<now()-CASE WHEN s.applied_egress_mode IN ('warp','outbound') THEN interval '2 minutes' ELSE interval '5 minutes' END
      OR EXISTS(SELECT 1 FROM warp_watch w WHERE w.server_id=s.id AND w.protocol='awg'
        AND (w.revision<>s.applied_generation OR w.next_check<=now()) AND s.applied_egress_mode='warp')
      OR h.outbound_id IS DISTINCT FROM s.applied_outbound_id OR h.warp_checked IS DISTINCT FROM (s.applied_egress_mode='warp')) ORDER BY h.attempted_at NULLS FIRST LIMIT 1`).Scan(&id)
	return id, err
}
func (s *Store) Health(ctx context.Context, u User) ([]Health, error) {
	rows, err := s.Pool.Query(ctx, `SELECT s.id::text,h.attempted_at,COALESCE(h.result,''),COALESCE(h.failures,0),COALESCE(h.successes,0),COALESCE(h.incident_id::text,''),COALESCE(h.incident_kind,''),h.opened_at,s.maintenance_until,
 CASE WHEN $2 AND `+xrayWarpActive+` THEN 'xhttp'
      WHEN $2 AND s.applied_generation>0 AND s.applied_egress_mode='warp' AND `+monitorActive+` THEN 'awg' ELSE '' END,
 COALESCE(h.warp_checked,false),wh.attempted_at,COALESCE(wh.result,''),COALESCE(wh.failures,0),COALESCE(wh.successes,0),COALESCE(wh.incident_id::text,''),`+warpProjection+`
 FROM servers s LEFT JOIN health_state h ON h.server_id=s.id
 LEFT JOIN xray_nodes x ON x.server_id=s.id LEFT JOIN xray_warp_health wh ON wh.server_id=x.server_id AND wh.revision=x.applied
 LEFT JOIN warp_watch w ON $2 AND w.server_id=s.id AND
 ((w.protocol='xhttp' AND w.revision=x.applied AND `+xrayWarpActive+`)
 OR (w.protocol='awg' AND w.revision=s.applied_generation AND s.applied_egress_mode='warp'))
 WHERE s.deleted_at IS NULL AND ($2 OR EXISTS(SELECT 1 FROM profiles p JOIN devices d ON d.id=p.device_id WHERE p.server_id=s.id AND d.user_id=$1 AND p.state<>'revoked') OR s.id=(SELECT default_server_id FROM vpn_preferences))`, u.ID, u.Role == "admin")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Health{}
	for rows.Next() {
		var h Health
		var warp WarpHealth
		var warpChecked bool
		var details []byte
		if err = rows.Scan(&h.ServerID, &h.At, &h.Result, &h.Failures, &h.Successes, &h.Incident, &h.Kind, &h.OpenedAt, &h.MaintenanceUntil,
			&warp.Protocol, &warpChecked, &warp.At, &warp.Result, &warp.Failures, &warp.Successes, &warp.Incident, &details); err != nil {
			return nil, err
		}
		switch warp.Protocol {
		case "xhttp":
			h.Warp = &warp
		case "awg":
			h.Warp = &WarpHealth{Protocol: "awg"}
			if warpChecked {
				h.Warp.At, h.Warp.Result, h.Warp.Failures, h.Warp.Successes, h.Warp.Incident = h.At, h.Result, h.Failures, h.Successes, h.Incident
			}
		}
		if h.Warp != nil && len(details) > 0 {
			if err = json.Unmarshal(details, h.Warp); err != nil {
				return nil, err
			}
		}
		if u.Role != "admin" {
			if h.Result != "ok" && h.Result != "data" {
				h.Result = "unknown"
			}
			if h.Kind != "data" {
				h.Incident = ""
				h.Kind = ""
				h.OpenedAt = nil
			}
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Gaps and skipped checks break the streak without closing an incident.
func probeCounts(gap time.Duration, previous, current string, failures, successes int) (int, int) {
	if gap > 15*time.Minute || previous != current {
		failures, successes = 0, 0
	}
	switch current {
	case "ok":
		return 0, min(1000, successes+1)
	case "skipped":
		return 0, 0
	default:
		return min(1000, failures+1), 0
	}
}

func (s *Store) SaveProbe(ctx context.Context, id string, generation int64, at time.Time, result string) error {
	return s.SaveProbeDetails(ctx, id, generation, at, egress.WarpCheck{Result: result})
}
func (s *Store) SaveProbeDetails(ctx context.Context, id string, generation int64, at time.Time, check egress.WarpCheck) error {
	result := check.Result
	if result == "partial" || result == "off" {
		result = "data"
	}
	at = at.UTC().Truncate(time.Microsecond)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var eligible, expectWarp, checkedWarp bool
	var outbound, previousOutbound string
	// Serialize against registration, maintenance and generation changes.
	if err = tx.QueryRow(ctx, `SELECT deleted_at IS NULL AND `+monitorActive+` AND desired_generation=$2 AND applied_generation=$2 AND (maintenance_until IS NULL OR maintenance_until<$3),s.applied_egress_mode='warp',COALESCE(s.applied_outbound_id::text,'') FROM servers s WHERE id=$1 FOR UPDATE`, id, generation, at).Scan(&eligible, &expectWarp, &outbound); err != nil {
		return err
	}
	var busy bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE server_id=$1 AND status IN ('queued','running'))`, id).Scan(&busy); err != nil {
		return err
	}
	if !eligible || busy {
		return nil
	}
	if _, err = tx.Exec(ctx, `INSERT INTO health_state(server_id,attempted_at,result) VALUES($1,'epoch','skipped') ON CONFLICT DO NOTHING`, id); err != nil {
		return err
	}
	var last time.Time
	var old, incident, kind string
	var failures, successes int
	if err = tx.QueryRow(ctx, `SELECT attempted_at,result,failures,successes,COALESCE(incident_id::text,''),incident_kind,warp_checked,COALESCE(outbound_id::text,'') FROM health_state WHERE server_id=$1 FOR UPDATE`, id).Scan(&last, &old, &failures, &successes, &incident, &kind, &checkedWarp, &previousOutbound); err != nil {
		return err
	}
	if !at.After(last) {
		return nil
	}
	if checkedWarp != expectWarp || outbound != previousOutbound {
		failures, successes = 0, 0
	}
	failures, successes = probeCounts(at.Sub(last), old, result, failures, successes)
	reconnectFailed := false
	if expectWarp {
		reconnectFailed, err = saveWarpCheck(ctx, tx, id, "awg", generation, at, check, successes)
		if err != nil {
			return err
		}
	}
	if incident != "" && successes >= 2 {
		_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id,operation)
 SELECT n.user_id,$2,'recovery','info',$1,$3,
 CASE WHEN $4 AND n.operation IN ('warp_awg','warp_awg_failed') THEN 'warp_awg' WHEN n.operation='outbound_awg' AND $5 THEN 'outbound_awg' ELSE '' END
 FROM notifications n JOIN users u ON u.id=n.user_id
 WHERE n.incident_id=$3 AND n.kind IN ('outage','management') AND u.role='admin' ON CONFLICT DO NOTHING`, id, incident+":recovery", incident, expectWarp, outbound != "")
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE notifications SET expires_at=LEAST(expires_at,$2) WHERE incident_id=$1 AND kind IN ('outage','management')`, incident, at); err != nil {
			return err
		}
		incident = ""
		kind = ""
	}
	if failures >= 3 && (incident == "" || (kind != "data" && result == "data")) {
		// Escalate a management-only incident when a later probe proves VPN failure.
		if incident != "" {
			if _, err = tx.Exec(ctx, `UPDATE notifications SET expires_at=LEAST(expires_at,$2) WHERE incident_id=$1`, incident, at); err != nil {
				return err
			}
		}
		incident = cryptobox.ID()
		kind = result
		nKind, severity := "management", "warning"
		if result == "data" {
			nKind = "outage"
			severity = "critical"
		}
		_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id,operation)
 SELECT id,$2,$3,$4,$1,$5,
 CASE WHEN $6 AND $3='outage' THEN CASE WHEN $7 THEN 'warp_awg_failed' ELSE 'warp_awg' END WHEN $8 AND $3='outage' THEN 'outbound_awg' ELSE '' END
 FROM users WHERE role='admin' ON CONFLICT DO NOTHING`, id, incident+":open", nKind, severity, incident, expectWarp, reconnectFailed, outbound != "")
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE health_state SET opened_at=$2 WHERE server_id=$1`, id, at); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE health_state SET attempted_at=$2,result=$3,failures=LEAST($4,1000),successes=LEAST($5,1000),incident_id=NULLIF($6,'')::uuid,incident_kind=$7,warp_checked=$8,outbound_id=NULLIF($9,'')::uuid,opened_at=CASE WHEN $6='' THEN NULL ELSE opened_at END WHERE server_id=$1`, id, at, result, failures, successes, incident, kind, expectWarp, outbound)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Maintenance(ctx context.Context, u User, id string, minutes int) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	r, err := tx.Exec(ctx, `UPDATE servers SET maintenance_until=CASE WHEN $2=0 THEN NULL ELSE now()+make_interval(mins=>$2) END WHERE id=$1 AND deleted_at IS NULL`, id, minutes)
	if err != nil {
		return err
	}
	if r.RowsAffected() != 1 {
		return ErrNotFound
	}
	if _, err = tx.Exec(ctx, `UPDATE health_state SET failures=0,successes=0 WHERE server_id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE xray_warp_health SET failures=0,successes=0 WHERE server_id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE warp_watch SET bad_count=0,next_check=NULL,retry_at=NULL,state=CASE WHEN state IN ('queued','verifying') THEN 'cancelled' ELSE state END WHERE server_id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE monitor_state SET failures=0, recoveries=0, failed_since=NULL WHERE server_id=$1`, id); err != nil {
		return err
	}
	if err = audit(ctx, tx, u.ID, "server.maintenance_changed", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type Notification struct {
	ServerID   string     `json:"server_id,omitempty"`
	ActorNames string     `json:"actor_names,omitempty"`
	Operation  string     `json:"operation,omitempty"`
	GatewayID  string     `json:"gateway_id,omitempty"`
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Severity   string     `json:"severity"`
	ServerName string     `json:"server_name"`
	CreatedAt  time.Time  `json:"created_at"`
	ReadAt     *time.Time `json:"read_at"`
}

// Allow the same user-facing events in the inbox and in the push worker.
// Older versions also stored operational alerts for profile owners.
const userNotice = `n.kind IN ('reminder','awg_profile_update','xray_available','test')`
const visibleNotice = `n.user_id=$1 AND ($2 OR ` + userNotice + `)`

func (s *Store) UnreadCount(ctx context.Context, u User) (int, error) {
	var count int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM notifications n WHERE `+visibleNotice+` AND n.read_at IS NULL`, u.ID, u.Role == "admin").Scan(&count)
	return count, err
}

func (s *Store) ReadAllNotifications(ctx context.Context, u User) error {
	_, err := s.Pool.Exec(ctx, `UPDATE notifications n SET read_at=now() WHERE `+visibleNotice+` AND n.read_at IS NULL`, u.ID, u.Role == "admin")
	return err
}

func (s *Store) Inbox(ctx context.Context, u User) ([]Notification, error) {
	rows, err := s.Pool.Query(ctx, `SELECT n.id::text,n.kind,n.severity,CASE WHEN NOT $2 AND n.operation IN ('warp_awg','warp_awg_failed') THEN '' ELSE COALESCE(s.display_name,g.name,'') END,n.created_at,n.read_at,COALESCE(n.gateway_id::text,''),n.actor_names,CASE WHEN NOT $2 AND n.operation IN ('warp_awg','warp_awg_failed') THEN '' ELSE n.operation END,CASE WHEN $2 THEN COALESCE(n.server_id::text,'') ELSE '' END FROM notifications n LEFT JOIN servers s ON s.id=n.server_id LEFT JOIN gateways g ON g.id=n.gateway_id WHERE `+visibleNotice+` ORDER BY n.created_at DESC LIMIT 100`, u.ID, u.Role == "admin")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Notification{}
	for rows.Next() {
		var n Notification
		if err = rows.Scan(&n.ID, &n.Kind, &n.Severity, &n.ServerName, &n.CreatedAt, &n.ReadAt, &n.GatewayID, &n.ActorNames, &n.Operation, &n.ServerID); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
func (s *Store) ReadNotification(ctx context.Context, u User, id string) error {
	r, err := s.Pool.Exec(ctx, `UPDATE notifications n SET read_at=COALESCE(read_at,now()) WHERE `+visibleNotice+` AND id=$3`, u.ID, u.Role == "admin", id)
	if err == nil && r.RowsAffected() != 1 {
		return ErrNotFound
	}
	return err
}

// Audience is recalculated at send time. A newly imported profile cannot be inferred,
// but users who have already reissued on the current main server are excluded.
func (s *Store) ReminderAudience(ctx context.Context) ([]User, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT u.id::text,u.username,u.role FROM users u JOIN devices d ON d.user_id=u.id JOIN profiles p ON p.device_id=d.id CROSS JOIN vpn_preferences v WHERE u.role<>'denied' AND p.desired AND p.server_id<>v.default_server_id ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err = rows.Scan(&u.ID, &u.Username, &u.Role); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
func (s *Store) SendReminders(ctx context.Context, actor User, requestID string) (int64, error) {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	inserted, err := tx.Exec(ctx, `INSERT INTO reminder_requests(actor_id,request_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, actor.ID, requestID)
	if err != nil {
		return 0, err
	}
	if inserted.RowsAffected() == 0 {
		var count int64
		err = tx.QueryRow(ctx, `SELECT created_count FROM reminder_requests WHERE actor_id=$1 AND request_id=$2`, actor.ID, requestID).Scan(&count)
		return count, err
	}
	// A new explicit send has a new request identity, even on the same server/day.
	// Retrying that exact action returns its original result without new recipients.
	key := "reminder:manual:" + actor.ID + ":" + requestID
	r, err := tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id) SELECT DISTINCT u.id,$1,'reminder','warning',v.default_server_id FROM users u JOIN devices d ON d.user_id=u.id JOIN profiles p ON p.device_id=d.id CROSS JOIN vpn_preferences v WHERE u.role<>'denied' AND p.desired AND p.server_id<>v.default_server_id`, key)
	if err != nil {
		return 0, err
	}
	count := r.RowsAffected()
	if _, err = tx.Exec(ctx, `UPDATE reminder_requests SET created_count=$3 WHERE actor_id=$1 AND request_id=$2`, actor.ID, requestID, count); err != nil {
		return 0, err
	}
	if err = audit(ctx, tx, actor.ID, "notifications.reminded", requestID); err != nil {
		return 0, err
	}
	return count, tx.Commit(ctx)
}
