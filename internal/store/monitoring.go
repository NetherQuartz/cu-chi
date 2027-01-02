package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/telemetry"
	"github.com/jackc/pgx/v5"
)

type Monitor struct {
	ServerID     string                  `json:"server_id"`
	AttemptedAt  *time.Time              `json:"attempted_at"`
	SucceededAt  *time.Time              `json:"succeeded_at"`
	FailedSince  *time.Time              `json:"failed_since"`
	Incident     bool                    `json:"incident"`
	Error        string                  `json:"error"`
	Failures     int                     `json:"failures"`
	Reachability *telemetry.Reachability `json:"reachability,omitempty"`
	Latest       *telemetry.Point        `json:"latest"`
	History      []telemetry.Point       `json:"history,omitempty"`
}

const monitorOutbound = `EXISTS(SELECT 1 FROM outbound_nodes o WHERE o.server_id=s.id AND o.applied>0)`

// Keep historical hosts observable for delayed revocations. Alert only for a
// current service, a usable peer, or a gateway that still uses this server.
const monitorActive = `(
 ` + monitorOutbound + ` OR
 EXISTS(SELECT 1 FROM vpn_preferences WHERE default_server_id=s.id)
 OR EXISTS(SELECT 1 FROM profiles ap WHERE ap.server_id=s.id AND ap.desired AND ap.state='ready')
 OR EXISTS(SELECT 1 FROM xray_nodes x WHERE x.server_id=s.id AND x.published AND x.applied>0)
 OR EXISTS(SELECT 1 FROM gateways g LEFT JOIN profiles gp ON gp.id=g.applied_profile_id
           WHERE g.applied_xray_id=s.id OR gp.server_id=s.id)
)`

func (s *Store) NextMonitor(ctx context.Context) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `WITH candidates AS (
 SELECT s.id,m.attempted_at,m.failures,`+monitorActive+` AS active
 FROM servers s LEFT JOIN monitor_state m ON m.server_id=s.id WHERE s.deleted_at IS NULL
 AND (s.applied_generation>0 OR `+monitorOutbound+` OR EXISTS (SELECT 1 FROM xray_nodes x WHERE x.server_id=s.id AND x.applied>0))
 AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.server_id=s.id AND j.status IN ('queued','running'))
 )
 SELECT id::text FROM candidates WHERE attempted_at IS NULL OR attempted_at<now()-
 CASE WHEN NOT active AND failures>=3 THEN interval '10 minutes' ELSE interval '60 seconds' END
 ORDER BY active DESC, attempted_at NULLS FIRST LIMIT 1`).Scan(&id)
	return id, err
}

func (s *Store) SaveObservation(ctx context.Context, id string, v telemetry.Sample, failure string) error {
	// PostgreSQL timestamptz stores microseconds. Normalize before ordering and
	// duplicate detection so retrying a nanosecond-resolution sample is a no-op.
	v.At = v.At.UTC().Truncate(time.Microsecond)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Lock in the same order as Maintenance. An extra counter snapshot during
	// reconciliation is useful for traffic accounting, not for issuing alerts.
	var eligible, managementIncident, active, deployedExit bool
	var transport string
	err = tx.QueryRow(ctx, `SELECT s.deleted_at IS NULL AND (s.maintenance_until IS NULL OR s.maintenance_until<$2)
 AND NOT EXISTS(SELECT 1 FROM jobs WHERE server_id=s.id AND status IN ('queued','running')),
 `+monitorActive+`, `+monitorOutbound+`,
 COALESCE((SELECT x.transport FROM xray_nodes x WHERE x.server_id=s.id AND x.applied>0),''),
 EXISTS(SELECT 1 FROM health_state h WHERE h.server_id=s.id AND h.incident_id IS NOT NULL AND h.incident_kind IN ('management','host_key_mismatch','configuration'))
 FROM servers s WHERE s.id=$1 FOR UPDATE`, id, v.At).Scan(&eligible, &active, &deployedExit, &transport, &managementIncident)
	if err != nil {
		return err
	}
	insert, err := tx.Exec(ctx, `INSERT INTO monitor_state(server_id,attempted_at) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, v.At)
	if err != nil {
		return err
	}
	var oldRaw []byte
	var last time.Time
	var lastSuccess, since *time.Time
	var failures, recoveries int
	var wasActive bool
	var incident string
	err = tx.QueryRow(ctx, `SELECT sample,attempted_at,succeeded_at,failed_since,failures,recoveries,was_active,COALESCE(incident_id::text,'')
 FROM monitor_state WHERE server_id=$1 FOR UPDATE`, id).Scan(&oldRaw, &last, &lastSuccess, &since, &failures, &recoveries, &wasActive, &incident)
	if err != nil {
		return err
	}
	if insert.RowsAffected() == 0 && !v.At.After(last) {
		return nil
	}
	missed := lastSuccess == nil || !lastSuccess.Equal(last)
	var previous *telemetry.Sample
	if !missed && len(oldRaw) > 0 {
		previous = new(telemetry.Sample)
		if err = json.Unmarshal(oldRaw, previous); err != nil {
			return err
		}
	}
	check := v.Reachability
	v.Reachability = nil
	if !deployedExit {
		v.OutboundListener = nil
	}
	point := telemetry.Between(v, previous)
	switch {
	case failure != "":
		point = telemetry.Point{Sample: telemetry.Sample{At: v.At}, Issue: failure, Missing: true}
	case deployedExit && (v.OutboundListener == nil || !*v.OutboundListener):
		point.Issue = "outbound_unverified"
	case transport != "" && v.Xray != nil && !*v.Xray:
		point.Issue = "xray_stopped"
	case transport == "xhttp" && v.Site != nil && !*v.Site:
		point.Issue = "site_stopped"
	}
	hostHealthy := point.Issue == ""
	operation := ""
	if transport == "xhttp" && check != nil {
		result := check.Classify(failure, point.Issue)
		point.Reachability = &result
		if result.Diagnosis != "ok" {
			operation = "net_" + result.Diagnosis
			if hostHealthy && result.Site != "invalid" {
				point.Issue = operation
			}
			if failure == "host_key_mismatch" || failure == "credentials_unavailable" {
				operation = failure
			}
		}
	}
	raw, err := json.Marshal(point)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO host_samples(server_id,at,point) VALUES($1,$2,$3)`, id, v.At, raw); err != nil {
		return err
	}

	// Do not infer outages or recovery from missed checks. Preserve any open
	// incident across a worker restart, long deployment or maintenance window.
	if !active {
		incident = ""
	}
	if !eligible || active != wasActive {
		failures, recoveries, since = 0, 0, nil
	} else if active && v.At.Sub(last) > 5*time.Minute {
		// A stalled worker can miss several polls. Restart the debounce, but
		// keep the first failure time of a confirmed incident until recovery.
		failures, recoveries = 0, 0
		if incident == "" {
			since = nil
		}
	}
	if eligible && point.Issue != "" {
		if since == nil {
			since = &v.At
		}
		failures, recoveries = min(1000, failures+1), 0
		if active && failures >= 3 && incident == "" && !(managementIncident && point.Missing) {
			incident = cryptobox.ID()
			_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id,operation)
 SELECT id,$2,'host_offline','warning',$1,$3,$4 FROM users WHERE role='admin' ON CONFLICT DO NOTHING`, id, incident+":open", incident, operation)
			if err != nil {
				return err
			}
		}
	} else if eligible {
		failures, since = 0, nil
		if incident != "" {
			recoveries++
			if recoveries >= 2 {
				_, err = tx.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id)
 SELECT n.user_id,$2,'host_recovered','info',$1,$3 FROM notifications n JOIN users u ON u.id=n.user_id
 WHERE n.incident_id=$3 AND n.kind='host_offline' AND u.role='admin' ON CONFLICT DO NOTHING`, id, incident+":recovery", incident)
				if err != nil {
					return err
				}
				if _, err = tx.Exec(ctx, `UPDATE notifications SET expires_at=LEAST(expires_at,$2) WHERE incident_id=$1 AND kind='host_offline'`, incident, v.At); err != nil {
					return err
				}
				recoveries, incident = 0, ""
			}
		}
	}
	_, err = tx.Exec(ctx, `UPDATE monitor_state SET attempted_at=$2,error=$3,failures=$4,failed_since=$5,
 incident_id=NULLIF($6,'')::uuid,recoveries=$7,
 succeeded_at=CASE WHEN $8 THEN succeeded_at ELSE $2 END,
 sample=CASE WHEN $8 THEN sample ELSE $9 END,was_active=$10 WHERE server_id=$1`, id, v.At, point.Issue, failures, since, incident, recoveries, point.Missing, raw, active)
	if err != nil {
		return err
	}
	if point.Missing {
		return tx.Commit(ctx)
	}
	if err = savePeerTraffic(ctx, tx, id, v, missed); err != nil {
		return err
	}
	if transport != "" && v.XrayStats != nil && hostHealthy {
		if err = saveXrayActivity(ctx, tx, id, v); err != nil {
			return err
		}
	}
	if err = retryDeviceRemoval(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func savePeerTraffic(ctx context.Context, tx pgx.Tx, id string, v telemetry.Sample, missed bool) error {
	if len(v.Peers) == 0 {
		return nil
	}
	// Public keys are resolved against this server only; synthetic/unknown peers are ignored.
	type owner struct{ profile, device, user, name string }
	owners := map[string]owner{}
	rows, err := tx.Query(ctx, `SELECT p.public_key,p.id::text,p.device_id::text,d.user_id::text,d.name FROM profiles p JOIN devices d ON d.id=p.device_id WHERE p.server_id=$1 AND p.state<>'revoked'`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var key string
		var o owner
		if err = rows.Scan(&key, &o.profile, &o.device, &o.user, &o.name); err != nil {
			rows.Close()
			return err
		}
		owners[key] = o
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, p := range v.Peers {
		o, ok := owners[p.Key]
		if !ok {
			continue
		}
		var epoch string
		var rx, txBytes int64
		var at time.Time
		err = tx.QueryRow(ctx, `SELECT epoch,rx,tx,at FROM peer_counters WHERE profile_id=$1`, o.profile).Scan(&epoch, &rx, &txBytes, &at)
		missing := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !missing {
			return err
		}
		currentEpoch := v.Boot + ":" + v.Epoch
		up, down, gap := telemetry.Delta(p.RX, p.TX, rx, txBytes, !missing && epoch == currentEpoch)
		gap = gap || missed || v.At.Sub(at) > 3*time.Minute
		var handshake *time.Time
		if p.Handshake > 0 {
			h := time.Unix(p.Handshake, 0).UTC()
			handshake = &h
		}
		if _, err = tx.Exec(ctx, `INSERT INTO peer_counters(profile_id,epoch,rx,tx,at,handshake) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(profile_id) DO UPDATE SET epoch=excluded.epoch,rx=excluded.rx,tx=excluded.tx,at=excluded.at,handshake=excluded.handshake`, o.profile, currentEpoch, p.RX, p.TX, v.At, handshake); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO traffic_totals(device_id,server_id,user_id,device_name,upload,download,first_at,last_at,handshake) VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8) ON CONFLICT(device_id,server_id) DO UPDATE SET device_name=excluded.device_name,upload=traffic_totals.upload+excluded.upload,download=traffic_totals.download+excluded.download,last_at=excluded.last_at,handshake=GREATEST(traffic_totals.handshake,excluded.handshake)`, o.device, id, o.user, o.name, up, down, v.At, handshake); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO traffic_samples(device_id,server_id,at,upload,download,gap,seconds) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(device_id,server_id,at) DO UPDATE SET upload=traffic_samples.upload+excluded.upload,download=traffic_samples.download+excluded.download,gap=traffic_samples.gap OR excluded.gap`, o.device, id, v.At, up, down, gap, max(0, v.At.Sub(at).Seconds())); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Monitors(ctx context.Context) ([]Monitor, error) {
	// m.sample retains the last valid counters across SSH failures. The
	// reachability verdict must instead be from the latest attempt.
	rows, err := s.Pool.Query(ctx, `SELECT s.id::text,m.attempted_at,m.succeeded_at,m.failed_since,m.incident_id IS NOT NULL,COALESCE(m.error,''),COALESCE(m.failures,0),m.sample,h.point->'reachability'
 FROM servers s LEFT JOIN monitor_state m ON s.id=m.server_id
 LEFT JOIN host_samples h ON h.server_id=m.server_id AND h.at=m.attempted_at ORDER BY s.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Monitor{}
	for rows.Next() {
		var m Monitor
		var raw, check []byte
		if err = rows.Scan(&m.ServerID, &m.AttemptedAt, &m.SucceededAt, &m.FailedSince, &m.Incident, &m.Error, &m.Failures, &raw, &check); err != nil {
			return nil, err
		}
		if len(check) > 0 {
			if err = json.Unmarshal(check, &m.Reachability); err != nil {
				return nil, err
			}
		}
		if len(raw) > 0 {
			m.Latest = new(telemetry.Point)
			if err = json.Unmarshal(raw, m.Latest); err != nil {
				return nil, err
			}
			m.Latest.Reachability = nil
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
func (s *Store) HostHistory(ctx context.Context, id string, since time.Time) ([]telemetry.Point, error) {
	rows, err := s.Pool.Query(ctx, `SELECT point FROM host_samples WHERE server_id=$1 AND at>=$2 ORDER BY at`, id, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []telemetry.Point{}
	for rows.Next() {
		var raw []byte
		var p telemetry.Point
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (s *Store) SetLocation(ctx context.Context, u User, id, country, city string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	result, err := tx.Exec(ctx, `UPDATE servers SET country_code=$2,city=$3,edit_revision=edit_revision+1 WHERE id=$1 AND deleted_at IS NULL`, id, country, city)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrNotFound
	}
	if err = audit(ctx, tx, u.ID, "server.location_changed", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type TrafficFilter struct {
	UserID, DeviceID, ServerID string
	Since                      time.Time
	Bucket                     int
}
type TrafficRow struct {
	UploadRate       *float64   `json:"upload_rate"`
	DownloadRate     *float64   `json:"download_rate"`
	UserID           string     `json:"user_id"`
	Username         string     `json:"username"`
	DeviceID         string     `json:"device_id"`
	DeviceName       string     `json:"device_name"`
	ServerID         string     `json:"server_id"`
	ServerName       string     `json:"server_name"`
	Country          string     `json:"country_code"`
	City             string     `json:"city"`
	Upload           int64      `json:"upload"`
	Download         int64      `json:"download"`
	LifetimeUpload   int64      `json:"lifetime_upload"`
	LifetimeDownload int64      `json:"lifetime_download"`
	FirstAt          time.Time  `json:"first_at"`
	LastAt           time.Time  `json:"last_at"`
	Handshake        *time.Time `json:"handshake"`
	Gaps             int        `json:"gaps"`
}
type TrafficPoint struct {
	At       time.Time `json:"at"`
	Upload   int64     `json:"upload"`
	Download int64     `json:"download"`
	Gaps     int       `json:"gaps"`
	Samples  int       `json:"samples"`
}

// Only admins filtering by a specific server see management observations.
// Send transitions, not every minute's host counters for a whole month.
type HostCheck struct {
	At           time.Time               `json:"at"`
	Issue        string                  `json:"issue,omitempty"`
	Reachability *telemetry.Reachability `json:"reachability,omitempty"`
}
type Traffic struct {
	Checks  []HostCheck    `json:"checks,omitempty"`
	Until   time.Time      `json:"until"`
	Rows    []TrafficRow   `json:"rows"`
	History []TrafficPoint `json:"history"`
	Since   time.Time      `json:"since"`
	Bucket  int            `json:"bucket_seconds"`
}

const trafficWhere = ` WHERE ($2 OR t.user_id=$1::uuid) AND ($3='' OR t.user_id=NULLIF($3,'')::uuid) AND ($4='' OR t.device_id=NULLIF($4,'')::uuid) AND ($5='' OR t.server_id=NULLIF($5,'')::uuid) `

func (s *Store) Traffic(ctx context.Context, u User, f TrafficFilter) (Traffic, error) {
	out := Traffic{Until: time.Now(), Rows: []TrafficRow{}, History: []TrafficPoint{}, Since: f.Since, Bucket: f.Bucket}
	args := []any{u.ID, u.Role == "admin", f.UserID, f.DeviceID, f.ServerID, f.Since}
	rows, err := s.Pool.Query(ctx, `SELECT t.user_id::text,u.username,t.device_id::text,t.device_name,t.server_id::text,s.display_name,s.country_code,s.city,t.upload,t.download,t.first_at,t.last_at,t.handshake,COALESCE(sum(p.upload),0)::bigint,COALESCE(sum(p.download),0)::bigint,count(*) FILTER(WHERE p.gap)::int,(SELECT CASE WHEN NOT x.gap AND x.seconds>0 AND x.at>now()-interval '3 minutes' THEN x.upload/x.seconds END FROM traffic_samples x WHERE x.device_id=t.device_id AND x.server_id=t.server_id ORDER BY x.at DESC LIMIT 1),(SELECT CASE WHEN NOT x.gap AND x.seconds>0 AND x.at>now()-interval '3 minutes' THEN x.download/x.seconds END FROM traffic_samples x WHERE x.device_id=t.device_id AND x.server_id=t.server_id ORDER BY x.at DESC LIMIT 1) FROM traffic_totals t JOIN users u ON u.id=t.user_id JOIN servers s ON s.id=t.server_id LEFT JOIN traffic_samples p ON p.device_id=t.device_id AND p.server_id=t.server_id AND p.at>=$6`+trafficWhere+` GROUP BY t.device_id,t.server_id,u.username,s.display_name,s.country_code,s.city ORDER BY t.last_at DESC`, args...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var r TrafficRow
		if err = rows.Scan(&r.UserID, &r.Username, &r.DeviceID, &r.DeviceName, &r.ServerID, &r.ServerName, &r.Country, &r.City, &r.LifetimeUpload, &r.LifetimeDownload, &r.FirstAt, &r.LastAt, &r.Handshake, &r.Upload, &r.Download, &r.Gaps, &r.UploadRate, &r.DownloadRate); err != nil {
			rows.Close()
			return out, err
		}
		out.Rows = append(out.Rows, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	args = append(args, f.Bucket)
	rows, err = s.Pool.Query(ctx, `SELECT to_timestamp(floor(extract(epoch FROM p.at)/$7)*$7),sum(p.upload)::bigint,sum(p.download)::bigint,count(*) FILTER(WHERE p.gap)::int,count(*)::int FROM traffic_samples p JOIN traffic_totals t USING(device_id,server_id)`+trafficWhere+` AND p.at>=$6 GROUP BY 1 ORDER BY 1`, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var p TrafficPoint
		if err = rows.Scan(&p.At, &p.Upload, &p.Download, &p.Gaps, &p.Samples); err != nil {
			return out, err
		}
		out.History = append(out.History, p)
	}
	if err = rows.Err(); err != nil || u.Role != "admin" || f.ServerID == "" {
		return out, err
	}
	checks, err := s.Pool.Query(ctx, `WITH history AS (
 SELECT at, COALESCE(point->>'issue','') AS issue,
 point->'reachability' AS check_result, lag(point->'reachability') OVER w AS prev_result,
 lag(at) OVER w AS prev, lag(COALESCE(point->>'issue','')) OVER w AS prev_issue, lead(at) OVER w AS next
 FROM host_samples WHERE server_id=$1 AND at>=$2 WINDOW w AS (ORDER BY at)
 )
 SELECT at,issue,prev,check_result FROM history WHERE issue IS DISTINCT FROM prev_issue OR (issue<>'' AND check_result IS DISTINCT FROM prev_result) OR at>prev+interval '3 minutes' OR next IS NULL ORDER BY at`, f.ServerID, f.Since)
	if err != nil {
		return out, err
	}
	defer checks.Close()
	for checks.Next() {
		var c HostCheck
		var previous *time.Time
		var check []byte
		if err = checks.Scan(&c.At, &c.Issue, &previous, &check); err != nil {
			return out, err
		}
		if len(check) > 0 {
			if err = json.Unmarshal(check, &c.Reachability); err != nil {
				return out, err
			}
		}
		if previous != nil && c.At.Sub(*previous) > 3*time.Minute {
			out.Checks = append(out.Checks, HostCheck{At: previous.Add(time.Minute), Issue: "unobserved"})
		}
		out.Checks = append(out.Checks, c)
	}
	return out, checks.Err()
}

type Service struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Country     string     `json:"country_code"`
	City        string     `json:"city"`
	Default     bool       `json:"is_default"`
	CheckedAt   *time.Time `json:"checked_at"`
	SucceededAt *time.Time `json:"succeeded_at"`
	Tunnel      *bool      `json:"tunnel"`
	Failures    int        `json:"failures"`
}

func (s *Store) Services(ctx context.Context, u User) ([]Service, error) {
	rows, err := s.Pool.Query(ctx, `SELECT s.id::text,s.display_name,s.country_code,s.city,COALESCE(v.default_server_id=s.id,false),m.attempted_at,m.succeeded_at,(m.sample->>'tunnel')::boolean,COALESCE(m.failures,0) FROM servers s CROSS JOIN vpn_preferences v LEFT JOIN monitor_state m ON m.server_id=s.id WHERE s.id=v.default_server_id OR EXISTS(SELECT 1 FROM profiles p JOIN devices d ON p.device_id=d.id WHERE p.server_id=s.id AND p.state NOT IN ('revoked','archived') AND (d.user_id=$1 OR $2)) ORDER BY s.name`, u.ID, u.Role == "admin")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Service{}
	for rows.Next() {
		var v Service
		if err = rows.Scan(&v.ID, &v.Name, &v.Country, &v.City, &v.Default, &v.CheckedAt, &v.SucceededAt, &v.Tunnel, &v.Failures); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
