package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/telemetry"
	"github.com/jackc/pgx/v5"
)

type DeviceActivity struct {
	LastSeen *time.Time `json:"last_seen,omitempty"`
	Observed bool       `json:"observed"`
	Online   bool       `json:"online"`
}

// Last seen is per device, across servers. The green dot requires a fresh
// observation of the current credential on a server that still accepts it.
const deviceListSQL = `
SELECT d.id::text,d.user_id::text,u.username,d.name,d.platform,d.created_at,g.id IS NOT NULL,
 (SELECT max(t.handshake) FROM traffic_totals t WHERE t.device_id=d.id AND t.user_id=d.user_id),
 awg.observed,COALESCE(awg.online,false),d.xray_last_seen,xr.observed,COALESCE(xr.online,false)
FROM devices d JOIN users u ON u.id=d.user_id
LEFT JOIN gateways g ON g.device_id=d.id
CROSS JOIN LATERAL (
 SELECT count(*)>0 AS observed, bool_or(c.handshake >= now()-interval '3 minutes') AS online
 FROM profiles p JOIN peer_counters c ON c.profile_id=p.id
 JOIN monitor_state m ON m.server_id=p.server_id JOIN servers s ON s.id=p.server_id
 WHERE p.device_id=d.id AND p.desired AND p.state='ready' AND s.deleted_at IS NULL
 AND (g.id IS NULL OR g.applied_profile_id=p.id)
 AND c.at=m.attempted_at AND c.at=m.succeeded_at AND c.at>=now()-interval '3 minutes'
) awg
CROSS JOIN LATERAL (
 SELECT count(*)>0 AS observed, bool_or(c.last_seen >= now()-interval '3 minutes') AS online
 FROM xray_peer_counters c JOIN xray_nodes n ON n.server_id=c.server_id
 JOIN monitor_state m ON m.server_id=c.server_id
 LEFT JOIN xray_devices x ON x.device_id=c.device_id
 WHERE c.device_id=d.id AND (g.applied_xray_id=c.server_id OR (x.desired AND x.revision<=n.applied))
 AND c.observed_at=m.attempted_at AND c.observed_at=m.succeeded_at AND c.observed_at>=now()-interval '3 minutes'
) xr
WHERE ($2 OR d.user_id=$1::uuid) ORDER BY d.created_at DESC`

// A successful apply starts a new process. A failed apply retains the old
// mappings. The join also handles deletion while the remote job was running.
func replaceXrayCounters(ctx context.Context, tx pgx.Tx, w XWork) error {
	if _, err := tx.Exec(ctx, "DELETE FROM xray_peer_counters WHERE server_id=$1", w.ID); err != nil {
		return err
	}
	if len(w.StatsLabels) == 0 {
		return nil
	}
	labels, err := json.Marshal(w.StatsLabels)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO xray_peer_counters(server_id,device_id,label)
 SELECT $1,d.id,entry.value FROM jsonb_each_text($2::jsonb) entry
 JOIN devices d ON d.id=entry.key::uuid`, w.ID, labels)
	return err
}

// Xray creates counters lazily. Treat missing users in a successful query
// as zero. After a gap or restart a nonzero total alone cannot date activity.
func saveXrayActivity(ctx context.Context, tx pgx.Tx, id string, v telemetry.Sample) error {
	stats := v.XrayStats
	if stats.Epoch == "" {
		return nil
	}
	counters, err := json.Marshal(stats.Users)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH sample AS (
 SELECT device_id,COALESCE(($4::jsonb->label->>'Up')::bigint,0) AS up,
 COALESCE(($4::jsonb->label->>'Down')::bigint,0) AS down
 FROM xray_peer_counters WHERE server_id=$1
 ), updated AS (
 UPDATE xray_peer_counters c SET
 last_seen=CASE WHEN c.epoch=$3 AND c.observed_at >= $2::timestamptz-interval '3 minutes'
 AND c.uplink<=s.up AND c.downlink<=s.down AND (c.uplink<s.up OR c.downlink<s.down)
 THEN $2 ELSE c.last_seen END,
 epoch=$3,observed_at=$2,uplink=s.up,downlink=s.down
 FROM sample s WHERE c.server_id=$1 AND c.device_id=s.device_id
 RETURNING c.device_id,c.last_seen
 )
 UPDATE devices d SET xray_last_seen=$2 FROM updated u
 WHERE u.device_id=d.id AND u.last_seen=$2 AND (d.xray_last_seen IS NULL OR d.xray_last_seen<$2)`, id, v.At, stats.Epoch, counters)
	return err
}
