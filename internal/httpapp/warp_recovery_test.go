package httpapp

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
)

func watchHealth(t *testing.T, a *App, u identity) *store.WarpHealth {
	t.Helper()
	h, err := a.db.Health(t.Context(), u.user)
	if err != nil || len(h) != 1 || h[0].Warp == nil {
		t.Fatalf("missing warp health %v %v", h, err)
	}
	return h[0].Warp
}

func TestWarpManualAndLifecycleFences(t *testing.T) {
	a, admin, target := warpTestNode(t)
	ctx := t.Context()
	user := account(t, a, "user")
	url := "/api/admin/servers/" + target.ID + "/warp/reconnect"
	body := `{"protocol":"xhttp"}`
	post := func(i identity, s string, want int) {
		t.Helper()
		requireStatus(t, request(a, "POST", url, i, s), want)
	}
	post(user, body, 403)
	bad := admin
	bad.csrf = ""
	post(bad, body, 403)
	post(admin, `{"protocol":"foo"}`, 400)
	post(admin, `{"protocol":"awg"}`, 409)
	post(admin, body, 202)
	post(admin, body, 429)
	if h := watchHealth(t, a, admin); h.State != "queued" || h.Automatic || h.Attempts != 0 {
		t.Fatal(h)
	}
	r, err := a.db.ClaimWarpReconnect(ctx)
	if err != nil || r.ID != target.ID || r.Protocol != "xhttp" || r.Revision != 1 {
		t.Fatal(r, err)
	}
	if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	if err = a.db.FinishWarpReconnect(ctx, r, "ok"); err != nil {
		t.Fatal(err)
	}
	if h := watchHealth(t, a, admin); h.State != "verifying" || h.NextAllowedAt == nil || h.Result == "ok" {
		t.Fatal(h)
	}
	if err = a.db.FinishWarpReconnect(ctx, r, "management"); err != nil {
		t.Fatal(err)
	}
	if h := watchHealth(t, a, admin); h.State != "verifying" {
		t.Fatal("late result overwrote current task")
	}
	if _, err = a.db.Pool.Exec(ctx, "UPDATE warp_watch SET next_check=now()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if n, err := a.db.NextXrayWarpProbe(ctx); err != nil || n != target {
		t.Fatal(err)
	}
	sample := egress.WarpCheck{Result: "ok", Passed: 2, Tested: 3, TraceIP: "192.0.2.9", ExternalIP: "203.0.113.8"}
	if err = a.db.SaveXrayWarpDetails(ctx, target, time.Now(), sample); err != nil {
		t.Fatal(err)
	}
	if h := watchHealth(t, a, admin); h.State != "recovered" || h.Passed != 2 || h.ExternalIP != sample.ExternalIP || len(h.History) != 1 {
		t.Fatal(h)
	}
	post(admin, body, 429)
	if _, err = a.db.Pool.Exec(ctx, "UPDATE warp_watch SET started_at=now()-interval '3 minutes'"); err != nil {
		t.Fatal(err)
	}
	post(admin, body, 202)
	if _, err = a.db.Pool.Exec(ctx, "UPDATE xray_nodes SET revision=revision+1"); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("stale revision", err)
	}
	post(admin, body, 409)
	if _, err = a.db.Pool.Exec(ctx, "UPDATE xray_nodes SET revision=applied,egress_mode='direct',applied_egress_mode='direct'"); err != nil {
		t.Fatal(err)
	}
	post(admin, body, 409)
}

func TestWarpAutomaticRecoveryAndLimit(t *testing.T) {
	a, admin, target := warpTestNode(t)
	ctx := t.Context()
	user := account(t, a, "user")
	for i, u := range []identity{admin, user} {
		requireStatus(t, request(a, "POST", "/api/push/subscription", u, pushBody(fmt.Sprintf("https://fcm.googleapis.com/fcm/send/watch%d", i))), 204)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	save := func(result string, n int) {
		t.Helper()
		at = at.Add(time.Millisecond)
		c := egress.WarpCheck{Result: result, Tested: 3, Passed: n, Controls: []string{"google", "apple", "aws"}[:n], TraceIP: "192.0.2.12"}
		if result == "data" && n == 0 {
			c = transportFailure()
		}
		if n == 3 {
			c.ExternalIP = "198.51.100.11"
		}
		for range 2 {
			if err := a.db.SaveXrayWarpDetails(ctx, target, at, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	empty := func() {
		t.Helper()
		if _, err := a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unexpected claim", err)
		}
	}
	claim := func() {
		t.Helper()
		r, err := a.db.ClaimWarpReconnect(ctx)
		if err != nil || r.Protocol != "xhttp" {
			t.Fatal(err)
		}
		if err = a.db.FinishWarpReconnect(ctx, r, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	save("ok", 2)
	save("partial", 1)
	empty()
	save("ok", 3)
	save("data", 3) // Cloudflare alone failed.
	save("data", 3)
	empty()
	save("ok", 3)
	save("data", 0)
	save("data", 0)
	if h := watchHealth(t, a, admin); !h.Automatic || h.State != "queued" || h.Result != "data" || h.Incident != "" {
		t.Fatal(h)
	}
	claim()
	save("data", 0)
	h := watchHealth(t, a, admin)
	if h.RetryAt == nil || h.AutoAttempts != 1 || h.State != "failed" || h.ReconnectError != "data" || h.Incident == "" || h.Attempts != 1 {
		t.Fatal(h)
	}
	for range 4 {
		save("data", 0)
		empty()
	}
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	j, err := a.db.ClaimPush(ctx)
	if err != nil || !j.Eligible || j.Operation != "warp_xhttp_failed" || j.ServerName != "Xray only" {
		t.Fatal("failed recovery did not alert", err, j.Kind, j.Operation)
	}
	if err = a.db.FinishPush(ctx, j, 201, false); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("duplicate alert", err)
	}
	save("ok", 3)
	save("ok", 3)
	if h = watchHealth(t, a, admin); h.State != "recovered" || h.Incident != "" {
		t.Fatal(h)
	}
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	j, err = a.db.ClaimPush(ctx)
	if err != nil || !j.Eligible || j.Kind != "warp_recovered" {
		t.Fatal("missing recovery", err)
	}
	if h.RetryAt != nil || h.AutoAttempts != 0 || h.LastFailure == nil || h.LastFailure.Controls == nil || len(h.LastFailure.Controls) != 0 || len(h.Controls) != 3 {
		t.Fatal("recovery lost failure evidence or left a retry", h)
	}
	// The hourly budget spans multiple distinct incidents and does not
	// disappear when the healthy streak resets the backoff.
	for i := 2; i <= 6; i++ {
		ageWarpStarts(t, a, 65)
		save("data", 0)
		save("data", 0)
		claim()
		for range 2 {
			save("ok", 3)
		}
	}
	ageWarpStarts(t, a, 65)
	for range 2 {
		save("data", 0)
		empty()
	}
	h = watchHealth(t, a, admin)
	if !h.RetryLimited || h.RetryAt == nil || h.RetryAt.Before(time.Now().Add(50*time.Minute)) {
		t.Fatal("missing rolling cap", h)
	}
	ageWarpStarts(t, a, 3601)
	save("data", 0)
	claim()
}

// Advance the database's recent start times without sleeping or bypassing
// claim-time checks. Samples remain fresh and ordered in the test clock.
func ageWarpStarts(t *testing.T, a *App, seconds int) {
	t.Helper()
	_, err := a.db.Pool.Exec(t.Context(), `UPDATE warp_watch SET
 started_at=started_at-make_interval(secs=>$1),
 last_auto=last_auto-make_interval(secs=>$1),
 previous_auto=previous_auto-make_interval(secs=>$1),
 auto_starts=ARRAY(SELECT stamp-make_interval(secs=>$1) FROM unnest(auto_starts) AS stamp)`, float64(seconds))
	if err != nil {
		t.Fatal(err)
	}
}

func TestWarpAWGHistoryAndMaintenance(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	user := account(t, a, "user")
	ctx := t.Context()
	if _, err := a.db.Pool.Exec(ctx, "UPDATE servers SET applied_egress_mode='warp',egress_mode='warp' WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	target, err := a.db.Target(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Minute)
	sample := egress.WarpCheck{Result: "ok", Tested: 3, Passed: 3, TraceIP: "192.0.2.5"}
	save := func() {
		t.Helper()
		at = at.Add(time.Second)
		if err := a.db.SaveProbeDetails(ctx, id, target.Generation, at, sample); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 23; i++ {
		sample.ExternalIP = fmt.Sprintf("198.51.100.%d", i)
		save()
		save()
	}
	sample.ExternalIP = ""
	sample.Passed = 2
	save()
	h := watchHealth(t, a, admin)
	if len(h.History) != 20 || h.History[0].ExternalIP != "198.51.100.23" || h.History[19].ExternalIP != "198.51.100.4" || h.ExternalIP != "" {
		t.Fatal("wrong IP history", h)
	}
	response := request(a, "GET", "/api/health", user, "")
	requireStatus(t, response, 200)
	if strings.Contains(response.Body.String(), "198.51.") || strings.Contains(response.Body.String(), "trace_ip") {
		t.Fatal("IP history exposed to user")
	}
	sample = transportFailure()
	save()
	save()
	if h = watchHealth(t, a, admin); h.State != "queued" || h.Protocol != "awg" {
		t.Fatal(h)
	}
	if err = a.db.Maintenance(ctx, admin.user, id, 60); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("maintenance did not cancel", err)
	}
	if err = a.db.RequestWarpReconnect(ctx, admin.user, id, "awg"); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if err = a.db.Maintenance(ctx, admin.user, id, 0); err != nil {
		t.Fatal(err)
	}
	if err = a.db.RequestWarpReconnect(ctx, admin.user, id, "awg"); err != nil {
		t.Fatal(err)
	}
	r, err := a.db.ClaimWarpReconnect(ctx)
	if err != nil || r.Protocol != "awg" {
		t.Fatal(err)
	}
	for i, u := range []identity{admin, user} {
		requireStatus(t, request(a, "POST", "/api/push/subscription", u, pushBody(fmt.Sprintf("https://fcm.googleapis.com/fcm/send/repair%d", i))), 204)
	}
	if err = a.db.FinishWarpReconnect(ctx, r, "host_key_mismatch"); err != nil {
		t.Fatal(err)
	}
	if h = watchHealth(t, a, admin); h.ReconnectError != "host_key_mismatch" || h.State != "failed" {
		t.Fatal(h)
	}
	events, err := a.db.Inbox(ctx, admin.user)
	if err != nil || len(events) != 1 || events[0].Kind != "warp_reconnect_failed" {
		t.Fatal("missing failure notice", err)
	}

	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	job, err := a.db.ClaimPush(ctx)
	if err != nil || !job.Eligible || job.Kind != "warp_reconnect_failed" || job.Operation != "warp_awg" || job.ServerName == "" {
		t.Fatal("management alert unavailable", err, job.Kind, job.Operation)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("repair alert sent twice", err)
	}
}

func TestWarpInterruptedRecoveryVerifiesInsteadOfRestarting(t *testing.T) {
	a, admin, target := warpTestNode(t)
	ctx := t.Context()
	if err := a.db.RequestWarpReconnect(ctx, admin.user, target.ID, "xhttp"); err != nil {
		t.Fatal(err)
	}
	r, err := a.db.ClaimWarpReconnect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Pool.Exec(ctx, "UPDATE warp_watch SET started_at=now()-interval '3 minutes'"); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("interrupted restart was replayed", err)
	}
	if err = a.db.FinishWarpReconnect(ctx, r, "management"); err != nil {
		t.Fatal(err)
	}
	if h := watchHealth(t, a, admin); h.State != "verifying" || h.Attempts != 1 {
		t.Fatal(h)
	}
	if n, err := a.db.NextXrayWarpProbe(ctx); err != nil || n != target {
		t.Fatal("verification not scheduled", err)
	}
	if err = a.db.SaveXrayWarpDetails(ctx, target, time.Now(), egress.WarpCheck{Result: "ok", Passed: 3, Tested: 3}); err != nil {
		t.Fatal(err)
	}
	if h := watchHealth(t, a, admin); h.State != "recovered" || h.Attempts != 1 {
		t.Fatal(h)
	}
}
