package httpapp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
)

func warpTestNode(t *testing.T) (*App, identity, store.XrayWarpTarget) {
	t.Helper()
	ctx := context.Background()
	a, admin, id := monitoredXHTTPServer(t)
	if _, err := a.db.NextXrayWarpProbe(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("direct route selected: %v", err)
	}
	if _, err := a.db.Pool.Exec(ctx, `UPDATE xray_nodes SET egress_mode='warp',applied_egress_mode='warp' WHERE server_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	node, err := a.db.NextXrayWarpProbe(ctx)
	if err != nil || node.ID != id || node.Domain != "test.example" || node.Revision != 1 {
		t.Fatal("target", node, err)
	}
	return a, admin, node
}

func TestXrayWarpLifecycleAndPush(t *testing.T) {
	ctx := context.Background()
	a, admin, target := warpTestNode(t)
	user := account(t, a, "user")
	for _, pair := range []struct {
		id  identity
		sub string
	}{{admin, "admin1"}, {admin, "admin2"}, {user, "family"}} {
		requireStatus(t, request(a, "POST", "/api/push/subscription", pair.id, pushBody("https://fcm.googleapis.com/fcm/send/"+pair.sub)), 204)
	}
	check := func(failures, successes, count int, open bool) {
		t.Helper()
		h, err := a.db.Health(ctx, admin.user)
		if err != nil || len(h) != 1 || h[0].Warp == nil {
			t.Fatal("missing WARP health", err)
		}
		w := h[0].Warp
		if w.Protocol != "xhttp" || w.Failures != failures || w.Successes != successes || (w.Incident != "") != open || h[0].At != nil {
			t.Fatal("unexpected WARP state", w)
		}
		n, err := a.db.Inbox(ctx, admin.user)
		if err != nil || len(n) != count {
			t.Fatal("wrong number of events", len(n), err)
		}
		for _, u := range []store.User{user.user, {ID: admin.user.ID, Role: "user"}} {
			n, err = a.db.Inbox(ctx, u)
			if err != nil || len(n) != 0 {
				t.Fatal("leaked event", err)
			}
			h, err = a.db.Health(ctx, u)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range h {
				if r.Warp != nil {
					t.Fatal("leaked status")
				}
			}
		}
	}
	at := time.Now().Add(-5 * time.Minute)
	save := func(result string) {
		t.Helper()
		at = at.Add(time.Second)
		for range 2 {
			if err := a.db.SaveXrayWarpProbe(ctx, target, at, result); err != nil {
				t.Fatal(err)
			}
		}
	}
	check(0, 0, 0, false)
	save("data")
	save("skipped")
	save("data")
	save("off")
	check(2, 0, 0, false)
	if _, err := a.db.NextXrayWarpProbe(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("scheduled too early", err)
	}
	save("off")
	save("off")
	check(4, 0, 1, true)
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	var accepted string
	for i := range 2 {
		j, err := a.db.ClaimPush(ctx)
		if err != nil || !j.Eligible || j.Kind != "warp_offline" || j.Operation != "warp_xhttp_off" || j.ServerName != "Xray only" || j.Severity != "critical" {
			t.Fatal("incorrect outage", err)
		}
		if i == 0 {
			accepted = j.SubscriptionID
		}
		if err = a.db.FinishPush(ctx, j, 201, i != 0); err != nil {
			t.Fatal(err)
		}
	}
	save("ok")
	check(0, 1, 1, true)
	save("ok")
	check(0, 2, 2, false)
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	j, err := a.db.ClaimPush(ctx)
	if err != nil || !j.Eligible || j.Kind != "warp_recovered" || j.SubscriptionID != accepted {
		t.Fatal("incorrect recovery", err)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("unexpected recipient", err)
	}
}

func TestXrayWarpSchedulingAndTechnicalFailures(t *testing.T) {
	ctx := context.Background()
	a, admin, target := warpTestNode(t)
	requireStatus(t, request(a, "POST", "/api/push/subscription", admin, pushBody("https://fcm.googleapis.com/fcm/send/test")), 204)
	at := time.Now().Add(-21 * time.Minute)
	save := func(result string) {
		t.Helper()
		at = at.Add(time.Second)
		if err := a.db.SaveXrayWarpProbe(ctx, target, at, result); err != nil {
			t.Fatal(err)
		}
	}
	var prefs = store.PushPreferences{Outages: true, Recovery: true, Operations: false}
	if err := a.db.SavePushPreferences(ctx, admin.user, prefs); err != nil {
		t.Fatal(err)
	}
	save("configuration")
	save("management")
	at = at.Add(17 * time.Minute)
	save("management")
	if events, err := a.db.Inbox(ctx, admin.user); err != nil || len(events) != 0 {
		t.Fatal("gap counted", err)
	}
	save("management")
	save("configuration")
	if events, err := a.db.Inbox(ctx, admin.user); err != nil || len(events) != 1 || events[0].Operation != "warp_xhttp_check" {
		t.Fatal("technical failure", err)
	}
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("disabled technical alert", err)
	}
	for range 3 {
		save("data")
	}
	if events, err := a.db.Inbox(ctx, admin.user); err != nil || len(events) != 2 || events[0].Operation != "warp_xhttp" {
		t.Fatal("failure did not escalate", err)
	}
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.db.Maintenance(ctx, admin.user, target.ID, 30); err != nil {
		t.Fatal(err)
	}
	j, err := a.db.ClaimPush(ctx)
	if err != nil || j.Eligible {
		t.Fatal("maintenance did not mute pending alert", err)
	}
	save("data")
	h, err := a.db.Health(ctx, admin.user)
	if err != nil || len(h) != 1 || h[0].Warp == nil || h[0].Warp.Failures != 0 {
		t.Fatal("maintenance", err)
	}
	if err = a.db.Maintenance(ctx, admin.user, target.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Pool.Exec(ctx, `UPDATE xray_nodes SET applied=2,revision=2 WHERE server_id=$1`, target.ID); err != nil {
		t.Fatal(err)
	}
	save("ok")
	h, err = a.db.Health(ctx, admin.user)
	if err != nil || len(h) != 1 || h[0].Warp == nil || h[0].Warp.Successes != 0 || h[0].Warp.At != nil {
		t.Fatal("stale revision committed", err)
	}
	if err = a.db.XPublish(ctx, target.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.NextXrayWarpProbe(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("hidden node scheduled", err)
	}
	h, err = a.db.Health(ctx, admin.user)
	if err != nil || len(h) != 1 || h[0].Warp != nil {
		t.Fatal("hidden node shows WARP", err)
	}
}
