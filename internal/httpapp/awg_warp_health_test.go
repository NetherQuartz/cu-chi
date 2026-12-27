package httpapp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestAWGWarpHealthAndPushAudience(t *testing.T) {
	a, admin, id, worker, remote := vpnSetup(t)
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	user := account(t, a, "user")
	for _, owner := range []identity{admin, user} {
		issueFor(t, a, owner, deviceFor(t, a, owner, "Phone"))
	}
	_, direct := applyJob(t, a, worker, "")
	for _, endpoint := range []string{"phone", "laptop"} {
		requireStatus(t, request(a, "POST", "/api/push/subscription", admin,
			pushBody("https://fcm.googleapis.com/fcm/send/"+endpoint)), 204)
	}
	health := func(who identity) *store.WarpHealth {
		t.Helper()
		rows, err := a.db.Health(ctx, who.user)
		check(err)
		if len(rows) != 1 || rows[0].ServerID != id {
			t.Fatal("expected one AWG server")
		}
		return rows[0].Warp
	}
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Minute)
	check(a.db.SaveProbe(ctx, id, direct.Generation, at, "ok"))
	if _, err := a.db.NextProbe(ctx); !errors.Is(err, pgx.ErrNoRows) || health(admin) != nil {
		t.Fatal("direct probe should be fresh and have no WARP evidence", err)
	}
	// A recently successful direct probe must not count towards WARP health.
	worker.Remote = &warpVPN{fakeVPN: remote, raw: "[Interface]\nPrivateKey = " + awg.NewKeys().Private +
		"\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = " + awg.NewKeys().Public +
		"\nAllowedIPs = 0.0.0.0/0\nEndpoint = engage.cloudflareclient.com:2408\n"}
	_, err := a.db.QueueEgress(ctx, admin.user, id, "warp")
	check(err)
	_, target := applyJob(t, a, worker, "")
	if next, err := a.db.NextProbe(ctx); err != nil || next != id {
		t.Fatal("new AWG egress is not immediately due for a probe", err)
	}
	if h := health(admin); h == nil || h.Protocol != "awg" || h.At != nil || h.Result == "ok" {
		t.Fatalf("direct result reused as WARP verification: %+v", h)
	}
	save := func(result string) {
		t.Helper()
		at = at.Add(time.Second)
		check(a.db.SaveProbe(ctx, id, target.Generation, at, result))
	}
	notice := func(kind string, count int) {
		t.Helper()
		items, err := a.db.Inbox(ctx, admin.user)
		check(err)
		if len(items) != count || items[0].Kind != kind || items[0].Operation != "warp_awg" {
			t.Fatalf("unexpected administrator inbox: %+v", items)
		}
		items, err = a.db.Inbox(ctx, user.user)
		check(err)
		if len(items) != 0 {
			t.Fatalf("ordinary profile owner received %s", kind)
		}
	}
	save("data")
	save("data")
	save("data")
	if h := health(admin); h == nil || h.At == nil || !h.At.Equal(at) || h.Result != "data" ||
		h.Failures != 3 || h.Incident == "" || health(user) != nil {
		t.Fatalf("wrong WARP incident or audience: %+v", h)
	}
	notice("outage", 1)
	check(a.db.QueuePush(ctx))
	accepted, err := a.db.ClaimPush(ctx)
	check(err)
	if !accepted.Eligible || accepted.Kind != "outage" || accepted.Operation != "warp_awg" || accepted.ServerName != "Test VPS" {
		t.Fatal("administrator did not get AWG WARP outage context")
	}
	check(a.db.FinishPush(ctx, accepted, 201, false))

	// A profile must not grant access after the administrator loses the role.
	_, err = a.db.Pool.Exec(ctx, "UPDATE users SET role='user' WHERE id=$1", admin.user.ID)
	check(err)
	items, err := a.db.Inbox(ctx, store.User{ID: admin.user.ID, Role: "user"})
	check(err)
	if len(items) != 0 {
		t.Fatal("administrator alert remained in the inbox after demotion")
	}
	second, err := a.db.ClaimPush(ctx)
	check(err)
	if second.Eligible || second.Kind != "outage" || second.Operation != "" || second.ServerName != "" {
		t.Fatal("AWG outage or privileged details survived demotion")
	}
	check(a.db.FinishPush(ctx, second, 0, true))
	_, err = a.db.Pool.Exec(ctx, "UPDATE users SET role='admin' WHERE id=$1", admin.user.ID)
	check(err)
	save("ok")
	save("ok")
	if h := health(admin); h == nil || h.Result != "ok" || h.Successes != 2 || h.Incident != "" || health(user) != nil {
		t.Fatalf("wrong WARP recovery or audience: %+v", h)
	}
	notice("recovery", 2)
	check(a.db.QueuePush(ctx))
	recovery, err := a.db.ClaimPush(ctx)
	check(err)
	if !recovery.Eligible || recovery.Kind != "recovery" || recovery.SubscriptionID != accepted.SubscriptionID ||
		recovery.Operation != "warp_awg" || recovery.ServerName != "Test VPS" {
		t.Fatal("wrong recovery recipient or missing AWG WARP context")
	}
	if _, err := a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("recovery queued for a browser without an accepted outage", err)
	}
}

func TestAWGWarpPushRechecksRouteAndMaintenance(t *testing.T) {
	for _, kind := range []string{"outage", "recovery"} {
		for _, change := range []string{"direct", "maintenance", "demotion"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				a, admin, id, worker, _ := vpnSetup(t)
				ctx := context.Background()
				check := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				if change == "demotion" {
					issueFor(t, a, admin, deviceFor(t, a, admin, "Phone"))
					applyJob(t, a, worker, "")
				}
				_, err := a.db.Pool.Exec(ctx, "UPDATE servers SET egress_mode='warp',applied_egress_mode='warp' WHERE id=$1", id)
				check(err)
				target, err := a.db.Target(ctx, id)
				check(err)
				requireStatus(t, request(a, "POST", "/api/push/subscription", admin,
					pushBody("https://fcm.googleapis.com/fcm/send/admin")), 204)
				at := time.Now().Add(-time.Minute)
				probe := func(result string, count int) {
					t.Helper()
					for range count {
						at = at.Add(time.Second)
						check(a.db.SaveProbe(ctx, id, target.Generation, at, result))
					}
					check(a.db.QueuePush(ctx))
				}
				probe("data", 3)
				if kind == "recovery" {
					job, err := a.db.ClaimPush(ctx)
					check(err)
					if !job.Eligible {
						t.Fatal("current outage unexpectedly suppressed")
					}
					check(a.db.FinishPush(ctx, job, 201, false))
					probe("ok", 2)
				}
				// Leave the previous probe intact to isolate the send-time check.
				switch change {
				case "direct":
					_, err = a.db.Pool.Exec(ctx, "UPDATE servers SET egress_mode='direct',applied_egress_mode='direct' WHERE id=$1", id)
				case "maintenance":
					_, err = a.db.Pool.Exec(ctx, "UPDATE servers SET maintenance_until=now()+interval '1 hour' WHERE id=$1", id)
				case "demotion":
					_, err = a.db.Pool.Exec(ctx, "UPDATE users SET role='user' WHERE id=$1", admin.user.ID)
				}
				check(err)
				job, err := a.db.ClaimPush(ctx)
				check(err)
				if job.Kind != kind || job.Eligible {
					t.Fatal("stale AWG WARP push was not suppressed", job.Kind)
				}
			})
		}
	}
}
