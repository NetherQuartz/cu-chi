package httpapp

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/store"
)

func TestHealthDebounceAudienceRecoveryAndMaintenance(t *testing.T) {
	a, admin, id, w, _ := vpnSetup(t)
	ctx := context.Background()
	user, other := account(t, a, "user"), account(t, a, "user")
	d := deviceFor(t, a, user, "Phone")
	issueFor(t, a, user, d)
	applyJob(t, a, w, "")
	target, err := a.db.Target(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour)
	save := func(result string) {
		t.Helper()
		at = at.Add(5 * time.Minute)
		if e := a.db.SaveProbe(ctx, id, target.Generation, at, result); e != nil {
			t.Fatal(e)
		}
	}
	inbox := func(i identity) []store.Notification {
		t.Helper()
		r := request(a, "GET", "/api/notifications", i, "")
		requireStatus(t, r, 200)
		var n []store.Notification
		if e := json.Unmarshal(r.Body.Bytes(), &n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	save("management")
	save("management")
	if len(inbox(admin)) != 0 {
		t.Fatal("alert too early")
	}
	save("management")
	if len(inbox(admin)) != 1 || len(inbox(user)) != 0 {
		t.Fatal("management audience")
	}
	save("data")
	save("data")
	save("data")
	if notices := inbox(admin); len(notices) != 2 || notices[0].Kind != "outage" || len(inbox(user)) != 0 || len(inbox(other)) != 0 {
		t.Fatal("data audience")
	}
	// A retry cannot increment failures or create duplicate notices.
	if err = a.db.SaveProbe(ctx, id, target.Generation, at, "data"); err != nil {
		t.Fatal(err)
	}
	save("data")
	if len(inbox(admin)) != 2 || len(inbox(user)) != 0 {
		t.Fatal("repeat notice")
	}
	save("ok")
	if len(inbox(admin)) != 2 || len(inbox(user)) != 0 {
		t.Fatal("early recovery")
	}
	save("ok")
	notices := inbox(admin)
	if len(notices) != 3 || notices[0].Kind != "recovery" || len(inbox(user)) != 0 || len(inbox(other)) != 0 {
		t.Fatal("wrong recovery audience")
	}
	requireStatus(t, request(a, "POST", "/api/notifications/"+notices[0].ID+"/read", other, ""), 404)
	requireStatus(t, request(a, "POST", "/api/notifications/"+notices[0].ID+"/read", admin, ""), 204)
	path := "/api/admin/servers/" + id + "/maintenance"
	requireStatus(t, request(a, "POST", path, user, `{"minutes":60}`), 403)
	requireStatus(t, request(a, "POST", path, admin, `{"minutes":60}`), 204)
	save("data")
	save("data")
	save("data")
	if len(inbox(admin)) != 3 || len(inbox(user)) != 0 {
		t.Fatal("maintenance alert")
	}
	requireStatus(t, request(a, "GET", "/api/health", user, ""), 200)
	requireStatus(t, request(a, "GET", "/api/admin/reminders", user, ""), 403)
}

func TestOutagePushPreferencesAndRecoveryEligibility(t *testing.T) {
	a, admin, id, w, _ := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	d := deviceFor(t, a, user, "Phone")
	issueFor(t, a, user, d)
	applyJob(t, a, w, "")
	requireStatus(t, request(a, "POST", "/api/push/subscription", admin, pushBody("https://fcm.googleapis.com/fcm/send/phone")), 204)
	target, err := a.db.Target(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Hour)
	save := func(result string) {
		t.Helper()
		at = at.Add(5 * time.Minute)
		if e := a.db.SaveProbe(ctx, id, target.Generation, at, result); e != nil {
			t.Fatal(e)
		}
	}
	save("data")
	save("data")
	save("data")
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err = a.db.Pool.QueryRow(ctx, `SELECT count(*) FROM push_outbox`).Scan(&pending); err != nil || pending != 0 {
		t.Fatal("stale outage was queued", err)
	}
	// After the monitor returns, only fresh incident evidence may authorize a push.
	if _, err = a.db.Pool.Exec(ctx, `UPDATE health_state SET attempted_at=now() WHERE server_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	// Disable category after queueing, before the sender claims it.
	prefs := store.PushPreferences{Outages: false, Recovery: true, Reminders: true, Operations: true}
	if err = a.db.SavePushPreferences(ctx, admin.user, prefs); err != nil {
		t.Fatal(err)
	}
	job, err := a.db.ClaimPush(ctx)
	if err != nil || job.Eligible {
		t.Fatal("preference change not rechecked", err)
	}
	if err = a.db.FinishPush(ctx, job, 0, true); err != nil {
		t.Fatal(err)
	}
	at = time.Now()
	save("ok")
	save("ok")
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = a.db.Pool.QueryRow(ctx, `SELECT count(*) FROM push_outbox o JOIN notifications n ON n.id=o.notification_id WHERE n.kind='recovery'`).Scan(&n); err != nil || n != 0 {
		t.Fatal("recovery pushed without an accepted outage", err)
	}
}

func TestAWGAlertsIgnoreLegacyUserPushes(t *testing.T) {
	a, admin, id, worker, _ := vpnSetup(t)
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	user := account(t, a, "user")
	issueFor(t, a, user, deviceFor(t, a, user, "Phone"))
	_, target := applyJob(t, a, worker, "")
	for _, owner := range []identity{admin, user} {
		requireStatus(t, request(a, "POST", "/api/push/subscription", owner,
			pushBody("https://fcm.googleapis.com/fcm/send/"+owner.user.Role)), 204)
	}
	at := time.Now().Add(-time.Minute)
	for _, step := range []struct {
		result, kind string
		count        int
	}{{"data", "outage", 3}, {"ok", "recovery", 2}} {
		for range step.count {
			at = at.Add(time.Second)
			check(a.db.SaveProbe(ctx, id, target.Generation, at, step.result))
		}
		// Copy the actual incident for a profile owner as an older release did.
		// A duplicate event here would mean we still create ordinary alerts.
		var legacy string
		check(a.db.Pool.QueryRow(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id)
 SELECT $1,event_key,kind,severity,server_id,incident_id FROM notifications WHERE user_id=$2 AND kind=$3
 RETURNING id::text`, user.user.ID, admin.user.ID, step.kind).Scan(&legacy))
		items, err := a.db.Inbox(ctx, user.user)
		check(err)
		unread, err := a.db.UnreadCount(ctx, user.user)
		check(err)
		if len(items) != 0 || unread != 0 {
			t.Fatalf("legacy %s visible to a profile owner", step.kind)
		}
		requireStatus(t, request(a, "POST", "/api/notifications/"+legacy+"/read", user, ""), 404)

		check(a.db.QueuePush(ctx))
		var queued bool
		check(a.db.Pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM push_outbox WHERE notification_id=$1)", legacy).Scan(&queued))
		if queued {
			t.Fatalf("queued legacy %s for a user", step.kind)
		}
		job, err := a.db.ClaimPush(ctx)
		check(err)
		if !job.Eligible || job.Kind != step.kind || job.NotificationID == legacy {
			t.Fatalf("administrator missed %s", step.kind)
		}
		check(a.db.FinishPush(ctx, job, 201, false))

		// A pre-upgrade queue entry still requires a fresh role check at send time.
		_, err = a.db.Pool.Exec(ctx, `INSERT INTO push_outbox(notification_id,subscription_id)
 SELECT $1,id FROM push_subscriptions WHERE user_id=$2`, legacy, user.user.ID)
		check(err)
		job, err = a.db.ClaimPush(ctx)
		check(err)
		if job.Eligible || job.NotificationID != legacy {
			t.Fatalf("legacy %s can still reach a user", step.kind)
		}
		check(a.db.FinishPush(ctx, job, 0, true))
		if step.kind == "outage" {
			// Model an outage delivered before upgrade, satisfying the other
			// prerequisite for a recovery push to the same browser.
			_, err = a.db.Pool.Exec(ctx, "UPDATE push_outbox SET status='accepted' WHERE id=$1", job.ID)
			check(err)
		}
	}
}

func TestReadAllNotifications(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	user, admin := account(t, a, "user"), account(t, a, "admin")
	for _, who := range []identity{user, admin} {
		_, err := a.db.Pool.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity)
 SELECT $1,i::text,CASE i WHEN 1 THEN 'management' WHEN 2 THEN 'outage' WHEN 3 THEN 'recovery' ELSE 'test' END,'info'
 FROM generate_series(1,105) i`, who.user.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	count := func(who identity, want int) {
		t.Helper()
		r := request(a, "GET", "/api/notifications/unread-count", who, "")
		requireStatus(t, r, 200)
		var v struct{ Count int }
		if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil || v.Count != want {
			t.Fatalf("wanted %d unread, got %s", want, r.Body.String())
		}
	}
	bad := user
	bad.csrf = ""
	requireStatus(t, request(a, "POST", "/api/notifications/read-all", bad, ""), 403)
	count(user, 102)
	for range 2 {
		requireStatus(t, request(a, "POST", "/api/notifications/read-all", user, ""), 204)
	}
	count(user, 0)
	count(admin, 105)
	var hidden int
	if err := a.db.Pool.QueryRow(ctx, "SELECT count(*) FROM notifications WHERE user_id=$1 AND read_at IS NULL", user.user.ID).Scan(&hidden); err != nil || hidden != 3 {
		t.Fatal("wrong role scope", hidden, err)
	}
	requireStatus(t, request(a, "POST", "/api/notifications/read-all", admin, ""), 204)
	count(admin, 0)
}
