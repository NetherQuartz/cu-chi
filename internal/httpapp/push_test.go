package httpapp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
)

func pushBody(endpoint string) string {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	b, _ := json.Marshal(map[string]any{"endpoint": endpoint, "expirationTime": nil, "keys": map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(make([]byte, 16))}})
	return string(b)
}
func TestPushPreferencesFollowCurrentRole(t *testing.T) {
	a := testApp(t)
	user, admin := account(t, a, "user"), account(t, a, "admin")
	expect := func(who identity, want store.PushPreferences) {
		t.Helper()
		r := request(a, "GET", "/api/push", who, "")
		requireStatus(t, r, 200)
		var payload struct{ Preferences *store.PushPreferences }
		if err := json.Unmarshal(r.Body.Bytes(), &payload); err != nil || payload.Preferences == nil || *payload.Preferences != want {
			t.Fatalf("want preferences %+v, got %+v (%v)", want, payload.Preferences, err)
		}
	}
	save := func(who identity, body string) {
		t.Helper()
		requireStatus(t, request(a, "PUT", "/api/push/preferences", who, body), 204)
	}
	const forceAdmin = `{"outages":true,"recovery":true,"operations":true,"reminders":false}`
	expect(user, store.PushPreferences{Reminders: true})
	save(user, forceAdmin)
	expect(user, store.PushPreferences{})
	save(user, `{"reminders":true}`)
	expect(user, store.PushPreferences{Reminders: true})

	// A browser with stale controls cannot change saved administrator settings
	// after demotion, even though its session and reminder switch still work.
	role := func(value string) {
		t.Helper()
		if _, err := a.db.Pool.Exec(t.Context(), "UPDATE users SET role=$1 WHERE id=$2", value, admin.user.ID); err != nil {
			t.Fatal(err)
		}
	}
	expect(admin, store.PushPreferences{Outages: true, Recovery: true, Operations: true, Reminders: true})
	save(admin, `{"outages":false,"recovery":false,"operations":false,"reminders":true}`)
	role("user")
	save(admin, forceAdmin)
	expect(admin, store.PushPreferences{})
	role("admin")
	expect(admin, store.PushPreferences{})
}

func TestPushOwnershipPreferencesDeliveryAndExpiry(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	alice, bob := account(t, a, "user"), account(t, a, "user")
	requireStatus(t, request(a, "GET", "/api/push", alice, ""), 200)
	endpoint := "https://fcm.googleapis.com/fcm/send/secret-capability"
	body := pushBody(endpoint)
	requireStatus(t, request(a, "POST", "/api/push/subscription", alice, body), 204)
	requireStatus(t, request(a, "POST", "/api/push/subscription", bob, body), 409)
	requireStatus(t, request(a, "POST", "/api/push/subscription", alice, pushBody("https://127.0.0.1/a")), 400)
	bad := alice
	bad.csrf = ""
	requireStatus(t, request(a, "POST", "/api/push/subscription", bad, body), 403)
	var id string
	var encrypted []byte
	if err := a.db.Pool.QueryRow(ctx, `SELECT id::text,encrypted_subscription FROM push_subscriptions`).Scan(&id, &encrypted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encrypted), "secret-capability") {
		t.Fatal("subscription plaintext")
	}
	if _, err := a.box.Open(encrypted, "push-subscription:"+id); err != nil {
		t.Fatal(err)
	}
	if _, err := a.box.Open(encrypted, "push-subscription:"+cryptobox.ID()); err == nil {
		t.Fatal("AAD not bound")
	}
	requireStatus(t, request(a, "POST", "/api/push/test", alice, `{"endpoint":"`+endpoint+`"}`), 202)
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	job, err := a.db.ClaimPush(ctx)
	if err != nil || !job.Eligible {
		t.Fatal("claim", job, err)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("duplicate claim", err)
	}
	if err = a.db.FinishPush(ctx, job, 503, false); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("backoff ignored")
	}
	if _, err = a.db.Pool.Exec(ctx, `UPDATE push_outbox SET next_at=now()`); err != nil {
		t.Fatal(err)
	}
	retried, err := a.db.ClaimPush(ctx)
	if err != nil || retried.Attempts != 2 || retried.Lease == job.Lease {
		t.Fatal("retry", err)
	}
	// A stale attempt cannot remove the live subscription or complete a newer lease.
	if err = a.db.FinishPush(ctx, job, 410, false); err != nil {
		t.Fatal(err)
	}
	if err = a.db.FinishPush(ctx, retried, 201, false); err != nil {
		t.Fatal(err)
	}
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("accepted sent twice")
	}
	if _, err = a.db.Pool.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity) VALUES($1,'expired-test','test','info')`, alice.user.ID); err != nil {
		t.Fatal(err)
	}
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	job, err = a.db.ClaimPush(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.db.FinishPush(ctx, job, 410, false); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = a.db.Pool.QueryRow(ctx, `SELECT count(*) FROM push_subscriptions`).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired subscription retained")
	}
	requireStatus(t, request(a, "POST", "/api/push/subscription", alice, body), 204)
	if _, err = a.db.Pool.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity) VALUES($1,'deny-test','test','info')`, alice.user.ID); err != nil {
		t.Fatal(err)
	}
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Pool.Exec(ctx, `UPDATE users SET role='denied' WHERE id=$1`, alice.user.ID); err != nil {
		t.Fatal(err)
	}
	job, err = a.db.ClaimPush(ctx)
	if err != nil || job.Eligible {
		t.Fatal("denied user eligible", err)
	}
}
func TestReminderDeduplicationAndReissueSuppression(t *testing.T) {
	a, admin, old, w, _ := vpnSetup(t)
	ctx := context.Background()
	u := account(t, a, "user")
	d := deviceFor(t, a, u, "Phone")
	issueFor(t, a, u, d)
	applyJob(t, a, w, "")
	requireStatus(t, request(a, "POST", "/api/push/subscription", u, pushBody("https://fcm.googleapis.com/fcm/send/a")), 204)
	next := cryptobox.ID()
	_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: next, Name: "New", Hostname: "192.0.2.200", SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, []byte("fake"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Pool.Exec(ctx, `UPDATE servers SET vpn_state='ready' WHERE id=$1`, next); err != nil {
		t.Fatal(err)
	}
	if err = a.db.SetDefaultServer(ctx, admin.user, next); err != nil {
		t.Fatal(err)
	}
	requestID := cryptobox.ID()
	n, err := a.db.SendReminders(ctx, admin.user, requestID)
	if err != nil || n != 1 {
		t.Fatal("manual reminder must be allowed immediately after automatic", n, err)
	}

	countReminders := func() int {
		t.Helper()
		var count int
		if e := a.db.Pool.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1 AND kind='reminder'`, u.user.ID).Scan(&count); e != nil {
			t.Fatal(e)
		}
		return count
	}
	// Retrying the same action is safe; a new action is never limited by the day.
	results := make(chan error, 2)
	for range 2 {
		go func() {
			count, e := a.db.SendReminders(ctx, admin.user, requestID)
			if e == nil && count != 1 {
				e = errors.New("unexpected replay count")
			}
			results <- e
		}()
	}
	for range 2 {
		if e := <-results; e != nil {
			t.Fatal(e)
		}
	}
	n, err = a.db.SendReminders(ctx, admin.user, requestID)
	if err != nil || n != 1 || countReminders() != 2 {
		t.Fatal("retry duplicated reminder", n, err)
	}
	n, err = a.db.SendReminders(ctx, admin.user, cryptobox.ID())
	if err != nil || n != 1 || countReminders() != 3 {
		t.Fatal("new emergency send suppressed", n, err)
	}
	if err = a.db.SetDefaultServer(ctx, admin.user, next); err != nil || countReminders() != 3 {
		t.Fatal("unchanged default notified", err)
	}
	if err = a.db.SetDefaultServer(ctx, admin.user, old); err != nil {
		t.Fatal(err)
	}
	if err = a.db.SetDefaultServer(ctx, admin.user, next); err != nil || countReminders() != 4 {
		t.Fatal("same-day server change suppressed", err)
	}
	body := `{"request_id":"` + cryptobox.ID() + `"}`
	requireStatus(t, request(a, "POST", "/api/admin/reminders", u, body), 403)
	bad := admin
	bad.csrf = ""
	requireStatus(t, request(a, "POST", "/api/admin/reminders", bad, body), 403)
	requireStatus(t, request(a, "POST", "/api/admin/reminders", admin, `{"request_id":"bad"}`), 400)
	requireStatus(t, request(a, "POST", "/api/admin/reminders", admin, body), 200)
	requireStatus(t, request(a, "POST", "/api/admin/reminders", admin, body), 200)
	if countReminders() != 5 {
		t.Fatal("HTTP retry duplicated notification")
	}
	audience, err := a.db.ReminderAudience(ctx)
	if err != nil || len(audience) != 1 {
		t.Fatal("audience", err)
	}
	if err = a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	// User reissued before delivery. It is no longer a useful reminder.
	if _, err = a.db.Pool.Exec(ctx, `UPDATE profiles SET desired=false WHERE device_id=$1`, d); err != nil {
		t.Fatal(err)
	}
	job, err := a.db.ClaimPush(ctx)
	if err != nil || job.Eligible {
		t.Fatal("stale reminder not suppressed", err, old)
	}
	prefs := store.PushPreferences{Outages: false, Recovery: false, Reminders: false, Operations: false}
	if err = a.db.SavePushPreferences(ctx, u.user, prefs); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Pool.Exec(ctx, `INSERT INTO notifications(user_id,event_key,kind,severity,server_id,incident_id) VALUES($1,'incident','outage','critical',$2,$3);`, u.user.ID, old, cryptobox.ID()); err != nil {
		t.Fatal(err)
	}
	// Public payloads never expose private endpoints or diagnostic error text.
	r := request(a, "GET", "/api/notifications", u, "")
	requireStatus(t, r, 200)
	if strings.Contains(r.Body.String(), "192.0.2") || strings.Contains(r.Body.String(), "secret-capability") {
		t.Fatal("notification leak")
	}
}

func TestSelfPushTargetsOnlyCurrentBrowser(t *testing.T) {
	a := testApp(t)
	u, other := account(t, a, "user"), account(t, a, "user")
	ctx := context.Background()
	endpoints := []string{"https://fcm.googleapis.com/fcm/send/phone", "https://fcm.googleapis.com/fcm/send/laptop"}
	for _, endpoint := range endpoints {
		requireStatus(t, request(a, "POST", "/api/push/subscription", u, pushBody(endpoint)), 204)
	}
	requireStatus(t, request(a, "POST", "/api/push/test", other, `{"endpoint":"`+endpoints[0]+`"}`), 404)
	response := request(a, "POST", "/api/push/test", u, `{"endpoint":"`+endpoints[0]+`"}`)
	requireStatus(t, response, 202)
	var acknowledgement map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &acknowledgement); err != nil || acknowledgement["status"] != "accepted" {
		t.Fatal("test response must be JSON for the browser", err)
	}
	if err := a.db.QueuePush(ctx); err != nil {
		t.Fatal(err)
	}
	j, err := a.db.ClaimPush(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var hash string
	if err = a.db.Pool.QueryRow(ctx, `SELECT endpoint_hash FROM push_subscriptions WHERE id=$1`, j.SubscriptionID).Scan(&hash); err != nil || hash != cryptobox.Hash(endpoints[0]) {
		t.Fatal("wrong browser", err)
	}
	if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("test also sent to another device", err)
	}
	if err = a.db.FinishPush(ctx, j, 201, false); err != nil {
		t.Fatal(err)
	}
	payload := `{"endpoint":"` + endpoints[0] + `"}`
	r := request(a, "POST", "/api/push/status", u, payload)
	requireStatus(t, r, 200)
	var status store.PushStatus
	if err = json.Unmarshal(r.Body.Bytes(), &status); err != nil || !status.Registered || status.Status != "accepted" || status.Code != 201 {
		t.Fatal("test transport status", err)
	}
	r = request(a, "POST", "/api/push/status", other, payload)
	requireStatus(t, r, 200)
	if err = json.Unmarshal(r.Body.Bytes(), &status); err != nil || status.Registered || status.Status != "" {
		t.Fatal("cross-user test status leaked", err)
	}

}
